"""Windows WinDivert (pydivert) enforcer supporting 5tuple-grant, transparent-socks5, and hybrid."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import logging
import socket
import struct
import threading
import time
from typing import Any, Optional, Protocol

from core.config import AgentConfig
from core.dns_snoop import DNSSnoopCache
from core.grant_client import GrantClient
from core.policy import AppPolicyEngine, ProcessInfo

try:
    import pydivert  # type: ignore
except ImportError:  # pragma: no cover - optional runtime dependency
    pydivert = None

LOG = logging.getLogger("appgate.win_enforcer")

EXEMPT_UDP_PORTS = (53, 67, 68, 123, 5353)
LAN_PREFIXES = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
)


class ProcessResolver(Protocol):
    def resolve_socket(self, proto: str, local_ip: str, local_port: int) -> Optional[ProcessInfo]:
        ...


@dataclass
class NatEntry:
    """Tracks a redirected outbound TCP connection for full-flow WinDivert NAT."""

    src_ip: str
    sport: int
    orig_dst_ip: str
    orig_dport: int
    pid: int
    exe_path: str
    created_at: float


class NatTable:
    """Thread-safe bidirectional lookup for redirected Windows TCP flows."""

    def __init__(self, idle_ttl_sec: float = 3600.0) -> None:
        self._lock = threading.Lock()
        self._by_flow: dict[tuple[str, int], NatEntry] = {}
        self.idle_ttl_sec = idle_ttl_sec

    def put(self, entry: NatEntry) -> None:
        with self._lock:
            self._by_flow[(entry.src_ip, entry.sport)] = entry

    def get(self, src_ip: str, sport: int) -> Optional[NatEntry]:
        with self._lock:
            return self._by_flow.get((src_ip, sport))

    def remove(self, src_ip: str, sport: int) -> None:
        with self._lock:
            self._by_flow.pop((src_ip, sport), None)

    def resolve_peer(self, peer_sock: socket.socket) -> Optional[tuple[str, int]]:
        """OrigDstResolver callback used by TransparentSocksRelay on Windows."""
        try:
            peer_ip, peer_port = peer_sock.getpeername()[:2]
        except OSError:
            return None
        with self._lock:
            ent = self._by_flow.get((peer_ip, peer_port))
            if ent is not None:
                return ent.orig_dst_ip, ent.orig_dport
            # Fallback if local stack bound loopback/alias IP on same source port
            for (_ip, port), candidate in self._by_flow.items():
                if port == peer_port:
                    return candidate.orig_dst_ip, candidate.orig_dport
            return None

    def prune_stale(self) -> int:
        cutoff = time.monotonic() - self.idle_ttl_sec
        with self._lock:
            stale = [k for k, v in self._by_flow.items() if v.created_at < cutoff]
            for k in stale:
                del self._by_flow[k]
            return len(stale)


class AgentPortRegistry:
    """Tracks ephemeral source ports opened by the agent to prevent re-interception loops."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sports: set[int] = set()

    def on_socket_open(self, sock: socket.socket) -> None:
        try:
            sport = sock.getsockname()[1]
        except OSError:
            return
        if sport:
            with self._lock:
                self._sports.add(int(sport))

    def on_socket_close(self, sport: int) -> None:
        with self._lock:
            self._sports.discard(int(sport))

    def contains(self, sport: int) -> bool:
        with self._lock:
            return int(sport) in self._sports


def is_lan_or_exempt_ip(ip_str: str, allow_lan: bool) -> bool:
    if not allow_lan:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    return any(addr in net for net in LAN_PREFIXES)


def build_windivert_filter(
    mode: str,
    relay_port: int,
    *,
    dns_snoop: bool = True,
) -> str:
    """Build the WinDivert filter string for the configured enforcement mode."""
    udp_clause = "udp and udp.DstPort != 53 and udp.DstPort != 67 and udp.DstPort != 68 and udp.DstPort != 123 and udp.DstPort != 5353"

    if mode == "5tuple-grant":
        core = f"(outbound and !loopback and ipv4 and ((tcp.Syn and !tcp.Ack) or ({udp_clause})))"
    else:
        # transparent-socks5 and hybrid require full-flow outbound TCP interception + loopback return NAT
        core = (
            f"((outbound and !loopback and ipv4 and (tcp or ({udp_clause})))"
            f" or (loopback and ipv4 and tcp and tcp.SrcPort == {int(relay_port)}))"
        )

    if dns_snoop:
        return f"({core} or (inbound and !loopback and ipv4 and udp and udp.SrcPort == 53))"
    return core


def _ipv4_checksum(hdr: bytearray) -> int:
    if len(hdr) % 2:
        hdr = hdr + b"\x00"
    total = 0
    for i in range(0, len(hdr), 2):
        total += (hdr[i] << 8) + hdr[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _tcp_checksum(src_ip: bytes, dst_ip: bytes, tcp_seg: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_seg))
    data = pseudo + tcp_seg
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_tcp_rst_ack(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    seq_num: int,
) -> bytes:
    """Construct a minimal IPv4 TCP RST+ACK packet to fail-fast local blocked SYNs."""
    s_bytes = socket.inet_aton(dst_ip)
    d_bytes = socket.inet_aton(src_ip)
    ip_hdr = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0x00,
            40,
            0,
            0x4000,
            64,
            6,
            0,
            s_bytes,
            d_bytes,
        )
    )
    struct.pack_into("!H", ip_hdr, 10, _ipv4_checksum(ip_hdr))

    tcp_hdr = bytearray(
        struct.pack(
            "!HHIIBBHHH",
            dst_port,
            src_port,
            0,
            (seq_num + 1) & 0xFFFFFFFF,
            0x50,  # 20-byte header
            0x14,  # RST + ACK
            0,
            0,
            0,
        )
    )
    struct.pack_into("!H", tcp_hdr, 16, _tcp_checksum(s_bytes, d_bytes, bytes(tcp_hdr)))
    return bytes(ip_hdr) + bytes(tcp_hdr)


class WinEnforcer:
    """Packet interception loop for Windows using WinDivert (pydivert)."""

    def __init__(
        self,
        cfg: AgentConfig,
        policy: AppPolicyEngine,
        grant_client: GrantClient,
        resolver: ProcessResolver,
        dns_snoop: DNSSnoopCache,
        nat_table: Optional[NatTable] = None,
        port_registry: Optional[AgentPortRegistry] = None,
    ) -> None:
        self.cfg = cfg
        self.policy = policy
        self.grant_client = grant_client
        self.resolver = resolver
        self.dns_snoop = dns_snoop
        self.nat_table = nat_table or NatTable()
        self.port_registry = port_registry or AgentPortRegistry()
        self._stop_event = threading.Event()
        self._handle: Any = None

    def _ap_hosts(self) -> set[str]:
        hosts = {self.cfg.ap_host, self.grant_client.active_host}
        if self.cfg.ap_alt_host:
            hosts.add(self.cfg.ap_alt_host)
        return {h for h in hosts if h}

    def _inject_rst(self, w: Any, pkt: Any) -> None:
        try:
            seq_num = struct.unpack("!I", bytes(pkt.tcp.raw)[4:8])[0]
            raw_rst = build_tcp_rst_ack(
                pkt.src_addr,
                int(pkt.src_port),
                pkt.dst_addr,
                int(pkt.dst_port),
                seq_num,
            )
            rst_pkt = pydivert.Packet(raw_rst, pkt.interface, pydivert.Direction.INBOUND)
            w.send(rst_pkt, recalculate_checksum=False)
        except Exception:
            pass

    def handle_packet(self, w: Any, pkt: Any) -> None:
        """Process one captured WinDivert packet (testable with mock handle & packet)."""
        # 1. Inbound DNS response snooping (always pass immediately first)
        if pkt.is_inbound and pkt.udp is not None and int(pkt.src_port) == 53:
            w.send(pkt)
            if self.cfg.dns_snoop and pkt.payload:
                self.dns_snoop.ingest_dns_response(bytes(pkt.payload))
            return

        # 2. Loopback return path for transparent-socks5 / hybrid NAT
        if pkt.is_loopback and pkt.tcp is not None and int(pkt.src_port) == self.cfg.relay_port:
            ent = self.nat_table.get(pkt.dst_addr, int(pkt.dst_port))
            if ent is None:
                w.send(pkt)
                return
            pkt.src_addr = ent.orig_dst_ip
            pkt.src_port = ent.orig_dport
            if pydivert is not None:
                pkt.direction = pydivert.Direction.INBOUND
            w.send(pkt)
            if pkt.tcp.rst:
                self.nat_table.remove(ent.src_ip, ent.sport)
            return

        if not pkt.is_outbound:
            w.send(pkt)
            return

        proto = "tcp" if pkt.tcp is not None else ("udp" if pkt.udp is not None else "")
        if not proto:
            w.send(pkt)
            return

        src_ip = str(pkt.src_addr)
        dst_ip = str(pkt.dst_addr)
        sport = int(pkt.src_port)
        dport = int(pkt.dst_port)

        # 3. Agent's own upstream sockets to AP (:8080 / :1080) bypass interception
        if proto == "tcp" and dst_ip in self._ap_hosts() and dport in (self.cfg.grant_port, self.cfg.socks5_port):
            if self.port_registry.contains(sport):
                w.send(pkt)
                return
            # Non-agent local app trying to touch AP proxy/grant directly -> fail fast
            if pkt.tcp.syn and not pkt.tcp.ack:
                self._inject_rst(w, pkt)
            return

        # 4. LAN / loopback pass-through
        if is_lan_or_exempt_ip(dst_ip, self.cfg.allow_lan):
            w.send(pkt)
            return

        # 5. QUIC local fast-drop
        if self.cfg.block_quic and proto == "udp" and dport in (80, 443):
            return

        # 6. Full-flow NAT for already-established redirected TCP connections
        if proto == "tcp" and self.cfg.mode in ("transparent-socks5", "hybrid"):
            ent = self.nat_table.get(src_ip, sport)
            if ent is not None and ent.orig_dst_ip == dst_ip and ent.orig_dport == dport:
                pkt.dst_addr = src_ip
                pkt.dst_port = self.cfg.relay_port
                if pydivert is not None:
                    pkt.direction = pydivert.Direction.INBOUND
                w.send(pkt)
                if pkt.tcp.rst:
                    self.nat_table.remove(src_ip, sport)
                return

            if not (pkt.tcp.syn and not pkt.tcp.ack):
                # Drop stray non-SYN packets from non-redirected flows if fail_closed
                if not self.cfg.fail_closed:
                    w.send(pkt)
                return

        # 7. Process-to-socket resolution & policy evaluation
        proc = self.resolver.resolve_socket(proto, src_ip, sport)
        decision = self.policy.evaluate(proc, dport, proto)
        if not decision.allowed:
            LOG.debug("blocked %s %s:%d -> %s:%d (%s)", proto, src_ip, sport, dst_ip, dport, decision.reason)
            if proto == "tcp" and pkt.tcp.syn and not pkt.tcp.ack:
                self._inject_rst(w, pkt)
            return

        # 8. Mode dispatch for allowlisted traffic
        if proto == "tcp" and self.cfg.mode in ("transparent-socks5", "hybrid"):
            self.nat_table.put(
                NatEntry(
                    src_ip=src_ip,
                    sport=sport,
                    orig_dst_ip=dst_ip,
                    orig_dport=dport,
                    pid=proc.pid if proc else 0,
                    exe_path=proc.exe_path if proc else "",
                    created_at=time.monotonic(),
                )
            )
            pkt.dst_addr = src_ip
            pkt.dst_port = self.cfg.relay_port
            if pydivert is not None:
                pkt.direction = pydivert.Direction.INBOUND
            w.send(pkt)
            return

        # 5tuple-grant (TCP + UDP) or hybrid (UDP)
        ok, detail = self.grant_client.request_grant_blocking(src_ip, sport, dst_ip, dport, proto)
        if ok:
            w.send(pkt)
            return

        LOG.debug("grant denied %s %s:%d -> %s:%d (%s)", proto, src_ip, sport, dst_ip, dport, detail)
        if proto == "tcp" and pkt.tcp.syn and not pkt.tcp.ack:
            self._inject_rst(w, pkt)

    def run(self) -> None:
        """Start the WinDivert capture loop (blocking until stop() is called)."""
        if pydivert is None:
            raise RuntimeError("pydivert is required for live Windows enforcement (pip install pydivert)")
        flt = build_windivert_filter(self.cfg.mode, self.cfg.relay_port, dns_snoop=self.cfg.dns_snoop)
        LOG.info("Starting WinDivert filter: %s", flt)
        with pydivert.WinDivert(flt) as w:
            self._handle = w
            while not self._stop_event.is_set():
                try:
                    pkt = w.recv()
                except OSError:
                    if self._stop_event.is_set():
                        break
                    raise
                if pkt is not None:
                    self.handle_packet(w, pkt)

    def stop(self) -> None:
        self._stop_event.set()
        if self._handle is not None:
            try:
                self._handle.close()
            except Exception:
                pass
