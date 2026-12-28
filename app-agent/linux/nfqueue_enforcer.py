"""Linux NFQUEUE + nftables fwmark enforcer for process-verified 5-tuple TCP/UDP grants."""

from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from typing import Any, Optional

from core.config import AgentConfig
from core.dns_snoop import DNSSnoopCache
from core.grant_client import GrantClient
from core.policy import AppPolicyEngine

from .cgroup_enforcer import NFT_LOCAL_TABLE, exec_nft_script, remove_local_nft_table
from .linux_proc import LinuxProcessResolver

try:
    from netfilterqueue import NetfilterQueue  # type: ignore
except ImportError:  # pragma: no cover - optional runtime dependency
    NetfilterQueue = None

LOG = logging.getLogger("appgate.nfqueue")


def build_nfqueue_nft_script(cfg: AgentConfig) -> str:
    """Construct the atomic `nft -f -` script for pure 5tuple-grant NFQUEUE enforcement."""
    mark_hex = f"0x{cfg.fwmark:x}"
    lines = [
        f"table inet {NFT_LOCAL_TABLE}",
        f"delete table inet {NFT_LOCAL_TABLE}",
        f"table inet {NFT_LOCAL_TABLE} {{",
        "\tchain filter_output {",
        "\t\ttype filter hook output priority 0; policy accept;",
        f"\t\tmeta mark {mark_hex} accept",
        '\t\toifname "lo" accept',
        "\t\tudp dport 53 accept",
        "\t\ttcp dport 53 accept",
        "\t\tudp dport { 67, 68, 123, 5353 } accept",
    ]
    if cfg.allow_lan:
        lines.append(
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept"
        )
    if cfg.ipv6_policy in ("reject", "drop"):
        lines.append("\t\tip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } accept")
        if cfg.ipv6_policy == "reject":
            lines.append("\t\tmeta nfproto ipv6 counter reject with icmpv6 adm-prohibited")
        else:
            lines.append("\t\tmeta nfproto ipv6 counter drop")
    if cfg.block_quic:
        lines.append("\t\tudp dport { 80, 443 } reject")
    lines.extend(
        [
            "\t\tct state established,related accept",
            f"\t\ttcp flags syn / fin,syn,rst,ack queue num {cfg.nfqueue_num}",
            f"\t\tmeta l4proto udp ct state new queue num {cfg.nfqueue_num}",
            "\t\tcounter drop",
            "\t}",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def parse_ipv4_l4(raw_packet: bytes) -> Optional[tuple[str, int, str, int, str]]:
    """Parse (src_ip, sport, dst_ip, dport, proto) from a raw IPv4 packet."""
    if len(raw_packet) < 20:
        return None
    ver = raw_packet[0] >> 4
    if ver != 4:
        return None
    ihl = (raw_packet[0] & 0x0F) * 4
    if ihl < 20 or len(raw_packet) < ihl + 4:
        return None
    proto_num = raw_packet[9]
    if proto_num == 6:
        proto = "tcp"
    elif proto_num == 17:
        proto = "udp"
    else:
        return None
    src_ip = socket.inet_ntoa(raw_packet[12:16])
    dst_ip = socket.inet_ntoa(raw_packet[16:20])
    sport, dport = struct.unpack("!HH", raw_packet[ihl : ihl + 4])
    return src_ip, sport, dst_ip, dport, proto


class NfqueueEnforcer:
    """Process-verified 5-tuple grant handler via Linux NFQUEUE + background UDP grant refresher."""

    def __init__(
        self,
        cfg: AgentConfig,
        policy: AppPolicyEngine,
        grant_client: GrantClient,
        resolver: LinuxProcessResolver,
        dns_snoop: Optional[DNSSnoopCache] = None,
    ) -> None:
        self.cfg = cfg
        self.policy = policy
        self.grant_client = grant_client
        self.resolver = resolver
        self.dns_snoop = dns_snoop
        self._stop_event = threading.Event()
        self._nfq: Any = None
        self._refresh_thread: Optional[threading.Thread] = None

    def decide_packet(self, raw_packet: bytes) -> bool:
        """Return True to accept the queued IPv4 packet, False to drop it."""
        parsed = parse_ipv4_l4(raw_packet)
        if parsed is None:
            return not self.cfg.fail_closed
        src_ip, sport, dst_ip, dport, proto = parsed

        proc = self.resolver.resolve_socket(proto, src_ip, sport)
        decision = self.policy.evaluate(proc, dport, proto)
        if not decision.allowed:
            LOG.debug("nfq blocked %s %s:%d -> %s:%d (%s)", proto, src_ip, sport, dst_ip, dport, decision.reason)
            return False

        ok, detail = self.grant_client.request_grant_blocking(src_ip, sport, dst_ip, dport, proto)
        if not ok:
            LOG.debug("nfq grant denied %s %s:%d -> %s:%d (%s)", proto, src_ip, sport, dst_ip, dport, detail)
        return ok

    def _on_nfq_packet(self, pkt: Any) -> None:
        if self.decide_packet(pkt.get_payload()):
            pkt.accept()
        else:
            pkt.drop()

    def _udp_refresh_loop(self) -> None:
        """Keep AP @allow5 UDP entries alive while local UDP sockets remain open."""
        interval = max(5.0, min(20.0, float(self.cfg.flow_cache_ttl_sec)))
        while not self._stop_event.is_set():
            self._stop_event.wait(interval)
            if self._stop_event.is_set():
                break
            for flow in self.grant_client.flow_cache.active_flows():
                if flow.proto != "udp":
                    continue
                if self.resolver.has_active_udp_socket(flow.src_ip, flow.sport):
                    self.grant_client.request_grant_blocking(
                        flow.src_ip,
                        flow.sport,
                        flow.dst_ip,
                        flow.dport,
                        "udp",
                        bypass_cache=True,
                    )

    def run(self, *, install_nft: bool = True) -> None:
        """Install nftables rules (unless hybrid cgroup mode already did) and run NFQUEUE loop."""
        if NetfilterQueue is None:
            raise RuntimeError(
                "netfilterqueue is required for Linux 5tuple-grant/hybrid UDP enforcement "
                "(pip install NetfilterQueue)"
            )
        if install_nft:
            exec_nft_script(build_nfqueue_nft_script(self.cfg))

        self._refresh_thread = threading.Thread(
            target=self._udp_refresh_loop,
            name="appgate-udp-refresh",
            daemon=True,
        )
        self._refresh_thread.start()

        nfq = NetfilterQueue()
        self._nfq = nfq
        nfq.bind(self.cfg.nfqueue_num, self._on_nfq_packet)
        try:
            nfq.run()
        finally:
            nfq.unbind()
            if install_nft:
                try:
                    remove_local_nft_table()
                except Exception:
                    pass

    def stop(self) -> None:
        self._stop_event.set()
        if self._nfq is not None:
            try:
                self._nfq.unbind()
            except Exception:
                pass
        if self._refresh_thread is not None:
            self._refresh_thread.join(timeout=2.0)
