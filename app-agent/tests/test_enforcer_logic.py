"""Offline enforcer tests: WinDivert NAT/loopback/5tuple logic & Linux nftables/NFQUEUE logic."""

from dataclasses import dataclass
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import AgentConfig, AllowedApp
from core.dns_snoop import DNSSnoopCache
from core.grant_client import GrantClient
from core.policy import AppPolicyEngine, ProcessInfo
from linux.cgroup_enforcer import CgroupEnforcer, build_cgroup_nft_script
from linux.nfqueue_enforcer import NfqueueEnforcer, build_nfqueue_nft_script, parse_ipv4_l4
from windows.win_enforcer import (
    AgentPortRegistry,
    NatTable,
    WinEnforcer,
    build_tcp_rst_ack,
    build_windivert_filter,
)


@dataclass
class _MockTCP:
    syn: bool = False
    ack: bool = False
    rst: bool = False
    raw: bytes = b"\x00" * 20


@dataclass
class _MockUDP:
    pass


@dataclass
class _MockPacket:
    src_addr: str
    src_port: int
    dst_addr: str
    dst_port: int
    is_outbound: bool = True
    is_inbound: bool = False
    is_loopback: bool = False
    tcp: _MockTCP | None = None
    udp: _MockUDP | None = None
    payload: bytes = b""
    direction: int = 0
    interface: tuple[int, int] = (1, 0)


class _MockHandle:
    def __init__(self) -> None:
        self.sent: list[_MockPacket] = []

    def send(self, pkt: _MockPacket, recalculate_checksum: bool = True) -> None:
        _ = recalculate_checksum
        self.sent.append(pkt)


class _StubResolver:
    def __init__(self, mapping: dict[tuple[str, str, int], ProcessInfo]) -> None:
        self.mapping = mapping

    def resolve_socket(self, proto: str, local_ip: str, local_port: int) -> ProcessInfo | None:
        return self.mapping.get((proto, local_ip, local_port))


class TestWindowsEnforcerOffline(unittest.TestCase):
    def test_filter_includes_loopback_return_and_dns(self) -> None:
        f_socks = build_windivert_filter("transparent-socks5", 1081, dns_snoop=True)
        self.assertIn("tcp.SrcPort == 1081", f_socks)
        self.assertIn("udp.SrcPort == 53", f_socks)

        f_5t = build_windivert_filter("5tuple-grant", 1081, dns_snoop=True)
        self.assertIn("tcp.Syn and !tcp.Ack", f_5t)
        self.assertNotIn("tcp.SrcPort == 1081", f_5t)

    def test_transparent_socks5_full_flow_nat_and_loopback_return(self) -> None:
        cfg = AgentConfig(
            ap_host="192.168.1.1",
            username="u",
            password="p",
            mode="transparent-socks5",
            relay_port=1081,
            allowed_apps=[AllowedApp(name="tally.exe", paths=["C:\\Tally\\tally.exe"])],
        )
        policy = AppPolicyEngine(cfg.allowed_apps, is_windows=True)
        nat = NatTable()
        reg = AgentPortRegistry()
        reg._sports.add(60001)  # simulate registered agent upstream socket

        resolver = _StubResolver(
            {
                ("tcp", "192.168.1.42", 55000): ProcessInfo(
                    pid=111, exe_path="C:\\Tally\\tally.exe", exe_name="tally.exe"
                ),
                ("tcp", "192.168.1.42", 55001): ProcessInfo(
                    pid=222, exe_path="C:\\Program Files\\Google\\Chrome\\chrome.exe", exe_name="chrome.exe"
                ),
            }
        )
        grant_client = GrantClient("192.168.1.1", 8080, "u", "p")
        enf = WinEnforcer(cfg, policy, grant_client, resolver, DNSSnoopCache(), nat_table=nat, port_registry=reg)
        w = _MockHandle()

        # 1. Agent's own upstream connection to AP :1080 passes untouched
        agent_pkt = _MockPacket("192.168.1.42", 60001, "192.168.1.1", 1080, tcp=_MockTCP(syn=True))
        enf.handle_packet(w, agent_pkt)
        self.assertEqual(len(w.sent), 1)
        self.assertEqual(w.sent[0].dst_addr, "192.168.1.1")

        # 2. Chrome SYN is blocked (dropped; RST helper only triggers when pydivert is installed)
        w.sent.clear()
        chrome_syn = _MockPacket("192.168.1.42", 55001, "93.184.216.34", 443, tcp=_MockTCP(syn=True))
        enf.handle_packet(w, chrome_syn)
        self.assertEqual(len(w.sent), 0)

        # 3. Tally SYN is NAT-redirected to 192.168.1.42:1081 and stored in nat_table
        tally_syn = _MockPacket("192.168.1.42", 55000, "93.184.216.34", 443, tcp=_MockTCP(syn=True))
        enf.handle_packet(w, tally_syn)
        self.assertEqual(len(w.sent), 1)
        self.assertEqual((w.sent[0].dst_addr, w.sent[0].dst_port), ("192.168.1.42", 1081))

        # 4. Subsequent outbound ACK/PSH for same flow ALSO gets rewritten (full-flow NAT)
        w.sent.clear()
        tally_ack = _MockPacket("192.168.1.42", 55000, "93.184.216.34", 443, tcp=_MockTCP(ack=True))
        enf.handle_packet(w, tally_ack)
        self.assertEqual(len(w.sent), 1)
        self.assertEqual((w.sent[0].dst_addr, w.sent[0].dst_port), ("192.168.1.42", 1081))

        # 5. Loopback return packet from relay :1081 is rewritten back to 93.184.216.34:443
        w.sent.clear()
        ret_pkt = _MockPacket(
            "192.168.1.42",
            1081,
            "192.168.1.42",
            55000,
            is_outbound=False,
            is_loopback=True,
            tcp=_MockTCP(syn=True, ack=True),
        )
        enf.handle_packet(w, ret_pkt)
        self.assertEqual(len(w.sent), 1)
        self.assertEqual((w.sent[0].src_addr, w.sent[0].src_port), ("93.184.216.34", 443))

    def test_build_tcp_rst_ack_packet_format(self) -> None:
        raw = build_tcp_rst_ack("192.168.1.42", 55001, "93.184.216.34", 443, 1000)
        self.assertEqual(len(raw), 40)
        parsed = parse_ipv4_l4(raw)
        self.assertEqual(parsed, ("93.184.216.34", 443, "192.168.1.42", 55001, "tcp"))


class TestLinuxEnforcerOffline(unittest.TestCase):
    def test_nft_scripts_preserve_ipv6_local_and_fwmark(self) -> None:
        cfg = AgentConfig(
            username="u",
            password="p",
            mode="hybrid",
            allowed_apps=[AllowedApp(name="teams-for-linux", paths=["/usr/bin/teams-for-linux"], allow_udp=True)],
        )
        cgroup_nft = build_cgroup_nft_script(cfg, include_udp_nfqueue=True)
        self.assertIn("meta mark 0x1a4 accept", cgroup_nft)
        self.assertIn('socket cgroupv2 level 1 "appgate-allow" meta l4proto tcp redirect to :1081', cgroup_nft)
        self.assertIn("meta l4proto udp ct state new queue num 100", cgroup_nft)
        # Explicit local IPv6 accept must appear BEFORE non-local IPv6 reject
        idx_local = cgroup_nft.index("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } accept")
        idx_reject = cgroup_nft.index("meta nfproto ipv6 counter reject with icmpv6 adm-prohibited")
        self.assertLess(idx_local, idx_reject)

        nfq_nft = build_nfqueue_nft_script(cfg)
        self.assertIn("tcp flags syn / fin,syn,rst,ack queue num 100", nfq_nft)
        self.assertIn("udp dport { 80, 443 } reject", nfq_nft)

    def test_nfqueue_decide_packet_blocks_unlisted_and_grants_teams_udp(self) -> None:
        cfg = AgentConfig(
            username="u",
            password="p",
            mode="5tuple-grant",
            allowed_apps=[
                AllowedApp(
                    name="teams-for-linux",
                    paths=["/usr/bin/teams-for-linux"],
                    allow_udp=True,
                    udp_ports=[(3478, 3481)],
                )
            ],
        )
        policy = AppPolicyEngine(cfg.allowed_apps, block_quic=True, fail_closed=True, is_windows=False)

        class _FakeLinuxResolver:
            def resolve_socket(self, proto: str, local_ip: str, local_port: int) -> ProcessInfo | None:
                if (proto, local_port) == ("udp", 44000):
                    return ProcessInfo(pid=900, exe_path="/usr/bin/teams-for-linux", exe_name="teams-for-linux")
                if (proto, local_port) == ("tcp", 44001):
                    return ProcessInfo(pid=901, exe_path="/usr/bin/curl", exe_name="curl")
                return None

        class _FakeGrantClient:
            def __init__(self) -> None:
                self.calls: list[tuple] = []

            def request_grant_blocking(self, src_ip: str, sport: int, dst_ip: str, dport: int, proto: str) -> tuple[bool, str]:
                self.calls.append((src_ip, sport, dst_ip, dport, proto))
                return True, "ok"

        fg = _FakeGrantClient()
        nfq = NfqueueEnforcer(cfg, policy, fg, _FakeLinuxResolver())  # type: ignore[arg-type]

        def _make_udp_pkt(sport: int, dport: int) -> bytes:
            ip = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                28,
                1,
                0,
                64,
                17,
                0,
                socket.inet_aton("192.168.1.55"),
                socket.inet_aton("52.112.1.2"),
            )
            udp = struct.pack("!HHHH", sport, dport, 8, 0)
            return ip + udp

        def _make_tcp_pkt(sport: int, dport: int) -> bytes:
            ip = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                40,
                1,
                0,
                64,
                6,
                0,
                socket.inet_aton("192.168.1.55"),
                socket.inet_aton("1.1.1.1"),
            )
            tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x02, 65535, 0, 0)
            return ip + tcp

        self.assertTrue(nfq.decide_packet(_make_udp_pkt(44000, 3478)))
        self.assertEqual(len(fg.calls), 1)
        self.assertFalse(nfq.decide_packet(_make_udp_pkt(44000, 443)))  # QUIC blocked
        self.assertFalse(nfq.decide_packet(_make_tcp_pkt(44001, 443)))  # curl blocked

    def test_cgroup_enroll_verifies_child_ppid_and_writes_procs(self) -> None:
        cfg = AgentConfig(
            username="u",
            password="p",
            mode="transparent-socks5",
            cgroup_name="appgate-allow",
            allowed_apps=[AllowedApp(name="teams-for-linux", paths=["/usr/bin/teams-for-linux"])],
        )
        policy = AppPolicyEngine(cfg.allowed_apps, is_windows=False)

        class _FakeProcResolver:
            proc_root = "/proc"

            def get_process_info(self, pid: int) -> ProcessInfo | None:
                if pid == 2002:
                    return ProcessInfo(
                        pid=2002,
                        ppid=1001,
                        exe_path="/usr/bin/teams-for-linux",
                        exe_name="teams-for-linux",
                    )
                if pid == 3003:
                    return ProcessInfo(
                        pid=3003,
                        ppid=9999,  # wrong PPID
                        exe_path="/usr/bin/teams-for-linux",
                        exe_name="teams-for-linux",
                    )
                return None

        with tempfile.TemporaryDirectory() as td:
            cgrp_dir = Path(td) / "appgate-allow"
            cgrp_dir.mkdir(parents=True, exist_ok=True)
            enf = CgroupEnforcer(cfg, policy, _FakeProcResolver(), cgroup_root=td)  # type: ignore[arg-type]

            # Valid ENROLL <child_pid> from caller_pid=1001 (caller_uid=0 skips /proc stat)
            ok, detail = enf._verify_and_enroll(1001, 0, "ENROLL 2002\n")
            self.assertTrue(ok, detail)
            self.assertEqual((cgrp_dir / "cgroup.procs").read_text(encoding="utf-8").strip(), "2002")

            # Spoofed PID whose PPID != caller_pid must be rejected
            ok_bad, reason_bad = enf._verify_and_enroll(1001, 0, "ENROLL 3003\n")
            self.assertFalse(ok_bad)
            self.assertEqual(reason_bad, "peer_ppid_mismatch")

            # Invalid command rejected
            ok_inv, reason_inv = enf._verify_and_enroll(1001, 0, "BOGUS 2002\n")
            self.assertFalse(ok_inv)
            self.assertEqual(reason_inv, "invalid_command")

