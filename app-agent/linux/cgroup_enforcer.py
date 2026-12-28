"""Linux cgroup v2 + nftables REDIRECT enforcer with SO_PEERCRED control socket and /proc enrollment."""

from __future__ import annotations

import logging
import os
from pathlib import Path
import posixpath
import socket
import struct
import subprocess
import threading
import time
from typing import Optional

from core.config import AgentConfig
from core.dns_snoop import DNSSnoopCache
from core.policy import AppPolicyEngine

from .linux_proc import LinuxProcessResolver

LOG = logging.getLogger("appgate.cgroup")

SO_MARK = 36
SO_PEERCRED = 17
NFT_LOCAL_TABLE = "appgate_local"


def apply_linux_fwmark(sock: socket.socket, fwmark: int) -> None:
    """Apply SO_MARK on Linux sockets so nftables exempts agent traffic from interception."""
    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, int(fwmark))


def build_cgroup_nft_script(cfg: AgentConfig, *, include_udp_nfqueue: bool = False) -> str:
    """Construct the atomic `nft -f -` script for cgroup v2 REDIRECT (+ optional hybrid UDP NFQUEUE)."""
    mark_hex = f"0x{cfg.fwmark:x}"
    lines = [
        f"table inet {NFT_LOCAL_TABLE}",
        f"delete table inet {NFT_LOCAL_TABLE}",
        f"table inet {NFT_LOCAL_TABLE} {{",
        "\tchain nat_output {",
        "\t\ttype nat hook output priority -100; policy accept;",
        f"\t\tmeta mark {mark_hex} accept",
        '\t\toifname "lo" accept',
    ]
    if cfg.allow_lan:
        lines.append(
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept"
        )
    lines.extend(
        [
            f'\t\tsocket cgroupv2 level 1 "{cfg.cgroup_name}" meta l4proto tcp redirect to :{cfg.relay_port}',
            "\t}",
            "\tchain filter_output {",
            "\t\ttype filter hook output priority 0; policy accept;",
            f"\t\tmeta mark {mark_hex} accept",
            '\t\toifname "lo" accept',
            "\t\tudp dport 53 accept",
            "\t\ttcp dport 53 accept",
            "\t\tudp dport { 67, 68, 123, 5353 } accept",
        ]
    )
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
            "\t\tct status dnat accept",
            "\t\tct state established,related accept",
        ]
    )
    if include_udp_nfqueue:
        lines.append(f"\t\tmeta l4proto udp ct state new queue num {cfg.nfqueue_num}")
    lines.extend(
        [
            "\t\tmeta l4proto tcp counter reject with tcp reset",
            "\t\tcounter drop",
            "\t}",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def exec_nft_script(script: str) -> None:
    """Apply an nftables script atomically via `nft -f -`."""
    proc = subprocess.run(
        ["nft", "-f", "-"],
        input=script,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"nft failed ({proc.returncode}): {proc.stderr.strip()}")


def remove_local_nft_table() -> None:
    """Remove table inet appgate_local if present."""
    exec_nft_script(f"table inet {NFT_LOCAL_TABLE}\ndelete table inet {NFT_LOCAL_TABLE}\n")


class CgroupEnforcer:
    """Manages /sys/fs/cgroup/<cgroup_name>, SO_PEERCRED enrollment socket, and nftables REDIRECT."""

    def __init__(
        self,
        cfg: AgentConfig,
        policy: AppPolicyEngine,
        resolver: LinuxProcessResolver,
        dns_snoop: Optional[DNSSnoopCache] = None,
        cgroup_root: str = "/sys/fs/cgroup",
    ) -> None:
        self.cfg = cfg
        self.policy = policy
        self.resolver = resolver
        self.dns_snoop = dns_snoop
        self.cgroup_dir = Path(cgroup_root) / cfg.cgroup_name
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._ctrl_sock: Optional[socket.socket] = None

    def ensure_cgroup(self) -> None:
        self.cgroup_dir.mkdir(parents=True, exist_ok=True)

    def enroll_pid(self, pid: int) -> tuple[bool, str]:
        """Verify PID against AppPolicyEngine and add to cgroup.procs if allowlisted."""
        proc = self.resolver.get_process_info(pid)
        decision = self.policy.is_binary_allowed(proc)
        if not decision.allowed:
            return False, decision.reason
        procs_file = self.cgroup_dir / "cgroup.procs"
        try:
            procs_file.write_text(f"{pid}\n", encoding="utf-8")
            return True, decision.matched_app or "allowed"
        except OSError as exc:
            return False, str(exc)

    def _verify_and_enroll(self, caller_pid: int, caller_uid: int, cmd_line: str) -> tuple[bool, str]:
        """Verify peer credentials and enroll either caller_pid or an immediate child PID."""
        line = cmd_line.strip()
        if not line:
            return self.enroll_pid(caller_pid)

        parts = line.split()
        if len(parts) != 2 or parts[0].upper() != "ENROLL":
            return False, "invalid_command"
        try:
            target_pid = int(parts[1])
        except ValueError:
            return False, "invalid_pid"
        if target_pid <= 0:
            return False, "invalid_pid"

        # Verify target_pid is a direct child of caller_pid (via /proc/<pid>/stat PPID)
        target_proc = self.resolver.get_process_info(target_pid)
        if target_proc is None:
            return False, "target_not_found"
        if target_proc.ppid != caller_pid:
            return False, "peer_ppid_mismatch"
        if caller_uid != 0:
            try:
                target_uid = os.stat(posixpath.join(self.resolver.proc_root, str(target_pid))).st_uid
                if target_uid != caller_uid:
                    return False, "peer_uid_mismatch"
            except OSError:
                return False, "target_stat_failed"

        return self.enroll_pid(target_pid)

    def _handle_control_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(0.5)
            creds = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
            caller_pid, caller_uid, _gid = struct.unpack("3i", creds)
            try:
                cmd_line = conn.recv(128).decode("utf-8", "replace")
            except socket.timeout:
                cmd_line = ""
            ok, detail = self._verify_and_enroll(caller_pid, caller_uid, cmd_line)
            status = b"OK\n" if ok else f"DENY {detail}\n".encode("utf-8")
            conn.sendall(status)
        except OSError:
            pass
        finally:
            conn.close()

    def _control_loop(self) -> None:
        sock_path = Path(self.cfg.control_sock)
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists():
            sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o666)
        srv.listen(32)
        srv.settimeout(0.5)
        self._ctrl_sock = srv
        while not self._stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle_control_conn(conn)

    def _auto_enroll_loop(self) -> None:
        """Periodically scan /proc so GUI-launched allowlisted apps enter cgroup without wrapper."""
        enrolled: set[int] = set()
        while not self._stop_event.is_set():
            try:
                pids = [int(p) for p in os.listdir(self.resolver.proc_root) if p.isdigit()]
            except OSError:
                pids = []
            live = set(pids)
            enrolled.intersection_update(live)
            for pid in pids:
                if pid in enrolled or pid == os.getpid():
                    continue
                ok, _ = self.enroll_pid(pid)
                if ok:
                    enrolled.add(pid)
            self._stop_event.wait(1.0)

    def _dns_snoop_loop(self) -> None:
        """Passive read-only AF_PACKET UDP sport 53 snooper for Linux cgroup mode."""
        if not hasattr(socket, "AF_PACKET") or self.dns_snoop is None:
            return
        try:
            # ETH_P_IP = 0x0800
            raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
            raw_sock.settimeout(0.5)
        except OSError as exc:
            LOG.warning("AF_PACKET DNS snooping unavailable: %s", exc)
            return

        with raw_sock:
            while not self._stop_event.is_set():
                try:
                    frame = raw_sock.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if len(frame) < 14 + 20 + 8:
                    continue
                ip_pkt = frame[14:]
                if (ip_pkt[0] >> 4) != 4 or ip_pkt[9] != 17:
                    continue
                ihl = (ip_pkt[0] & 0x0F) * 4
                if len(ip_pkt) < ihl + 8:
                    continue
                sport, _dport = struct.unpack("!HH", ip_pkt[ihl : ihl + 4])
                if sport == 53:
                    self.dns_snoop.ingest_dns_response(ip_pkt[ihl + 8 :])

    def start(self, *, include_udp_nfqueue: bool = False) -> None:
        self.ensure_cgroup()
        exec_nft_script(build_cgroup_nft_script(self.cfg, include_udp_nfqueue=include_udp_nfqueue))

        ctrl_thread = threading.Thread(target=self._control_loop, name="appgate-ctrl", daemon=True)
        ctrl_thread.start()
        self._threads.append(ctrl_thread)

        if self.cfg.auto_enroll_cgroup:
            enroll_thread = threading.Thread(target=self._auto_enroll_loop, name="appgate-enroll", daemon=True)
            enroll_thread.start()
            self._threads.append(enroll_thread)

        if self.cfg.dns_snoop and self.dns_snoop is not None:
            dns_thread = threading.Thread(target=self._dns_snoop_loop, name="appgate-dns", daemon=True)
            dns_thread.start()
            self._threads.append(dns_thread)

    def stop(self) -> None:
        self._stop_event.set()
        if self._ctrl_sock is not None:
            try:
                self._ctrl_sock.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(timeout=2.0)
        try:
            remove_local_nft_table()
        except Exception as exc:
            LOG.warning("Failed to remove nft table: %s", exc)
