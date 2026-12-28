"""Pure-stdlib Linux /proc process-to-socket resolver."""

from __future__ import annotations

from dataclasses import dataclass
import os
import posixpath
import socket
import sys
import threading
import time
from typing import Optional

from core.policy import ProcessInfo


@dataclass(frozen=True)
class ProcSocketEntry:
    """Single parsed row from /proc/net/tcp or /proc/net/udp."""

    local_ip: str
    local_port: int
    uid: int
    inode: int


def hex_ipv4_to_str(hex_ip: str, *, byteorder: str = sys.byteorder) -> str:
    """Convert a 32-bit host-endian /proc/net/{tcp,udp} hex IPv4 address to dotted quad."""
    val = int(hex_ip, 16)
    raw = val.to_bytes(4, byteorder=byteorder)
    return socket.inet_ntoa(raw)


def parse_proc_net_table(content: str, *, byteorder: str = sys.byteorder) -> list[ProcSocketEntry]:
    """Parse /proc/net/tcp or /proc/net/udp text into ProcSocketEntry records."""
    entries: list[ProcSocketEntry] = []
    lines = content.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        local_ep = parts[1]
        if ":" not in local_ep:
            continue
        hex_ip, hex_port = local_ep.split(":", 1)
        if len(hex_ip) != 8:
            continue
        try:
            ip_str = hex_ipv4_to_str(hex_ip, byteorder=byteorder)
            port = int(hex_port, 16)
            uid = int(parts[7])
            inode = int(parts[9])
        except ValueError:
            continue
        if inode > 0:
            entries.append(ProcSocketEntry(local_ip=ip_str, local_port=port, uid=uid, inode=inode))
    return entries


def find_inode_in_entries(
    entries: list[ProcSocketEntry],
    local_ip: str,
    local_port: int,
) -> Optional[ProcSocketEntry]:
    """Find matching socket entry by exact (local_ip, local_port) with 0.0.0.0 fallback."""
    wildcard: Optional[ProcSocketEntry] = None
    for ent in entries:
        if ent.local_port != local_port:
            continue
        if ent.local_ip == local_ip:
            return ent
        if ent.local_ip == "0.0.0.0" and wildcard is None:
            wildcard = ent
    return wildcard


def parse_proc_stat_ppid(stat_text: str) -> int:
    """Extract PPID safely from /proc/<pid>/stat even when comm contains spaces or ')'."""
    idx = stat_text.rfind(")")
    if idx < 0:
        return 0
    rest = stat_text[idx + 1 :].split()
    if len(rest) < 2:
        return 0
    try:
        return int(rest[1])
    except ValueError:
        return 0


class LinuxProcessResolver:
    """Resolves local IPv4 TCP/UDP sockets to owning ProcessInfo using /proc."""

    def __init__(self, proc_root: str = "/proc", pid_cache_ttl_sec: float = 1.0) -> None:
        self.proc_root = proc_root
        self._pid_cache_ttl = max(0.0, float(pid_cache_ttl_sec))
        self._lock = threading.Lock()
        self._pid_cache: dict[int, tuple[ProcessInfo, float]] = {}

    def _read_net_entries(self, proto: str) -> list[ProcSocketEntry]:
        path = posixpath.join(self.proc_root, "net", proto.lower())
        try:
            with open(path, "r", encoding="utf-8") as f:
                return parse_proc_net_table(f.read())
        except OSError:
            return []

    def has_active_udp_socket(self, local_ip: str, local_port: int) -> bool:
        """Return True if a local UDP socket still exists on local_port."""
        entries = self._read_net_entries("udp")
        return find_inode_in_entries(entries, local_ip, local_port) is not None

    def find_pid_by_inode(self, inode: int, uid_hint: Optional[int] = None) -> Optional[int]:
        """Scan /proc/<pid>/fd for socket:[inode], prioritizing UID-matching processes."""
        target = f"socket:[{inode}]"
        try:
            proc_entries = os.listdir(self.proc_root)
        except OSError:
            return None

        numeric_pids = [p for p in proc_entries if p.isdigit()]

        def _scan(filter_uid: Optional[int]) -> Optional[int]:
            for pid_str in numeric_pids:
                pid_dir = posixpath.join(self.proc_root, pid_str)
                if filter_uid is not None:
                    try:
                        if os.stat(pid_dir).st_uid != filter_uid:
                            continue
                    except OSError:
                        continue
                fd_dir = posixpath.join(pid_dir, "fd")
                try:
                    fds = os.listdir(fd_dir)
                except OSError:
                    continue
                for fd in fds:
                    try:
                        link = os.readlink(posixpath.join(fd_dir, fd))
                    except OSError:
                        continue
                    if link == target:
                        return int(pid_str)
            return None

        if uid_hint is not None:
            found = _scan(uid_hint)
            if found is not None:
                return found
        return _scan(None)

    def _read_exe(self, pid: int) -> tuple[str, bool]:
        if pid <= 0:
            return "", False
        exe_link = posixpath.join(self.proc_root, str(pid), "exe")
        try:
            target = os.readlink(exe_link)
        except OSError:
            return "", False
        deleted = target.endswith(" (deleted)")
        if deleted:
            target = target[: -len(" (deleted)")]
        return target, deleted

    def _read_ppid(self, pid: int) -> int:
        stat_path = posixpath.join(self.proc_root, str(pid), "stat")
        try:
            with open(stat_path, "r", encoding="utf-8", errors="replace") as f:
                return parse_proc_stat_ppid(f.read())
        except OSError:
            return 0

    def get_process_info(self, pid: int) -> Optional[ProcessInfo]:
        now = time.monotonic()
        if self._pid_cache_ttl > 0:
            with self._lock:
                cached = self._pid_cache.get(pid)
                if cached is not None and cached[1] > now:
                    return cached[0]

        exe_path, deleted = self._read_exe(pid)
        if not exe_path:
            return None
        ppid = self._read_ppid(pid)
        parent_exe_path, _parent_deleted = self._read_exe(ppid) if ppid > 0 else ("", False)

        info = ProcessInfo(
            pid=pid,
            ppid=ppid,
            exe_path=exe_path,
            exe_name=posixpath.basename(exe_path),
            parent_exe_path=parent_exe_path,
            parent_exe_name=posixpath.basename(parent_exe_path) if parent_exe_path else "",
            deleted=deleted,
        )
        if self._pid_cache_ttl > 0:
            with self._lock:
                self._pid_cache[pid] = (info, now + self._pid_cache_ttl)
        return info

    def resolve_socket(self, proto: str, local_ip: str, local_port: int) -> Optional[ProcessInfo]:
        proto_l = proto.lower()
        if proto_l not in ("tcp", "udp"):
            return None
        entries = self._read_net_entries(proto_l)
        ent = find_inode_in_entries(entries, local_ip, local_port)
        if ent is None:
            return None
        pid = self.find_pid_by_inode(ent.inode, uid_hint=ent.uid)
        if pid is None:
            return None
        return self.get_process_info(pid)
