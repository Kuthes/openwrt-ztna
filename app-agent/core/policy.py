"""Application allowlist matcher with full-path/glob, PPID, and cached SHA-256 verification."""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import hashlib
import ntpath
import os
import posixpath
from typing import Optional

from .config import AllowedApp


@dataclass(frozen=True)
class ProcessInfo:
    """Resolved process metadata for a local socket owner."""

    pid: int
    ppid: int = 0
    exe_path: str = ""
    exe_name: str = ""
    parent_exe_path: str = ""
    parent_exe_name: str = ""
    deleted: bool = False


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a process + destination tuple against allowlist rules."""

    allowed: bool
    reason: str
    matched_app: Optional[str] = None


def _port_in_ranges(port: int, ranges: list[tuple[int, int]]) -> bool:
    if not ranges:
        return True
    return any(lo <= port <= hi for lo, hi in ranges)


class AppPolicyEngine:
    """Evaluates whether an owning process and (proto, dport) are allowlisted."""

    def __init__(
        self,
        allowed_apps: list[AllowedApp],
        *,
        block_quic: bool = True,
        fail_closed: bool = True,
        is_windows: Optional[bool] = None,
    ) -> None:
        self.allowed_apps = list(allowed_apps)
        self.block_quic = block_quic
        self.fail_closed = fail_closed
        self.is_windows = (os.name == "nt") if is_windows is None else is_windows
        # Cache sha256 by (normalized_path, mtime_ns, size) -> hex digest
        self._hash_cache: dict[tuple[str, int, int], str] = {}

    def _norm_path(self, path: str) -> str:
        if self.is_windows:
            return ntpath.normcase(ntpath.normpath(path))
        return posixpath.normpath(path)

    def _norm_name(self, name: str) -> str:
        return name.lower() if self.is_windows else name

    def _basename(self, path: str) -> str:
        if self.is_windows:
            return ntpath.basename(path)
        return posixpath.basename(path)

    def _file_sha256(self, path: str) -> Optional[str]:
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (self._norm_path(path), st.st_mtime_ns, st.st_size)
        cached = self._hash_cache.get(key)
        if cached is not None:
            return cached
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
        except OSError:
            return None
        digest = h.hexdigest().lower()
        self._hash_cache[key] = digest
        return digest

    def _matches_identity(self, proc: ProcessInfo, rule: AllowedApp) -> tuple[bool, str]:
        exe_path = proc.exe_path.strip()
        exe_name = (proc.exe_name or self._basename(exe_path)).strip()

        if rule.paths:
            if not exe_path:
                return False, "missing_exe_path"
            norm_exe = self._norm_path(exe_path)
            matched_path = False
            for pattern in rule.paths:
                norm_pat = self._norm_path(pattern)
                if "*" in norm_pat or "?" in norm_pat:
                    if fnmatch.fnmatchcase(norm_exe, norm_pat):
                        matched_path = True
                        break
                elif norm_exe == norm_pat:
                    matched_path = True
                    break
            if not matched_path:
                return False, "path_mismatch"
        else:
            if not exe_name:
                return False, "missing_exe_name"
            if self._norm_name(exe_name) != self._norm_name(rule.name):
                return False, "name_mismatch"

        if rule.require_parent:
            parent_name = (proc.parent_exe_name or self._basename(proc.parent_exe_path)).strip()
            allowed_parents = {self._norm_name(p) for p in rule.require_parent}
            if not parent_name or self._norm_name(parent_name) not in allowed_parents:
                return False, "parent_mismatch"

        if rule.sha256:
            if not exe_path:
                return False, "sha256_no_path"
            digest = self._file_sha256(exe_path)
            if digest is None:
                return False, "sha256_unreadable"
            if digest not in rule.sha256:
                return False, "sha256_mismatch"

        return True, "matched"

    def is_binary_allowed(self, proc: Optional[ProcessInfo]) -> PolicyDecision:
        """Check whether a process binary/parent/hash matches at least one allowlist rule."""
        if proc is None:
            return PolicyDecision(not self.fail_closed, "unresolved_process")
        if proc.pid in (0, 4) and self.is_windows:
            return PolicyDecision(False, "system_pseudo_pid")
        if proc.deleted:
            return PolicyDecision(False, "deleted_binary")

        last_reason = "not_allowlisted"
        for rule in self.allowed_apps:
            ok, reason = self._matches_identity(proc, rule)
            if ok:
                return PolicyDecision(True, "allowed", matched_app=rule.name)
            last_reason = reason
        return PolicyDecision(False, last_reason)

    def evaluate(self, proc: Optional[ProcessInfo], dport: int, proto: str) -> PolicyDecision:
        """Evaluate process identity plus L4 protocol and destination port against rules."""
        proto_l = proto.lower()
        if self.block_quic and proto_l == "udp" and dport in (80, 443):
            return PolicyDecision(False, "quic_blocked")

        if proc is None:
            return PolicyDecision(not self.fail_closed, "unresolved_process")
        if proc.pid in (0, 4) and self.is_windows:
            return PolicyDecision(False, "system_pseudo_pid")
        if proc.deleted:
            return PolicyDecision(False, "deleted_binary")

        last_reason = "not_allowlisted"
        for rule in self.allowed_apps:
            ok, reason = self._matches_identity(proc, rule)
            if not ok:
                last_reason = reason
                continue
            if proto_l == "udp":
                if not rule.allow_udp:
                    last_reason = "udp_not_allowed"
                    continue
                if not _port_in_ranges(dport, rule.udp_ports):
                    last_reason = "udp_port_denied"
                    continue
            elif proto_l == "tcp":
                if not _port_in_ranges(dport, rule.tcp_ports):
                    last_reason = "tcp_port_denied"
                    continue
            else:
                return PolicyDecision(False, f"unsupported_proto:{proto_l}")
            return PolicyDecision(True, "allowed", matched_app=rule.name)

        return PolicyDecision(False, last_reason)
