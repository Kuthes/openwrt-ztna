"""Pure-ctypes Windows process-to-socket resolver (iphlpapi.dll + kernel32.dll)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import ntpath
import os
import socket
import struct
import threading
import time
from typing import Optional

from core.policy import ProcessInfo

AF_INET = 2
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1
ERROR_INSUFFICIENT_BUFFER = 122
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x00000002
MAX_PATH = 260


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", ctypes.c_uint32),
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwRemoteAddr", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * MAX_PATH),
    ]


def _dword_to_ipv4(val: int) -> str:
    return socket.inet_ntoa(struct.pack("=I", val & 0xFFFFFFFF))


def _dword_to_port(val: int) -> int:
    return socket.ntohs(val & 0xFFFF)


class WindowsProcessResolver:
    """Resolves local IPv4 TCP/UDP sockets to owning ProcessInfo using zero third-party deps."""

    def __init__(self, pid_cache_ttl_sec: float = 1.0) -> None:
        if os.name != "nt":
            raise RuntimeError("WindowsProcessResolver requires Windows")
        self._iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_prototypes()

        self._pid_cache_ttl = max(0.0, float(pid_cache_ttl_sec))
        self._lock = threading.Lock()
        self._pid_cache: dict[int, tuple[ProcessInfo, float]] = {}

    def _configure_prototypes(self) -> None:
        self._iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            wintypes.BOOL,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        self._iphlpapi.GetExtendedTcpTable.restype = ctypes.c_uint32

        self._iphlpapi.GetExtendedUdpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            wintypes.BOOL,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        self._iphlpapi.GetExtendedUdpTable.restype = ctypes.c_uint32

        self._kernel32.OpenProcess.argtypes = [ctypes.c_uint32, wintypes.BOOL, ctypes.c_uint32]
        self._kernel32.OpenProcess.restype = wintypes.HANDLE

        self._kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_uint32,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL

        self._kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        self._kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

        self._kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        self._kernel32.Process32FirstW.restype = wintypes.BOOL

        self._kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        self._kernel32.Process32NextW.restype = wintypes.BOOL

    def _query_table(self, proto: str) -> bytes:
        fn = (
            self._iphlpapi.GetExtendedTcpTable
            if proto == "tcp"
            else self._iphlpapi.GetExtendedUdpTable
        )
        table_class = TCP_TABLE_OWNER_PID_ALL if proto == "tcp" else UDP_TABLE_OWNER_PID
        size = ctypes.c_uint32(16384)
        for _ in range(4):
            buf = (ctypes.c_ubyte * size.value)()
            ret = fn(ctypes.byref(buf), ctypes.byref(size), False, AF_INET, table_class, 0)
            if ret == 0:
                return bytes(buf[: size.value])
            if ret != ERROR_INSUFFICIENT_BUFFER:
                raise OSError(f"GetExtended{proto.upper()}Table failed with error={ret}")
        raise OSError(f"GetExtended{proto.upper()}Table buffer resize exhausted")

    def find_socket_pid(self, proto: str, local_ip: str, local_port: int) -> Optional[int]:
        """Return the owning PID for an IPv4 TCP or UDP local endpoint (with 0.0.0.0 fallback)."""
        proto_l = proto.lower()
        if proto_l not in ("tcp", "udp"):
            return None

        raw = self._query_table(proto_l)
        if len(raw) < 4:
            return None
        count = struct.unpack_from("<I", raw, 0)[0]
        row_cls = MIB_TCPROW_OWNER_PID if proto_l == "tcp" else MIB_UDPROW_OWNER_PID
        row_size = ctypes.sizeof(row_cls)

        wildcard_pid: Optional[int] = None
        offset = 4
        for _ in range(count):
            if offset + row_size > len(raw):
                break
            row = row_cls.from_buffer_copy(raw, offset)
            offset += row_size
            port = _dword_to_port(row.dwLocalPort)
            if port != local_port:
                continue
            ip = _dword_to_ipv4(row.dwLocalAddr)
            if ip == local_ip:
                return int(row.dwOwningPid)
            if ip == "0.0.0.0" and wildcard_pid is None:
                wildcard_pid = int(row.dwOwningPid)

        return wildcard_pid

    def _query_image_path(self, pid: int) -> str:
        if pid in (0, 4):
            return ""
        handle = self._kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ""
        try:
            buf_len = ctypes.c_uint32(1024)
            buf = ctypes.create_unicode_buffer(buf_len.value)
            ok = self._kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len))
            if not ok:
                return ""
            return buf.value
        finally:
            self._kernel32.CloseHandle(handle)

    def _snapshot_parent_map(self) -> dict[int, tuple[int, str]]:
        """Return {pid: (ppid, exe_name)} via CreateToolhelp32Snapshot."""
        snap = self._kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        invalid_handle = wintypes.HANDLE(-1).value
        if not snap or snap == invalid_handle:
            return {}
        parents: dict[int, tuple[int, str]] = {}
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = self._kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                parents[int(entry.th32ProcessID)] = (
                    int(entry.th32ParentProcessID),
                    str(entry.szExeFile),
                )
                ok = self._kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            self._kernel32.CloseHandle(snap)
        return parents

    def get_process_info(self, pid: int) -> Optional[ProcessInfo]:
        """Resolve ProcessInfo (including PPID and parent image) for a PID."""
        now = time.monotonic()
        if self._pid_cache_ttl > 0:
            with self._lock:
                cached = self._pid_cache.get(pid)
                if cached is not None and cached[1] > now:
                    return cached[0]

        exe_path = self._query_image_path(pid)
        exe_name = ntpath.basename(exe_path) if exe_path else ""
        parent_map = self._snapshot_parent_map()
        ppid, snap_name = parent_map.get(pid, (0, ""))
        if not exe_name and snap_name:
            exe_name = snap_name

        parent_exe_path = self._query_image_path(ppid) if ppid > 4 else ""
        parent_exe_name = ntpath.basename(parent_exe_path) if parent_exe_path else ""
        if not parent_exe_name and ppid in parent_map:
            parent_exe_name = parent_map[ppid][1]

        if not exe_path and not exe_name and pid not in (0, 4):
            return None

        info = ProcessInfo(
            pid=pid,
            ppid=ppid,
            exe_path=exe_path,
            exe_name=exe_name,
            parent_exe_path=parent_exe_path,
            parent_exe_name=parent_exe_name,
            deleted=False,
        )
        if self._pid_cache_ttl > 0:
            with self._lock:
                self._pid_cache[pid] = (info, now + self._pid_cache_ttl)
        return info

    def resolve_socket(self, proto: str, local_ip: str, local_port: int) -> Optional[ProcessInfo]:
        """Resolve an IPv4 socket endpoint to owning ProcessInfo."""
        pid = self.find_socket_pid(proto, local_ip, local_port)
        if pid is None:
            return None
        return self.get_process_info(pid)
