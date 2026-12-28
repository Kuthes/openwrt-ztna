"""5-Tuple Grant API client with short-TTL flow cache, negative cache, AP probing, and socket hooks."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import json
import socket
import threading
import time
from typing import Callable, Optional

from .dns_snoop import DNSSnoopCache

SocketOpenHook = Callable[[socket.socket], None]
SocketCloseHook = Callable[[int], None]

NON_RETRYABLE_STATUSES = frozenset({400, 401, 403, 405, 422})


@dataclass(frozen=True)
class FlowKey:
    """5-tuple flow cache key."""

    src_ip: str
    sport: int
    dst_ip: str
    dport: int
    proto: str


class FlowCache:
    """Thread-safe short-TTL positive and negative cache for 5-tuple grants."""

    def __init__(self, max_ttl_sec: int = 20, neg_ttl_sec: int = 5) -> None:
        self.max_ttl_sec = max(1, int(max_ttl_sec))
        self.neg_ttl_sec = max(1, int(neg_ttl_sec))
        self._lock = threading.Lock()
        self._allowed: dict[FlowKey, float] = {}
        self._denied: dict[tuple[str, int, str], float] = {}

    def is_allowed(self, key: FlowKey) -> bool:
        now = time.monotonic()
        with self._lock:
            exp = self._allowed.get(key)
            if exp is None:
                return False
            if exp <= now:
                del self._allowed[key]
                return False
            return True

    def mark_allowed(self, key: FlowKey, expires_in: int) -> None:
        effective = max(1, min(int(expires_in) - 5, self.max_ttl_sec)) if expires_in > 5 else 1
        with self._lock:
            self._allowed[key] = time.monotonic() + effective

    def is_denied(self, dst_ip: str, dport: int, proto: str) -> bool:
        now = time.monotonic()
        dkey = (dst_ip, dport, proto.lower())
        with self._lock:
            exp = self._denied.get(dkey)
            if exp is None:
                return False
            if exp <= now:
                del self._denied[dkey]
                return False
            return True

    def mark_denied(self, dst_ip: str, dport: int, proto: str) -> None:
        dkey = (dst_ip, dport, proto.lower())
        with self._lock:
            self._denied[dkey] = time.monotonic() + self.neg_ttl_sec

    def active_flows(self) -> list[FlowKey]:
        now = time.monotonic()
        with self._lock:
            stale = [k for k, exp in self._allowed.items() if exp <= now]
            for k in stale:
                del self._allowed[k]
            return list(self._allowed.keys())


def detect_bind_ip(ap_host: str, ap_port: int) -> str:
    """Return the local IPv4 address used to reach the AP gateway."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((ap_host, ap_port))
        return sock.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        sock.close()


def _parse_http_response_sync(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("unexpected EOF reading HTTP headers")
        buf.extend(chunk)
        if len(buf) > 65536:
            raise ValueError("HTTP response header too large")

    head_idx = buf.index(b"\r\n\r\n")
    raw_head = bytes(buf[:head_idx])
    rest = bytearray(buf[head_idx + 4 :])

    lines = raw_head.split(b"\r\n")
    status_parts = lines[0].decode("latin1").split(" ", 2)
    if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/1."):
        raise OSError(f"invalid HTTP status line: {lines[0]!r}")
    status = int(status_parts[1])

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()

    if "content-length" in headers:
        clen = int(headers["content-length"])
        while len(rest) < clen:
            chunk = sock.recv(clen - len(rest))
            if not chunk:
                raise EOFError("truncated HTTP body")
            rest.extend(chunk)
        body = bytes(rest[:clen])
    elif "chunked" in headers.get("transfer-encoding", "").lower():
        body = _read_chunked_sync(sock, rest)
    elif headers.get("connection", "").lower() == "close":
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rest.extend(chunk)
        body = bytes(rest)
    else:
        body = bytes(rest)

    return status, headers, body


def _read_chunked_sync(sock: socket.socket, buf: bytearray) -> bytes:
    chunks: list[bytes] = []
    while True:
        while b"\r\n" not in buf:
            more = sock.recv(4096)
            if not more:
                raise EOFError("truncated chunk size")
            buf.extend(more)
        idx = buf.index(b"\r\n")
        size_line = bytes(buf[:idx]).split(b";", 1)[0].strip()
        del buf[: idx + 2]
        size = int(size_line, 16)
        if size == 0:
            while b"\r\n" not in buf:
                more = sock.recv(4096)
                if not more:
                    break
                buf.extend(more)
            return b"".join(chunks)
        while len(buf) < size + 2:
            more = sock.recv(4096)
            if not more:
                raise EOFError("truncated chunk payload")
            buf.extend(more)
        chunks.append(bytes(buf[:size]))
        del buf[: size + 2]


class GrantClient:
    """Thread-safe HTTP/1.1 keep-alive client for AP /api/v1/grant and /api/v1/health probing.

    Explicitly creates and binds AF_INET sockets so `on_socket_open(sock)` can apply
    loop-prevention marks (`SO_MARK` on Linux or `agent_sports` on Windows) before `connect()`.
    """

    def __init__(
        self,
        ap_host: str,
        grant_port: int,
        username: str,
        password: str,
        *,
        ap_alt_host: str = "",
        timeout: float = 5.0,
        probe_timeout: float = 1.5,
        flow_cache_ttl_sec: int = 20,
        neg_cache_ttl_sec: int = 5,
        dns_snoop: Optional[DNSSnoopCache] = None,
        on_socket_open: Optional[SocketOpenHook] = None,
        on_socket_close: Optional[SocketCloseHook] = None,
        bind_ip: str = "auto",
    ) -> None:
        self.ap_host = ap_host.strip()
        self.ap_alt_host = ap_alt_host.strip()
        self.active_host = self.ap_host
        self.grant_port = int(grant_port)
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self.auth_header = f"Basic {token}"
        self.timeout = float(timeout)
        self.probe_timeout = float(probe_timeout)
        self.flow_cache = FlowCache(max_ttl_sec=flow_cache_ttl_sec, neg_ttl_sec=neg_cache_ttl_sec)
        self.dns_snoop = dns_snoop
        self.on_socket_open = on_socket_open
        self.on_socket_close = on_socket_close
        self.bind_ip = bind_ip
        self._pool_lock = threading.Lock()
        self._pool: list[tuple[socket.socket, int]] = []

    def candidate_hosts(self) -> list[str]:
        hosts: list[str] = []
        for h in (self.ap_host, self.ap_alt_host):
            if h and h not in hosts:
                hosts.append(h)
        return hosts

    def _open_marked_socket(self, host: str, port: int, timeout: float) -> tuple[socket.socket, int]:
        bind_addr = detect_bind_ip(host, port) if self.bind_ip == "auto" else self.bind_ip
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sport = 0
        try:
            sock.settimeout(timeout)
            sock.bind((bind_addr, 0))
            sport = sock.getsockname()[1]
            if self.on_socket_open is not None:
                self.on_socket_open(sock)
            sock.connect((host, port))
            return sock, sport
        except Exception:
            sock.close()
            if sport and self.on_socket_close is not None:
                self.on_socket_close(sport)
            raise

    def _close_socket(self, sock: socket.socket, sport: int) -> None:
        try:
            sock.close()
        finally:
            if sport and self.on_socket_close is not None:
                self.on_socket_close(sport)

    def close_pool(self) -> None:
        with self._pool_lock:
            items = list(self._pool)
            self._pool.clear()
        for sock, sport in items:
            self._close_socket(sock, sport)

    def probe_ap(self) -> str:
        """Probe candidate AP hosts via GET /api/v1/health and switch active_host on reachability."""
        for host in self.candidate_hosts():
            sock: Optional[socket.socket] = None
            sport = 0
            try:
                sock, sport = self._open_marked_socket(host, self.grant_port, self.probe_timeout)
                req = (
                    f"GET /api/v1/health HTTP/1.1\r\n"
                    f"Host: {host}:{self.grant_port}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(req)
                status, _headers, _body = _parse_http_response_sync(sock)
                if 200 <= status < 500:
                    if host != self.active_host:
                        self.close_pool()
                    self.active_host = host
                    return host
            except (OSError, EOFError, ValueError):
                continue
            finally:
                if sock is not None:
                    self._close_socket(sock, sport)
        return self.active_host

    async def probe_ap_async(self) -> str:
        return await asyncio.to_thread(self.probe_ap)

    def _pop_conn(self) -> Optional[tuple[socket.socket, int]]:
        with self._pool_lock:
            if self._pool:
                return self._pool.pop()
        return None

    def _push_conn(self, sock: socket.socket, sport: int) -> None:
        with self._pool_lock:
            if len(self._pool) < 4:
                self._pool.append((sock, sport))
                return
        self._close_socket(sock, sport)

    def _send_grant_once(self, host: str, payload: bytes, use_pool: bool) -> tuple[int, str]:
        item = self._pop_conn() if use_pool else None
        if item is None:
            sock, sport = self._open_marked_socket(host, self.grant_port, self.timeout)
        else:
            sock, sport = item
            sock.settimeout(self.timeout)

        close_conn = False
        try:
            req = (
                f"POST /api/v1/grant HTTP/1.1\r\n"
                f"Host: {host}:{self.grant_port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Authorization: {self.auth_header}\r\n"
                f"Content-Length: {len(payload)}\r\n"
                f"Connection: keep-alive\r\n\r\n"
            ).encode("ascii") + payload
            sock.sendall(req)
            status, headers, body = _parse_http_response_sync(sock)
            if headers.get("connection", "").lower() == "close":
                close_conn = True
            return status, body.decode("utf-8", "replace").strip()
        except Exception:
            close_conn = True
            raise
        finally:
            if close_conn:
                self._close_socket(sock, sport)
            else:
                self._push_conn(sock, sport)

    def request_grant_blocking(
        self,
        src_ip: str,
        sport: int,
        dst_ip: str,
        dport: int,
        proto: str = "tcp",
        *,
        dst_host: str = "",
        bypass_cache: bool = False,
    ) -> tuple[bool, str]:
        """Request a 5-tuple grant synchronously with flow-cache and negative-cache checks."""
        proto_l = proto.lower()
        fkey = FlowKey(src_ip=src_ip, sport=sport, dst_ip=dst_ip, dport=dport, proto=proto_l)

        if not bypass_cache:
            if self.flow_cache.is_allowed(fkey):
                return True, "cached"
            if self.flow_cache.is_denied(dst_ip, dport, proto_l):
                return False, "negative_cached_policy_denied"

        effective_host = dst_host.strip()
        if not effective_host and self.dns_snoop is not None:
            effective_host = self.dns_snoop.lookup(dst_ip) or ""

        body_obj: dict[str, object] = {
            "dst": dst_ip,
            "dport": int(dport),
            "sport": int(sport),
            "proto": proto_l,
        }
        if effective_host:
            body_obj["dst_host"] = effective_host
        payload = json.dumps(body_obj).encode("utf-8")

        last_err = "unknown error"
        for attempt in range(2):
            try:
                status, raw = self._send_grant_once(
                    self.active_host,
                    payload,
                    use_pool=(attempt == 0),
                )
                if status == 200:
                    expires_in = self.flow_cache.max_ttl_sec + 5
                    try:
                        parsed = json.loads(raw)
                        if isinstance(parsed, dict) and isinstance(parsed.get("expires_in"), int):
                            expires_in = parsed["expires_in"]
                    except json.JSONDecodeError:
                        pass
                    self.flow_cache.mark_allowed(fkey, expires_in)
                    return True, raw

                last_err = f"HTTP {status}: {raw}"
                if status == 403:
                    self.flow_cache.mark_denied(dst_ip, dport, proto_l)
                    return False, last_err
                if status in NON_RETRYABLE_STATUSES:
                    return False, last_err
            except (OSError, EOFError, ValueError) as exc:
                last_err = str(exc) or exc.__class__.__name__
                if len(self.candidate_hosts()) > 1:
                    self.probe_ap()

            if attempt == 0:
                time.sleep(0.05)

        return False, last_err

    async def request_grant(
        self,
        src_ip: str,
        sport: int,
        dst_ip: str,
        dport: int,
        proto: str = "tcp",
        *,
        dst_host: str = "",
        bypass_cache: bool = False,
    ) -> tuple[bool, str]:
        return await asyncio.to_thread(
            self.request_grant_blocking,
            src_ip,
            sport,
            dst_ip,
            dport,
            proto,
            dst_host=dst_host,
            bypass_cache=bypass_cache,
        )
