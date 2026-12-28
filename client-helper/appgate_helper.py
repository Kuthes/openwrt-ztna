#!/usr/bin/env python3
"""
AppGate Open-Source Community Local 5-Tuple Grant & Auth-Bridge Helper.

Zero-dependency Python 3 asyncio daemon listening on loopback for:
  - HTTP CONNECT + plain HTTP proxy (:8118 by default, Basic 407 auth)
  - SOCKS5 proxy (:1081 by default, RFC 1928/1929 auth + ATYP=0x03 remote DNS)

Upstream modes:
  - grant-5tuple (default):
      For each outbound TCP destination, resolves IPv4 locally, creates a
      non-blocking AF_INET socket bound to the AP-facing local IP (ephemeral
      source port `sport`), requests a 5-tuple grant from the AP Grant API
      (POST /cgi-bin/grant with {"dst", "dport", "sport", "proto": "tcp"}),
      connects from that exact bound socket, and relays bytes bidirectionally.
  - ap-socks5:
      Bridges local HTTP/SOCKS5 connections to the AP's authenticated SOCKS5
      listener (:1080 by default), delegating DNS and outbound TCP to the AP.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
from dataclasses import dataclass
import hmac
import ipaddress
import json
import secrets
import signal
import socket
import struct
import sys
from typing import Optional
from urllib.parse import urlsplit


SOCKS_VERSION = 0x05
AUTH_NONE = 0x00
AUTH_USERPASS = 0x02
AUTH_NONE_ACCEPTABLE = 0xFF
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_HOST_UNREACHABLE = 0x04
REP_CONN_REFUSED = 0x05
REP_CMD_NOT_SUPPORTED = 0x07
REP_ATYP_NOT_SUPPORTED = 0x08

MAX_HTTP_HEADER_BYTES = 65536
HTTP_SUPPORTED_METHODS = {"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"}
HOP_BY_HOP_HEADERS = {"proxy-authorization", "proxy-connection", "connection"}


class UpstreamError(Exception):
    """Base error raised while establishing an upstream connection."""


class DnsResolveError(UpstreamError):
    """Raised when destination hostname resolution fails."""


class GrantDeniedError(UpstreamError):
    """Raised when the AP Grant API rejects or fails to install a grant."""


class UpstreamTimeoutError(UpstreamError):
    """Raised when upstream connection establishment times out."""


class UpstreamConnectError(UpstreamError):
    """Raised when the upstream TCP or SOCKS5 connection fails."""


def is_loopback_host(host: str) -> bool:
    """Return True if host is localhost or a loopback IP address."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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


async def resolve_ipv4(host: str, port: int) -> list[str]:
    """Resolve host to unique IPv4 address strings."""
    try:
        ipaddress.IPv4Address(host)
        return [host]
    except ipaddress.AddressValueError:
        pass

    try:
        ipaddress.IPv6Address(host)
        raise DnsResolveError(f"IPv6 destination not supported in IPv4 5-tuple mode: {host}")
    except ipaddress.AddressValueError:
        pass

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise DnsResolveError(f"DNS resolution failed for {host}: {exc}") from exc

    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    if not seen:
        raise DnsResolveError(f"No IPv4 A records found for {host}")
    return seen


def parse_host_port(authority: str, default_port: Optional[int] = None) -> tuple[str, int]:
    """Parse host:port authority string, rejecting bracketed IPv6 literals."""
    authority = authority.strip()
    if not authority:
        raise ValueError("empty authority")
    if authority.startswith("["):
        raise ValueError("IPv6 literals are not supported")

    if ":" in authority:
        host, port_str = authority.rsplit(":", 1)
        if not host:
            raise ValueError("missing host")
        port = int(port_str)
    elif default_port is not None:
        host = authority
        port = default_port
    else:
        raise ValueError("missing port")

    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")
    return host, port


def format_socks_reply(rep: int, bind_ip: str = "0.0.0.0", bind_port: int = 0) -> bytes:
    """Build a SOCKS5 IPv4 reply packet."""
    try:
        ip_bytes = socket.inet_aton(bind_ip)
    except OSError:
        ip_bytes = b"\x00\x00\x00\x00"
    return struct.pack("!BBBB", SOCKS_VERSION, rep, 0x00, ATYP_IPV4) + ip_bytes + struct.pack("!H", bind_port)


async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
    """Read an HTTP/1.1 chunked transfer-encoded response body."""
    chunks: list[bytes] = []
    while True:
        size_line = await reader.readuntil(b"\r\n")
        size_token = size_line[:-2].split(b";", 1)[0].strip()
        chunk_size = int(size_token, 16)
        if chunk_size == 0:
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    break
            break
        chunks.append(await reader.readexactly(chunk_size))
        crlf = await reader.readexactly(2)
        if crlf != b"\r\n":
            raise EOFError("malformed chunk terminator")
    return b"".join(chunks)


async def _read_http_response(reader: asyncio.StreamReader) -> tuple[int, dict[str, str], bytes]:
    """Read an HTTP/1.x status line, headers, and body from StreamReader."""
    raw_head = await reader.readuntil(b"\r\n\r\n")
    lines = raw_head[:-4].split(b"\r\n")
    if not lines:
        raise EOFError("empty HTTP response")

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

    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        body = await _read_chunked_body(reader)
    elif "content-length" in headers:
        clen = int(headers["content-length"])
        body = await reader.readexactly(clen) if clen > 0 else b""
    elif status in (204, 304) or 100 <= status < 200:
        body = b""
    elif headers.get("connection", "").lower() == "close":
        body = await reader.read()
    else:
        body = b""

    return status, headers, body


class GrantClient:
    """Asyncio HTTP/1.1 keep-alive client for the AP Grant API and host probing."""

    def __init__(
        self,
        ap_host: str,
        ap_port: int,
        ap_user: str,
        ap_pass: str,
        timeout: float = 5.0,
        max_inflight: int = 4,
        ap_alt_host: str = "",
        probe_timeout: float = 1.5,
    ) -> None:
        self.ap_host = ap_host
        self.ap_alt_host = ap_alt_host
        self.active_host = ap_host
        self.ap_port = ap_port
        self.ap_user = ap_user
        self.ap_pass = ap_pass
        token = base64.b64encode(f"{ap_user}:{ap_pass}".encode("utf-8")).decode("ascii")
        self.auth_header = f"Basic {token}"
        self.timeout = timeout
        self.probe_timeout = probe_timeout
        self.max_inflight = max(1, max_inflight)
        self._sem = asyncio.Semaphore(self.max_inflight)
        self._pool: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []

    def candidate_hosts(self) -> list[str]:
        """Return ordered unique AP hosts to probe."""
        hosts: list[str] = []
        for h in (self.ap_host, self.ap_alt_host):
            h = (h or "").strip()
            if h and h not in hosts:
                hosts.append(h)
        return hosts

    async def probe_ap(self) -> str:
        """Probe configured AP hosts (GET /) and update active_host."""
        for host in self.candidate_hosts():
            writer: Optional[asyncio.StreamWriter] = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, self.ap_port),
                    timeout=self.probe_timeout,
                )
                req = (
                    f"GET / HTTP/1.1\r\n"
                    f"Host: {host}:{self.ap_port}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await asyncio.wait_for(writer.drain(), timeout=self.probe_timeout)
                status_line = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout=self.probe_timeout)
                if status_line.startswith(b"HTTP/1."):
                    if host != self.active_host:
                        await self.close_pool()
                    self.active_host = host
                    return host
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, EOFError):
                continue
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass
        return self.active_host

    async def close_pool(self) -> None:
        """Close all idle keep-alive connections."""
        while self._pool:
            _reader, writer = self._pool.pop()
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    def _pop_live_conn(self) -> Optional[tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
        while self._pool:
            reader, writer = self._pool.pop()
            if writer.is_closing() or reader.at_eof():
                writer.close()
                continue
            return reader, writer
        return None

    async def _send_grant_once(
        self,
        host: str,
        payload: bytes,
        use_pool: bool,
    ) -> tuple[bool, int, str]:
        conn = self._pop_live_conn() if use_pool else None
        reused = conn is not None
        if conn is None:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, self.ap_port),
                timeout=self.timeout,
            )
        else:
            reader, writer = conn

        close_conn = False
        try:
            req = (
                f"POST /cgi-bin/grant HTTP/1.1\r\n"
                f"Host: {host}:{self.ap_port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Authorization: {self.auth_header}\r\n"
                f"Content-Length: {len(payload)}\r\n"
                f"Connection: keep-alive\r\n\r\n"
            ).encode("ascii") + payload
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=self.timeout)
            status, headers, body = await asyncio.wait_for(
                _read_http_response(reader),
                timeout=self.timeout,
            )
            if headers.get("connection", "").lower() == "close":
                close_conn = True
            return reused, status, body.decode("utf-8", "replace").strip()
        except Exception:
            close_conn = True
            raise
        finally:
            if close_conn or len(self._pool) >= self.max_inflight:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
            else:
                self._pool.append((reader, writer))

    async def request_grant(
        self,
        dst_ip: str,
        dport: int,
        sport: int,
        proto: str = "tcp",
    ) -> tuple[bool, str]:
        """Request a 5-tuple grant from the AP Grant API with bounded concurrency."""
        payload = json.dumps(
            {
                "dst": dst_ip,
                "dport": dport,
                "sport": sport,
                "proto": proto,
            }
        ).encode("utf-8")

        last_err = "unknown error"
        for attempt in range(2):
            async with self._sem:
                try:
                    reused, status, raw = await self._send_grant_once(
                        self.active_host,
                        payload,
                        use_pool=(attempt == 0),
                    )
                    if status == 200:
                        return True, raw
                    last_err = f"HTTP {status}: {raw}"
                    if status not in (429, 500, 502, 503, 504):
                        return False, last_err
                except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, EOFError, ValueError) as exc:
                    last_err = str(exc) or exc.__class__.__name__
                    # If a stale pooled socket failed or active host died, probe fallback before retry
                    if len(self.candidate_hosts()) > 1:
                        await self.probe_ap()
            if attempt == 0:
                await asyncio.sleep(0.05 if "EOF" in last_err else 0.2)

        return False, last_err


async def relay_half(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Copy bytes from reader to writer until EOF, then half-close writer."""
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (OSError, asyncio.CancelledError, ConnectionError):
        pass
    finally:
        try:
            if writer.can_write_eof() and not writer.is_closing():
                writer.write_eof()
        except (OSError, RuntimeError):
            pass


async def relay_bidirectional(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    remote_reader: asyncio.StreamReader,
    remote_writer: asyncio.StreamWriter,
) -> None:
    """Relay traffic bidirectionally until both halves reach EOF."""
    await asyncio.gather(
        relay_half(client_reader, remote_writer),
        relay_half(remote_reader, client_writer),
        return_exceptions=True,
    )


@dataclass
class HelperConfig:
    listen_host: str = "127.0.0.1"
    http_port: int = 8118
    socks_port: int = 1081
    ap_host: str = "192.168.1.1"
    ap_alt_host: str = "192.168.0.1"
    ap_port: int = 8080
    ap_socks_port: int = 1080
    ap_user: str = "appgate"
    ap_pass: str = ""
    local_user: str = "appgate"
    local_pass: str = ""
    allow_noauth_loopback: bool = False
    poc_defaults: bool = False
    mode: str = "grant-5tuple"
    bind_ip: str = "auto"
    grant_timeout: float = 5.0
    connect_timeout: float = 10.0
    probe_interval: float = 30.0
    max_inflight_grants: int = 4
    verbose: bool = True
    generated_local_pass: bool = False

    def finalize(self) -> "HelperConfig":
        """Apply --poc-defaults, loopback no-auth validation, and token generation."""
        if self.poc_defaults:
            if not self.ap_pass:
                self.ap_pass = "appgate123"
            if not self.local_pass:
                self.local_pass = "appgate123"

        if self.allow_noauth_loopback and not self.local_pass:
            if not is_loopback_host(self.listen_host):
                raise ValueError(
                    "--allow-noauth-loopback requires a loopback --listen-host (e.g. 127.0.0.1)"
                )
        elif not self.local_pass:
            self.local_pass = secrets.token_urlsafe(18)
            self.generated_local_pass = True

        return self

    @property
    def local_auth_enabled(self) -> bool:
        return not (self.allow_noauth_loopback and not self.local_pass)


class AppGateHelper:
    """Local HTTP + SOCKS5 5-tuple grant & AP SOCKS5 bridge daemon."""

    def __init__(self, config: HelperConfig) -> None:
        self.config = config.finalize()
        self.grant_client = GrantClient(
            ap_host=self.config.ap_host,
            ap_port=self.config.ap_port,
            ap_user=self.config.ap_user,
            ap_pass=self.config.ap_pass,
            timeout=self.config.grant_timeout,
            max_inflight=self.config.max_inflight_grants,
            ap_alt_host=self.config.ap_alt_host,
        )
        self.http_server: Optional[asyncio.AbstractServer] = None
        self.socks_server: Optional[asyncio.AbstractServer] = None
        self._probe_task: Optional[asyncio.Task[None]] = None

    def _log(self, msg: str) -> None:
        if self.config.verbose:
            print(msg, flush=True)

    @property
    def http_port(self) -> int:
        if self.http_server and self.http_server.sockets:
            return self.http_server.sockets[0].getsockname()[1]
        return self.config.http_port

    @property
    def socks_port(self) -> int:
        if self.socks_server and self.socks_server.sockets:
            return self.socks_server.sockets[0].getsockname()[1]
        return self.config.socks_port

    async def start(self, enable_probe_loop: bool = True) -> None:
        """Probe AP hosts and start configured HTTP and SOCKS5 listeners."""
        await self.grant_client.probe_ap()

        if self.config.http_port >= 0:
            self.http_server = await asyncio.start_server(
                self._handle_http_client,
                self.config.listen_host,
                self.config.http_port,
                limit=MAX_HTTP_HEADER_BYTES,
            )
        if self.config.socks_port >= 0:
            self.socks_server = await asyncio.start_server(
                self._handle_socks_client,
                self.config.listen_host,
                self.config.socks_port,
            )

        if enable_probe_loop and self.config.probe_interval > 0:
            self._probe_task = asyncio.create_task(self._periodic_probe())

    async def stop(self) -> None:
        """Stop background probe loop, proxy servers, and pooled grant sockets."""
        if self._probe_task is not None:
            self._probe_task.cancel()
            try:
                await self._probe_task
            except asyncio.CancelledError:
                pass
            self._probe_task = None

        for srv in (self.http_server, self.socks_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()
        self.http_server = None
        self.socks_server = None
        await self.grant_client.close_pool()

    async def _periodic_probe(self) -> None:
        while True:
            await asyncio.sleep(self.config.probe_interval)
            await self.grant_client.probe_ap()

    def _verify_local_creds(self, user: str, passwd: str) -> bool:
        user_ok = hmac.compare_digest(user, self.config.local_user)
        pass_ok = hmac.compare_digest(passwd, self.config.local_pass)
        return user_ok and pass_ok

    async def open_upstream(
        self,
        dst_host: str,
        dport: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str, int]:
        """Establish upstream connection via grant-5tuple or ap-socks5 mode."""
        if self.config.mode == "ap-socks5":
            return await self._open_via_ap_socks5(dst_host, dport)
        return await self._open_via_5tuple_grant(dst_host, dport)

    async def _open_via_5tuple_grant(
        self,
        dst_host: str,
        dport: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str, int]:
        targets = await resolve_ipv4(dst_host, dport)
        loop = asyncio.get_running_loop()
        last_exc: UpstreamError = UpstreamConnectError("no IPv4 targets")

        for dst_ip in targets:
            effective_bind = (
                detect_bind_ip(self.grant_client.active_host, self.config.ap_port)
                if self.config.bind_ip == "auto"
                else self.config.bind_ip
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            bound_ip = "0.0.0.0"
            bound_sport = 0
            try:
                sock.bind((effective_bind, 0))
                bound_ip, bound_sport = sock.getsockname()

                ok, detail = await self.grant_client.request_grant(dst_ip, dport, bound_sport, "tcp")
                if not ok:
                    self._log(f"[grant-fail] {bound_ip}:{bound_sport} -> {dst_host} ({dst_ip}:{dport}) {detail}")
                    sock.close()
                    last_exc = GrantDeniedError(detail)
                    continue

                self._log(f"[grant-ok]   {bound_ip}:{bound_sport} -> {dst_host} ({dst_ip}:{dport})")
                await asyncio.wait_for(
                    loop.sock_connect(sock, (dst_ip, dport)),
                    timeout=self.config.connect_timeout,
                )
                reader, writer = await asyncio.open_connection(sock=sock)
                return reader, writer, bound_ip, bound_sport
            except asyncio.TimeoutError as exc:
                self._log(f"[conn-tout]  {bound_ip}:{bound_sport} -> {dst_host} ({dst_ip}:{dport})")
                sock.close()
                last_exc = UpstreamTimeoutError(f"connect timed out to {dst_ip}:{dport}")
                _ = exc
            except OSError as exc:
                self._log(f"[conn-fail]  {bound_ip}:{bound_sport} -> {dst_host} ({dst_ip}:{dport}) {exc}")
                sock.close()
                last_exc = UpstreamConnectError(str(exc))

        raise last_exc

    async def _open_via_ap_socks5(
        self,
        dst_host: str,
        dport: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str, int]:
        ap_host = self.grant_client.active_host
        ap_port = self.config.ap_socks_port
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ap_host, ap_port),
                timeout=self.config.connect_timeout,
            )
        except asyncio.TimeoutError as exc:
            raise UpstreamTimeoutError(f"AP SOCKS5 connect timeout ({ap_host}:{ap_port})") from exc
        except OSError as exc:
            raise UpstreamConnectError(f"AP SOCKS5 connect failed ({ap_host}:{ap_port}): {exc}") from exc

        try:
            # 1. Method negotiation: RFC 1929 username/password
            writer.write(bytes((SOCKS_VERSION, 1, AUTH_USERPASS)))
            await writer.drain()
            ver, method = await asyncio.wait_for(reader.readexactly(2), timeout=self.config.connect_timeout)
            if ver != SOCKS_VERSION or method != AUTH_USERPASS:
                raise GrantDeniedError(f"AP SOCKS5 rejected auth method: {method:#x}")

            # 2. RFC 1929 credentials
            u_bytes = self.config.ap_user.encode("utf-8")
            p_bytes = self.config.ap_pass.encode("utf-8")
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                raise GrantDeniedError("AP credentials exceed 255 bytes")
            writer.write(bytes((0x01, len(u_bytes))) + u_bytes + bytes((len(p_bytes),)) + p_bytes)
            await writer.drain()
            aver, astatus = await asyncio.wait_for(reader.readexactly(2), timeout=self.config.connect_timeout)
            if aver != 0x01 or astatus != 0x00:
                raise GrantDeniedError("AP SOCKS5 authentication failed")

            # 3. CONNECT request (IPv4 literal or remote domain ATYP=0x03)
            try:
                ipaddress.IPv4Address(dst_host)
                addr_part = bytes((ATYP_IPV4,)) + socket.inet_aton(dst_host)
            except ipaddress.AddressValueError:
                host_bytes = dst_host.encode("utf-8")
                if not host_bytes or len(host_bytes) > 255:
                    raise UpstreamConnectError(f"invalid hostname length for SOCKS5: {dst_host}")
                addr_part = bytes((ATYP_DOMAIN, len(host_bytes))) + host_bytes

            req = bytes((SOCKS_VERSION, CMD_CONNECT, 0x00)) + addr_part + struct.pack("!H", dport)
            writer.write(req)
            await writer.drain()

            # 4. Read SOCKS5 reply
            rver, rep, _rsv, ratyp = await asyncio.wait_for(
                reader.readexactly(4),
                timeout=self.config.connect_timeout,
            )
            if rver != SOCKS_VERSION:
                raise UpstreamConnectError(f"invalid AP SOCKS5 reply version: {rver}")

            bound_ip = "0.0.0.0"
            if ratyp == ATYP_IPV4:
                bound_ip = socket.inet_ntoa(await reader.readexactly(4))
            elif ratyp == ATYP_DOMAIN:
                dlen = (await reader.readexactly(1))[0]
                await reader.readexactly(dlen)
            elif ratyp == ATYP_IPV6:
                await reader.readexactly(16)
            else:
                raise UpstreamConnectError(f"unsupported AP SOCKS5 reply atyp: {ratyp:#x}")
            bound_port = struct.unpack("!H", await reader.readexactly(2))[0]

            if rep != REP_SUCCEEDED:
                if rep == REP_NOT_ALLOWED:
                    raise GrantDeniedError(f"AP SOCKS5 denied connection to {dst_host}:{dport}")
                if rep == REP_HOST_UNREACHABLE:
                    raise DnsResolveError(f"AP SOCKS5 host unreachable: {dst_host}:{dport}")
                raise UpstreamConnectError(f"AP SOCKS5 CONNECT failed with rep={rep:#x}")

            self._log(f"[ap-socks5]  {ap_host}:{ap_port} -> {dst_host}:{dport}")
            return reader, writer, bound_ip, bound_port
        except Exception:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            raise

    @staticmethod
    async def _send_http_error(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: str = "",
        extra_headers: str = "",
    ) -> None:
        payload = body.encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"{extra_headers}"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + payload
        writer.write(resp)
        await writer.drain()

    def _check_http_proxy_auth(self, headers: list[tuple[str, str]]) -> bool:
        if not self.config.local_auth_enabled:
            return True
        auth_val = ""
        for name, val in headers:
            if name.lower() == "proxy-authorization":
                auth_val = val
                break
        if not auth_val:
            return False
        parts = auth_val.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return False
        try:
            decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
        except Exception:
            return False
        if ":" not in decoded:
            return False
        user, passwd = decoded.split(":", 1)
        return self._verify_local_creds(user, passwd)

    async def _handle_http_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        remote_writer: Optional[asyncio.StreamWriter] = None
        peer = client_writer.get_extra_info("peername")
        try:
            try:
                raw_head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=30.0)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
                return
            except asyncio.LimitOverrunError:
                await self._send_http_error(client_writer, 431, "Request Header Fields Too Large")
                return

            lines = raw_head[:-4].split(b"\r\n")
            if not lines:
                return
            req_parts = lines[0].decode("latin1").split(" ")
            if len(req_parts) != 3 or not req_parts[2].startswith("HTTP/1."):
                await self._send_http_error(client_writer, 400, "Bad Request", "Malformed request line\n")
                return

            method, target, version = req_parts
            headers: list[tuple[str, str]] = []
            for line in lines[1:]:
                if b":" not in line:
                    continue
                k, v = line.split(b":", 1)
                headers.append((k.decode("latin1").strip(), v.decode("latin1").strip()))

            if not self._check_http_proxy_auth(headers):
                self._log(f"[http-auth-fail] {peer}")
                await self._send_http_error(
                    client_writer,
                    407,
                    "Proxy Authentication Required",
                    "Proxy authentication required\n",
                    'Proxy-Authenticate: Basic realm="AppGate"\r\n',
                )
                return

            method_upper = method.upper()
            if method_upper == "CONNECT":
                try:
                    dst_host, dport = parse_host_port(target, default_port=443)
                except ValueError as exc:
                    await self._send_http_error(client_writer, 400, "Bad Request", f"{exc}\n")
                    return

                try:
                    remote_reader, remote_writer, _bip, _bsport = await self.open_upstream(dst_host, dport)
                except GrantDeniedError as exc:
                    await self._send_http_error(client_writer, 403, "Forbidden", f"{exc}\n")
                    return
                except UpstreamTimeoutError as exc:
                    await self._send_http_error(client_writer, 504, "Gateway Timeout", f"{exc}\n")
                    return
                except UpstreamError as exc:
                    await self._send_http_error(client_writer, 502, "Bad Gateway", f"{exc}\n")
                    return

                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
                await relay_bidirectional(client_reader, client_writer, remote_reader, remote_writer)
                return

            if method_upper not in HTTP_SUPPORTED_METHODS:
                await self._send_http_error(client_writer, 405, "Method Not Allowed")
                return

            parsed = urlsplit(target)
            if parsed.scheme.lower() != "http" or not parsed.hostname:
                await self._send_http_error(
                    client_writer,
                    400,
                    "Bad Request",
                    "Absolute http:// URI or CONNECT required\n",
                )
                return

            dst_host = parsed.hostname
            dport = parsed.port or 80
            origin_path = parsed.path or "/"
            if parsed.query:
                origin_path = f"{origin_path}?{parsed.query}"

            try:
                remote_reader, remote_writer, _bip, _bsport = await self.open_upstream(dst_host, dport)
            except GrantDeniedError as exc:
                await self._send_http_error(client_writer, 403, "Forbidden", f"{exc}\n")
                return
            except UpstreamTimeoutError as exc:
                await self._send_http_error(client_writer, 504, "Gateway Timeout", f"{exc}\n")
                return
            except UpstreamError as exc:
                await self._send_http_error(client_writer, 502, "Bad Gateway", f"{exc}\n")
                return

            out_lines = [f"{method_upper} {origin_path} {version}"]
            has_host = False
            for name, val in headers:
                lname = name.lower()
                if lname in HOP_BY_HOP_HEADERS:
                    continue
                if lname == "host":
                    has_host = True
                out_lines.append(f"{name}: {val}")
            if not has_host:
                out_lines.append(f"Host: {parsed.netloc}")
            out_lines.append("Connection: close")
            forwarded_head = ("\r\n".join(out_lines) + "\r\n\r\n").encode("latin1")

            remote_writer.write(forwarded_head)
            await remote_writer.drain()
            await relay_bidirectional(client_reader, client_writer, remote_reader, remote_writer)
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except OSError:
                pass
            if remote_writer is not None:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except OSError:
                    pass

    async def _handle_socks_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        remote_writer: Optional[asyncio.StreamWriter] = None
        peer = client_writer.get_extra_info("peername")
        try:
            # 1. Method negotiation
            ver, nmethods = await asyncio.wait_for(client_reader.readexactly(2), timeout=30.0)
            if ver != SOCKS_VERSION or nmethods == 0:
                return
            methods = await asyncio.wait_for(client_reader.readexactly(nmethods), timeout=30.0)

            if self.config.local_auth_enabled:
                if AUTH_USERPASS not in methods:
                    client_writer.write(bytes((SOCKS_VERSION, AUTH_NONE_ACCEPTABLE)))
                    await client_writer.drain()
                    return
                client_writer.write(bytes((SOCKS_VERSION, AUTH_USERPASS)))
                await client_writer.drain()

                auth_ver, ulen = await asyncio.wait_for(client_reader.readexactly(2), timeout=30.0)
                if auth_ver != 0x01:
                    client_writer.write(b"\x01\x01")
                    await client_writer.drain()
                    return
                uname = (await asyncio.wait_for(client_reader.readexactly(ulen), timeout=30.0)).decode(
                    "utf-8", "replace"
                )
                plen = (await asyncio.wait_for(client_reader.readexactly(1), timeout=30.0))[0]
                passwd = (await asyncio.wait_for(client_reader.readexactly(plen), timeout=30.0)).decode(
                    "utf-8", "replace"
                )
                if not self._verify_local_creds(uname, passwd):
                    client_writer.write(b"\x01\x01")
                    await client_writer.drain()
                    self._log(f"[socks-auth-fail] {peer} user={uname!r}")
                    return
                client_writer.write(b"\x01\x00")
                await client_writer.drain()
            else:
                if AUTH_NONE in methods:
                    client_writer.write(bytes((SOCKS_VERSION, AUTH_NONE)))
                    await client_writer.drain()
                elif AUTH_USERPASS in methods:
                    client_writer.write(bytes((SOCKS_VERSION, AUTH_USERPASS)))
                    await client_writer.drain()
                    auth_ver, ulen = await asyncio.wait_for(client_reader.readexactly(2), timeout=30.0)
                    if auth_ver != 0x01:
                        client_writer.write(b"\x01\x01")
                        await client_writer.drain()
                        return
                    await asyncio.wait_for(client_reader.readexactly(ulen), timeout=30.0)
                    plen = (await asyncio.wait_for(client_reader.readexactly(1), timeout=30.0))[0]
                    await asyncio.wait_for(client_reader.readexactly(plen), timeout=30.0)
                    client_writer.write(b"\x01\x00")
                    await client_writer.drain()
                else:
                    client_writer.write(bytes((SOCKS_VERSION, AUTH_NONE_ACCEPTABLE)))
                    await client_writer.drain()
                    return

            # 2. SOCKS5 CONNECT request
            ver, cmd, _rsv, atyp = await asyncio.wait_for(client_reader.readexactly(4), timeout=30.0)
            if ver != SOCKS_VERSION:
                return
            if cmd != CMD_CONNECT:
                client_writer.write(format_socks_reply(REP_CMD_NOT_SUPPORTED))
                await client_writer.drain()
                return

            if atyp == ATYP_IPV4:
                dst_host = socket.inet_ntoa(await asyncio.wait_for(client_reader.readexactly(4), timeout=30.0))
            elif atyp == ATYP_DOMAIN:
                dlen = (await asyncio.wait_for(client_reader.readexactly(1), timeout=30.0))[0]
                dst_host = (await asyncio.wait_for(client_reader.readexactly(dlen), timeout=30.0)).decode(
                    "utf-8", "replace"
                )
            elif atyp == ATYP_IPV6:
                await asyncio.wait_for(client_reader.readexactly(18), timeout=30.0)
                client_writer.write(format_socks_reply(REP_ATYP_NOT_SUPPORTED))
                await client_writer.drain()
                return
            else:
                client_writer.write(format_socks_reply(REP_ATYP_NOT_SUPPORTED))
                await client_writer.drain()
                return

            dport = struct.unpack("!H", await asyncio.wait_for(client_reader.readexactly(2), timeout=30.0))[0]

            try:
                remote_reader, remote_writer, bound_ip, bound_sport = await self.open_upstream(dst_host, dport)
            except DnsResolveError:
                client_writer.write(format_socks_reply(REP_HOST_UNREACHABLE))
                await client_writer.drain()
                return
            except GrantDeniedError:
                client_writer.write(format_socks_reply(REP_NOT_ALLOWED))
                await client_writer.drain()
                return
            except UpstreamError:
                client_writer.write(format_socks_reply(REP_CONN_REFUSED))
                await client_writer.drain()
                return

            client_writer.write(format_socks_reply(REP_SUCCEEDED, bound_ip, bound_sport))
            await client_writer.drain()
            await relay_bidirectional(client_reader, client_writer, remote_reader, remote_writer)
            self._log(f"[closed]     {bound_ip}:{bound_sport} -> {dst_host}:{dport}")
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, asyncio.CancelledError):
            pass
        finally:
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except OSError:
                pass
            if remote_writer is not None:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except OSError:
                    pass


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AppGate Open-Source Community Local 5-Tuple Grant & Auth-Bridge Helper"
    )
    parser.add_argument("--listen-host", default="127.0.0.1", help="Local bind address (default: 127.0.0.1)")
    parser.add_argument("--http-port", type=int, default=8118, help="Local HTTP proxy port (default: 8118, -1 disables)")
    parser.add_argument("--socks-port", type=int, default=1081, help="Local SOCKS5 proxy port (default: 1081, -1 disables)")
    parser.add_argument("--ap-host", default="192.168.1.1", help="Primary AP gateway IP (default: 192.168.1.1)")
    parser.add_argument("--ap-alt-host", default="192.168.0.1", help="Fallback AP gateway IP (default: 192.168.0.1)")
    parser.add_argument("--ap-port", type=int, default=8080, help="AP Grant API port (default: 8080)")
    parser.add_argument("--ap-socks-port", type=int, default=1080, help="AP SOCKS5 port (default: 1080)")
    parser.add_argument("--ap-user", default="appgate", help="AP username (default: appgate)")
    parser.add_argument("--ap-pass", default="", help="AP password (or set --poc-defaults)")
    parser.add_argument("--local-user", default="appgate", help="Local proxy username (default: appgate)")
    parser.add_argument(
        "--local-pass",
        default="",
        help="Local proxy password (auto-generated if empty unless --poc-defaults or --allow-noauth-loopback)",
    )
    parser.add_argument(
        "--allow-noauth-loopback",
        action="store_true",
        help="Allow unauthenticated local proxy access when bound to loopback and --local-pass is empty",
    )
    parser.add_argument(
        "--poc-defaults",
        action="store_true",
        help="Use PoC defaults (appgate / appgate123) for empty AP and local passwords",
    )
    parser.add_argument(
        "--mode",
        choices=("grant-5tuple", "ap-socks5"),
        default="grant-5tuple",
        help="Upstream mode: grant-5tuple (default) or ap-socks5",
    )
    parser.add_argument("--bind-ip", default="auto", help="Outbound source IP to bind ('auto' detects AP-facing IP)")
    parser.add_argument("--grant-timeout", type=float, default=5.0, help="HTTP timeout for Grant API (default: 5.0s)")
    parser.add_argument("--connect-timeout", type=float, default=10.0, help="Upstream connect timeout (default: 10.0s)")
    parser.add_argument("--probe-interval", type=float, default=30.0, help="AP probe interval in seconds (default: 30.0)")
    parser.add_argument("--max-inflight-grants", type=int, default=4, help="Max concurrent AP grant calls (default: 4)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress per-connection logs")
    return parser


def config_from_args(argv: Optional[list[str]] = None) -> HelperConfig:
    args = build_arg_parser().parse_args(argv)
    return HelperConfig(
        listen_host=args.listen_host,
        http_port=args.http_port,
        socks_port=args.socks_port,
        ap_host=args.ap_host,
        ap_alt_host=args.ap_alt_host,
        ap_port=args.ap_port,
        ap_socks_port=args.ap_socks_port,
        ap_user=args.ap_user,
        ap_pass=args.ap_pass,
        local_user=args.local_user,
        local_pass=args.local_pass,
        allow_noauth_loopback=args.allow_noauth_loopback,
        poc_defaults=args.poc_defaults,
        mode=args.mode,
        bind_ip=args.bind_ip,
        grant_timeout=args.grant_timeout,
        connect_timeout=args.connect_timeout,
        probe_interval=args.probe_interval,
        max_inflight_grants=args.max_inflight_grants,
        verbose=not args.quiet,
    ).finalize()


async def run_helper(config: HelperConfig) -> None:
    helper = AppGateHelper(config)
    await helper.start()

    detected = (
        detect_bind_ip(helper.grant_client.active_host, config.ap_port)
        if config.bind_ip == "auto"
        else config.bind_ip
    )
    print(
        f"AppGate helper listening: "
        f"http={config.listen_host}:{helper.http_port} "
        f"socks5={config.listen_host}:{helper.socks_port} "
        f"mode={config.mode} ap={helper.grant_client.active_host}:{config.ap_port} bind_ip={detected}",
        flush=True,
    )
    if config.generated_local_pass:
        print(
            f"Local proxy auth (auto-generated): user={config.local_user} pass={config.local_pass}",
            flush=True,
        )
    elif not config.local_auth_enabled:
        print("Local proxy auth: DISABLED (--allow-noauth-loopback)", flush=True)
    if not config.ap_pass:
        print(
            "Warning: --ap-pass is empty; pass --ap-pass <password> or --poc-defaults if AP auth is enabled.",
            file=sys.stderr,
            flush=True,
        )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    try:
        await stop_event.wait()
    except asyncio.CancelledError:
        pass
    finally:
        await helper.stop()


def main(argv: Optional[list[str]] = None) -> int:
    try:
        cfg = config_from_args(argv)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    try:
        asyncio.run(run_helper(cfg))
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
