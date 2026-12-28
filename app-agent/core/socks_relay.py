"""Transparent TCP-to-SOCKS5 relay with RFC 1929 auth, DNS/SNI recovery, and loop avoidance."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
from typing import Callable, Optional

from .dns_snoop import DNSSnoopCache, extract_http_host, extract_tls_sni
from .grant_client import SocketCloseHook, SocketOpenHook, detect_bind_ip

SOCKS_VERSION = 0x05
AUTH_USERPASS = 0x02
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

# Linux SOL_IP / SO_ORIGINAL_DST constant
SO_ORIGINAL_DST = 80
SNI_PEEK_PORTS = frozenset({80, 443, 8443})

OrigDstResolver = Callable[[socket.socket], Optional[tuple[str, int]]]


def linux_so_original_dst(sock: socket.socket) -> Optional[tuple[str, int]]:
    """Recover original (dst_ip, dst_port) from a Linux netfilter REDIRECT socket."""
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    if len(raw) < 8:
        return None
    family, port, ip_bytes = struct.unpack("!HH4s8x", raw[:16])
    # getsockopt returns sin_family in host byte order, sin_port in network order
    _ = family
    return socket.inet_ntoa(ip_bytes), port


def _get_local_ipv4s() -> set[str]:
    ips = {"127.0.0.1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, family=socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return ips


def _is_local_peer(ip_str: str, local_ips: set[str]) -> bool:
    if ip_str in local_ips:
        return True
    try:
        return ipaddress.ip_address(ip_str).is_loopback
    except ValueError:
        return False


async def _relay_half(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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


class TransparentSocksRelay:
    """Local TCP listener that tunnels redirected connections over AP SOCKS5 (:1080)."""

    def __init__(
        self,
        *,
        listen_host: str = "0.0.0.0",
        listen_port: int = 1081,
        ap_host_fn: Callable[[], str],
        ap_socks_port: int,
        username: str,
        password: str,
        orig_dst_resolver: Optional[OrigDstResolver] = None,
        dns_snoop: Optional[DNSSnoopCache] = None,
        sni_peek: bool = True,
        connect_timeout: float = 10.0,
        on_socket_open: Optional[SocketOpenHook] = None,
        on_socket_close: Optional[SocketCloseHook] = None,
        on_flow_closed: Optional[Callable[[str, int], None]] = None,
        bind_ip: str = "auto",
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.ap_host_fn = ap_host_fn
        self.ap_socks_port = int(ap_socks_port)
        self.username = username
        self.password = password
        self.orig_dst_resolver = orig_dst_resolver or linux_so_original_dst
        self.dns_snoop = dns_snoop
        self.sni_peek = sni_peek
        self.connect_timeout = float(connect_timeout)
        self.on_socket_open = on_socket_open
        self.on_socket_close = on_socket_close
        self.on_flow_closed = on_flow_closed
        self.bind_ip = bind_ip
        self._server: Optional[asyncio.AbstractServer] = None
        self._local_ips = _get_local_ipv4s()

    @property
    def bound_port(self) -> int:
        if self._server and self._server.sockets:
            return self._server.sockets[0].getsockname()[1]
        return self.listen_port

    async def start(self) -> None:
        self._local_ips = _get_local_ipv4s()
        self._server = await asyncio.start_server(
            self._handle_client,
            self.listen_host,
            self.listen_port,
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _open_ap_socks5(
        self,
        target_host: str,
        target_port: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
        ap_host = self.ap_host_fn()
        effective_bind = (
            detect_bind_ip(ap_host, self.ap_socks_port)
            if self.bind_ip == "auto"
            else self.bind_ip
        )
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        sport = 0
        try:
            sock.bind((effective_bind, 0))
            sport = sock.getsockname()[1]
            if self.on_socket_open is not None:
                self.on_socket_open(sock)
            await asyncio.wait_for(
                loop.sock_connect(sock, (ap_host, self.ap_socks_port)),
                timeout=self.connect_timeout,
            )
            reader, writer = await asyncio.open_connection(sock=sock)
        except Exception:
            sock.close()
            if sport and self.on_socket_close is not None:
                self.on_socket_close(sport)
            raise

        try:
            # 1. Method negotiation: RFC 1929 username/password
            writer.write(bytes((SOCKS_VERSION, 1, AUTH_USERPASS)))
            await writer.drain()
            ver, method = await asyncio.wait_for(reader.readexactly(2), timeout=self.connect_timeout)
            if ver != SOCKS_VERSION or method != AUTH_USERPASS:
                raise PermissionError(f"AP SOCKS5 rejected auth method {method:#x}")

            u_bytes = self.username.encode("utf-8")
            p_bytes = self.password.encode("utf-8")
            writer.write(bytes((0x01, len(u_bytes))) + u_bytes + bytes((len(p_bytes),)) + p_bytes)
            await writer.drain()
            aver, astatus = await asyncio.wait_for(reader.readexactly(2), timeout=self.connect_timeout)
            if aver != 0x01 or astatus != 0x00:
                raise PermissionError("AP SOCKS5 authentication failed")

            # 2. CONNECT request (ATYP=0x03 domain when known, else ATYP=0x01 IPv4)
            try:
                ipaddress.IPv4Address(target_host)
                addr_part = bytes((ATYP_IPV4,)) + socket.inet_aton(target_host)
            except ipaddress.AddressValueError:
                h_bytes = target_host.encode("utf-8")
                if not h_bytes or len(h_bytes) > 255:
                    raise ValueError(f"invalid hostname length: {target_host}")
                addr_part = bytes((ATYP_DOMAIN, len(h_bytes))) + h_bytes

            writer.write(bytes((SOCKS_VERSION, CMD_CONNECT, 0x00)) + addr_part + struct.pack("!H", target_port))
            await writer.drain()

            rver, rep, _rsv, ratyp = await asyncio.wait_for(reader.readexactly(4), timeout=self.connect_timeout)
            if rver != SOCKS_VERSION:
                raise OSError(f"invalid AP SOCKS5 reply version: {rver}")
            if ratyp == ATYP_IPV4:
                await reader.readexactly(4)
            elif ratyp == ATYP_DOMAIN:
                dlen = (await reader.readexactly(1))[0]
                await reader.readexactly(dlen)
            elif ratyp == ATYP_IPV6:
                await reader.readexactly(16)
            else:
                raise OSError(f"unsupported SOCKS5 reply atyp: {ratyp:#x}")
            await reader.readexactly(2)

            if rep != 0x00:
                raise PermissionError(f"AP SOCKS5 denied/failed CONNECT rep={rep:#x}")
            return reader, writer, sport
        except Exception:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            if sport and self.on_socket_close is not None:
                self.on_socket_close(sport)
            raise

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        raw_sock = client_writer.get_extra_info("socket")
        peer = client_writer.get_extra_info("peername")
        remote_writer: Optional[asyncio.StreamWriter] = None
        upstream_sport = 0

        try:
            if not peer or not _is_local_peer(peer[0], self._local_ips):
                return

            if raw_sock is None:
                return
            orig = self.orig_dst_resolver(raw_sock)
            if orig is None:
                return
            orig_ip, orig_dport = orig

            # Recover hostname via DNS snooping cache first; only peek client bytes on
            # client-speaks-first ports when DNS cache has no entry.
            target_host = self.dns_snoop.lookup(orig_ip) if self.dns_snoop is not None else None
            initial_bytes = b""
            if not target_host and self.sni_peek and orig_dport in SNI_PEEK_PORTS:
                try:
                    initial_bytes = await asyncio.wait_for(client_reader.read(4096), timeout=0.08)
                except asyncio.TimeoutError:
                    initial_bytes = b""
                if initial_bytes:
                    target_host = extract_tls_sni(initial_bytes) or extract_http_host(initial_bytes)

            remote_reader, remote_writer, upstream_sport = await self._open_ap_socks5(
                target_host or orig_ip,
                orig_dport,
            )

            if initial_bytes:
                remote_writer.write(initial_bytes)
                await remote_writer.drain()

            await asyncio.gather(
                _relay_half(client_reader, remote_writer),
                _relay_half(remote_reader, client_writer),
                return_exceptions=True,
            )
        except (OSError, PermissionError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            if remote_writer is not None:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except OSError:
                    pass
            if upstream_sport and self.on_socket_close is not None:
                self.on_socket_close(upstream_sport)
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except OSError:
                pass
            if peer and self.on_flow_closed is not None:
                self.on_flow_closed(peer[0], peer[1])
