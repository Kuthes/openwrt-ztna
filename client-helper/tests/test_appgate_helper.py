#!/usr/bin/env python3
"""Unit and loopback integration tests for appgate_helper.py."""

from __future__ import annotations

import asyncio
import base64
import json
import pathlib
import socket
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import appgate_helper as helper_mod  # noqa: E402


class MockGrantServer:
    """Minimal asyncio HTTP/1.1 mock AP Grant API supporting keep-alive."""

    def __init__(self, expected_user: str = "appgate", expected_pass: str = "appgate123") -> None:
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.grants: list[dict] = []
        self.deny_next = False
        self.connections_accepted = 0
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections_accepted += 1
        try:
            while True:
                try:
                    raw_head = await reader.readuntil(b"\r\n\r\n")
                except asyncio.IncompleteReadError:
                    break
                lines = raw_head[:-4].split(b"\r\n")
                req_line = lines[0].decode("latin1").split(" ")
                method, path = req_line[0], req_line[1]
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if b":" in line:
                        k, v = line.split(b":", 1)
                        headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()

                clen = int(headers.get("content-length", "0"))
                body = await reader.readexactly(clen) if clen > 0 else b""
                keep_alive = headers.get("connection", "").lower() != "close"

                if method == "GET" and path in ("/", "/api/v1/health"):
                    self._write_json(writer, 200, {"service": "appgate", "status": "ok"}, keep_alive)
                    await writer.drain()
                    if not keep_alive:
                        break
                    continue

                if method == "POST" and path in ("/cgi-bin/grant", "/api/v1/grant"):
                    auth = headers.get("authorization", "")
                    expected = "Basic " + base64.b64encode(
                        f"{self.expected_user}:{self.expected_pass}".encode("utf-8")
                    ).decode("ascii")
                    if auth != expected:
                        self._write_json(writer, 401, {"error": "unauthorized"}, keep_alive)
                        await writer.drain()
                        continue

                    if self.deny_next:
                        self.deny_next = False
                        self._write_json(writer, 403, {"error": "denied"}, keep_alive)
                        await writer.drain()
                        continue

                    data = json.loads(body.decode("utf-8"))
                    self.grants.append(data)
                    self._write_json(
                        writer,
                        200,
                        {"ok": True, "client": "127.0.0.1", "elements": 1, "expires_in": 30},
                        keep_alive,
                    )
                    await writer.drain()
                    if not keep_alive:
                        break
                    continue

                self._write_json(writer, 404, {"error": "not found"}, keep_alive)
                await writer.drain()
                if not keep_alive:
                    break
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    @staticmethod
    def _write_json(writer: asyncio.StreamWriter, status: int, obj: dict, keep_alive: bool) -> None:
        payload = json.dumps(obj).encode("utf-8")
        conn_hdr = "keep-alive" if keep_alive else "close"
        reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}.get(status, "Error")
        resp = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: {conn_hdr}\r\n\r\n"
        ).encode("ascii") + payload
        writer.write(resp)


class MockEchoServer:
    """TCP echo server recording peer (ip, sport) of each accepted client."""

    def __init__(self) -> None:
        self.peers: list[tuple[str, int]] = []
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if peer:
            self.peers.append((peer[0], peer[1]))
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class MockUpstreamHTTPServer:
    """Minimal origin HTTP server recording incoming request lines, headers, and bodies."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, dict[str, str], bytes]] = []
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head[:-4].split(b"\r\n")
            req_line = lines[0].decode("latin1")
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()
            clen = int(headers.get("content-length", "0"))
            body = await reader.readexactly(clen) if clen > 0 else b""
            self.requests.append((req_line, headers, body))

            resp_body = f"ok:{req_line}:{body.decode('utf-8', 'replace')}".encode("utf-8")
            resp = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: text/plain\r\n"
                f"Content-Length: {len(resp_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + resp_body
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class MockAPSocks5Server:
    """Mock AP SOCKS5 server enforcing RFC 1929 auth and recording CONNECT targets."""

    def __init__(self, user: str = "appgate", passwd: str = "appgate123") -> None:
        self.user = user
        self.passwd = passwd
        self.connects: list[tuple[int, str, int]] = []
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ver, nmethods = await reader.readexactly(2)
            methods = await reader.readexactly(nmethods)
            if ver != 0x05 or 0x02 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x02")
            await writer.drain()

            aver, ulen = await reader.readexactly(2)
            uname = (await reader.readexactly(ulen)).decode("utf-8")
            plen = (await reader.readexactly(1))[0]
            passwd = (await reader.readexactly(plen)).decode("utf-8")
            if aver != 0x01 or uname != self.user or passwd != self.passwd:
                writer.write(b"\x01\x01")
                await writer.drain()
                return
            writer.write(b"\x01\x00")
            await writer.drain()

            rver, cmd, _rsv, atyp = await reader.readexactly(4)
            if rver != 0x05 or cmd != 0x01:
                writer.write(helper_mod.format_socks_reply(0x07))
                await writer.drain()
                return

            if atyp == 0x01:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 0x03:
                dlen = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(dlen)).decode("utf-8")
            else:
                writer.write(helper_mod.format_socks_reply(0x08))
                await writer.drain()
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            self.connects.append((atyp, host, port))

            writer.write(helper_mod.format_socks_reply(0x00, "127.0.0.1", 55555))
            await writer.drain()

            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(b"ap-socks5:" + data)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class TestAppGateHelperConfig(unittest.TestCase):
    def test_poc_defaults_and_auto_token(self) -> None:
        cfg_poc = helper_mod.config_from_args(["--poc-defaults"])
        self.assertEqual(cfg_poc.ap_user, "appgate")
        self.assertEqual(cfg_poc.ap_pass, "appgate123")
        self.assertEqual(cfg_poc.local_user, "appgate")
        self.assertEqual(cfg_poc.local_pass, "appgate123")
        self.assertTrue(cfg_poc.local_auth_enabled)

        cfg_auto = helper_mod.config_from_args([])
        self.assertTrue(cfg_auto.generated_local_pass)
        self.assertTrue(len(cfg_auto.local_pass) >= 16)
        self.assertTrue(cfg_auto.local_auth_enabled)

        cfg_noauth = helper_mod.config_from_args(["--allow-noauth-loopback"])
        self.assertFalse(cfg_noauth.local_auth_enabled)

        with self.assertRaises(ValueError):
            helper_mod.config_from_args(["--listen-host", "0.0.0.0", "--allow-noauth-loopback"])


class TestAppGateHelperIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.grant_server = MockGrantServer()
        self.echo_server = MockEchoServer()
        self.http_origin = MockUpstreamHTTPServer()
        await self.grant_server.start()
        await self.echo_server.start()
        await self.http_origin.start()

        cfg = helper_mod.HelperConfig(
            listen_host="127.0.0.1",
            http_port=0,
            socks_port=0,
            ap_host="127.0.0.1",
            ap_alt_host="",
            ap_port=self.grant_server.port,
            ap_user="appgate",
            ap_pass="appgate123",
            local_user="appgate",
            local_pass="localpass",
            mode="grant-5tuple",
            bind_ip="127.0.0.1",
            probe_interval=0,
            verbose=False,
        )
        self.helper = helper_mod.AppGateHelper(cfg)
        await self.helper.start(enable_probe_loop=False)

    async def asyncTearDown(self) -> None:
        await self.helper.stop()
        await self.http_origin.stop()
        await self.echo_server.stop()
        await self.grant_server.stop()

    @staticmethod
    def _basic_header(user: str, passwd: str) -> str:
        return "Basic " + base64.b64encode(f"{user}:{passwd}".encode("utf-8")).decode("ascii")

    async def test_http_connect_auth_and_exact_5tuple_sport(self) -> None:
        # 1. Missing Proxy-Authorization -> 407 challenge
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        w.write(
            f"CONNECT 127.0.0.1:{self.echo_server.port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.echo_server.port}\r\n\r\n".encode("ascii")
        )
        await w.drain()
        resp = await r.read()
        w.close()
        await w.wait_closed()
        self.assertIn(b"HTTP/1.1 407 Proxy Authentication Required", resp)
        self.assertIn(b'Proxy-Authenticate: Basic realm="AppGate"', resp)
        self.assertEqual(len(self.grant_server.grants), 0)

        # 2. Wrong credentials -> 407
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        bad_auth = self._basic_header("appgate", "wrong")
        w.write(
            f"CONNECT 127.0.0.1:{self.echo_server.port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.echo_server.port}\r\n"
            f"Proxy-Authorization: {bad_auth}\r\n\r\n".encode("ascii")
        )
        await w.drain()
        resp = await r.read()
        w.close()
        await w.wait_closed()
        self.assertIn(b"HTTP/1.1 407 Proxy Authentication Required", resp)

        # 3. Valid credentials -> 200 Connection Established + exact 5-tuple sport match
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        good_auth = self._basic_header("appgate", "localpass")
        w.write(
            f"CONNECT 127.0.0.1:{self.echo_server.port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.echo_server.port}\r\n"
            f"Proxy-Authorization: {good_auth}\r\n\r\n".encode("ascii")
        )
        await w.drain()
        head = await r.readuntil(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200 Connection Established"))

        w.write(b"ping-5tuple")
        w.write_eof()
        await w.drain()
        echoed = await r.read()
        w.close()
        await w.wait_closed()

        self.assertEqual(echoed, b"ping-5tuple")
        self.assertEqual(len(self.grant_server.grants), 1)
        self.assertEqual(len(self.echo_server.peers), 1)
        grant = self.grant_server.grants[0]
        peer_ip, peer_sport = self.echo_server.peers[0]
        self.assertEqual(grant["dst"], "127.0.0.1")
        self.assertEqual(grant["dport"], self.echo_server.port)
        self.assertEqual(grant["proto"], "tcp")
        self.assertEqual(peer_ip, "127.0.0.1")
        self.assertEqual(grant["sport"], peer_sport)

    async def test_http_connect_fail_closed_on_grant_denial(self) -> None:
        self.grant_server.deny_next = True
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        good_auth = self._basic_header("appgate", "localpass")
        w.write(
            f"CONNECT 127.0.0.1:{self.echo_server.port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.echo_server.port}\r\n"
            f"Proxy-Authorization: {good_auth}\r\n\r\n".encode("ascii")
        )
        await w.drain()
        resp = await r.read()
        w.close()
        await w.wait_closed()

        self.assertIn(b"HTTP/1.1 403 Forbidden", resp)
        self.assertEqual(len(self.echo_server.peers), 0)

    async def test_plain_http_get_and_post_forwarding(self) -> None:
        # Unauthenticated GET -> 407
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        w.write(
            f"GET http://127.0.0.1:{self.http_origin.port}/hello?x=1 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.http_origin.port}\r\n\r\n".encode("ascii")
        )
        await w.drain()
        resp = await r.read()
        w.close()
        await w.wait_closed()
        self.assertIn(b"HTTP/1.1 407", resp)

        before_conns = self.grant_server.connections_accepted

        # Authenticated GET -> strips Proxy-* headers and forwards origin-form URI
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        good_auth = self._basic_header("appgate", "localpass")
        w.write(
            f"GET http://127.0.0.1:{self.http_origin.port}/hello?x=1 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.http_origin.port}\r\n"
            f"Proxy-Authorization: {good_auth}\r\n"
            f"Proxy-Connection: keep-alive\r\n"
            f"X-Test: yes\r\n\r\n".encode("ascii")
        )
        await w.drain()
        resp = await r.read()
        w.close()
        await w.wait_closed()

        self.assertIn(b"HTTP/1.1 200 OK", resp)
        self.assertIn(b"ok:GET /hello?x=1 HTTP/1.1:", resp)
        req_line, req_headers, _body = self.http_origin.requests[0]
        self.assertEqual(req_line, "GET /hello?x=1 HTTP/1.1")
        self.assertNotIn("proxy-authorization", req_headers)
        self.assertNotIn("proxy-connection", req_headers)
        self.assertEqual(req_headers.get("connection"), "close")
        self.assertEqual(req_headers.get("x-test"), "yes")

        # Authenticated POST with body -> forwards body and reuses keep-alive grant connection
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        payload = b"hello-body"
        w.write(
            f"POST http://127.0.0.1:{self.http_origin.port}/submit HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.http_origin.port}\r\n"
            f"Proxy-Authorization: {good_auth}\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            + payload
        )
        w.write_eof()
        await w.drain()
        resp = await r.read()
        w.close()
        await w.wait_closed()

        self.assertIn(b"ok:POST /submit HTTP/1.1:hello-body", resp)
        self.assertEqual(len(self.grant_server.grants), 2)
        self.assertEqual(self.grant_server.connections_accepted - before_conns, 1)

    async def test_socks5_rfc1929_auth_connect_and_5tuple_grant(self) -> None:
        # 1. Wrong RFC 1929 password
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.socks_port)
        w.write(b"\x05\x01\x02")
        await w.drain()
        self.assertEqual(await r.readexactly(2), b"\x05\x02")
        w.write(b"\x01\x07appgate\x03bad")
        await w.drain()
        self.assertEqual(await r.readexactly(2), b"\x01\x01")
        w.close()
        await w.wait_closed()

        # 2. Valid RFC 1929 + IPv4 CONNECT
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.socks_port)
        w.write(b"\x05\x01\x02")
        await w.drain()
        self.assertEqual(await r.readexactly(2), b"\x05\x02")
        u, p = b"appgate", b"localpass"
        w.write(bytes((1, len(u))) + u + bytes((len(p),)) + p)
        await w.drain()
        self.assertEqual(await r.readexactly(2), b"\x01\x00")

        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", self.echo_server.port)
        w.write(req)
        await w.drain()
        reply = await r.readexactly(10)
        self.assertEqual(reply[:2], b"\x05\x00")
        bound_sport = struct.unpack("!H", reply[8:10])[0]

        w.write(b"socks5-ipv4")
        w.write_eof()
        await w.drain()
        self.assertEqual(await r.read(), b"socks5-ipv4")
        w.close()
        await w.wait_closed()

        self.assertEqual(self.grant_server.grants[-1]["sport"], bound_sport)
        self.assertEqual(self.echo_server.peers[-1][1], bound_sport)

        # 3. Valid RFC 1929 + ATYP=0x03 domain CONNECT ("localhost")
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.socks_port)
        w.write(b"\x05\x01\x02")
        await w.drain()
        await r.readexactly(2)
        w.write(bytes((1, len(u))) + u + bytes((len(p),)) + p)
        await w.drain()
        await r.readexactly(2)

        domain = b"localhost"
        req = b"\x05\x01\x00\x03" + bytes((len(domain),)) + domain + struct.pack("!H", self.echo_server.port)
        w.write(req)
        await w.drain()
        reply = await r.readexactly(10)
        self.assertEqual(reply[:2], b"\x05\x00")

        w.write(b"socks5-domain")
        w.write_eof()
        await w.drain()
        self.assertEqual(await r.read(), b"socks5-domain")
        w.close()
        await w.wait_closed()


class TestAPSocks5BridgeAndProbe(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.grant_server = MockGrantServer()
        self.ap_socks = MockAPSocks5Server(user="appgate", passwd="ap-secret")
        await self.grant_server.start()
        await self.ap_socks.start()

        # Reserve an unused port so primary ap_host probe fails and falls back to ap_alt_host
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        unused_ip = "127.0.0.2"
        sock.close()
        _ = unused_ip

        cfg = helper_mod.HelperConfig(
            listen_host="127.0.0.1",
            http_port=0,
            socks_port=0,
            ap_host="127.0.0.1",
            ap_alt_host="127.0.0.1",
            ap_port=self.grant_server.port,
            ap_socks_port=self.ap_socks.port,
            ap_user="appgate",
            ap_pass="ap-secret",
            local_user="appgate",
            local_pass="",
            allow_noauth_loopback=True,
            mode="ap-socks5",
            probe_interval=0,
            verbose=False,
        )
        self.helper = helper_mod.AppGateHelper(cfg)
        await self.helper.start(enable_probe_loop=False)

    async def asyncTearDown(self) -> None:
        await self.helper.stop()
        await self.ap_socks.stop()
        await self.grant_server.stop()

    async def test_ap_socks5_bridge_via_http_connect_and_local_socks5(self) -> None:
        # 1. HTTP CONNECT (unauth loopback enabled) -> bridges to mock AP SOCKS5 with ATYP=0x03
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.http_port)
        w.write(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
        await w.drain()
        head = await r.readuntil(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200 Connection Established"))
        w.write(b"hello-http")
        w.write_eof()
        await w.drain()
        self.assertEqual(await r.read(), b"ap-socks5:hello-http")
        w.close()
        await w.wait_closed()
        self.assertEqual(self.ap_socks.connects[-1], (0x03, "example.test", 443))

        # 2. Local SOCKS5 (no-auth loopback) -> bridges to mock AP SOCKS5
        r, w = await asyncio.open_connection("127.0.0.1", self.helper.socks_port)
        w.write(b"\x05\x01\x00")
        await w.drain()
        self.assertEqual(await r.readexactly(2), b"\x05\x00")
        domain = b"remote.example"
        w.write(b"\x05\x01\x00\x03" + bytes((len(domain),)) + domain + struct.pack("!H", 8443))
        await w.drain()
        reply = await r.readexactly(10)
        self.assertEqual(reply[:2], b"\x05\x00")
        w.write(b"hello-socks")
        w.write_eof()
        await w.drain()
        self.assertEqual(await r.read(), b"ap-socks5:hello-socks")
        w.close()
        await w.wait_closed()
        self.assertEqual(self.ap_socks.connects[-1], (0x03, "remote.example", 8443))

    async def test_probe_fallback_to_alt_host(self) -> None:
        # Use unreachable TEST-NET-1 IP or closed local host? Closed port is instant on 127.0.0.1;
        # here verify GrantClient swaps active_host when ap_host fails and ap_alt_host succeeds.
        gc = helper_mod.GrantClient(
            ap_host="240.0.0.1",
            ap_alt_host="127.0.0.1",
            ap_port=self.grant_server.port,
            ap_user="appgate",
            ap_pass="appgate123",
            probe_timeout=0.15,
        )
        chosen = await gc.probe_ap()
        self.assertEqual(chosen, "127.0.0.1")
        self.assertEqual(gc.active_host, "127.0.0.1")
        await gc.close_pool()


if __name__ == "__main__":
    unittest.main()
