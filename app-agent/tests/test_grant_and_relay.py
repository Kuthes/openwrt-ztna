"""Tests for GrantClient (TCP/UDP + flow/negative cache + failover), DNS/SNI parsing, and TransparentSocksRelay."""

import asyncio
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import struct
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.dns_snoop import DNSSnoopCache, extract_http_host, extract_tls_sni
from core.grant_client import GrantClient
from core.socks_relay import TransparentSocksRelay


def _build_dns_a_response(qname: str, ip_str: str, ttl: int = 60) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    labels = b"".join(bytes((len(p),)) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 1, 1)
    # Answer uses compression pointer 0xC00C to offset 12
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip_str)
    return header + question + answer


def _build_tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    exts = struct.pack("!H", len(ext)) + ext
    body = (
        b"\x03\x03"
        + (b"\xaa" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + struct.pack("!BB", 1, 0)
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class TestDnsAndSni(unittest.TestCase):
    def test_dns_response_ingest_and_tls_sni(self) -> None:
        cache = DNSSnoopCache()
        pkt = _build_dns_a_response("outlook.office365.com", "52.96.1.10", ttl=45)
        recs = cache.ingest_dns_response(pkt)
        self.assertEqual(recs, [("52.96.1.10", "outlook.office365.com", 45)])
        self.assertEqual(cache.lookup("52.96.1.10"), "outlook.office365.com")

        hello = _build_tls_client_hello("teams.microsoft.com")
        self.assertEqual(extract_tls_sni(hello), "teams.microsoft.com")

        http_req = b"GET / HTTP/1.1\r\nHost: tallysolutions.com:80\r\n\r\n"
        self.assertEqual(extract_http_host(http_req), "tallysolutions.com")


class TestGrantClient(unittest.TestCase):
    def test_grant_flow_cache_negative_cache_and_failover(self) -> None:
        received: list[dict] = []
        opened_sports: list[int] = []
        closed_sports: list[int] = []

        class MockGrantHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/api/v1/health":
                    body = b'{"service":"appgate","status":"ok"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                expected = "Basic " + base64.b64encode(b"teams-user:secret").decode("ascii")
                if self.headers.get("Authorization") != expected:
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                received.append(data)
                if data["dst"] == "9.9.9.9":
                    body = b'{"error":"policy_denied"}'
                    self.send_response(403)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"ok":true,"expires_in":30,"tuple":"5tuple"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockGrantHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            snoop = DNSSnoopCache()
            snoop.record("52.112.1.2", "teams.microsoft.com", 60)

            # Reserve an unused local port to simulate unreachable primary AP host
            dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            dead.bind(("127.0.0.1", 0))
            dead.close()

            client = GrantClient(
                "127.0.0.1",
                port,
                "teams-user",
                "secret",
                ap_alt_host="127.0.0.1",
                dns_snoop=snoop,
                on_socket_open=lambda s: opened_sports.append(s.getsockname()[1]),
                on_socket_close=lambda sp: closed_sports.append(sp),
                bind_ip="127.0.0.1",
            )
            self.assertEqual(client.probe_ap(), "127.0.0.1")

            ok1, _ = client.request_grant_blocking("127.0.0.1", 50001, "52.112.1.2", 3478, "udp")
            self.assertTrue(ok1)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["dst_host"], "teams.microsoft.com")
            self.assertEqual(received[0]["proto"], "udp")

            # Second identical flow hits positive flow cache (no extra HTTP call)
            ok2, detail2 = client.request_grant_blocking("127.0.0.1", 50001, "52.112.1.2", 3478, "udp")
            self.assertTrue(ok2)
            self.assertEqual(detail2, "cached")
            self.assertEqual(len(received), 1)

            # 403 triggers negative cache
            ok3, _ = client.request_grant_blocking("127.0.0.1", 50002, "9.9.9.9", 443, "tcp")
            self.assertFalse(ok3)
            self.assertEqual(len(received), 2)
            ok4, detail4 = client.request_grant_blocking("127.0.0.1", 50003, "9.9.9.9", 443, "tcp")
            self.assertFalse(ok4)
            self.assertEqual(detail4, "negative_cached_policy_denied")
            self.assertEqual(len(received), 2)

            client.close_pool()
            self.assertTrue(len(opened_sports) >= 2)
            self.assertEqual(set(opened_sports), set(closed_sports))
        finally:
            srv.shutdown()
            srv.server_close()


class TestTransparentSocksRelay(unittest.TestCase):
    def test_relay_sends_sni_atyp_domain_and_relays_bytes(self) -> None:
        async def _run() -> None:
            observed: dict[str, object] = {}

            async def mock_ap_socks(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    ver, nmethods = await reader.readexactly(2)
                    methods = await reader.readexactly(nmethods)
                    self.assertEqual(ver, 5)
                    self.assertIn(2, methods)
                    writer.write(b"\x05\x02")
                    await writer.drain()

                    aver, ulen = await reader.readexactly(2)
                    user = (await reader.readexactly(ulen)).decode()
                    plen = (await reader.readexactly(1))[0]
                    pw = (await reader.readexactly(plen)).decode()
                    self.assertEqual((aver, user, pw), (1, "outlook-user", "pw123"))
                    writer.write(b"\x01\x00")
                    await writer.drain()

                    rver, cmd, _rsv, atyp = await reader.readexactly(4)
                    self.assertEqual((rver, cmd, atyp), (5, 1, 3))
                    dlen = (await reader.readexactly(1))[0]
                    domain = (await reader.readexactly(dlen)).decode()
                    dport = struct.unpack("!H", await reader.readexactly(2))[0]
                    observed["target"] = (domain, dport)
                    writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    await writer.drain()

                    first = await reader.read(4096)
                    observed["first_len"] = len(first)
                    writer.write(b"SERVER_ACK")
                    await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()

            ap_srv = await asyncio.start_server(mock_ap_socks, "127.0.0.1", 0)
            ap_port = ap_srv.sockets[0].getsockname()[1]

            opened: list[int] = []
            closed: list[int] = []

            relay = TransparentSocksRelay(
                listen_host="127.0.0.1",
                listen_port=0,
                ap_host_fn=lambda: "127.0.0.1",
                ap_socks_port=ap_port,
                username="outlook-user",
                password="pw123",
                orig_dst_resolver=lambda _s: ("52.96.1.10", 443),
                dns_snoop=DNSSnoopCache(),
                sni_peek=True,
                on_socket_open=lambda s: opened.append(s.getsockname()[1]),
                on_socket_close=lambda sp: closed.append(sp),
                bind_ip="127.0.0.1",
            )
            await relay.start()
            try:
                cr, cw = await asyncio.open_connection("127.0.0.1", relay.bound_port)
                hello = _build_tls_client_hello("outlook.office365.com")
                cw.write(hello)
                await cw.drain()
                resp = await asyncio.wait_for(cr.read(64), timeout=2.0)
                self.assertEqual(resp, b"SERVER_ACK")
                self.assertEqual(observed.get("target"), ("outlook.office365.com", 443))
                self.assertEqual(observed.get("first_len"), len(hello))
                cw.close()
                await cw.wait_closed()
            finally:
                await relay.stop()
                ap_srv.close()
                await ap_srv.wait_closed()

            self.assertEqual(len(opened), 1)
            self.assertEqual(opened, closed)

        asyncio.run(_run())
