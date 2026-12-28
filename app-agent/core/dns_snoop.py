"""Passive DNS A-record snooping cache, TLS ClientHello SNI parser, and HTTP Host peek."""

from __future__ import annotations

import socket
import struct
import threading
import time
from typing import Optional


def _read_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS wire-format name with pointer loop protection."""
    labels: list[str] = []
    cur = offset
    end_offset: Optional[int] = None
    jumps = 0
    seen_offsets: set[int] = set()

    while cur < len(buf):
        length = buf[cur]
        if length == 0:
            if end_offset is None:
                end_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(buf):
                raise ValueError("truncated DNS pointer")
            ptr = ((length & 0x3F) << 8) | buf[cur + 1]
            if ptr >= len(buf) or ptr in seen_offsets:
                raise ValueError("invalid or cyclic DNS pointer")
            seen_offsets.add(ptr)
            jumps += 1
            if jumps > 16:
                raise ValueError("DNS pointer depth exceeded")
            if end_offset is None:
                end_offset = cur + 2
            cur = ptr
            continue
        if length > 63 or cur + 1 + length > len(buf):
            raise ValueError("invalid DNS label length")
        labels.append(buf[cur + 1 : cur + 1 + length].decode("ascii", "replace"))
        cur += 1 + length

    if end_offset is None:
        end_offset = cur + 1
    return ".".join(labels).rstrip(".").lower(), end_offset


class DNSSnoopCache:
    """Thread-safe TTL cache mapping resolved IPv4 addresses back to queried hostnames."""

    def __init__(self, min_ttl: int = 5, max_ttl: int = 300) -> None:
        self.min_ttl = min_ttl
        self.max_ttl = max_ttl
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, float]] = {}

    def record(self, ip: str, hostname: str, ttl: int) -> None:
        host = hostname.strip().rstrip(".").lower()
        if not ip or not host:
            return
        clamped = max(self.min_ttl, min(self.max_ttl, int(ttl)))
        exp = time.monotonic() + clamped
        with self._lock:
            self._entries[ip] = (host, exp)

    def lookup(self, ip: str) -> Optional[str]:
        now = time.monotonic()
        with self._lock:
            ent = self._entries.get(ip)
            if ent is None:
                return None
            host, exp = ent
            if exp <= now:
                del self._entries[ip]
                return None
            return host

    def ingest_dns_response(self, payload: bytes) -> list[tuple[str, str, int]]:
        """Parse a DNS UDP response payload and cache A records against QNAME."""
        if len(payload) < 12:
            return []
        _txid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", payload[:12])
        is_response = (flags & 0x8000) != 0
        rcode = flags & 0x000F
        if not is_response or rcode != 0 or qdcount < 1 or ancount < 1:
            return []

        pos = 12
        qnames: list[str] = []
        try:
            for _ in range(qdcount):
                qname, pos = _read_dns_name(payload, pos)
                if pos + 4 > len(payload):
                    return []
                qnames.append(qname)
                pos += 4

            primary_host = qnames[0] if qnames else ""
            recorded: list[tuple[str, str, int]] = []
            for _ in range(ancount):
                rr_name, pos = _read_dns_name(payload, pos)
                if pos + 10 > len(payload):
                    break
                rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", payload[pos : pos + 10])
                pos += 10
                if pos + rdlen > len(payload):
                    break
                rdata = payload[pos : pos + rdlen]
                pos += rdlen
                if rclass == 1 and rtype == 1 and rdlen == 4:
                    ip = socket.inet_ntoa(rdata)
                    host = primary_host or rr_name
                    if host:
                        self.record(ip, host, ttl)
                        recorded.append((ip, host, ttl))
            return recorded
        except ValueError:
            return []


def extract_tls_sni(data: bytes) -> Optional[str]:
    """Extract the SNI hostname from a TLS ClientHello record if present."""
    if len(data) < 43:
        return None
    # ContentType Handshake (22) + TLS 1.x version (0x03 0x01..0x04)
    if data[0] != 0x16 or data[1] != 0x03:
        return None
    rec_len = struct.unpack("!H", data[3:5])[0]
    if 5 + rec_len > len(data):
        # Allow partial reads only up to available buffer if ClientHello header fits
        end = len(data)
    else:
        end = 5 + rec_len

    pos = 5
    if pos + 4 > end or data[pos] != 0x01:  # HandshakeType ClientHello
        return None
    pos += 4
    if pos + 2 + 32 + 1 > end:
        return None
    pos += 2 + 32  # client_version + random

    sess_len = data[pos]
    pos += 1 + sess_len
    if pos + 2 > end:
        return None
    cs_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > end:
        return None
    comp_len = data[pos]
    pos += 1 + comp_len
    if pos + 2 > end:
        return None
    ext_total = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2
    ext_end = min(end, pos + ext_total)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:
            list_len = struct.unpack("!H", data[pos : pos + 2])[0]
            spos = pos + 2
            send = min(pos + ext_len, spos + list_len)
            while spos + 3 <= send:
                name_type = data[spos]
                name_len = struct.unpack("!H", data[spos + 1 : spos + 3])[0]
                spos += 3
                if spos + name_len > send:
                    break
                if name_type == 0x00 and name_len > 0:
                    return data[spos : spos + name_len].decode("ascii", "ignore").rstrip(".").lower() or None
                spos += name_len
        pos += ext_len
    return None


def extract_http_host(data: bytes) -> Optional[str]:
    """Extract Host header hostname from an initial HTTP/1.x request buffer."""
    head_end = data.find(b"\r\n\r\n")
    head = data[:head_end] if head_end != -1 else data[:2048]
    try:
        text = head.decode("latin1")
    except UnicodeDecodeError:
        return None
    lines = text.split("\r\n")
    if not lines or "HTTP/1." not in lines[0]:
        return None
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        if k.strip().lower() == "host":
            val = v.strip()
            if val.startswith("["):
                return None
            host = val.rsplit(":", 1)[0].strip().rstrip(".").lower()
            return host or None
    return None
