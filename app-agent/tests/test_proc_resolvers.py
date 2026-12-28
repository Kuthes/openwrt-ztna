"""Live loopback socket tests for WindowsProcessResolver and Linux /proc resolver tests."""

import os
from pathlib import Path
import socket
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from linux.linux_proc import (
    find_inode_in_entries,
    hex_ipv4_to_str,
    parse_proc_net_table,
    parse_proc_stat_ppid,
)


class TestProcessResolvers(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows-only live iphlpapi ctypes test")
    def test_windows_live_loopback_tcp_and_udp(self) -> None:
        from windows.win_proc import WindowsProcessResolver

        resolver = WindowsProcessResolver(pid_cache_ttl_sec=0.0)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            cli.connect(srv.getsockname())
            local_ip, local_port = cli.getsockname()

            tcp_proc = resolver.resolve_socket("tcp", local_ip, local_port)
            self.assertIsNotNone(tcp_proc)
            self.assertEqual(tcp_proc.pid, os.getpid())
            self.assertEqual(os.path.normcase(tcp_proc.exe_path), os.path.normcase(sys.executable))
            self.assertGreater(tcp_proc.ppid, 0)

            # Test UDP 0.0.0.0 wildcard bind fallback
            udp_srv.bind(("0.0.0.0", 0))
            _, uport = udp_srv.getsockname()
            udp_proc = resolver.resolve_socket("udp", "192.168.1.50", uport)
            self.assertIsNotNone(udp_proc)
            self.assertEqual(udp_proc.pid, os.getpid())
        finally:
            cli.close()
            srv.close()
            udp_srv.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only live /proc test")
    def test_linux_live_loopback_tcp_and_udp(self) -> None:
        from linux.linux_proc import LinuxProcessResolver

        resolver = LinuxProcessResolver(pid_cache_ttl_sec=0.0)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            cli.connect(srv.getsockname())
            local_ip, local_port = cli.getsockname()

            tcp_proc = resolver.resolve_socket("tcp", local_ip, local_port)
            self.assertIsNotNone(tcp_proc)
            self.assertEqual(tcp_proc.pid, os.getpid())
            self.assertEqual(os.path.realpath(tcp_proc.exe_path), os.path.realpath(sys.executable))

            udp_srv.bind(("0.0.0.0", 0))
            _, uport = udp_srv.getsockname()
            udp_proc = resolver.resolve_socket("udp", "192.168.1.50", uport)
            self.assertIsNotNone(udp_proc)
            self.assertEqual(udp_proc.pid, os.getpid())
        finally:
            cli.close()
            srv.close()
            udp_srv.close()

    def test_linux_proc_parsers_offline(self) -> None:
        # 192.168.1.42 in little-endian host hex: 2A01A8C0; port 51234 = 0xC822
        le_ip = f"{struct.unpack('<I', socket.inet_aton('192.168.1.42'))[0]:08X}"
        sample = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            f"   0: {le_ip}:C822 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 998877 1\n"
            "   1: 00000000:0D96 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 112233 1\n"
        )
        entries = parse_proc_net_table(sample, byteorder="little")
        self.assertEqual(len(entries), 2)
        self.assertEqual(hex_ipv4_to_str(le_ip, byteorder="little"), "192.168.1.42")

        exact = find_inode_in_entries(entries, "192.168.1.42", 51234)
        self.assertIsNotNone(exact)
        self.assertEqual(exact.inode, 998877)

        wildcard = find_inode_in_entries(entries, "10.0.0.5", 3478)
        self.assertIsNotNone(wildcard)
        self.assertEqual(wildcard.inode, 112233)

        stat_line = "4321 (my (weird) app) S 1234 4321 4321 0 -1 4194304"
        self.assertEqual(parse_proc_stat_ppid(stat_line), 1234)
