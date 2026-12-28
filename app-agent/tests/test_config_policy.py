"""Tests for config loading, ACL/permission auditing, presets, and AppPolicyEngine."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import (
    AllowedApp,
    ConfigError,
    audit_windows_acl_text,
    load_config,
    load_presets,
)
from core.policy import AppPolicyEngine, ProcessInfo


class TestConfigAndPresets(unittest.TestCase):
    def setUp(self) -> None:
        self.presets_path = Path(__file__).resolve().parent.parent / "presets" / "apps.json"

    def test_presets_have_required_apps(self) -> None:
        presets = load_presets(self.presets_path)
        for key in ("tally", "outlook", "teams", "m365"):
            self.assertIn(key, presets)
            self.assertIn("windows", presets[key])
            self.assertIn("linux", presets[key])
            self.assertIn("ap_profile", presets[key])

    def test_load_config_with_teams_preset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "ap_host": "192.168.1.1",
                        "username": "teams-user",
                        "password": "secret",
                        "preset": "teams",
                        "check_permissions": False,
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path, platform_key="windows")
            self.assertEqual(cfg.mode, "hybrid")
            names = [a.name for a in cfg.allowed_apps]
            self.assertIn("ms-teams.exe", names)
            self.assertIn("msedgewebview2.exe", names)

    def test_fail_closed_requires_credentials_and_apps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "username": "appgate",
                        "password": "",
                        "allowed_apps": [{"name": "tally.exe"}],
                        "check_permissions": False,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

            cfg_path.write_text(
                json.dumps(
                    {
                        "username": "appgate",
                        "password": "pw",
                        "allowed_apps": [],
                        "fail_closed": True,
                        "check_permissions": False,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

    def test_windows_acl_audit(self) -> None:
        safe = (
            "C:\\ProgramData\\AppGateAgent\\config.json NT AUTHORITY\\SYSTEM:(F)\n"
            "                                          BUILTIN\\Administrators:(F)\n"
        )
        self.assertEqual(audit_windows_acl_text(safe), [])

        unsafe = (
            "C:\\ProgramData\\AppGateAgent\\config.json BUILTIN\\Users:(R)\n"
            "                                          NT AUTHORITY\\SYSTEM:(F)\n"
        )
        warnings = audit_windows_acl_text(unsafe)
        self.assertTrue(len(warnings) >= 1)


class TestAppPolicyEngine(unittest.TestCase):
    def test_windows_glob_parent_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "ms-teams.exe"
            payload = b"dummy-teams-binary"
            bin_path.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()

            rules = [
                AllowedApp.from_dict(
                    {
                        "name": "ms-teams.exe",
                        "paths": [str(Path(td) / "*.exe")],
                        "sha256": [digest],
                        "allow_udp": True,
                        "tcp_ports": [80, 443],
                        "udp_ports": ["3478-3481"],
                    }
                ),
                AllowedApp.from_dict(
                    {
                        "name": "msedgewebview2.exe",
                        "paths": ["C:\\Program Files\\EdgeWebView\\*\\msedgewebview2.exe"],
                        "require_parent": ["ms-teams.exe"],
                        "allow_udp": False,
                        "tcp_ports": [443],
                    }
                ),
            ]
            engine = AppPolicyEngine(rules, block_quic=True, fail_closed=True, is_windows=True)

            teams_proc = ProcessInfo(pid=1234, ppid=100, exe_path=str(bin_path), exe_name="ms-teams.exe")
            self.assertTrue(engine.evaluate(teams_proc, 443, "tcp").allowed)
            self.assertTrue(engine.evaluate(teams_proc, 3478, "udp").allowed)
            self.assertFalse(engine.evaluate(teams_proc, 443, "udp").allowed)  # QUIC blocked
            self.assertFalse(engine.evaluate(teams_proc, 5353, "udp").allowed)  # port not in 3478-3481

            # WebView2 allowed only when parent is ms-teams.exe
            wv_ok = ProcessInfo(
                pid=2222,
                ppid=1234,
                exe_path="C:\\Program Files\\EdgeWebView\\120.0\\msedgewebview2.exe",
                exe_name="msedgewebview2.exe",
                parent_exe_name="ms-teams.exe",
            )
            self.assertTrue(engine.evaluate(wv_ok, 443, "tcp").allowed)

            wv_bad_parent = ProcessInfo(
                pid=3333,
                ppid=999,
                exe_path="C:\\Program Files\\EdgeWebView\\120.0\\msedgewebview2.exe",
                exe_name="msedgewebview2.exe",
                parent_exe_name="chrome.exe",
            )
            self.assertFalse(engine.evaluate(wv_bad_parent, 443, "tcp").allowed)

            # Spoofed chrome.exe renamed to tally.exe in another dir fails path check
            spoof = ProcessInfo(pid=4444, ppid=1, exe_path="C:\\Users\\bob\\AppData\\Local\\Temp\\ms-teams.exe", exe_name="ms-teams.exe")
            self.assertFalse(engine.evaluate(spoof, 443, "tcp").allowed)

            # Modified binary fails SHA-256 check
            bin_path.write_bytes(b"tampered")
            os.utime(bin_path, None)
            self.assertFalse(engine.evaluate(teams_proc, 443, "tcp").allowed)

    def test_linux_deleted_binary_fail_closed(self) -> None:
        rules = [AllowedApp.from_dict({"name": "tally", "paths": ["/opt/tally/tally"], "tcp_ports": [443]})]
        engine = AppPolicyEngine(rules, fail_closed=True, is_windows=False)

        deleted_proc = ProcessInfo(pid=555, exe_path="/opt/tally/tally", exe_name="tally", deleted=True)
        dec = engine.evaluate(deleted_proc, 443, "tcp")
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.reason, "deleted_binary")
        self.assertFalse(engine.evaluate(None, 443, "tcp").allowed)
