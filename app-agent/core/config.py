"""Configuration schema, preset merging, and strict permission auditing."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import stat
import subprocess
from typing import Any, Optional


VALID_MODES = ("transparent-socks5", "5tuple-grant", "hybrid")
VALID_IPV6_POLICIES = ("reject", "drop", "ignore")
DEFAULT_FWMARK = 0x1A4


class ConfigError(ValueError):
    """Raised when configuration is invalid or fails permission lockdown checks."""


def parse_port_spec(spec: Any) -> tuple[int, int]:
    """Parse an integer port or 'start-end' range string into an inclusive (low, high) tuple."""
    if isinstance(spec, int) and not isinstance(spec, bool):
        lo = hi = spec
    elif isinstance(spec, str):
        text = spec.strip()
        if "-" in text:
            left, right = text.split("-", 1)
            lo, hi = int(left.strip()), int(right.strip())
        else:
            lo = hi = int(text)
    elif isinstance(spec, (list, tuple)) and len(spec) == 2:
        lo, hi = int(spec[0]), int(spec[1])
    else:
        raise ConfigError(f"invalid port specification: {spec!r}")

    if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
        raise ConfigError(f"port range out of bounds: {spec!r}")
    return lo, hi


@dataclass
class AllowedApp:
    """Single allowlisted application rule."""

    name: str
    paths: list[str] = field(default_factory=list)
    sha256: list[str] = field(default_factory=list)
    allow_udp: bool = False
    tcp_ports: list[tuple[int, int]] = field(default_factory=list)
    udp_ports: list[tuple[int, int]] = field(default_factory=list)
    require_parent: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AllowedApp":
        if not isinstance(data, dict):
            raise ConfigError("allowed_apps entry must be an object")
        name = str(data.get("name", "")).strip()
        paths = [str(p).strip() for p in (data.get("paths") or []) if str(p).strip()]
        if not name and not paths:
            raise ConfigError("allowed_apps entry requires 'name' or 'paths'")
        if not name and paths:
            name = Path(paths[0].replace("\\", "/")).name

        sha_list: list[str] = []
        raw_sha = data.get("sha256") or []
        if isinstance(raw_sha, str):
            raw_sha = [raw_sha]
        for digest in raw_sha:
            d = str(digest).strip().lower()
            if not d:
                continue
            if len(d) != 64 or any(c not in "0123456789abcdef" for c in d):
                raise ConfigError(f"invalid sha256 digest for {name}: {digest!r}")
            sha_list.append(d)

        tcp_ports = [parse_port_spec(p) for p in (data.get("tcp_ports") or [])]
        udp_ports = [parse_port_spec(p) for p in (data.get("udp_ports") or [])]
        req_parent = [str(p).strip() for p in (data.get("require_parent") or []) if str(p).strip()]

        return cls(
            name=name,
            paths=paths,
            sha256=sha_list,
            allow_udp=bool(data.get("allow_udp", False)),
            tcp_ports=tcp_ports,
            udp_ports=udp_ports,
            require_parent=req_parent,
        )


@dataclass
class AgentConfig:
    """Validated configuration for the Single-App Enforcer Agent."""

    ap_host: str = "192.168.1.1"
    ap_alt_host: str = "192.168.0.1"
    grant_port: int = 8080
    socks5_port: int = 1080
    username: str = "appgate"
    password: str = ""
    mode: str = "transparent-socks5"
    allowed_apps: list[AllowedApp] = field(default_factory=list)
    fail_closed: bool = True
    preset: str = ""
    relay_host: str = "0.0.0.0"
    relay_port: int = 1081
    flow_cache_ttl_sec: int = 20
    neg_cache_ttl_sec: int = 5
    probe_interval_sec: int = 30
    grant_timeout_sec: float = 5.0
    connect_timeout_sec: float = 10.0
    dns_snoop: bool = True
    sni_peek: bool = True
    block_quic: bool = True
    allow_lan: bool = True
    ipv6_policy: str = "reject"
    fwmark: int = DEFAULT_FWMARK
    cgroup_name: str = "appgate-allow"
    nfqueue_num: int = 100
    control_sock: str = "/run/appgate-agent/control.sock"
    auto_enroll_cgroup: bool = True
    check_permissions: bool = True

    def validate(self) -> "AgentConfig":
        """Validate invariants and fail closed on missing credentials or invalid enums."""
        if not self.ap_host.strip():
            raise ConfigError("ap_host must not be empty")
        if self.mode not in VALID_MODES:
            raise ConfigError(f"invalid mode {self.mode!r} (expected one of {VALID_MODES})")
        if self.ipv6_policy not in VALID_IPV6_POLICIES:
            raise ConfigError(f"invalid ipv6_policy {self.ipv6_policy!r}")
        for label, port in (
            ("grant_port", self.grant_port),
            ("socks5_port", self.socks5_port),
            ("relay_port", self.relay_port),
        ):
            if not (1 <= int(port) <= 65535):
                raise ConfigError(f"{label} out of range: {port}")
        if not self.username or not self.password:
            raise ConfigError("username and password must be configured (fail-closed)")
        if ":" in self.username:
            raise ConfigError("username cannot contain ':'")
        if self.fail_closed and not self.allowed_apps:
            raise ConfigError("allowed_apps cannot be empty when fail_closed is true")
        if self.flow_cache_ttl_sec < 1:
            raise ConfigError("flow_cache_ttl_sec must be >= 1")
        if self.grant_timeout_sec <= 0 or self.connect_timeout_sec <= 0:
            raise ConfigError("timeouts must be > 0")
        return self


def audit_windows_acl_text(icacls_output: str) -> list[str]:
    """Return security warnings if icacls output grants broad user access."""
    warnings: list[str] = []
    risky_principals = (
        "everyone",
        "builtin\\users",
        "nt authority\\authenticated users",
        "authenticated users",
        "users",
    )
    for raw_line in icacls_output.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        lower = line.lower()
        for principal in risky_principals:
            if principal in lower and "(n)" not in lower and "(d)" not in lower:
                warnings.append(f"insecure Windows ACL entry for {principal}: {line}")
    return warnings


def check_config_permissions(
    config_path: str | Path,
    *,
    platform_name: Optional[str] = None,
    require_root_owner: bool = False,
) -> list[str]:
    """Verify config file is locked down (0600 on POSIX, SYSTEM/Administrators-only on Windows)."""
    path = Path(config_path)
    if not path.exists():
        raise ConfigError(f"config file not found: {path}")

    plat = platform_name or ("nt" if os.name == "nt" else "posix")
    issues: list[str] = []

    if plat == "nt":
        try:
            proc = subprocess.run(
                ["icacls", str(path)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode != 0:
                issues.append(f"icacls failed ({proc.returncode}): {proc.stderr.strip()}")
            else:
                issues.extend(audit_windows_acl_text(proc.stdout))
        except OSError as exc:
            issues.append(f"unable to audit Windows ACLs: {exc}")
        return issues

    st = path.stat()
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        issues.append(f"config permissions {oct(mode)} expose credentials to group/other (require 0600)")
    if require_root_owner and hasattr(st, "st_uid") and st.st_uid != 0:
        issues.append(f"config owner uid={st.st_uid} is not root (0)")
    return issues


def load_presets(presets_path: str | Path) -> dict[str, dict[str, Any]]:
    """Load app presets JSON file keyed by preset name."""
    raw = json.loads(Path(presets_path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "presets" in raw and isinstance(raw["presets"], dict):
        return raw["presets"]
    if isinstance(raw, dict):
        return raw
    raise ConfigError(f"invalid presets schema in {presets_path}")


def _apps_for_platform(preset_obj: dict[str, Any], platform_key: str) -> list[dict[str, Any]]:
    apps = preset_obj.get(platform_key)
    if isinstance(apps, list):
        return apps
    generic = preset_obj.get("apps")
    if isinstance(generic, list):
        return generic
    return []


def load_config(
    config_path: str | Path,
    *,
    presets_path: Optional[str | Path] = None,
    mode_override: Optional[str] = None,
    preset_override: Optional[str] = None,
    platform_key: Optional[str] = None,
    enforce_permissions: Optional[bool] = None,
    require_root_owner: bool = False,
) -> AgentConfig:
    """Load, merge optional preset, check permissions, and validate config.json."""
    path = Path(config_path)
    if not path.exists():
        raise ConfigError(f"config file not found: {path}")

    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a JSON object")

    preset_name = (preset_override or raw.get("preset") or "").strip()
    plat = platform_key or ("windows" if os.name == "nt" else "linux")

    raw_apps = list(raw.get("allowed_apps") or [])
    preset_mode: Optional[str] = None
    if preset_name:
        if presets_path is None:
            presets_path = Path(__file__).resolve().parent.parent / "presets" / "apps.json"
        presets = load_presets(presets_path)
        if preset_name not in presets:
            raise ConfigError(f"unknown preset {preset_name!r}")
        preset_obj = presets[preset_name]
        raw_apps.extend(_apps_for_platform(preset_obj, plat))
        preset_mode = preset_obj.get("recommended_mode")

    allowed_apps = [AllowedApp.from_dict(item) for item in raw_apps]

    cfg = AgentConfig(
        ap_host=str(raw.get("ap_host", "192.168.1.1")).strip(),
        ap_alt_host=str(raw.get("ap_alt_host", "192.168.0.1")).strip(),
        grant_port=int(raw.get("grant_port", 8080)),
        socks5_port=int(raw.get("socks5_port", 1080)),
        username=str(raw.get("username", "appgate")),
        password=str(raw.get("password", "")),
        mode=str(mode_override or raw.get("mode") or preset_mode or "transparent-socks5"),
        allowed_apps=allowed_apps,
        fail_closed=bool(raw.get("fail_closed", True)),
        preset=preset_name,
        relay_host=str(raw.get("relay_host", "0.0.0.0")).strip(),
        relay_port=int(raw.get("relay_port", 1081)),
        flow_cache_ttl_sec=int(raw.get("flow_cache_ttl_sec", 20)),
        neg_cache_ttl_sec=int(raw.get("neg_cache_ttl_sec", 5)),
        probe_interval_sec=int(raw.get("probe_interval_sec", 30)),
        grant_timeout_sec=float(raw.get("grant_timeout_sec", 5.0)),
        connect_timeout_sec=float(raw.get("connect_timeout_sec", 10.0)),
        dns_snoop=bool(raw.get("dns_snoop", True)),
        sni_peek=bool(raw.get("sni_peek", True)),
        block_quic=bool(raw.get("block_quic", True)),
        allow_lan=bool(raw.get("allow_lan", True)),
        ipv6_policy=str(raw.get("ipv6_policy", "reject")).strip().lower(),
        fwmark=int(raw.get("fwmark", DEFAULT_FWMARK)),
        cgroup_name=str(raw.get("cgroup_name", "appgate-allow")).strip(),
        nfqueue_num=int(raw.get("nfqueue_num", 100)),
        control_sock=str(raw.get("control_sock", "/run/appgate-agent/control.sock")).strip(),
        auto_enroll_cgroup=bool(raw.get("auto_enroll_cgroup", True)),
        check_permissions=bool(raw.get("check_permissions", True)),
    ).validate()

    should_check = cfg.check_permissions if enforce_permissions is None else enforce_permissions
    if should_check:
        issues = check_config_permissions(path, require_root_owner=require_root_owner)
        if issues and cfg.fail_closed:
            raise ConfigError("; ".join(issues))

    return cfg
