#!/usr/bin/env python3
"""AppGate Cross-Platform Single-App Enforcer Agent CLI & daemon entrypoint."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sys
import threading
from typing import Optional

from core.config import AgentConfig, ConfigError, VALID_MODES, load_config
from core.dns_snoop import DNSSnoopCache
from core.grant_client import GrantClient
from core.policy import AppPolicyEngine
from core.socks_relay import TransparentSocksRelay, linux_so_original_dst

LOG = logging.getLogger("appgate.agent")


async def _run_windows(cfg: AgentConfig) -> int:
    from windows.win_enforcer import AgentPortRegistry, NatTable, WinEnforcer
    from windows.win_proc import WindowsProcessResolver

    dns_snoop = DNSSnoopCache()
    policy = AppPolicyEngine(cfg.allowed_apps, block_quic=cfg.block_quic, fail_closed=cfg.fail_closed, is_windows=True)
    resolver = WindowsProcessResolver()
    nat_table = NatTable()
    port_reg = AgentPortRegistry()

    grant_client = GrantClient(
        cfg.ap_host,
        cfg.grant_port,
        cfg.username,
        cfg.password,
        ap_alt_host=cfg.ap_alt_host,
        timeout=cfg.grant_timeout_sec,
        flow_cache_ttl_sec=cfg.flow_cache_ttl_sec,
        neg_cache_ttl_sec=cfg.neg_cache_ttl_sec,
        dns_snoop=dns_snoop,
        on_socket_open=port_reg.on_socket_open,
        on_socket_close=port_reg.on_socket_close,
    )
    await grant_client.probe_ap_async()

    relay: Optional[TransparentSocksRelay] = None
    if cfg.mode in ("transparent-socks5", "hybrid"):
        relay = TransparentSocksRelay(
            listen_host=cfg.relay_host,
            listen_port=cfg.relay_port,
            ap_host_fn=lambda: grant_client.active_host,
            ap_socks_port=cfg.socks5_port,
            username=cfg.username,
            password=cfg.password,
            orig_dst_resolver=nat_table.resolve_peer,
            dns_snoop=dns_snoop,
            sni_peek=cfg.sni_peek,
            connect_timeout=cfg.connect_timeout_sec,
            on_socket_open=port_reg.on_socket_open,
            on_socket_close=port_reg.on_socket_close,
            on_flow_closed=nat_table.remove,
        )
        await relay.start()
        LOG.info("Transparent SOCKS5 relay listening on %s:%d", cfg.relay_host, relay.bound_port)

    enforcer = WinEnforcer(cfg, policy, grant_client, resolver, dns_snoop, nat_table=nat_table, port_registry=port_reg)
    stop_event = asyncio.Event()
    win_thread = threading.Thread(target=enforcer.run, name="appgate-windivert", daemon=True)
    win_thread.start()

    try:
        while win_thread.is_alive() and not stop_event.is_set():
            await asyncio.sleep(min(float(cfg.probe_interval_sec), 5.0))
            await grant_client.probe_ap_async()
            nat_table.prune_stale()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        enforcer.stop()
        if relay is not None:
            await relay.stop()
        grant_client.close_pool()
    return 0


async def _run_linux(cfg: AgentConfig) -> int:
    from linux.cgroup_enforcer import CgroupEnforcer, apply_linux_fwmark
    from linux.linux_proc import LinuxProcessResolver
    from linux.nfqueue_enforcer import NfqueueEnforcer

    dns_snoop = DNSSnoopCache()
    policy = AppPolicyEngine(cfg.allowed_apps, block_quic=cfg.block_quic, fail_closed=cfg.fail_closed, is_windows=False)
    resolver = LinuxProcessResolver()

    mark_hook = lambda sock: apply_linux_fwmark(sock, cfg.fwmark)
    grant_client = GrantClient(
        cfg.ap_host,
        cfg.grant_port,
        cfg.username,
        cfg.password,
        ap_alt_host=cfg.ap_alt_host,
        timeout=cfg.grant_timeout_sec,
        flow_cache_ttl_sec=cfg.flow_cache_ttl_sec,
        neg_cache_ttl_sec=cfg.neg_cache_ttl_sec,
        dns_snoop=dns_snoop,
        on_socket_open=mark_hook,
    )
    await grant_client.probe_ap_async()

    relay: Optional[TransparentSocksRelay] = None
    cgroup_enf: Optional[CgroupEnforcer] = None
    nfq_enf: Optional[NfqueueEnforcer] = None
    nfq_thread: Optional[threading.Thread] = None

    if cfg.mode in ("transparent-socks5", "hybrid"):
        relay = TransparentSocksRelay(
            listen_host=cfg.relay_host,
            listen_port=cfg.relay_port,
            ap_host_fn=lambda: grant_client.active_host,
            ap_socks_port=cfg.socks5_port,
            username=cfg.username,
            password=cfg.password,
            orig_dst_resolver=linux_so_original_dst,
            dns_snoop=dns_snoop,
            sni_peek=cfg.sni_peek,
            connect_timeout=cfg.connect_timeout_sec,
            on_socket_open=mark_hook,
        )
        await relay.start()
        LOG.info("Transparent SOCKS5 relay listening on %s:%d", cfg.relay_host, relay.bound_port)

        cgroup_enf = CgroupEnforcer(cfg, policy, resolver, dns_snoop=dns_snoop)
        cgroup_enf.start(include_udp_nfqueue=(cfg.mode == "hybrid"))

    if cfg.mode in ("5tuple-grant", "hybrid"):
        nfq_enf = NfqueueEnforcer(cfg, policy, grant_client, resolver, dns_snoop=dns_snoop)
        nfq_thread = threading.Thread(
            target=nfq_enf.run,
            kwargs={"install_nft": (cfg.mode == "5tuple-grant")},
            name="appgate-nfq",
            daemon=True,
        )
        nfq_thread.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    try:
        while not stop_event.is_set():
            await asyncio.sleep(min(float(cfg.probe_interval_sec), 5.0))
            await grant_client.probe_ap_async()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        if nfq_enf is not None:
            nfq_enf.stop()
        if cgroup_enf is not None:
            cgroup_enf.stop()
        if relay is not None:
            await relay.stop()
        grant_client.close_pool()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="app_agent",
        description="AppGate Single-App Enforcer Agent (Windows & Linux).",
    )
    parser.add_argument("--config", required=True, help="Path to locked config.json (0600 / SYSTEM-only)")
    parser.add_argument("--mode", choices=VALID_MODES, help="Override enforcement mode")
    parser.add_argument("--preset", help="Merge preset from presets/apps.json (tally, outlook, teams, m365)")
    parser.add_argument("--presets-file", help="Custom presets JSON file path")
    parser.add_argument("--check-config", action="store_true", help="Validate config + permissions and exit")
    parser.add_argument("--no-perm-check", action="store_true", help="Skip 0600/ACL check (lab testing only)")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        cfg = load_config(
            args.config,
            presets_path=args.presets_file,
            mode_override=args.mode,
            preset_override=args.preset,
            enforce_permissions=False if args.no_perm_check else None,
            require_root_owner=(os.name != "nt" and not args.no_perm_check),
        )
    except ConfigError as exc:
        LOG.error("Configuration error: %s", exc)
        return 2

    if args.check_config:
        LOG.info(
            "Config OK: mode=%s ap=%s:%d/%d apps=%d fail_closed=%s",
            cfg.mode,
            cfg.ap_host,
            cfg.grant_port,
            cfg.socks5_port,
            len(cfg.allowed_apps),
            cfg.fail_closed,
        )
        return 0

    if os.name == "nt":
        return asyncio.run(_run_windows(cfg))
    return asyncio.run(_run_linux(cfg))


if __name__ == "__main__":
    raise SystemExit(main())
