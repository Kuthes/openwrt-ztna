# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Small-business / rental Wi-Fi administrators and MSPs managing 1 to 3 OpenWrt 23.05+ access points per site through the Central Server Web UI without CLI access.

## Product Purpose

Provide a single-pane, default-deny Wi-Fi access control and monitoring console (`appgate-central`) that lets site admins onboard OpenWrt APs, observe connected clients and AP health, assign per-device and per-user application policies, and inspect allow/block activity logs.

## Positioning

A lightweight, self-hosted Rust + SQLite controller paired with static Go OpenWrt AP daemons (`appgated`) using native `nftables` (`table inet appgate`), giving small-site and rental Wi-Fi operators enterprise-style default-deny and per-app policy control without expensive security appliances or external cloud/CDN dependencies.

## Operating Context

- Self-hosted on a local mini-box or server (`http(s)://<server>:8443`), embedded directly in the `appgate-central` binary (`rust` + `axum`, serving static HTML/CSS/vanilla JS with zero external CDN dependencies).
- APs poll `appgate-central` for compiled policy configs (`config_version`) and push live station telemetry and allow/block event logs.
- Admins use the Web UI to monitor fleet health, onboard APs via zero-touch `ENROLL_KEY`, inspect user-wise and AP-wise traffic graphs, manage policies/categories, and export activity logs (CSV/JSON).

## Capabilities and Constraints

- Must preserve all existing Central Server REST APIs, authentication/session flow, dark/light theme toggle, and zero-external-CDN offline-capable static UI architecture.
- Dashboard upgrades the existing `Overview` tab rather than adding a redundant top-level tab.
- Required Dashboard capabilities:
  - Live fleet & client health (AP online/offline status, connected clients by SSID and band).
  - Allow vs Block traffic activity and top blocked/allowed domains or categories.
  - User-wise and AP-wise graphs (SVG/CSS charts rendered locally with no third-party charting CDN).
  - Policy & device rule coverage plus quick actions (onboard AP, export logs).

## Brand Commitments

- Name: **AppGate Central** (`openwrt-ztna`).
- Tone: Clear, technical, concise operational copy without marketing fluff or em dashes.

## Evidence on Hand

- Existing Central Server UI (`central-server/ui/index.html`, `style.css`, `app.js`) and Rust API handlers (`central-server/src/api_admin.rs`, `api_ap.rs`, `db.rs`).
- Live telemetry endpoints already serving APs, connected clients, devices, accounts, profiles, webfilter categories, and activity events.

## Product Principles

- **Default-deny clarity:** Surface blocked vs allowed posture and policy coverage immediately without burying operators in raw logs.
- **Zero-CLI operation:** Common site actions (AP onboarding, client policy assignment, log export) stay one click away.
- **Zero external dependencies:** All charts, icons, and styles render locally inside the embedded `appgate-central` binary.
- **Honest telemetry:** Show real counts, timestamps, and empty states when no APs or events are present.
