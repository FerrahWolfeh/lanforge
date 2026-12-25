# Changelog

All notable changes to Lanforge will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
for `/etc/lanforge/lanforge.toml` and the `/api/v1` HTTP API starting with `1.0.0`.
The local UDS RPC protocol between `lanforge` and `lanforged` remains private and is
not kept compatible across versions: always upgrade both binaries together.

## [1.0.0] - Unreleased

First stable release of **lanforge** — a unified Linux router and LAN orchestration
daemon written in Rust.

### Stability Guarantees
- `/etc/lanforge/lanforge.toml` configuration schema is stable across `1.x`.
- `/api/v1` HTTP/JSON API and SSE event stream are stable across `1.x`.
- Embedded `redb` state database (`CURRENT_SCHEMA_VERSION = 4`, runtime `1`) stays
  compatible with upgrades from `0.81.x` without losing devices, users, or tokens.

### Highlights
- **Core LAN & Addressing**:
  - Stateful **DHCPv4** and **DHCPv6** (`IA_NA` / `IA_PD`) servers with live pool
    updates, per-address expiries, and static host reservations (`[hosts.<name>]`).
  - Dynamic **IPv6 Router Advertisements (RA)** with RDNSS/DNSSL, prefix deprecation
    on renumbering (RFC 4862), and automatic GUA/ULA tracking.
  - Opt-in **DHCPv6-PD WAN client** (`[ipv6_pd]`, disabled by default) with kernel
    protocol-76 LAN GUA and unreachable-route management, plus CLI (`lanforge ipv6`)
    and WebUI status/settings pages.
- **DNS & Adblocking**:
  - Authoritative local rewrites (including dynamic `dev:<name|mac>` and `srv:`) and
    recursive forwarding with `sequential`, `parallel`, `fastest`, and `roundrobin`
    upstream modes.
  - Encrypted transports: **DoT**, **DoH**, and optional **DoQ** (`dns-doq` feature),
    subnet reverse PTR forwarding (`[dns.reverse]`), and RFC 5452 / 0x20 hardening.
  - Arena-compiled **adblocker** with manual rule files, per-client **groups** and
    **bypass** lists, temporary pause timers, and optional `[adblock] max_domains`.
- **Stateful Firewall (`lanforge-nft`)**:
  - Atomic Netlink/nftables ruleset compilation with strict WAN `DROP` policies,
    strict `rpfilter` anti-spoofing, zone matrix forwarding, `custom_rules_file`,
    two-phase commit/confirm/abort, and `firewall export`.
  - Unified port forwards and routed IPv6 pinholes supporting `dev:<name|mac>`
    targets and optional `family = "ipv4" | "ipv6"`.
- **PPPoE, SQM & Auxiliary Services**:
  - Native **PPPoE** WAN client with **systemd fd-store session handoff** (keeps the
    PPPoE session alive across `systemctl restart`), secrets stored in `secrets.toml`
    (`0600`), and SELinux CIL policy.
  - **SQM (CAKE / fq_codel)** configured directly over rtnetlink (no `tc` forks),
    plus NIC offload/RPS/RFS tuning and live telemetry (`?since=` incremental feed).
  - Passive/active **Discovery** (ARP/NDP/mDNS), MAC OUI lookup, **Wake-on-LAN**, and
    built-in **TFTP/PXE** server.
- **APIs, Security & Operations**:
  - Role-based HTTP auth (`admin`, `operator`, `viewer`), scoped SHA-256-digested API
    tokens, Argon2id passwords, and re-authentication elevation (`X-Lanforge-Elevation`).
  - Client-side encrypted **backup and restore** (ChaCha20-Poly1305 + Argon2id) via
    WebUI, HTTP API, and offline `--restore`.
  - Double-buffered reactive state (`LanforgeContext`), topic-isolated `EventBus`,
    typed supervisor DAG with `LossPolicy`, and runtime log filtering (`lanforge log`).
  - **SvelteKit 5 WebUI** with `ts-rs` generated types (`web/src/lib/api/generated.ts`),
    shipped either standalone (default API-only daemon) or embedded (`--features lanforge/webui`).
  - Fedora RPM packaging (`packaging/fedora/`) and `lanforge-lab` rootless testbed.

### Changed
- Renamed `[database] config_path` to `state_path` (default `/var/lib/lanforge/state.redb`).
  `config_path` remains accepted as a legacy alias, and existing installs that omit
  `[database]` automatically keep using `/var/lib/lanforge/config.redb` when present.
- Renamed `--config-db-path` / `LANFORGE_CONFIG_DB_PATH` to `--state-db-path` /
  `LANFORGE_STATE_DB_PATH` (legacy flag and env var remain accepted).
- Removed obsolete pre-1.0 `redb` migrations (`v3 -> v4` table drops, raw API token
  re-keying, legacy `TABLE_STATIC_HOSTS` fallback, and `Ipv6Addr` prefix fallback).
- Updated configuration templates, `README.md`, `SECURITY.md`, `deploy/README.md`,
  `docs/WEBUI.md`, `docs/API.md`, and `docs/API_TYPES.md` for `1.0.0`.
