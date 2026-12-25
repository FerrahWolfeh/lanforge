# Lanforge API & Type Specification

This document provides a comprehensive overview of the Lanforge API data structures, schemas, and native types. Lanforge uses an RPC-based communication model (via Unix Domain Sockets or HTTP) defined in the `LanforgeRpc` trait.

## API Architecture

Lanforge's API is built on a request-response pattern where every call returns a structured `Response` or an `RpcCallError`.

- **L1 (Contracts):** `lanforge-api` defines the trait and the data structures.
- **L2 (Dispatch):** `lanforge-api-dispatch` implements the server-side logic.
- **Transport:** Exposed via UDS (`lanforge-uds`) or HTTP (`lanforge-http`).

---

## HybridStream Pattern

Several endpoints share a unified streaming contract. When an endpoint is marked **HybridStream**, it accepts the following parameters:

| Parameter | Type | Description |
| :--- | :--- | :--- |
| `n` | `Option<usize>` | Number of historical entries to replay before streaming. `None` or `0` means no replay. |
| `follow` | `bool` | If `false`, emits up to `n` entries and closes. If `true`, emits `n` historical entries then streams live events indefinitely. |
| `filter` | `Option<Vec<EventKind>>` | (log only) Server-side event kind filter. Absent or empty = pass all events. |

Entries are always emitted **oldest-first** so the stream reads chronologically. Endpoints that add their own filters (e.g., `client` in `dns_query_log`) do so in addition to the base HybridStream parameters.

---

## Core Data Structures

### Device Management

```mermaid
classDiagram
    class DeviceEntry {
        +String mac
        +String hostname
        +String origin
        +bool online
        +String last_seen
        +Option~String~ duid
        +String display_v4
        +String display_v6
        +Option~LeaseInfo~ v4
        +Vec~String~ seen_v4
        +Option~LeaseInfo~ v6
        +Vec~Ipv6Entry~ ipv6_addrs
        +String learning_method
        +String class
    }
    class LeaseInfo {
        +String ip
        +String expires
        +bool reserved
    }
    class Ipv6Entry {
        +String addr
        +String kind
    }
    DeviceEntry --> LeaseInfo : v4/v6
    DeviceEntry --> Ipv6Entry : ipv6_addrs
```

### DNS & Adblocking

```mermaid
classDiagram
    class DnsStatsResponse {
        +u64 total_requests
        +u64 cache_hits
        +u64 cache_misses
        +u64 blocked_queries
        +u64 cache_entries
    }
    class DnsQueryLogEntry {
        +u64 timestamp
        +String src_ip
        +String domain
        +DnsRecordType qtype
        +String result
        +u32 upstream_us
        +bool cached
    }
    class RewriteRule {
        +Option~i64~ id
        +String domain
        +DnsRecordType rtype
        +String answer
        +Option~Vec~String~~ resolved_ips
    }
```

> **`RewriteRule.answer`** accepts the special prefix `dev:<hostname>`. This creates a dynamic rewrite: `lanforge-dns` resolves it against the current known addresses of the named device and updates automatically via event bus propagation whenever the device's IP changes. A `purge` event for the device causes the rewrite to be removed. For `dev:` entries, the daemon populates `resolved_ips` with the live IP addresses of the target device.

---

## API Endpoints Reference

### 1. System & Status

| Method | Parameters | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| `build` | None | `String` | Daemon build token (`BuildInfo`). **Must stay variant 0** for CLI/daemon compatibility checks. |
| `status` | None | `StatusResponse` | Full system status including service health, resource usage, and network info. |
| `memory` | None | `MemoryResponse` | Daemon memory breakdown by component/allocator. |
| `service_banners` | None | `ServiceBannersResponse` | Live status banners from all registered background services. |
| `service_control` | `id: String`, `action: ServiceAction` | `SimpleSuccess` | Starts, stops, or restarts a managed service. |
| `service_stop_impact` | `id: String` | `ServiceStopImpactResponse` | Dry-run of stopping a service: lists running dependents that `Require` it (D-20). |
| `reload` | None | `SimpleSuccess` | Reloads configuration from `lanforge.toml`. |
| `system_config_toml` | None | `String` | Returns `lanforge.toml` as stored on disk. |
| `system_config_export` | None | `SystemConfigExport` | Exports TOML configuration sections. |
| `system_config_import` | `config: SystemConfigExport` | `SystemConfigImportResponse` | Imports TOML configuration sections and reloads in place. |
| `backup` | None | `BackupBundle` | Returns the plain backup bundle (admin only; sealed client-side). |
| `restore` | `bundle: BackupBundle` | `SimpleSuccess` | Restores a backup bundle atomically and reloads in place. |
| `log` | `follow: bool`, `n: Option<usize>`, `filter: Option<Vec<EventKind>>` | `HybridStream<Event>` | **HybridStream.** Retrieves system event log history and optionally streams live events. Backing endpoint for the CLI `watch` command. Server-side filtering by `EventKind`. |
| `shutdown` | None | `SimpleSuccess` | Gracefully shuts down the daemon. |
| `log_level` | None | `LogLevelStatus` | The log filter in force, its `source` (`default`, `env`, `saved`, `temporary`), the saved one, the `RUST_LOG` one, and the seconds left of a temporary one. |
| `set_log_level` | `SetLogLevelRequest { filter: Option<LogFilter>, duration_secs: Option<u64> }` | `LogLevelStatus` | Saves the filter (no duration; persisted in redb), sets it for 60 s – 7 days (memory only), or with `filter: None` returns to `RUST_LOG`. `trace` anywhere needs a duration of at most 3600 s. `LogFilter` is text: `debug` (lanforge's modules), `debug-all` (libraries too), `info,lanforge_dns=debug`. |

### 2. Device & Host Management

| Method | Parameters | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| `list_devices` | `query: DeviceListQuery` | `DevicesResponse` | Lists all discovered devices with optional filtering and pagination. |
| `device_linked_addresses_set` | `mac: MacAddr`, `addresses: Vec<IpAddr>` | `SimpleSuccess` | Replaces a device's linked addresses (tailnet/VPN) for DNS attribution. |
| `transient_host_list` | None | `TransientHostsResponse` | Lists transient discovered hostnames pending static promotion. |
| `whois` | `target: String` (MAC, IP, or Hostname) | `WhoisResponse` | Detailed information and history for a specific device. |
| `host_add` | `entry: HostConfigEntry` | `SimpleSuccess` | Full upsert of a static host configuration. Promotes device to `Static` origin. |
| `host_set` | `mac: MacAddr`, `field: String`, `value: String` | `SimpleSuccess` | Partial update of a single field (`hostname`, `v4`, `v6_suffix`). Promotes device to `Static` origin. |
| `host_remove` | `mac: MacAddr` | `SimpleSuccess` | Removes a host configuration. Device reverts to `Dynamic` if still present. |
| `host_list` | None | `HostsResponse` | Lists all manual host configurations. |
| `host_import` | `hosts: Vec<HostConfigEntry>` | `SimpleSuccess` | Bulk import of static host configurations. |
| `purge` | `mac: MacAddr` | `SimpleSuccess` | Completely removes a device from memory and database. Propagates deletion via event bus to all subsystems, including removal of any `dev:` DNS rewrites for that device. |
| `wol` | `target: String` (MAC or Hostname) | `SimpleSuccess` | Sends a Wake-on-LAN magic packet. |

### 3. DHCP & Leases

| Method | Parameters | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| `leases` | — | `LeasesResponse` | Returns all active DHCP leases. |
| `dhcp_pools` | None | `DhcpPoolsResponse` | Shows utilization for all configured DHCP pools. |
| `lease_renew` | `mac: String`, `target: Option<LeaseTarget>` | `SimpleSuccess` | Extends an existing lease. `LeaseTarget`: `V4`, `V6`, or `Both`. |
| `lease_release` | `mac: String`, `target: Option<LeaseTarget>` | `SimpleSuccess` | Releases an active lease. `LeaseTarget`: `V4`, `V6`, or `Both`. |

### 4. DNS & Adblocking

| Method | Parameters | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| `dns_stats` | None | `DnsStatsResponse` | High-level resolver performance statistics. |
| `dns_analytics` | `limit: Option<usize>` | `DnsAnalyticsResponse` | Top domains, top clients, and query rate trends. |
| `dns_query` | `name: String`, `record_type: Option<String>` | `DnsQueryResponse` | Diagnostic DNS lookup through the resolver. Supports automatic PTR reverse lookup formatting when an IP address is provided. |
| `dns_query_log` | `follow: bool`, `n: Option<usize>`, `client: Option<String>`, `offset: Option<usize>` | `HybridStream<DnsQueryLogEntry>` | **HybridStream.** DNS query history with optional client IP filter and pagination. |
| `dns_upstreams` | None | `DnsUpstreamsResponse` | Health and performance stats for all configured upstream resolvers. |
| `dns_upstream_mode_get` | None | `DnsUpstreamModeResponse` | Returns the active upstream selection mode. |
| `dns_upstream_mode_set` | `mode: UpstreamMode` | `DnsUpstreamModeResponse` | Updates the upstream selection mode. |
| `dns_cache_dump` | `limit: Option<usize>`, `offset: Option<usize>`, `q: Option<String>`, `kind: Option<DnsRecordType>` | `DnsCacheResponse` | Dumps the current contents of the DNS cache with optional search filter and pagination. |
| `dns_cache_flush` | None | `SimpleSuccess` | Clears the DNS cache. |
| `dns_cache_stats_ext` | None | `DnsCacheStatsExtResponse` | In-depth cache statistics and memory usage. |
| `dns_adblock_status` | None | `DnsAdblockStatusResponse` | Current adblocker state, list sizes, and active timer if any. |
| `dns_adblock_set` | `enabled: bool`, `duration_secs: Option<u64>` | `SimpleSuccess` | Enables or disables adblocking. See timer semantics below. |
| `dns_adblock_config_set` | `blocking_mode`, `blocking_ip_v4`, `blocking_ip_v6`, `refresh_time` | `SimpleSuccess` | Updates the adblock config. |
| `dns_adblock_reload` | None | `SimpleSuccess` | Re-downloads and reloads all blocklist/allowlist sources. |
| `dns_adblock_url_list` | None | `DnsAdblockUrlsResponse` | Lists all configured source URLs. |
| `dns_adblock_url_add` | `name: Option<String>`, `url: String`, `kind: AdblockUrlKind`, `format: Option<AdblockSourceFormat>`, `group: Option<String>` | `SimpleSuccess` | Adds a blocklist or allowlist source URL. |
| `dns_adblock_url_remove` | `url: String` | `SimpleSuccess` | Removes a source URL. |
| `dns_adblock_sources` | None | `DnsAdblockSourcesResponse` | Metadata for loaded filter sources. |
| `dns_adblock_check` | `domain: String`, `client: Option<IpAddr>` | `AdblockCheckResponse` | Checks whether a domain is blocked (optionally for a client). |
| `dns_adblock_rules` | `group: Option<String>` | `DnsAdblockRulesResponse` | Lists manual block/allow rules. |
| `dns_adblock_groups` | None | `DnsAdblockGroupsResponse` | Lists configured adblock groups and bypass entries. |
| `dns_adblock_group_create` | `name: String`, `lists: Vec<String>`, `clients: Vec<String>` | `SimpleSuccess` | Creates an adblock group. |
| `dns_adblock_group_change` | `name: String`, `change: AdblockGroupChange` | `SimpleSuccess` | Updates an adblock group. |
| `dns_adblock_group_delete` | `name: String` | `SimpleSuccess` | Deletes an adblock group. |
| `dns_adblock_bypass_change` | `add: Vec<String>`, `remove: Vec<String>` | `SimpleSuccess` | Adds or removes adblock bypass entries. |
| `dns_adblock_device_change` | `mac: MacAddr`, `join: Vec<String>`, `leave: Vec<String>`, `bypass: Option<bool>` | `SimpleSuccess` | Updates a device's adblock group memberships and bypass flag. |
| `dns_allowlist` | `group: Option<String>` | `DnsAllowlistResponse` | Lists all domains currently in the allowlist (id + domain). |
| `dns_rewrites` | None | `DnsRewritesResponse` | Lists all active DNS rewrite rules. For `dev:` entries, the returned `RewriteRule` objects are enriched by the daemon with their currently resolved IP addresses (`resolved_ips`). |
| `dns_rewrite_add` | `rule: RewriteRule` | `SimpleSuccess` | Adds or updates a DNS rewrite rule. `answer` accepts `dev:<hostname>` for dynamic rewrites. |
| `dns_rewrite_remove` | `id: i64` | `SimpleSuccess` | Removes a rewrite rule by ID. |
| `dns_rewrite_clear` | None | `SimpleSuccess` | Removes all DNS rewrite rules. |
| `dns_rewrite_import` | `rules: Vec<RewriteRule>` | `SimpleSuccess` | Bulk import, additively merging with existing rules. |
| `dns_rewrite_export` | None | `DnsRewritesResponse` | Bulk export of all rewrite rules. |
| `dns_block` | `domain: String`, `group: Option<String>` | `SimpleSuccess` | Adds a domain to the local blocklist. |
| `dns_allow` | `domain: String`, `group: Option<String>` | `SimpleSuccess` | Adds a domain to the local allowlist. |
| `dns_unallow` | `domain: String`, `group: Option<String>` | `SimpleSuccess` | Removes a domain from the allowlist. |

> **`dns_adblock_set` timer semantics:**
> - `enabled: true` — immediately enables adblocking and cancels any active disable timer.
> - `enabled: false` with `duration_secs: Some(n)` — disables adblocking and starts a fresh countdown to `n` seconds, overwriting any existing timer.
> - `enabled: false` with `duration_secs: None` — disables adblocking permanently (no timer).

### 5. Database

| Method | Parameters | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| `db_prune` | None | `SimpleSuccess` | Removes old history and log entries per retention policy. |
| `db_log_clean` | None | `SimpleSuccess` | Clears the transient system event log from the database. |
| `db_reset` | None | `SimpleSuccess` | **DANGEROUS.** Wipes the entire database. |

### 6. Authentication & API Tokens

Over the local UDS socket, every member of the `lanforge` group is a full administrator. Over HTTP, token creation, listing, renewal, and revocation require the `admin` role plus a recent re-authentication elevation (`X-Lanforge-Elevation`).

| Method | Parameters | Return Type | Notes |
| :--- | :--- | :--- | :--- |
| `ak_generate` | `name: String`, `scopes: Option<ApiScopes>`, `expires_at: Option<i64>` | `AuthTokenResponse` | Generates a new API token. Secret is returned once. |
| `ak_list` | None | `AuthTokensResponse` | Lists all active API tokens (metadata only — no secrets). |
| `ak_delete` | `id_or_name: String` | `SimpleSuccess` | Revokes an API token. |
| `ak_renew` | `id_or_name: String` | `AuthTokenResponse` | Regenerates an API token. New secret returned once. |

### 7. Firewall, PPPoE, IPv6-PD, RA & Traffic

See [API.md](API.md) for the full method table covering `firewall_*` (including `firewall_ruleset`), `pppoe_*`, `ipv6_pd`, `ra_*`, and `traffic_*`.

---

## Response Envelopes

All responses are wrapped in a `Response` enum tagged with `type`.

### Successful Response
```json
{
  "type": "Devices",
  "devices": [...],
  "meta": {
    "total": 10,
    "online": 5,
    "last_scan_secs_ago": 120
  }
}
```

### Error Response
```json
{
  "type": "Error",
  "error": "Device not found: 00:11:22:33:44:55"
}
```

---

## Detailed Type Definitions

### StatusResponse
- `uptime_secs`: Seconds since daemon start.
- `services`: Status (`online`, `offline`, `starting`) for DHCP, DNS, RA, and core monitors.
- `network`: Current LAN IP addresses (v4/v6) and prefixes (GUA/ULA).
- `db`: Database size and last flush time.
- `resources`: Memory usage (RSS/VMS).

### DeviceEntry
- `origin`: `Dynamic` (discovered), `Static` (manual config), or `System` (internal).
- `display_v4` / `display_v6`: Friendly IP strings.
- `class`: Discovered device category (`computer`, `mobile`, `media`, `iot`, `network`).
- `online`: Whether the device responded to probes within the last 5 minutes.

### Native Identifier Types

#### MacAddr
- **Format:** `aa:bb:cc:dd:ee:ff` (lowercase hex).
- **Usage:** Primary key for devices and hosts.

#### Duid
- **Format:** Colon-separated hex bytes.
- **Types supported:** LLT (Link-layer + time), EN (Enterprise), LL (Link-layer), UUID.

### LeaseTarget
Enum used by `lease_renew` and `lease_release` to specify which address family to target.

| Variant | Description |
| :--- | :--- |
| `V4` | Target the DHCPv4 lease only. |
| `V6` | Target the DHCPv6 lease only. |
| `Both` | Target both leases. |

### DnsUpstreamEntry
Returned by `dns_upstreams`. One entry per configured upstream resolver.

| Field | Type | Description |
| :--- | :--- | :--- |
| `url` | `String` | Upstream address (e.g., `udp://9.9.9.9:53`, `tls://1.1.1.1`). |
| `protocol` | `String` | Transport protocol (`udp`, `tcp`, `tls`, `https`). |
| `rtt_ms` | `Option<u32>` | Last measured round-trip time in milliseconds. `None` if never probed. |
| `success_rate_pct` | `f32` | Rolling success rate (0.0–100.0). |
| `status` | `String` | `healthy`, `degraded`, or `unreachable`. |

### AllowlistEntry
Returned by `dns_adblock_allowlist`.

| Field | Type | Description |
| :--- | :--- | :--- |
| `id` | `i64` | Entry ID (used by `dns_unallow`). |
| `domain` | `String` | The allowlisted domain. |

### RewriteRule
Returned by `dns_rewrite_list`. Represents a configured DNS rewrite rule.

| Field | Type | Description |
| :--- | :--- | :--- |
| `id` | `Option<i64>` | Unique rule ID (assigned by database upon creation). |
| `domain` | `String` | The target domain name to match. |
| `rtype` | `DnsRecordType` | The DNS record type (e.g., `A`, `AAAA`, `CNAME`). |
| `answer` | `String` | The resolved answer or `dev:<hostname>` prefix for dynamic tracking. |
| `resolved_ips` | `Option<Vec<String>>` | For `dev:` entries, populated by the daemon with the currently resolved live IP addresses of the target device. `None` for standard static rules. |

### Status Sub-Types

| Type | Fields | Description |
| :--- | :--- | :--- |
| `ServiceRa` | `state`, `uptime_secs`, `gua`, `ula` | NDP Router Advertisement status. |
| `ServiceDhcpV4` | `state`, `uptime_secs`, `leases_active`, `pool_free` | IPv4 DHCP server metrics. |
| `ServiceDhcpV6` | `state`, `uptime_secs`, `leases_active`, `pool_free`, `gua`, `ula` | IPv6 DHCP server metrics. |
| `ServiceNdp` | `state`, `uptime_secs`, `addrs_tracked`, `last_scan_secs_ago` | NDP/Neighbor discovery monitor. |
| `NetworkStatus` | `lan_iface`, `lan_ipv4`, `lan_ipv6`, `gua`, `ula` | Host interface configuration. |
| `DbStatus` | `path`, `size_bytes`, `last_flush_secs_ago` | Persistent storage statistics. |

### DNS Analytics Types

- **TopDomainEntry:** `domain` (String), `count` (u64).
- **TopClientEntry:** `ip` (String), `hostname` (Option\<String\>), `count` (u64).
- **QueryTypeEntry:** `qtype` (String), `count` (u64).
- **ProtocolStatEntry:** `protocol` (String), `count` (u64), `percentage` (f32).

### DnsCacheResponse & DnsQueryLogResponse
Both responses include `entries` (the list of items) and `total` (usize, representing the total number of records available before pagination).

### DnsRecordType
Supported DNS record types: `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX`, `TXT`, `SOA`, `SRV`, `HTTPS`, `SVCB`, `ANY`.

### EventKind
Used as the `filter` parameter in the `log` HybridStream endpoint. Represents the category of a system event. Wire values are snake_case:

`device_online`, `device_offline`, `device_updated`, `device_purged`, `dhcp_lease_granted`, `dhcp_lease_released`, `dns_query`, `dns_blocked`, `dns_rewrite_updated`, `adblock_toggled`, `scan_completed`, `config_reloaded`.

`dns_rewrite_updated` matches a `ConfigChanged` whose sections include the DNS rewrites; `config_reloaded` matches any `ConfigChanged` and the password-hash `ConfigUpdate`.

### Events (`LanforgeEvent`)
Events travel on topics (`system`, `network`, `device`, `dns`, `storage`, `pppoe`, `firewall`, `traffic`). Over UDS (`lanforge watch`, `log`) they are postcard-encoded, so CLI and daemon must come from the same build; over HTTP (SSE `/api/v1/events`) they are JSON, `{"<Category>": {"<Variant>": {...}}}`.

- **`SystemEvent::ConfigChanged { sections }`**: the only configuration notification, published once per applied change. `sections` is a `DomainSet` bitset; in JSON it is the flag names joined by ` | `, e.g. `"DHCP_V4_POOLS | RA_SERVER"`. Services never react to it for their own config (they use config subscriptions); it is for logs and observers.
- **`NetworkEvent::PrefixChanged(PrefixChangeDetails)`**: an interface's IPv6 prefixes changed. Emitted for every interface (LAN, `ppp0`, ...); consumers filter on `ifindex`.

```json
{
  "ifindex": 3,
  "gua": { "segments": [8193, 3512, 1, 0], "group": "Gua" },
  "ula": { "segments": [64768, 1, 0, 0], "group": "Ula" },
  "preferred": 3600,
  "valid": 7200
}
```

`Ipv6Prefix` is a /64: its first four segments plus the classification (`Ula`, `Gua`, ...).

### ServerCapabilities & Cap
Represents the compiled feature flags and runtime enabled capabilities of the daemon.

```json
{
  "compiled": ["dns", "upstream_udp_tcp", "upstream_dot", "upstream_doh", "doh_downstream", "dhcp_v4", "dhcp_v6", "ra", "ndp_discovery", "mdns_probe", "uds", "http", "storage", "pppoe", "tftp", "firewall", "traffic", "adblock", "webui"],
  "enabled": ["dns", "upstream_dot", "dhcp_v4", "ra", "uds", "http", "storage"]
}
```

- **Cap Enum:** `dns`, `upstream_udp_tcp`, `upstream_dot`, `upstream_doq`, `upstream_doh`, `doh_downstream`, `dhcp_v4`, `dhcp_v6`, `ra`, `ndp_discovery`, `mdns_probe`, `uds`, `http`, `storage` (alias `redb`), `pppoe`, `tftp`, `firewall` (alias `nft`), `traffic` (alias `sqm`), `adblock`, `webui`. (`upstream_do_t`/`_q`/`_h`, the spelling before 0.42.1, are still accepted on input.)

### ServiceState
Represents the operating state of a managed background service:
`offline`, `starting`, `online`, `active`, `inactive`, `degraded`, `error`, `waiting`, `paused`.

`inactive` is a settled, intentional state (disabled, not applicable, waiting for a link, stopped by the admin; see `StateDetail`): it never counts as a failure and never blocks readiness.

### StateDetail
Optional human- and machine-readable details attached to a `ServiceBanner`:
- `waiting_for`: ID of blocking dependency.
- `dormant`: Reason condition was false (`disabled` or `not_applicable`).
- `dependency_dormant`: ID of dormant dependency.
- `degraded`: `upstream_unreachable`, `interface_flapping`, `transport_errors`, or custom string.
- `paused`: ID of paused dependency.
- `failed`: Object with `attempts` and `last_error`.
- `exited`: Clean intentional exit.
- `admin_stopped`: Stopped explicitly by administrator.

### ServiceBanner & StatusProvider
Model for decoupled system monitoring. Each service implements `StatusProvider` to export its current health and metrics.

```json
{
  "id": "dhcpv4",
  "name": "DHCPv4 Server",
  "state": "online",
  "uptime_secs": 3600,
  "stats": {
    "leases_active": "15",
    "pool_free": "185"
  },
  "detail": null
}
```

### AuthTokenResponse & AuthTokenEntry
API authentication tokens. `AuthTokenResponse` is returned once, at creation, and is the only place the secret `token` appears; listings return `AuthTokenEntry` (no secret).

```json
{
  "id": 7,
  "name": "cli-admin",
  "created_at": 1715000000,
  "last_used": 1715003600,
  "scopes": ["admin", "monitoring", "upstream_write"],
  "expires_at": 1746536000
}
```

- **`ApiScope`**: `admin`, `monitoring`, `upstream_write`, `dns_query`, `device_write`, `config_write`.

### User Accounts & Auth Types
Representations of database-backed user accounts and authorization roles.

- **`UserRole`**: Enum values `admin`, `operator`, `viewer`.
- **`UserInfo`**: User object metadata: `id` (i64), `username` (String), `role` (UserRole), `created_at` (i64), `updated_at` (i64), `last_login` (Option\<i64\>).
- **`LoginRequest`**: `username` (Option\<String\>), `password` (Option\<String\>), `token` (Option\<String\>), `remember_me` (Option\<bool\>). When `remember_me` is `true`, session duration is extended to 30 days.

```json
{
  "id": 1,
  "username": "admin",
  "role": "admin",
  "created_at": 1715000000,
  "updated_at": 1715000000,
  "last_login": 1715003600
}
```


### DnsUpstreamConfig
A configured DNS upstream (persisted in `lanforge.toml`, `[dns]`): its group name and the target
as written in the file.

```json
{
  "name": "Google",
  "target": "tls://dns.google"
}
```

### SystemConfigExport
Aggregated backup of the configuration and the exportable state (configuration itself lives in `lanforge.toml`).

- `hosts`: List of `HostConfigEntry` objects.
- `dns_rewrites`: List of `RewriteRule` objects.
- `dns_upstreams`: List of `DnsUpstreamConfig` objects.
- `dns_adblock_config`: `AdblockDbConfig` object.
- `dns_adblock_urls`: List of `AdblockUrlEntry` objects.
- `dns_allowlist`: List of `AllowlistEntry` objects.
- `dns_adblock_rules`: Optional list of `AdblockRuleEntry` objects.
- `dhcp_v4_pools`: Optional list of `Dhcpv4Pool` objects.
- `dhcp_v6_pools`: Optional list of `Dhcpv6Pool` objects.
- `ra_prefixes`: Optional list of `RAPrefix` objects.
- `ra_rdnss`: Optional list of `RdnssConfig` objects.
- `ra_dnssl`: Optional list of `DnsslConfig` objects.
- `pppoe_config`: Optional `PppoeConfig` object.
- `dhcp_options`: Optional `DhcpOptionsConfig` object.
- `dns_reverse_resolvers`: Optional list of `DnsReverseResolver` objects.
- `firewall_config`: Optional `FirewallConfig` object.
- `traffic_config`: Optional `TrafficConfig` object.
- `system_iface`: Optional LAN interface name.
- `overwrite`: Boolean to indicate whether to overwrite existing configuration sections.
- `ipv6_pd`: Optional `Ipv6PdConfig` object.


