// Generated from the Rust DTOs by `cargo test -p lanforge-http ts_bindings`. Do not edit.

/**
 * Clients to add to and take out of `bypass`.
 */
export type AdblockBypassChangeRequest = { add: Array<string>, remove: Array<string>, };

export type AdblockBypassRequest = { clients: Array<string>, };

/**
 * Diagnostic check response for a domain against adblock rules and sources.
 */
export type AdblockCheckResponse = { domain: string, matched: boolean, filter: FilterMatch | null, source_matches: Array<AdblockSourceMatch>, 
/**
 * The check was for a client that `bypass` exempts from filtering.
 */
bypass: boolean, 
/**
 * The adblock groups of the client the check was for.
 */
groups: Array<string>, };

/**
 * A device an adblock client selector names now.
 */
export type AdblockClientDevice = { mac: MacAddr, name: string, };

/**
 * A client selector of an adblock group or `bypass` (`192.168.1.64/28`, `dev:pixel`), with
 * the devices it names now (none for a subnet).
 */
export type AdblockClientEntry = { selector: string, devices: Array<AdblockClientDevice>, };

export type AdblockConfigSetRequest = { blocking_mode?: BlockingMode | null, 
/**
 * Absent keeps the address, `null` clears it (`custom_ip` then answers `0.0.0.0`).
 */
blocking_ip_v4?: string | null | null, 
/**
 * Absent keeps the address, `null` clears it (`custom_ip` then answers `::`).
 */
blocking_ip_v6?: string | null | null, refresh_time?: TimeOfDay | null, };

/**
 * Adblock configuration as stored in DB.
 */
export type AdblockDbConfig = { enabled: boolean, blocking_mode: BlockingMode, blocking_ip_v4: string | null, blocking_ip_v6: string | null, refresh_time: TimeOfDay, 
/**
 * Most block/allow rules one list may compile to; a longer list is refused whole.
 * `None` = no limit.
 */
max_domains: number | null, };

/**
 * Groups for a device to join and leave; `bypass` absent leaves it as it is.
 */
export type AdblockDeviceChangeRequest = { join: Array<string>, leave: Array<string>, bypass?: boolean | null, };

/**
 * The groups a device is in, and whether it is bypassed.
 */
export type AdblockDeviceRequest = { groups: Array<string>, bypass: boolean, };

/**
 * Members to add to an adblock group and to take out of it: lists by source name or URL,
 * clients by selector (`192.168.1.64/28`, `dev:<name|mac>`).
 */
export type AdblockGroupChange = { add_lists: Array<string>, remove_lists: Array<string>, add_clients: Array<string>, remove_clients: Array<string>, };

export type AdblockGroupCreateRequest = { name: string, lists: Array<string>, clients: Array<string>, };

/**
 * An `[adblock.groups.<name>]`: its own lists (source names), its rules file and its clients.
 */
export type AdblockGroupEntry = { name: string, lists: Array<string>, rules_file: string | null, 
/**
 * Enabled allow and block rules of its rules file.
 */
allow_rules: number, block_rules: number, clients: Array<AdblockClientEntry>, };

/**
 * A group's lists (source names) and clients (`192.168.1.64/28`, `dev:<name|mac>`).
 */
export type AdblockGroupRequest = { lists: Array<string>, clients: Array<string>, };

/**
 * Action associated with a custom adblock user rule.
 */
export type AdblockRuleAction = "block" | "allow";

export type AdblockRuleAddRequest = { domain: string, action: string, };

/**
 * A custom adblock rule (allowlist or manual blocklist).
 */
export type AdblockRuleEntry = { 
/**
 * 63-bit content hash of the rule line: a string in JSON.
 */
id: string | null, name: string | null, domain: string, action: AdblockRuleAction, enabled: boolean, };

export type AdblockRuleStatusRequest = { enabled: boolean, };

/**
 * A rule addressed by its text (the listing's `domain`): the id is a hash of it, and a 63-bit
 * id does not survive a JavaScript client (JSON numbers are doubles there).
 */
export type AdblockRuleTextRequest = { rule: string, };

export type AdblockRuleTextStatusRequest = { rule: string, enabled: boolean, };

/**
 * A pasted list: one rule or bare domain per line; `action` applies to bare domains.
 */
export type AdblockRulesImportRequest = { text: string, action: string, };

export type AdblockSetRequest = { enabled: boolean, duration_secs?: number | null, };

/**
 * Format of an adblock source list.
 */
export type AdblockSourceFormat = "auto" | "adblock" | "hosts" | "domains" | "wildcard_domains";

/**
 * Attribution for a single source list matching a domain.
 */
export type AdblockSourceMatch = { source_id: string, url: string, action: FilterAction, rule: string | null, important: boolean, };

/**
 * Status and metrics for an adblock filter list source.
 */
export type AdblockSourceStatus = { id: string, name: string | null, url: string, format: AdblockSourceFormat, format_detected: AdblockSourceFormat | null, blocks: number, exceptions: number, unsupported: number, last_attempt: number, last_success: number | null, consecutive_failures: number, last_error: string | null, sample_unsupported: Array<string>, 
/**
 * Blocklist or allowlist.
 */
kind: AdblockUrlKind, };

export type AdblockUrlDeleteRequest = { url: string, kind?: string | null, };

/**
 * A single adblock source URL entry.
 */
export type AdblockUrlEntry = { id: number | null, name: string | null, url: string, kind: AdblockUrlKind, format: AdblockSourceFormat, };

/**
 * Adblock source URL kind.
 */
export type AdblockUrlKind = "blocklist" | "allowlist";

export type AdblockUrlRequest = { name?: string | null, url: string, kind: AdblockUrlKind, format?: AdblockSourceFormat | null, };

/**
 * Detailed administrative/user configuration changes applied to a specific `Device`.
 */
export type AdminChange = "CliHostUpdated" | { "HostnameChanged": { hostname: string, } } | { "V4StaticChanged": { ip: string | null, } } | { "V6SuffixChanged": { suffix: Ipv6AddrOrSuffix | null, } } | { "Classified": { class: DeviceClass, } } | "HostRemoved" | "Demoted";

/**
 * A single entry in the DNS allowlist.
 */
export type AllowlistEntry = { 
/**
 * 63-bit content hash of the rule line: a string in JSON.
 */
id: string, domain: string, };

/**
 * Granular capability / security scope for API authentication tokens.
 */
export type ApiScope = "admin" | "monitoring" | "upstream_write" | "dns_query" | "device_write" | "config_write";

/**
 * Domain representation of an API token entry stored in the database.
 */
export type ApiTokenEntry = { id: number, token: string, name: string, created_at: number, last_used: number | null, scopes: Array<ApiScope>, expires_at: number | null, };

export type AuthMethod = "none" | "pap" | "chap_md5";

export type AuthStatusData = { auth_required: boolean, authenticated: boolean, };

export type AuthTokenEntry = { id: number, name: string, created_at: number, last_used: number | null, scopes: Array<ApiScope>, expires_at: number | null, };

/**
 * Response containing a generated API token.
 */
export type AuthTokenResponse = { id: number, 
/**
 * The plaintext API token (only shown once upon generation).
 */
token: string, 
/**
 * Human-readable name/label for this token.
 */
name: string, scopes: Array<ApiScope>, expires_at: number | null, };

export type AuthTokensResponse = { tokens: Array<AuthTokenEntry>, };

/**
 * The whole backup, before it is sealed.
 */
export type BackupBundle = { files: Array<BackupFile>, users: Array<UserEntry>, 
/**
 * Tokens as stored: `token` is the SHA-256 digest, never the raw key.
 */
api_tokens: Array<ApiTokenEntry>, devices: Array<BackupDevice>, 
/**
 * Names bound to a device (lowercase name, MAC).
 */
name_bindings: Array<[string, MacAddr]>, 
/**
 * Addresses linked to a device (tailnet / VPN address, MAC).
 */
linked_addresses: Array<[string, MacAddr]>, };

/**
 * What an admin set by hand on a known device and the files do not hold.
 */
export type BackupDevice = { mac: MacAddr, 
/**
 * The name an admin gave a discovered device (a static host's name is in `[hosts]`).
 */
hostname: string | null, class: DeviceClass, 
/**
 * Always `host-<mac>`, derived from the MAC: written for older readers, ignored on
 * restore (it was an admin setting once).
 */
dns_fallback: string, boot_file: string | null, ignore_dns_log: boolean, ignored_log_domains: Array<string>, };

/**
 * A file of the config directory, carried verbatim. `name` is relative to that directory.
 */
export type BackupFile = { name: string, content: string, };

/**
 * DNS blocking modes.
 */
export type BlockingMode = "nxdomain" | "null_ip" | "custom_ip" | "refused";

/**
 * Metadata for DNS cache dump responses.
 */
export type CacheMeta = { total: number, limit: number, offset: number, };

/**
 * Real-time statistics of a CAKE queuing discipline.
 */
export type CakeQdiscStats = { dev: string, kind: string, 
/**
 * Shaped rate, bits per second (0: unlimited).
 */
bandwidth: number, bytes: number, packets: number, drops: number, overlimits: number, backlog: number, qlen: number, memory_used: number, memory_limit: number, 
/**
 * Bits per second.
 */
capacity_estimate: number, tins: Array<CakeTinStats>, };

/**
 * Statistics for a single `DiffServ` priority queue / tin in CAKE.
 */
export type CakeTinStats = { tin_index: number, name: string, 
/**
 * Bits per second.
 */
threshold_rate: number, sent_bytes: number, sent_packets: number, backlog_bytes: number, peak_delay_us: number, avg_delay_us: number, base_delay_us: number, drops: number, ecn_mark: number, ack_drops: number, sparse_flows: number, bulk_flows: number, unresponsive_flows: number, };

/**
 * Flat enum representing all sub-systems, protocols, and database backends.
 */
export type Cap = "dns" | "upstream_udp_tcp" | "upstream_dot" | "upstream_doq" | "upstream_doh" | "doh_downstream" | "dhcp_v4" | "dhcp_v6" | "ra" | "ndp_discovery" | "mdns_probe" | "uds" | "http" | "storage" | "pppoe" | "tftp" | "firewall" | "traffic" | "adblock" | "webui";

/**
 * Daemon capabilities payload.
 */
export type Capabilities = { 
/**
 * List of supported response encodings.
 */
encodings: Array<Encoding>, };

export type ChangePasswordRequest = { current_password?: string | null, new_password: string, };

/**
 * Kernel Netfilter conntrack table statistics.
 */
export type ConntrackStats = { active_connections: number, max_connections: number, utilization_percent: number, search: number, new: number, drop: number, invalid: number, };

export type CreateUserRequest = { username: string, password: string, role?: string | null, };

/**
 * `GET /db/stats`: what the database worker has done since start.
 */
export type DbStats = { 
/**
 * Unix seconds of the last flush; `0` before the first.
 */
last_flush_ts: number, flush_count: number, devices_written: number, 
/**
 * The last flush failed.
 */
last_error: boolean, 
/**
 * Log entries dropped because the worker's queue was full.
 */
dropped_logs: number, };

/**
 * Statistics and path information for the persistent database.
 */
export type DbStatus = { 
/**
 * Filesystem path to the database file.
 */
path: string, 
/**
 * Current database file size in bytes.
 */
size_bytes: number, 
/**
 * Seconds since the last data flush to disk.
 */
last_flush_secs_ago: number, };

/**
 * Reason why a service is degraded.
 */
export type DegradedReason = "upstream_unreachable" | "interface_flapping" | "transport_errors" | { "custom": string };

/**
 * The prefix the ISP delegated.
 */
export type DelegatedPrefix = { prefix: string, prefix_len: number, 
/**
 * Seconds until it expires unless renewed; `None` is never.
 */
valid_secs: number | null, };

export type DeviceClass = "None" | "Computer" | "Mobile" | "Printer" | "Media" | "IoT" | "Network";

/**
 * Queries of one time bucket of a DNS activity view (`DeviceDnsResponse`, `DnsDomainResponse`).
 */
export type DeviceDnsBucket = { 
/**
 * Bucket start, Unix seconds.
 */
timestamp: number, total: number, blocked: number, };

/**
 * A device's DNS activity over the last day, all its addresses (linked ones included)
 * together.
 */
export type DeviceDnsResponse = { 
/**
 * Start of the window, Unix seconds.
 */
since: number, 
/**
 * Width of each `rate` bucket, seconds.
 */
bucket_secs: number, 
/**
 * Queries in the window (blocked ones included).
 */
total: number, 
/**
 * Blocked queries in the window.
 */
blocked: number, 
/**
 * Every bucket of the window, oldest first.
 */
rate: Array<DeviceDnsBucket>, 
/**
 * Answered domains, busiest first.
 */
top_domains: Array<TopDomainEntry>, 
/**
 * Blocked domains, busiest first.
 */
top_blocked_domains: Array<TopDomainEntry>, 
/**
 * The device's queries are not logged (`ignore_dns_log`), so there is nothing to count.
 */
logging_off: boolean, };

/**
 * A single device discovered on the network.
 */
export type DeviceEntry = { 
/**
 * Device MAC address.
 */
mac: MacAddr, 
/**
 * Source of identification (e.g., "Dynamic", "Toml", "Cli").
 */
origin: Origin, 
/**
 * Current online/offline status.
 */
online: boolean, 
/**
 * Detailed reachability status (Online, Stale, Offline).
 */
status: DeviceStatus, 
/**
 * Method by which the device was discovered.
 */
learning_method: LearningMethod, 
/**
 * Discovered category (e.g., "printer", "media").
 */
class: DeviceClass, 
/**
 * Whether DNS query logging is suppressed for this device.
 */
ignore_dns_log: boolean, 
/**
 * Inferred 802.1Q VLAN ID if observed on a VLAN subinterface (e.g., 100 for "lan0.100").
 */
vlan_id: number | null, 
/**
 * Last seen timestamp.
 */
last_seen: number, 
/**
 * Hostname, either broadcast by the device or manually set.
 */
hostname: string, 
/**
 * Primary `IPv4` address, if assigned or discovered.
 */
primary_v4: string | null, 
/**
 * Primary `IPv6` address, if assigned or discovered.
 */
primary_v6: string | null, 
/**
 * Ingress network interface where the device was observed (e.g., "lan0.100").
 */
iface: string | null, 
/**
 * Hex-encoded DUID for `DHCPv6`, if available.
 */
duid: Duid | null, 
/**
 * Active `DHCPv4` lease information.
 */
v4: LeaseInfo | null, 
/**
 * Active `DHCPv6` lease information.
 */
v6: LeaseInfo | null, 
/**
 * List of IPv6 addresses (SLAAC, GUA, etc.) tracked for this device.
 */
ipv6_addrs: Array<Ipv6Entry>, 
/**
 * Specific domains or wildcards to suppress from DNS query logs for this device.
 */
ignored_log_domains: Array<string>, 
/**
 * Addresses linked to the device outside the LAN's assignment (its tailnet address): DNS
 * stats and `dev:` adblock selectors count them as the device.
 */
linked_addresses: Array<string>, };

export type DeviceEvent = { "Discovered": { mac: MacAddr, hostname: string | null, } } | { "NetworkUpdate": { mac: MacAddr, hostname: string | null, change: NetworkChange, } } | { "NetworkActivity": { mac: MacAddr, hostname: string | null, change: NetworkChange, } } | { "AdminUpdate": { mac: MacAddr, hostname: string | null, change: AdminChange, } } | { "Expired": { mac: MacAddr, } } | { "Purged": { mac: MacAddr, } } | { "LeaseRelease": { mac: MacAddr, target: LeaseTarget, } } | { "LeaseRenew": { mac: MacAddr, target: LeaseTarget, } } | { "DhcpV4Transaction": { mac: MacAddr, msg_type: DhcpV4MessageType, details: string | null, } } | { "DhcpV6Transaction": { mac: MacAddr, msg_type: DhcpV6MessageType, details: string | null, } } | { "NeighborBatchSummary": { total: number, new: number, duration_ms: number, } };

/**
 * Represents a device target identifier, which can be either a hardware MAC address
 * or a lowercase alphanumeric/hyphenated device name.
 */
export type DeviceIdentifier = string;

/**
 * A port forward that reaches a device.
 */
export type DevicePortForward = { 
/**
 * Position in the configured `port_forwards` list.
 */
index: number, rule: PortForwardRule, 
/**
 * The rule targets the device by reference (`dev:`), not by a fixed address.
 */
by_device: boolean, };

/**
 * What the daemon itself resolves to one device: where forwards land, which forwards and
 * rewrites reach it, and the names bound to it.
 */
export type DeviceRulesResponse = { 
/**
 * Where port forwards to the device go now (its IPv4 reservation or lease).
 */
forward_v4: string | null, 
/**
 * Where IPv6 pinholes go now: only predictable GUAs on the LAN's current prefix.
 */
forward_v6: Array<string>, 
/**
 * The port forwards that reach the device.
 */
port_forwards: Array<DevicePortForward>, 
/**
 * The DNS rewrites whose answer targets the device.
 */
rewrites: Array<RewriteRule>, 
/**
 * Names bound to the device (lowercase).
 */
bound_names: Array<string>, 
/**
 * The bound name the device announced and was refused, if any.
 */
refused_name: RefusedName | null, };

export type DeviceStatus = "Offline" | "Stale" | "Online";

/**
 * Statistical metadata for a devices list response.
 */
export type DevicesMeta = { 
/**
 * Total number of devices in the database.
 */
total: number, 
/**
 * Number of devices currently considered online.
 */
online: number, };

/**
 * A response containing a list of devices and metadata.
 */
export type DevicesResponse = { 
/**
 * The list of device entries.
 */
devices: Array<DeviceEntry>, 
/**
 * Statistical metadata about the scan results.
 */
meta: DevicesMeta, };

/**
 * Device classification statistics.
 */
export type DevicesStats = { 
/**
 * Combined total of all devices in database.
 */
total: number, 
/**
 * Devices seen in the last 5 minutes.
 */
online: number, 
/**
 * Devices configured via `lanforge.toml`.
 */
static_toml: number, 
/**
 * Devices configured/updated via CLI control.
 */
managed_cli: number, 
/**
 * Purely dynamic devices (no manual config).
 */
dynamic: number, };

/**
 * Aggregate DHCP & TFTP options configuration.
 */
export type DhcpOptionsConfig = { v4: Dhcpv4Options, v6: Dhcpv6Options, tftp: TftpOptions, };

/**
 * Aggregate DHCP & TFTP options response.
 */
export type DhcpOptionsResponse = { options: DhcpOptionsConfig, };

export type DhcpPoolEntry = { pool_type: DhcpPoolType, range_start: string | null, range_end: string | null, prefix: string | null, prefix_len: number | null, total: number, used: number, available: number, utilization_percent: number, };

export type DhcpPoolType = "v4" | "v6";

/**
 * Configured pool list response with active IPv6 runtime prefixes.
 */
export type DhcpPoolsConfigResponse = { v4_pools: Array<Dhcpv4Pool>, v6_pools: Array<Dhcpv6Pool>, active_ula_prefix: string | null, active_gua_prefix: string | null, };

/**
 * Detailed DHCP pool utilization.
 */
export type DhcpPoolsResponse = { v4_pools: Array<DhcpPoolEntry>, v6_pools: Array<DhcpPoolEntry>, };

/**
 * Response returned following a DHCP lease sanity check and reconciliation audit.
 */
export type DhcpReconcileResponse = { 
/**
 * Stale dynamic leases that were invalidated and removed from state/DB.
 */
invalidated_v4_leases: Array<InvalidatedLeaseInfo>, 
/**
 * Number of verified valid dynamic leases remaining in pool.
 */
valid_v4_leases: number, 
/**
 * Number of static reservations untouched.
 */
preserved_static_leases: number, };

/**
 * Lightweight representation of `DHCPv4` message types for diagnostics.
 */
export type DhcpV4MessageType = "Discover" | "Offer" | "Request" | "Decline" | "Ack" | "Nak" | "Release" | "Inform" | "ForceRenew" | "LeaseQuery" | "LeaseUnassigned" | "LeaseUnknown" | "LeaseActive" | "BulkLeaseQuery" | "LeaseQueryDone" | "LeaseQueryStatus" | "Tls" | { "Unknown": number };

/**
 * Lightweight representation of `DHCPv6` message types for diagnostics.
 */
export type DhcpV6MessageType = "Solicit" | "Advertise" | "Request" | "Confirm" | "Renew" | "Rebind" | "Reply" | "Release" | "Decline" | "Reconfigure" | "InformationRequest" | "RelayForw" | "RelayRepl" | "LeaseQuery" | "LeaseQueryReply" | "LeaseQueryData" | "LeaseQueryDone" | { "Unknown": number };

/**
 * Scope options and parameters for `DHCPv4` service.
 */
export type Dhcpv4Options = { enabled: boolean, lease_time: number, router: string | null, subnet_mask: string | null, dns_servers: Array<string>, domain_name: string | null, search_domains: Array<string>, ntp_servers: Array<string>, tftp_server: string | null, boot_file: string | null, raw_options: { [key in number]: string }, };

/**
 * Configuration for a single `DHCPv4` address pool.
 *
 * Defines a contiguous range of IPv4 addresses that the `DHCPv4` server is permitted to lease
 * dynamically to clients on the local network link.
 *
 * # Example
 *
 * ```
 * # use std::net::Ipv4Addr;
 * # use lanforge_types::network::dhcp::Dhcpv4Pool;
 * let pool = Dhcpv4Pool {
 *     range_start: Ipv4Addr::new(192, 168, 1, 100),
 *     range_end: Ipv4Addr::new(192, 168, 1, 200),
 *     lease_time: Some(86400), // 24 hours
 *     ..Default::default()
 * };
 * ```
 */
export type Dhcpv4Pool = { 
/**
 * Optional descriptive name for this scope.
 */
name: string | null, 
/**
 * Start of the dynamic IP range (inclusive).
 */
range_start: string, 
/**
 * End of the dynamic IP range (inclusive).
 */
range_end: string, 
/**
 * Subnet mask override for this pool.
 */
subnet_mask: string | null, 
/**
 * Gateway / Router (Option 3) override for this pool.
 */
router: string | null, 
/**
 * DNS servers (Option 6) override for this pool.
 */
dns_servers: Array<string>, 
/**
 * Domain name (Option 15) override for this pool.
 */
domain_name: string | null, 
/**
 * Domain search list (Option 119) override for this pool.
 */
search_domains: Array<string>, 
/**
 * NTP time servers (Option 42) override for this pool.
 */
ntp_servers: Array<string>, 
/**
 * Custom lease time for this pool in seconds.
 */
lease_time: number | null, 
/**
 * Boot file name (Option 67) override.
 */
boot_file: string | null, 
/**
 * TFTP next-server (Option 66 / siaddr) override.
 */
tftp_server: string | null, };

/**
 * Scope options and parameters for `DHCPv6` service.
 */
export type Dhcpv6Options = { enabled: boolean, lease_time: number, dns_servers: Array<string>, search_domains: Array<string>, ntp_servers: Array<string>, boot_file: string | null, raw_options: { [key in number]: string }, };

/**
 * Configuration for a single `DHCPv6` address pool.
 *
 * In IPv6 networks, `DHCPv6` can be operated in stateful mode to allocate addresses dynamically from
 * a pool (analogous to `DHCPv4`). Unlike `DHCPv4`, the pool ranges can be defined relative to the active
 * prefix using suffix boundaries, allowing the pool to shift dynamically when the prefix changes.
 */
export type Dhcpv6Pool = { 
/**
 * Optional descriptive name for this scope.
 */
name: string | null, 
/**
 * Lower bound suffix or full address for the pool range (inclusive).
 */
range_start: Ipv6AddrOrSuffix | null, 
/**
 * Upper bound suffix or full address for the pool range (inclusive).
 */
range_end: Ipv6AddrOrSuffix | null, 
/**
 * Static CIDR address or prefix (alternative to range-based pools).
 */
address: string | null, };

/**
 * The adblock groups, in file order, and the bypassed clients.
 */
export type DnsAdblockGroupsResponse = { groups: Array<AdblockGroupEntry>, bypass: Array<AdblockClientEntry>, };

/**
 * Response containing custom adblock rules.
 */
export type DnsAdblockRulesResponse = { rules: Array<AdblockRuleEntry>, };

/**
 * Response containing status of all compiled adblock filter sources.
 */
export type DnsAdblockSourcesResponse = { sources: Array<AdblockSourceStatus>, };

export type DnsAdblockStatusResponse = { enabled: boolean, disabled_until: number | null, remaining_secs: number | null, blocklist_size: number, allowlist_size: number, blocking_mode: BlockingMode, blocking_ip_v4: string | null, blocking_ip_v6: string | null, exceptions_size: number, last_update: number | null, next_update: number | null, sources_ok: number, sources_failing: number, 
/**
 * Local time of the daily list refresh (`[adblock] refresh_time`).
 */
refresh_time: TimeOfDay, };

/**
 * Response containing adblock source URLs.
 */
export type DnsAdblockUrlsResponse = { urls: Array<AdblockUrlEntry>, };

/**
 * Response containing the DNS allowlist.
 */
export type DnsAllowlistResponse = { allowlist: Array<AllowlistEntry>, };

/**
 * Response containing aggregated DNS analytics.
 */
export type DnsAnalyticsResponse = { top_domains: Array<TopDomainEntry>, query_types: Array<QueryTypeEntry>, query_rate: Array<QueryRateEntry>, top_clients: Array<TopClientEntry>, protocol_stats: Array<ProtocolStatEntry>, top_blocked_domains: Array<TopDomainEntry>, top_blocked_clients: Array<TopClientEntry>, blocked_query_rate: Array<QueryRateEntry>, 
/**
 * Queries of every client over the window the top lists cover, listed there or not.
 */
total_queries: number, 
/**
 * The blocked ones among `total_queries`.
 */
total_blocked: number, };

export type DnsCacheEntry = { name: string, kind: DnsRecordType, data: string, expires_in_secs: number, };

/**
 * DNS cache dump entry.
 */
export type DnsCacheResponse = { entries: Array<DnsCacheEntry>, total: number, };

/**
 * In-depth DNS cache statistics.
 */
export type DnsCacheStatsExtResponse = { total_entries: number, 
/**
 * Keyed by the type's name (`A`, `TYPE257`): JSON map keys must be strings, and a type the
 * daemon has no name for is `DnsRecordType::Unknown`.
 */
entries_by_type: { [key in string]: number }, memory_usage_bytes: number, average_ttl_secs: number, evictions: number, min_ttl: number, capacity: number, };

/**
 * One device (or unknown address) that asked for a `DnsDomainResponse` domain.
 */
export type DnsDomainClient = { 
/**
 * The device's MAC when known.
 */
mac: string | null, 
/**
 * The device's display name when known.
 */
name: string | null, 
/**
 * Addresses counted in this row, busiest first.
 */
addresses: Array<string>, total: number, blocked: number, 
/**
 * Unix seconds of the row's latest query.
 */
last_seen: number, };

/**
 * One domain's DNS activity over the last day, by device.
 */
export type DnsDomainResponse = { 
/**
 * The domain as the query log stores it: lowercase, no trailing dot.
 */
domain: string, 
/**
 * Start of the window, Unix seconds.
 */
since: number, 
/**
 * Width of each `rate` bucket, seconds.
 */
bucket_secs: number, 
/**
 * Queries in the window (blocked ones included).
 */
total: number, 
/**
 * Blocked queries in the window.
 */
blocked: number, 
/**
 * Unix seconds of the latest query, `None` when the window has none.
 */
last_seen: number | null, 
/**
 * Every bucket of the window, oldest first.
 */
rate: Array<DeviceDnsBucket>, 
/**
 * Who asked, busiest first: one row per device, one per address of an unknown one.
 */
clients: Array<DnsDomainClient>, };

/**
 * A single entry in the detailed DNS query log.
 */
export type DnsQueryLogEntry = { timestamp: number, src_ip: string, domain: string, src_hostname: string | null, answer: string | null, src_mac: MacAddr | null, result: QueryResult, cached: boolean, qtype: DnsRecordType, upstream_us: number, filter: FilterMatch | null, coalesce_id: number | null, 
/**
 * Identical queries this line stands for (`1` = a single query).
 */
repeats: number, 
/**
 * The upstream that answered, as configured; `None` when none was asked.
 */
upstream: string | null, };

/**
 * A response containing recent DNS query logs.
 */
export type DnsQueryLogResponse = { entries: Array<DnsQueryLogEntry>, total: number, };

/**
 * Results of a DNS diagnostic query.
 */
export type DnsQueryResponse = { 
/**
 * The resolved records.
 */
records: Array<DnsRecordEntry>, 
/**
 * Query latency in milliseconds.
 */
latency_ms: number, 
/**
 * Whether the result was authoritative.
 */
authoritative: boolean, 
/**
 * Detailed resolution outcome (e.g., "Rewritten", "Local", "Cached", "Forwarded", "Blocked").
 */
result: string, };

/**
 * A single DNS record entry.
 */
export type DnsRecordEntry = { name: string, kind: DnsRecordType, data: string, ttl: number, };

/**
 * Supported DNS record types in Lanforge.
 */
export type DnsRecordType = "A" | "NS" | "CNAME" | "SOA" | "PTR" | "HINFO" | "MX" | "TXT" | "AAAA" | "SRV" | "OPT" | "SVCB" | "HTTPS" | "ANY" | "DEVICE" | { "Unknown": number };

/**
 * Dynamic PTR resolver routing rule.
 */
export type DnsReverseResolver = { subnet: IpSubnet, resolver: UpstreamTarget, };

/**
 * Response containing all DNS reverse resolvers.
 */
export type DnsReverseResolversResponse = { resolvers: Array<DnsReverseResolver>, };

/**
 * Response containing all DNS rewrite rules.
 */
export type DnsRewritesResponse = { rewrites: Array<RewriteRule>, };

/**
 * A snapshot of DNS resolver statistics.
 */
export type DnsStatsResponse = { total_requests: number, cache_hits: number, cache_misses: number, cache_evictions: number, upstream_errors: number, auth_queries: number, recursions: number, blocked_queries: number, resolved_total: number, failed_total: number, cache_entries: number, cache_capacity: number, };

/**
 * A configured DNS upstream entry: the `[dns.upstreams]` group name and the target as written
 * (`"tls://dns.google"`), TLS name, host name, `DoH` path and domain included.
 */
export type DnsUpstreamConfig = { name: string | null, target: UpstreamTarget, };

export type DnsUpstreamModeResponse = { mode: UpstreamMode, };

/**
 * A response containing status for all configured DNS upstreams.
 */
export type DnsUpstreamsResponse = { upstreams: Array<UpstreamHealthSnapshot>, };

/**
 * DNS Search List (DNSSL) option configuration.
 *
 * As defined in RFC 8106, the DNSSL option enables IPv6 routers to advertise a list of
 * DNS suffix search domains to IPv6 hosts. Hosts append these domains to short, single-label
 * hostnames when executing DNS name resolution queries.
 */
export type DnsslConfig = { 
/**
 * DNS suffix search domains (e.g. `["lan", "home.arpa"]`).
 */
domains: Array<string>, 
/**
 * Lifetime of the DNS search list domains.
 *
 * If `None`, hosts will typically derive a default lifetime value.
 */
lifetime: number | null, };

/**
 * Bitset of changed or monitored configuration domains.
 * Sent as the flag names joined by ` | ` (`"DHCP_V4_POOLS | RA_SERVER"`).
 */
export type DomainSet = string;

/**
 * Reason why a service is dormant (condition evaluated to false).
 */
export type DormantReason = { "disabled": string } | { "not_applicable": string } | { "waiting_for_wan": string } | { "waiting_for_link": string };

/**
 * Represents a DHCP Unique Identifier (DUID).
 *
 * Used in `DHCPv6` to uniquely identify a client or server.
 * DUIDs are defined in RFC 3315 and RFC 8415.
 *
 * # DUID Types
 *
 * | Type Code | Name   | Description                              |
 * |-----------|--------|------------------------------------------|
 * | 1         | LLT    | Link-layer address plus time             |
 * | 2         | EN     | Enterprise number                        |
 * | 3         | LL     | Link-layer address                       |
 * | 4         | UUID   | Universally Unique Identifier            |
 *
 * # Example
 *
 * ```rust
 * use lanforge_types::identifiers::{Duid, MacAddr};
 *
 * // DUID-LL for MAC 00:01:02:03:04:05
 * let duid = Duid::new(vec![0, 3, 0, 1, 0, 1, 2, 3, 4, 5]);
 * let mac = duid.extract_mac().unwrap();
 * assert_eq!(mac.to_string(), "00:01:02:03:04:05");
 * ```
 */
export type Duid = string;

/**
 * Dynamic inbound port requested at runtime by internal services (HTTP `WebUI`, DNS, DHCP, etc.).
 */
export type DynamicPortRequest = { service: string, zone: string, comment: string | null, port: number, protocol: L4Protocol, };

export type ElevateRequest = { password: string, };

/**
 * `POST /auth/elevate`: the short-lived token sensitive actions take in
 * `X-Lanforge-Elevation`.
 */
export type ElevateResponse = { elevation_token: string, 
/**
 * Seconds.
 */
expires_in: number, };

/**
 * Supported response encodings.
 */
export type Encoding = "json" | "postcard";

/**
 * The device an event names, as the daemon knows it now. Only `mac` is set for a device it does
 * not know (any more).
 */
export type EventDeviceInfo = { mac: string, hostname: string | null, ip: string | null, class: string | null, status: string | null, is_static: boolean, iface: string | null, };

/**
 * The interface an event names, as the kernel and the daemon know it now.
 */
export type EventInterfaceInfo = { ifindex: number, name: string | null, 
/**
 * `address/prefix_len`.
 */
ipv4: string | null, gua: string | null, ula: string | null, };

/**
 * The service an event names and its state now.
 */
export type EventServiceInfo = { id: string, state: string, uptime_secs: number, };

/**
 * Action decided by the filter engine.
 */
export type FilterAction = "block" | "allow";

/**
 * Detailed filter match attribution for query logging and diagnostic checks.
 */
export type FilterMatch = { action: FilterAction, origin: FilterOrigin, rule: string | null, important: boolean, };

/**
 * Origin of a filter rule match.
 * The TS shape mirrors the JSON form of its `Serialize` impl.
 */
export type FilterOrigin = { "type": "user_rule" } | { "type": "user_allowlist" } | { "type": "list", source_id: string, } | { "type": "group_rule", group: string, } | { "type": "group_allowlist", group: string, } | { "type": "group_list", group: string, source_id: string, };

export type FirewallAppliedSummary = { table: string, wan_iface: string | null, rules_count: number, flow_offload: boolean, };

/**
 * Request to commit a staged firewall transaction.
 */
export type FirewallCommitRequest = { 
/**
 * The transaction ticket ID returned by the pre-flight validation.
 */
tx_id: string, 
/**
 * Optional auto-rollback timeout in seconds.
 * If specified (e.g. 20s), the candidate rules are applied, but will automatically
 * roll back unless a confirmation heartbeat is received before the deadline.
 */
auto_rollback_secs: number | null, };

/**
 * Result of committing a staged firewall transaction.
 */
export type FirewallCommitResponse = { success: boolean, message: string, auto_rollback_active: boolean, rollback_deadline_secs: number | null, };

/**
 * Complete declarative firewall configuration.
 */
export type FirewallConfig = { table_name: string, mode: FirewallMode, zones: Array<FirewallZone>, forwardings: Array<ZoneForwarding>, port_forwards: Array<PortForwardRule>, custom_rules_file: string | null, enabled: boolean, flow_offload: boolean, bypass_dns: boolean, bypass_vowifi: boolean, default_input_policy: FirewallPolicy, default_forward_policy: FirewallPolicy, on_stop: FirewallStopAction, };

export type FirewallEvent = { "PortOpenRequested": DynamicPortRequest } | { "PortReleaseRequested": { service: string, port: number, protocol: L4Protocol, } } | { "RulesetApplied": FirewallAppliedSummary } | { "ApplyFailed": { error: string, } } | "RulesetFlushed" | "RulesetChanged";

/**
 * Operational mode of the Lanforge firewall.
 */
export type FirewallMode = "full" | "minimal" | "disabled";

/**
 * Traffic disposition policy for a zone or chain.
 */
export type FirewallPolicy = "Drop" | "Accept" | "Reject";

/**
 * Operational status and statistics snapshot for RPC and telemetry.
 */
export type FirewallStatus = { mode: FirewallMode, table: string, active_wan: string | null, lan_ifaces: Array<string>, last_applied_secs_ago: number | null, open_ports_count: number, rules_count: number, enabled: boolean, flow_offload_active: boolean, flow_offload_suspended: boolean, default_drop_active: boolean, };

/**
 * What stopping the firewall (admin `stop`, daemon shutdown) leaves in the kernel.
 *
 * The OS keeps IP forwarding enabled when lanforge stops, so removing the table would forward
 * WAN traffic to the LAN unfiltered.
 */
export type FirewallStopAction = "lockdown" | "remove";

/**
 * Detailed pre-flight validation report for a proposed firewall transaction.
 */
export type FirewallValidationReport = { 
/**
 * True if the candidate configuration has zero blocking errors and can be safely committed.
 */
valid: boolean, 
/**
 * Transaction ID generated when valid, used to commit or abort the transaction.
 */
tx_id: string | null, 
/**
 * Human-readable diff summary showing what will change.
 */
diff_summary: Array<string>, 
/**
 * Warnings that do not prevent application (e.g. anti-lockout notes, performance tips).
 */
warnings: Array<string>, 
/**
 * Blocking errors that prevent application (e.g. port collisions, duplicate zones).
 */
errors: Array<string>, };

/**
 * A logical firewall network zone (e.g., "internal", "external", "trusted", "guest").
 */
export type FirewallZone = { name: string, interfaces: Array<string>, open_ports: Array<HostPortRule>, input_policy: FirewallPolicy, forward_policy: FirewallPolicy, masquerade: boolean, mtu_fix: boolean, };

/**
 * An upstream address as the web client sends it: `ip`, `[ip]` or `ip:port` (port 53 by default).
 */
export type FlexibleSocketAddr = string;

/**
 * The address family a device port forward is limited to.
 */
export type ForwardFamily = "ipv4" | "ipv6";

/**
 * The target of a port forward: a fixed address or a device by name or MAC.
 */
export type ForwardTarget = string;

export type GenerateTokenRequest = { name: string, scopes?: ScopesPayload | null, expires_at?: number | null, };

/**
 * glibc's heap accounting.
 */
export type HeapUsage = { 
/**
 * Bytes in allocated chunks.
 */
in_use_bytes: number, 
/**
 * Free bytes in the heap, resident or not: the daemon returns their pages to the kernel
 * every minute, so `anon_bytes` tells what they hold in RAM.
 */
free_bytes: number, 
/**
 * Bytes of large blocks served by their own mapping.
 */
mmap_bytes: number, };

/**
 * A single entry in the host configuration list.
 */
export type HostConfigEntry = { 
/**
 * MAC address identifying the device.
 */
mac: MacAddr, 
/**
 * Manually configured hostname.
 */
hostname: string, 
/**
 * Fixed IPv4 address, if set.
 */
v4_fixed: string | null, 
/**
 * IPv6 Interface ID (suffix) or Full address.
 */
v6_suffix: Ipv6AddrOrSuffix | null, 
/**
 * Source of the configuration (e.g., "Toml", "Cli").
 */
origin: Origin, 
/**
 * Whether DNS query logging is suppressed for this host.
 */
ignore_dns_log: boolean, 
/**
 * Specific domains or wildcards to suppress from DNS query logs for this host.
 */
ignored_log_domains: Array<string>, 
/**
 * PXE boot file offered to this host. Absent on an add or import: the device keeps its own.
 */
boot_file: string | null, };

/**
 * Authorized inbound port for host access.
 */
export type HostPortRule = { comment: string | null, port: number, protocol: L4Protocol, };

export type HostSetPayload = { field: string, value: string, };

/**
 * A response containing a list of manually configured hosts.
 */
export type HostsResponse = { 
/**
 * The list of host configurations.
 */
hosts: Array<HostConfigEntry>, };

/**
 * Standard top-level wrapper for HTTP error responses.
 */
export type HttpErrorResponse = { error: string, };

/**
 * One event as the HTTP event log (`GET /events`) and its SSE stream send it: the bus event, what
 * it is about, and live details of the device, interface or service it names.
 */
export type HttpEvent = { 
/**
 * The bus event, externally tagged (`{"Device": {"Discovered": {...}}}`). DNS events have a
 * stream of their own and never appear here.
 */
event: LanforgeEvent, 
/**
 * The event's group (`device`, `network`, `system`, ...): its outer tag, in lowercase.
 */
topic: string, 
/**
 * The variant name (`Discovered`, `SessionUp`, ...): its inner tag.
 */
kind: string, 
/**
 * When it happened, in milliseconds since the Unix epoch.
 */
timestamp_ms: number, device_info: EventDeviceInfo | null, interface_info: EventInterfaceInfo | null, service_info: EventServiceInfo | null, };

export type ImportResult = { section: ImportSection, success: boolean, count: number, error: string | null, };

export type ImportSection = "hosts" | "dns_rewrites" | "dns_upstreams" | "dns_adblock_config" | "dns_adblock_urls" | "dns_allowlist" | "dns_adblock_rules" | "dhcp_v4_pools" | "dhcp_v6_pools" | "ra_prefixes" | "ra_rdnss" | "ra_dnssl" | "pppoe_config" | "dhcp_options" | "dns_reverse_resolvers" | "firewall_config" | "traffic_config" | "ipv6_pd";

/**
 * Per-interface instantaneous throughput rate within a historical snapshot.
 */
export type InterfaceThroughputPoint = { interface: string, rx_rate_bps: number, tx_rate_bps: number, };

/**
 * Detailed throughput and packet counters for a single network interface.
 */
export type InterfaceTrafficStats = { interface: string, rx_bytes: number, tx_bytes: number, rx_packets: number, tx_packets: number, rx_errors: number, tx_errors: number, rx_dropped: number, tx_dropped: number, rx_rate_bps: number, tx_rate_bps: number, };

/**
 * Details about an invalidated dynamic lease.
 */
export type InvalidatedLeaseInfo = { mac: MacAddr, ip: string, hostname: string | null, reason: string, };

export type IpClassification = "Ula" | "Ipv4" | "Gua" | "LinkLocal" | "Loopback" | "Other";

/**
 * A binary representation of an IP network subnet (CIDR block).
 */
export type IpSubnet = { addr: string, prefix_len: number, };

export type Ipv6AddrOrSuffix = string;

/**
 * A single IPv6 address entry with its type category.
 */
export type Ipv6Entry = { 
/**
 * Full IPv6 address.
 */
addr: string, 
/**
 * Category of the address (e.g., "SLAAC", "ULA", "GUA", "Link-Local").
 */
kind: IpClassification, };

/**
 * `[ipv6_pd]`: ask the ISP for an IPv6 prefix and number the LAN from it. Off by default: the
 * OS (systemd-networkd) may be doing it already.
 */
export type Ipv6PdConfig = { enabled: boolean, 
/**
 * Prefix length to ask for. Only a wish: whatever the ISP delegates is used.
 */
prefix_hint: number, };

/**
 * The client's settings and what it holds, for the user.
 */
export type Ipv6PdStatus = { config: Ipv6PdConfig, state: ServiceState, 
/**
 * Why an enabled client is not working as it should.
 */
problem: string | null, delegated: DelegatedPrefix | null, 
/**
 * The LAN's global address now, whoever put it there.
 */
lan_gua: string | null, };

export type Ipv6Prefix = { segments: [number, number, number, number], group: IpClassification, };

/**
 * Transport layer 4 protocol.
 */
export type L4Protocol = "Tcp" | "Udp" | "Both";

export type LanforgeEvent = { "Device": DeviceEvent } | { "Network": NetworkEvent } | { "System": SystemEvent } | { "Storage": StorageEvent } | { "Pppoe": PppoeEvent } | { "Firewall": FirewallEvent } | { "Traffic": TrafficEvent };

/**
 * The protocol or method by which a device was discovered.
 */
export type LearningMethod = "Static" | "Managed" | "DhcpV4" | "DhcpV6" | "Slaac" | "NdpArp" | "Unknown";

export type LeaseActionRequest = { target?: LeaseTarget | null, };

/**
 * A single active DHCP lease entry.
 */
export type LeaseEntry = { 
/**
 * MAC address of the leased device.
 */
mac: MacAddr, 
/**
 * Hostname of the device.
 */
hostname: string, 
/**
 * Assigned IP address or prefix.
 */
address: string, 
/**
 * Type of lease (v4, v6, prefix).
 */
kind: LeaseKind, 
/**
 * Expiration timestamp in seconds since epoch; `u32::MAX` never expires (a static host's
 * ULA).
 */
expires: number, 
/**
 * Remaining lifetime in seconds.
 */
remaining_secs: number, 
/**
 * `IA_NA`/`IA_PD` identifier; `None` for `DHCPv4`.
 */
iaid: number | null, };

/**
 * Details about a DHCP lease.
 */
export type LeaseInfo = { 
/**
 * Assigned IP address.
 */
ip: string, 
/**
 * Expiration timestamp - 0 means it will not expire (static).
 */
expires: number, 
/**
 * Whether this is a static reservation.
 */
reserved: boolean, };

/**
 * Supported DHCP lease types.
 */
export type LeaseKind = "v4" | "v6" | "v6_prefix";

export type LeaseTarget = "V4" | { "V6": { iaid: number, } } | { "V6Prefix": { iaid: number, } };

/**
 * A response containing active DHCP leases.
 */
export type LeasesResponse = { 
/**
 * List of lease entries.
 */
leases: Array<LeaseEntry>, };

export type LinkedAddressesRequest = { addresses: Array<string>, };

/**
 * What the daemon logs, written as a comma-separated list:
 *
 * - `debug`: lanforge's own modules at that level; libraries (hyper, rustls, redb, ...) at
 *   `info`, or quieter if the level is (`warn`: everything at `warn`);
 * - `debug-all`: everything at that level, libraries included;
 * - `lanforge_dns=trace`: one module path and everything below it, overriding the above.
 *
 * `info,lanforge_dns=debug` is lanforge at `info` and its DNS at `debug`. A list without a
 * bare level keeps `info` for the rest. Levels and `-all` are case-insensitive, targets are
 * lowercase module paths, and each target appears once.
 */
export type LogFilter = string;

/**
 * The daemon's log filter and how it got there.
 */
export type LogLevelStatus = { 
/**
 * The filter in force.
 */
active: LogFilter, source: LogSource, 
/**
 * The saved filter, if any (what a temporary one returns to).
 */
saved: LogFilter | null, 
/**
 * The filter from `RUST_LOG` (or `info`): what is in force when nothing is saved.
 */
boot: LogFilter, 
/**
 * Seconds left of a temporary filter.
 */
expires_in_secs: number | null, };

/**
 * Metadata for DNS query log responses.
 */
export type LogMeta = { total: number, limit: number, offset: number, };

/**
 * Where the filter in force comes from.
 */
export type LogSource = "default" | "env" | "saved" | "temporary";

export type LoginRequest = { username?: string | null, password?: string | null, token?: string | null, remember_me?: boolean | null, };

export type LoginResponseData = { token: string, username: string, method: string, auth_required: boolean, };

/**
 * Represents a 6-byte IEEE 802 MAC address.
 *
 * MAC addresses are the primary identifier for network devices in Lanforge.
 * This type provides parsing, serialization, and utility methods.
 *
 * # Format
 *
 * MAC addresses are displayed as colon-separated hex: `aa:bb:cc:dd:ee:ff`
 *
 * # Example
 *
 * ```rust
 * use lanforge_types::identifiers::MacAddr;
 *
 * let mac = MacAddr::parse("00:de:ad:be:ef:00").unwrap();
 * assert_eq!(mac.0, [0x00, 0xde, 0xad, 0xbe, 0xef, 0x00]);
 * assert_eq!(mac.to_string(), "00:de:ad:be:ef:00");
 * ```
 */
export type MacAddr = string;

/**
 * The daemon's memory, split by where it goes (`GET /memory`).
 */
export type MemoryResponse = { 
/**
 * Resident set size.
 */
rss_bytes: number, 
/**
 * Resident anonymous memory: heap and thread stacks.
 */
anon_bytes: number, 
/**
 * Resident file pages (the mapped binary, the adblock lists); the kernel drops and reloads
 * them under memory pressure.
 */
file_bytes: number, 
/**
 * Threads of the daemon process.
 */
threads: number, 
/**
 * glibc's heap; `None` off glibc (with another allocator installed it stays near zero).
 */
heap: HeapUsage | null, 
/**
 * Live tasks of each Tokio runtime.
 */
runtimes: Array<RuntimeTasks>, 
/**
 * The runtime database; `None` when it is not a file (in-memory mode) or unreadable.
 */
runtime_db: RuntimeDbUsage | null, };

/**
 * Detailed network-observed changes applied to a specific `Device`.
 */
export type NetworkChange = { "V4Assigned": { ip: string, } } | { "LeaseExpired": { target: LeaseTarget, } } | { "V6Assigned": { ip: string, iaid: number, } } | { "V6PrefixAssigned": { prefix: string, len: number, iaid: number, } } | { "SlaacObserved": { addr: string, } } | { "StatusChanged": { online: boolean, status: DeviceStatus, hostname: string | null, } } | { "DuidAssociated": { duid: Duid, } } | { "NdpActivity": { ip: string, } } | { "ArpActivity": { ip: string, } } | { "IpDeleted": { ip: string, } } | { "IpOffline": { ip: string, } } | { "HostnameHint": { hostname: string, } } | { "HostnameRefused": { hostname: string, holder: MacAddr, } };

export type NetworkEvent = { "PrefixChanged": PrefixChangeDetails } | { "InterfaceUpdated": { ifindex: number, } } | { "WolTriggered": { mac: MacAddr, ip_hint: string | null, } } | { "RsReceived": { mac: MacAddr, } } | { "LeaseRenewRequested": { mac: MacAddr, target: LeaseTarget | null, } } | { "LeaseReleaseRequested": { mac: MacAddr, target: LeaseTarget | null, } } | "RaTriggerRequested";

/**
 * Discovered network interface information for setup and topology display.
 */
export type NetworkInterfaceInfo = { name: string, mac: MacAddr | null, is_physical: boolean, is_up: boolean, carrier_up: boolean, ips: Array<string>, bus_type: string, };

/**
 * Information about the host's current network configuration.
 */
export type NetworkStatus = { 
/**
 * Primary LAN interface being managed (e.g., "eth0").
 */
lan_iface: string, 
/**
 * Primary IPv4 address of the LAN interface.
 */
lan_ipv4: string | null, 
/**
 * Primary IPv4 address with CIDR (e.g., "192.168.1.1/24").
 */
lan_ipv4_cidr: number | null, 
/**
 * Primary IPv6 address of the LAN interface.
 */
lan_ipv6: string | null, 
/**
 * Primary GUA prefix.
 */
gua: string | null, 
/**
 * Primary ULA prefix.
 */
ula: string | null, };

/**
 * NIC-level hardware, interrupt, and queuing optimization settings.
 */
export type NicTuningConfig = { enabled: boolean, interfaces: Array<string>, cpu_mask: string, rps_flow_entries: number, rps_flow_cnt: number, rx_ring: string, tx_ring: string, disable_eee: boolean, udp_gro_forwarding: boolean, };

export type Origin = "Static" | "System" | "Dynamic";

/**
 * `POST /auth/password`: the session ended with the old password; this is its replacement.
 */
export type PasswordChangedResponse = { message: string, token: string, };

/**
 * What a request needs, from least to most privileged area.
 * Serialized as [`Permission::as_str`] gives it.
 */
export type Permission = "authenticated" | "read" | "dns_query" | "device_write" | "dns_write" | "diagnostics" | "upstream_write" | "config_write" | "admin";

/**
 * Port forwarding rule (DNAT on IPv4 or Pinhole forward on IPv6) with Hairpin NAT support.
 */
export type PortForwardRule = { comment: string | null, src_zone: string, 
/**
 * Where the traffic goes: an address, or a device (`dev:<name|mac>`) resolved to its
 * current addresses whenever the ruleset compiles.
 */
internal_ip: ForwardTarget, external_port: number, internal_port: number, protocol: L4Protocol, enable_hairpin: boolean, 
/**
 * Limits a device target to one family; `None` forwards both. An address target is its
 * own family.
 */
family: ForwardFamily | null, };

/**
 * Configuration structure for `PPPoE` service.
 */
export type PppoeConfig = { enabled: boolean, wan_iface: string, username: string, password: string, service_name: string | null, ac_name: string | null, auth: AuthMethod, mru: number, lcp_echo_interval_secs: number, lcp_echo_max_failures: number, reconnect_delay_secs: number, send_padt_on_shutdown: boolean, discovery_padi_retries: number, discovery_padi_timeout_secs: number, terminal_probe: TerminalProbeConfig, nftables: PppoeNftablesConfig, };

export type PppoeEvent = { "SessionUp": PppoeSessionUp } | { "SessionDown": { reason: string, } } | { "Reconnecting": { attempt: number, next_retry_secs: number, } } | { "AuthFailed": { reason: string, } } | { "KeepaliveWarning": { consecutive_failures: number, max_failures: number, } } | "KeepaliveRestored" | { "DnsServersChanged": { servers: Array<string>, } };

/**
 * Configuration for `nftables` performance tuning on the gateway interface.
 */
export type PppoeNftablesConfig = { enabled: boolean, table_name: string, flow_offload: boolean, mss_clamping: boolean, bypass_dns: boolean, bypass_vowifi: boolean, masquerade: boolean, lan_ifaces: Array<string>, };

/**
 * Status of the `PPPoE` session.
 */
export type PppoeSessionState = "disconnected" | "waiting_for_carrier" | "waiting_for_terminal" | "discovering" | "authenticating" | "connected" | "reconnecting";

export type PppoeSessionUp = { interface: string, ac_mac: MacAddr | null, ac_name: string | null, session_id: number, mru: number, ipv4: string | null, ipv4_peer: string | null, dns: Array<string>, ipv6_link_local: boolean, };

/**
 * Status response payload for `PPPoE`.
 */
export type PppoeStatusResponse = { enabled: boolean, state: PppoeSessionState, interface: string | null, wan_iface: string | null, local_ip: string | null, peer_ip: string | null, ac_mac: MacAddr | null, ac_name: string | null, session_id: number | null, mru: number | null, dns_servers: Array<string>, uptime_secs: number | null, reconnect_attempts: number, last_error: string | null, auth: AuthMethod | null, terminal_reachable: boolean | null, terminal_mac: MacAddr | null, terminal_rtt_us: number | null, };

export type PrefixChangeDetails = { 
/**
 * Interface whose addresses changed. Every interface emits this event (LAN, `ppp0`, ...):
 * consumers must filter on the interface they serve, never assume it is "theirs".
 */
ifindex: number, gua: Ipv6Prefix | null, ula: Ipv6Prefix | null, preferred: number, valid: number, };

/**
 * Lifetime for a prefix — finite in seconds or infinite.
 *
 * Maps to the `ValidLifetime` and `PreferredLifetime` fields
 * in the Prefix Information Option (RFC 4861 §4.6.2).
 *
 * # Parsing human-readable durations
 * This type can be parsed from strings using [`FromStr`]. It supports:
 * - Case-insensitive `"infinity"` or `"infinite"`
 * - Integer strings representing raw seconds (e.g., `"86400"`)
 * - Standard duration suffix units:
 *   - `s` (seconds, e.g. `"30s"`)
 *   - `m` (minutes, e.g. `"15m"`)
 *   - `h` (hours, e.g. `"12h"`)
 *   - `d` (days, e.g. `"7d"`)
 *   - `w` (weeks, e.g. `"4w"`)
 */
export type PrefixLifetime = string;

/**
 * Source of the IPv6 address for the Prefix Information option.
 */
export type PrefixSource = "static" | "ula" | "auto_ula" | "auto_gua";

/**
 * A single entry in the protocol distribution list.
 */
export type ProtocolStatEntry = { protocol: string, count: number, percentage: number, };

/**
 * A single entry in the query rate timeline.
 */
export type QueryRateEntry = { timestamp: number, count: number, cached: number, forwarded: number, blocked: number, local: number, rewritten: number, record_types: { [key in string]: number }, outcome_types: { [key in string]: { [key in string]: number } }, };

/**
 * The result of a DNS query resolution.
 */
export type QueryResult = "local" | "forwarded" | "blocked" | "nxdomain" | "error" | "cached" | "rewritten" | "cachedblock" | "coalesced";

/**
 * A single entry in the query types list.
 */
export type QueryTypeEntry = { qtype: string, count: number, };

/**
 * Configuration for an IPv6 prefix to be advertised in RA packets.
 *
 * This specifies the options that the router places in its Router Advertisements to guide hosts
 * in configuring their local addresses, determining routing table prefixes, and validating local links.
 */
export type RAPrefix = { 
/**
 * Source category/mode of this prefix.
 */
source: PrefixSource, 
/**
 * The IPv6 address prefix string (e.g. `"2001:db8::"`).
 *
 * If `None`, the address may be dynamically discovered (e.g. for [`PrefixSource::AutoGua`]).
 */
address: string | null, 
/**
 * Prefix length in bits (commonly `64` for SLAAC address auto-configuration).
 */
prefix_len: number, 
/**
 * The On-Link (L) flag.
 *
 * When set to `true`, hosts assume that any address matching this prefix is directly reachable
 * on the local link without transmitting packets via a default router.
 */
on_link: boolean, 
/**
 * The Autonomous Address-Configuration (A) flag.
 *
 * When set to `true`, hosts can use SLAAC (RFC 4862) to configure their own address based on this
 * prefix and their interface identifier.
 */
autonomous: boolean, 
/**
 * The Router Address (R) flag.
 *
 * When set to `true`, indicates that the prefix field contains a complete IP address of the advertising
 * router interface (under RFC 6275 Mobile IPv6).
 */
router_addr: boolean, 
/**
 * Time period in seconds that the prefix remains valid for on-link determination.
 */
valid_lifetime: PrefixLifetime, 
/**
 * Time period in seconds that addresses generated via SLAAC remain preferred.
 *
 * Must not be larger than `valid_lifetime`.
 */
preferred_lifetime: PrefixLifetime, };

/**
 * Full runtime configuration for the Router Advertisement service.
 */
export type RaServerConfig = { 
/**
 * Whether the RA service is enabled.
 */
enabled: boolean, 
/**
 * Interface name (e.g. "eth0").
 */
iface: string | null, 
/**
 * Managed address configuration flag (M): `DHCPv6` is available for address configuration.
 */
managed: boolean, 
/**
 * Other stateful configuration flag (O): `DHCPv6` is available for other configuration (DNS, NTP).
 */
other_config: boolean, 
/**
 * Default hop limit suggested to LAN hosts.
 */
hop_limit: number, 
/**
 * Router priority preference (RFC 4191).
 */
priority: RouterPriority, 
/**
 * Max interval between periodic unsolicited Router Advertisements (RFC 4861 §6.2.1), in seconds.
 */
max_interval_secs: number, 
/**
 * Min interval between periodic unsolicited Router Advertisements (RFC 4861 §6.2.1), in seconds.
 */
min_interval_secs: number | null, 
/**
 * Router lifetime (seconds) indicating lifetime as a default router.
 */
lifetime_secs: number | null, 
/**
 * Reachable time in milliseconds (0 = unspecified).
 */
reachable_time_ms: number, 
/**
 * Retransmission timer in milliseconds (0 = unspecified).
 */
retrans_timer_ms: number, 
/**
 * Link MTU option (RFC 4861 §4.6.4).
 */
mtu: number | null, 
/**
 * IPv6 prefixes to advertise.
 */
prefixes: Array<RAPrefix>, 
/**
 * Recursive DNS server addresses (RFC 8106).
 */
rdnss: Array<RdnssConfig>, 
/**
 * DNS search list suffixes (RFC 8106).
 */
dnssl: Array<DnsslConfig>, 
/**
 * Whether to explicitly deprecate obsolete IPv6 prefixes on renumbering (RFC 4862 §5.5.3e).
 */
deprecate_on_renumber: boolean, };

/**
 * Status, metrics, and active configuration response payload for Router Advertisement (RA) server.
 */
export type RaStatusResponse = { 
/**
 * Whether the RA service is running/enabled.
 */
enabled: boolean, 
/**
 * Network interface name (e.g. "eth0").
 */
interface: string | null, 
/**
 * Link-local IPv6 address of the interface.
 */
link_local: string | null, 
/**
 * Current detected or active Global Unicast Address (GUA) prefix.
 */
active_gua_prefix: string | null, 
/**
 * Current detected or active Unique Local Address (ULA) prefix.
 */
active_ula_prefix: string | null, 
/**
 * Prefixes currently being advertised.
 */
prefixes: Array<RAPrefix>, 
/**
 * Recursive DNS servers currently being advertised (RFC 8106).
 */
rdnss: Array<RdnssConfig>, 
/**
 * DNS search lists currently being advertised (RFC 8106).
 */
dnssl: Array<DnsslConfig>, 
/**
 * Deprecated prefixes currently advertised with decremented lifetimes: (prefix, `remaining_valid_secs`).
 */
deprecated_prefixes: Array<[string, number]>, 
/**
 * Total multicast RAs sent to `ff02::1`.
 */
sent_multicast_ras: number, 
/**
 * Total unicast RAs sent directly to soliciting clients.
 */
sent_unicast_ras: number, 
/**
 * Total Router Solicitations (RS) received from hosts.
 */
received_solicitations: number, 
/**
 * Total Router Solicitations ignored/dropped due to RFC 4861 rate limits.
 */
ignored_solicitations: number, 
/**
 * Seconds elapsed since the last RA was sent.
 */
last_ra_sent_secs_ago: number | null, 
/**
 * Seconds elapsed since the last RS was received.
 */
last_rs_received_secs_ago: number | null, 
/**
 * Estimated seconds until next scheduled periodic RA.
 */
next_ra_in_secs: number | null, 
/**
 * Managed address configuration flag (M).
 */
managed: boolean, 
/**
 * Other configuration flag (O).
 */
other_config: boolean, 
/**
 * Suggested hop limit.
 */
hop_limit: number, 
/**
 * Router priority preference (RFC 4191).
 */
priority: RouterPriority, 
/**
 * Max interval between periodic unsolicited Router Advertisements (seconds).
 */
max_interval_secs: number, 
/**
 * Effective min interval between periodic unsolicited Router Advertisements (seconds).
 */
min_interval_secs: number, 
/**
 * Router lifetime (seconds; 0 = not a default router).
 */
router_lifetime_secs: number, 
/**
 * Announced link MTU.
 */
mtu: number | null, 
/**
 * Service uptime in seconds.
 */
uptime_secs: number | null, };

/**
 * Recursive DNS Server (RDNSS) option configuration.
 *
 * As defined in RFC 8106, the `RDNSS` option enables IPv6 routers to advertise a list of
 * one or more recursive DNS server IPv6 addresses directly inside Router Advertisement messages.
 * This allows IPv6 hosts to discover local DNS servers without requiring `DHCPv6`.
 */
export type RdnssConfig = { 
/**
 * IPv6 addresses of the recursive DNS servers.
 */
servers: Array<string>, 
/**
 * Lifetime of the recursive DNS server addresses.
 *
 * If `None`, hosts will typically derive a default lifetime value.
 */
lifetime: number | null, };

/**
 * A hostname refused because another device holds it.
 */
export type RefusedName = { name: string, 
/**
 * The device the name is bound to.
 */
owner: MacAddr, };

/**
 * A pasted line that is not a rule the DNS can apply.
 */
export type RejectedRuleLine = { 
/**
 * 1-based line of the pasted text.
 */
line: number, text: string, reason: string, };

export type ResetPasswordRequest = { password: string, };

/**
 * Statistics about daemon resource consumption.
 */
export type ResourcesStatus = { 
/**
 * Resident Set Size (RSS) in bytes.
 */
memory_rss_bytes: number, 
/**
 * Virtual Memory Size (VMS) in bytes.
 */
memory_vms_bytes: number, };

/**
 * Parsed DNS rewrite answer.
 */
export type RewriteAnswer = { "a": string } | { "aaaa": string } | { "cname": string } | { "device": { identifier: DeviceIdentifier, fallback: RewriteAnswer | null, } };

/**
 * A rule as the listing gives it, addressed by content: its id is a hash of it, and a 63-bit
 * id does not survive a JavaScript client (JSON numbers are doubles there).
 */
export type RewriteContentRequest = { domain: string, rtype: DnsRecordType, answer: RewriteAnswer, };

export type RewriteRequest = { domain: string, rtype: DnsRecordType, answer: string, };

/**
 * Represents a DNS rewrite rule (domain -> IP/Hostname).
 */
export type RewriteRule = { id: number | null, domain: string, rtype: DnsRecordType, answer: RewriteAnswer, };

/**
 * Default router priority (RFC 4191 §2.1).
 * Influences which router is preferred when multiple are present on the network.
 */
export type RouterPriority = "low" | "medium" | "high";

/**
 * What a bulk import did: the file is written once with every accepted line.
 */
export type RulesImport = { 
/**
 * Rules appended, or re-enabled where they were commented out.
 */
added: number, 
/**
 * Rules already active, or repeated in the pasted text.
 */
unchanged: number, 
/**
 * Rules skipped because their opposite is already there (a pasted block never undoes an
 * allow, nor the reverse): the existing rule is kept.
 */
conflicts: number, 
/**
 * Every rejected line; only the first [`RulesImport::REJECTED_SHOWN`] are listed.
 */
rejected_total: number, rejected: Array<RejectedRuleLine>, 
/**
 * `false` when the change applies in memory only (the configuration is read-only or not
 * set); set by the caller that writes the file.
 */
saved: boolean, };

/**
 * The runtime database (logs, analytics, runtime devices); on tmpfs its file is RAM.
 */
export type RuntimeDbUsage = { path: string, 
/**
 * Bytes the file occupies (on tmpfs, RAM).
 */
resident_bytes: number, 
/**
 * The file's length.
 */
file_bytes: number, 
/**
 * Queries in the DNS query log.
 */
query_log_rows: number, 
/**
 * Per table, largest first.
 */
tables: Array<TableUsage>, };

/**
 * Load of one Tokio runtime of the daemon.
 */
export type RuntimeTasks = { 
/**
 * The runtime's name: `Main` or the service that owns it.
 */
name: string, workers: number, 
/**
 * Tasks spawned and not finished; a count that only grows points at a task leak.
 */
alive_tasks: number, };

export type ScopesPayload = Array<string> | string;

/**
 * Server capabilities representing compiled feature flags and runtime enabled features.
 */
export type ServerCapabilities = { compiled: Array<Cap>, enabled: Array<Cap>, };

/**
 * Actions that can be performed on a service.
 */
export type ServiceAction = "start" | "stop" | "restart";

/**
 * A service's lifecycle as the supervisor sees it, plus a one-line summary of its live data.
 */
export type ServiceBanner = { id: ServiceId, name: string, state: ServiceState, uptime_secs: number, 
/**
 * One line built by the API: live data while the service serves (leases, session,
 * cache…), else why it does not (dormant, failed…). `None` when there is nothing to say,
 * never a placeholder value.
 */
summary: string | null, detail: StateDetail | null, transport: TransportSnapshot | null, };

/**
 * Response containing all decoupled service banners.
 */
export type ServiceBannersResponse = { banners: Array<ServiceBanner>, };

export type ServiceControlPayload = { action: ServiceAction, };

/**
 * Canonical strongly-typed identifier for all Lanforge background services.
 */
export type ServiceId = "db" | "nft" | "pppoe" | "dns" | "dhcp4" | "dhcp6" | "ra" | "traffic" | "tftp" | "discovery" | "mdns" | "http" | "uds" | "interfaces" | "wan" | "ipv6_pd";

/**
 * Represents the operating state of a decoupled service.
 */
export type ServiceState = "offline" | "starting" | "online" | "active" | "inactive" | "degraded" | "error" | "waiting" | "paused";

/**
 * What stopping a service does to the running services that `Require` it (D-20): they keep
 * running and apply their loss policy; none is stopped or restarted.
 */
export type ServiceStopImpactResponse = { id: ServiceId, affected: Array<StopImpactEntry>, 
/**
 * What the stop does beyond the graph (e.g. `PPPoE`: the internet goes down), if serving.
 * Always serialized (postcard on the UDS).
 */
warning: string | null, };

/**
 * `GET /auth/me`: the caller, with the permissions its role (session) or scopes (API token)
 * grant.
 */
export type SessionUser = { username: string, role: UserRole, scopes: Array<ApiScope>, permissions: Array<Permission>, };

/**
 * A change of the daemon's log filter.
 */
export type SetLogLevelRequest = { 
/**
 * The new filter; `None` drops the saved and any temporary filter (back to `RUST_LOG`).
 */
filter: LogFilter | null, 
/**
 * How long the filter lasts, in seconds; `None` saves it (kept across restarts).
 * Required for a filter with `trace` anywhere.
 */
duration_secs: number | null, };

/**
 * Consolidated payload submitted by the initial setup wizard.
 */
export type SetupPayload = { admin_username: string, admin_password: string, lan_iface: string, lan_ip: string, subnet_mask: string, domain_name: string, dhcp_enabled: boolean, dhcp_pool_start: string, dhcp_pool_end: string, dhcp_router: string | null, dhcp_v6_enabled: boolean, dhcp_v6_pool_range: string | null, adblock_enabled: boolean, adblock_sources: Array<AdblockUrlEntry>, upstream_dns: Array<string>, ra: SetupRaConfig | null, wan: SetupWanConfig | null, firewall_mode: FirewallMode | null, };

/**
 * `PPPoE` firewall / nftables tuning options for initial setup.
 */
export type SetupPppoeNftables = { mss_clamping: boolean, flow_offload: boolean, masquerade: boolean, bypass_dns: boolean, bypass_vowifi: boolean, };

/**
 * Router Advertisement (IPv6 SLAAC) configuration for initial setup.
 */
export type SetupRaConfig = { enabled: boolean, auto_gua: boolean, auto_ula: boolean, ula_enabled: boolean, ula_prefix: string | null, managed: boolean, other_config: boolean, };

/**
 * Response returned after successfully applying the initial setup.
 */
export type SetupResponse = { success: boolean, token: string, username: string, message: string, };

/**
 * Setup status and environment discovery for the first-run onboarding wizard.
 */
export type SetupStatusResponse = { first_run: boolean, is_provisioned: boolean, detected_lan_iface: string, detected_gateway: string | null, detected_subnet_mask: string | null, detected_ula_prefix: string, interfaces: Array<NetworkInterfaceInfo>, };

/**
 * WAN uplink configuration for initial setup.
 */
export type SetupWanConfig = { "mode": "pppoe", interface: string, username: string, password: string, vlan_id: number | null, mtu: number | null, nftables: SetupPppoeNftables | null, } | { "mode": "system_gateway", gateway_ip: string, };

/**
 * A simple success result containing a message.
 */
export type SimpleSuccess = { 
/**
 * Informational message about the operation.
 */
message: string, };

/**
 * Smart Queue Management (SQM) / Bufferbloat shaper configuration (CAKE / `FQ_CoDel`).
 */
export type SqmConfig = { enabled: boolean, interface: string, download_mbps: number, upload_mbps: number, overhead: SqmOverhead, diffserv: SqmDiffserv, per_host_isolation: boolean, rtt_ms: number | null, ingress_device: string, raw_cake_args: string | null, };

/**
 * Diffserv classification profiles for CAKE.
 */
export type SqmDiffserv = "diffserv4" | "diffserv3" | "besteffort";

/**
 * Framing overhead compensation profiles for CAKE.
 */
export type SqmOverhead = "auto" | "pppoe" | "ethernet" | "docsis" | "none";

/**
 * Aggregated SQM telemetry (egress on WAN + ingress on IFB).
 */
export type SqmTelemetryStats = { active: boolean, egress: CakeQdiscStats | null, ingress: CakeQdiscStats | null, };

/**
 * Optional human- and machine-readable reason attached to a service state.
 */
export type StateDetail = { "waiting_for": ServiceId } | { "dormant": DormantReason } | { "dependency_dormant": ServiceId } | { "degraded": DegradedReason } | { "paused": ServiceId } | { "failed": { attempts: number, last_error: string, } } | "exited" | "admin_stopped";

/**
 * Full system status information.
 */
export type StatusResponse = { 
/**
 * Seconds since the daemon started.
 */
uptime_secs: number, 
/**
 * Current daemon version.
 */
version: string, 
/**
 * Underlying database statistics.
 */
db: DbStatus, 
/**
 * Local network interface and prefix status.
 */
network: NetworkStatus, 
/**
 * Usage of system resources (CPU, Memory).
 */
resources: ResourcesStatus, 
/**
 * General device counting statistics.
 */
devices: DevicesStats, 
/**
 * Daemon capabilities.
 */
capabilities: Capabilities, 
/**
 * Decoupled server capabilities (compiled vs enabled).
 */
server_caps: ServerCapabilities, 
/**
 * Decoupled service banners.
 */
service_banners: Array<ServiceBanner>, 
/**
 * Config file problems found at the last load or reload: what is not applied and why.
 * Always serialized: postcard (UDS) has no field names, a skipped field ends the message
 * early and the client cannot decode it.
 */
config_issues: Array<string>, };

/**
 * One running dependent of a service about to stop.
 */
export type StopImpactEntry = { id: ServiceId, name: string, outcome: StopOutcome, };

/**
 * What a dependent does while a service it requires is stopped (its `LossPolicy`).
 */
export type StopOutcome = "keeps_running" | "degraded" | "paused";

export type StorageEvent = "DbLogClean" | "DbPrune" | "DbReset" | "DbResetCompleted" | "TableDirty" | { "DbWrite": { devices: number, } } | { "SaveTrafficHistory": Array<TrafficHistorySample> } | "NameBindingsChanged" | "LinkedAddressesChanged" | "DelegationChanged";

/**
 * Unified system configuration export aggregating all persistent database tables.
 */
export type SystemConfigExport = { hosts: Array<HostConfigEntry>, dns_rewrites: Array<RewriteRule>, dns_upstreams: Array<DnsUpstreamConfig>, dns_adblock_config: AdblockDbConfig, dns_adblock_urls: Array<AdblockUrlEntry>, dns_allowlist: Array<AllowlistEntry>, dns_adblock_rules: Array<AdblockRuleEntry> | null, dhcp_v4_pools: Array<Dhcpv4Pool> | null, dhcp_v6_pools: Array<Dhcpv6Pool> | null, ra_prefixes: Array<RAPrefix> | null, ra_rdnss: Array<RdnssConfig> | null, ra_dnssl: Array<DnsslConfig> | null, pppoe_config: PppoeConfig | null, dhcp_options: DhcpOptionsConfig | null, dns_reverse_resolvers: Array<DnsReverseResolver> | null, firewall_config: FirewallConfig | null, traffic_config: TrafficConfig | null, system_iface: string | null, overwrite: boolean, ipv6_pd: Ipv6PdConfig | null, };

export type SystemConfigImportResponse = { results: Array<ImportResult>, total_success: boolean, };

export type SystemEvent = "Shutdown" | { "ServiceReady": { id: ServiceId, } } | "SystemReady" | { "ConfigChanged": { sections: DomainSet, } } | { "ServiceControl": { id: ServiceId, action: ServiceAction, } } | { "LogFilterSaved": { filter: LogFilter | null, } };

/**
 * Space one database table takes.
 */
export type TableUsage = { name: string, 
/**
 * Keys in the table (for the DNS query log, blocks of rows).
 */
entries: number, 
/**
 * Bytes of keys and values.
 */
stored_bytes: number, 
/**
 * Bytes of the table's pages left unused.
 */
fragmented_bytes: number, };

/**
 * Configuration for the optional GPON ONT / modem underlay probe (Layer 2 ARP).
 *
 * Opt-in. The probe is a *soft gate*: if the terminal does not answer within
 * `max_wait_secs`, `PPPoE` dials anyway. It must never block the WAN indefinitely.
 */
export type TerminalProbeConfig = { enabled: boolean, 
/**
 * Management IP of the ONT / modem (e.g. `192.168.1.1`).
 */
target_ip: string, 
/**
 * Optional sender IP inside the ARP payload. `None` = `0.0.0.0` (RFC 5227 probe).
 */
sender_ip: string | null, 
/**
 * Interface used for probing. `None` = parent of `wan_iface`
 * (e.g. `wan0` when `PPPoE` runs on `wan0.10`), since ONT management is usually untagged.
 */
iface: string | null, 
/**
 * Per-probe ARP reply timeout.
 */
timeout_ms: number, 
/**
 * Interval between probes while waiting for the terminal.
 */
poll_interval_secs: number, 
/**
 * Soft-gate deadline: after this, dial `PPPoE` regardless of probe result.
 */
max_wait_secs: number, };

/**
 * Parameters for the TFTP / PXE service.
 */
export type TftpOptions = { enabled: boolean, listen_addr: string, root_dir: string, block_size: number, timeout: number, max_retries: number, };

/**
 * Compact 2-byte representation of a local 24-hour time of day.
 */
export type TimeOfDay = { hour: number, minute: number, };

/**
 * A single entry in the top clients list.
 */
export type TopClientEntry = { 
/**
 * The client's busiest address.
 */
ip: string, hostname: string | null, count: number, blocked_count: number, 
/**
 * Every address counted in this row, busiest first: one device's addresses (LAN and
 * linked) make one row.
 */
addresses: Array<string>, 
/**
 * The device's MAC when the row is a known device.
 */
mac: string | null, };

/**
 * A single entry in the top domains list.
 */
export type TopDomainEntry = { domain: string, count: number, };

/**
 * Global traffic and NIC management configuration.
 */
export type TrafficConfig = { tuning: NicTuningConfig, sqm: SqmConfig, };

/**
 * Events emitted by the traffic management and SQM subsystems.
 */
export type TrafficEvent = { "TuningApplied": { interfaces: Array<string>, cpu_mask: string, } } | { "SqmApplied": { interface: string, ingress_device: string | null, download_mbps: number, upload_mbps: number, } } | { "SqmCleared": { interface: string, } } | "RulesetChanged";

/**
 * Historical network telemetry sample representing a single timestamp slice.
 */
export type TrafficHistorySample = { timestamp: number, interfaces: Array<InterfaceThroughputPoint>, };

/**
 * Status response payload for Network Traffic & SQM.
 */
export type TrafficStatusResponse = { service_state: ServiceState, tuning_applied: boolean, tuned_interfaces: Array<string>, effective_cpu_mask: string, sqm_active: boolean, wan_interface: string | null, ingress_device: string | null, download_mbps: number, upload_mbps: number, overhead: SqmOverhead, diffserv: SqmDiffserv, flow_offload_suppressed: boolean, };

/**
 * Complete real-time traffic, SQM, and conntrack telemetry payload.
 */
export type TrafficTelemetryResponse = { timestamp: number, interfaces: Array<InterfaceTrafficStats>, sqm: SqmTelemetryStats | null, conntrack: ConntrackStats | null, history: Array<TrafficHistorySample>, wan_interface: string | null, ingress_device: string | null, };

/**
 * A single entry in the transient hosts list.
 */
export type TransientHostEntry = { 
/**
 * Resolved IP address of the transient host.
 */
ip: string, 
/**
 * Resolved hostname.
 */
hostname: string, 
/**
 * Origin of this transient host.
 */
origin: TransientOrigin, 
/**
 * When the host was resolved (secs since epoch).
 */
resolved_at: number, 
/**
 * When the host was last seen (secs since epoch).
 */
last_seen: number, };

/**
 * A response containing the list of transient hosts.
 */
export type TransientHostsResponse = { 
/**
 * The list of transient hosts.
 */
hosts: Array<TransientHostEntry>, };

/**
 * Sourced origin of a transient host entry.
 */
export type TransientOrigin = "tailscale" | "wireguard" | "mdns" | "local_ptr";

/**
 * Point-in-time snapshot of low-level network transport metrics.
 */
export type TransportSnapshot = { rx_packets: number, rx_bytes: number, tx_packets: number, tx_bytes: number, dropped: number, rate_limited: number, errors: number, last_error_age_secs: number | null, };

export type TxPayload = { tx_id: string, };

export type UpdateDhcpPoolsConfigRequest = { v4_pools: Array<Dhcpv4Pool>, v6_pools: Array<Dhcpv6Pool>, };

/**
 * Serializable snapshot of upstream health metrics.
 */
export type UpstreamHealthSnapshot = { 
/**
 * The address queried: a host name's looked-up one, `0.0.0.0:<port>` while it has none.
 */
target: string, protocol: UpstreamProtocol, rtt_ewma_us: number, last_rtt_us: number, 
/**
 * Client queries sent (probes excluded).
 */
total_queries: number, 
/**
 * Answers received, late ones included.
 */
total_successes: number, 
/**
 * Errors, timeouts and abandoned attempts left unanswered.
 */
total_failures: number, 
/**
 * Answers that resolved the client query. Lost races = queries − wins − failures.
 */
total_wins: number, status: UpstreamStatus, last_success_secs_ago: number | null, domain: string | null, 
/**
 * The host name the upstream is given by (`tls://dns.google`); `None` for an address.
 */
host_name: string | null, };

/**
 * Upstream resolution strategy mode.
 */
export type UpstreamMode = "sequential" | "parallel" | "fastest" | "roundrobin";

export type UpstreamModeRequest = { mode: UpstreamMode, };

/**
 * Supported protocols for upstream DNS forwarding.
 */
export type UpstreamProtocol = "udp" | "tls" | "quic" | "https";

/**
 * The plain-DNS servers that replace the default upstreams.
 */
export type UpstreamSetDefaultRequest = { upstreams: Array<FlexibleSocketAddr>, };

/**
 * Health status of an upstream DNS resolver.
 */
export type UpstreamStatus = "healthy" | "degraded" | "disabled" | "unknown" | "untested" | "idle";

/**
 * An upstream resolver: `[udp|tls|quic|https]://[<tls name>@]<ip>[:<port>][#<domain>]`.
 *
 * A host name can stand in place of the address (`tls://dns.google`,
 * `https://dns.google/dns-query`): the DNS looks it up through its bootstrap resolvers. Without
 * a port, the protocol's own.
 */
export type UpstreamTarget = string;

/**
 * Domain representation of a user stored in the database.
 */
export type UserEntry = { id: number, username: string, password_hash: string, role: UserRole, created_at: number, updated_at: number, last_login: number | null, };

/**
 * Public user profile representation excluding sensitive fields like password hashes.
 */
export type UserInfo = { id: number, username: string, role: UserRole, created_at: number, updated_at: number, last_login: number | null, };

export type UserListResponse = { users: Array<UserInfo>, };

export type UserResponse = { user: UserInfo, };

/**
 * Security role assigned to a database user account.
 */
export type UserRole = "admin" | "operator" | "viewer";

export type ValidateRequest = { token: string, };

/**
 * `POST /auth/validate`: whether the token authenticates.
 */
export type ValidateResponse = { valid: boolean, };

/**
 * Detailed aggregated information for a single device.
 */
export type WhoisResponse = { 
/**
 * Current device state.
 */
entry: DeviceEntry, };

/**
 * Inter-zone traffic forwarding permission.
 */
export type ZoneForwarding = { from: string, to: string, };

