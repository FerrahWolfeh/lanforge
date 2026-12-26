# Firewall & Traffic Security Model (`lanforge-nft`)

- **External WAN is a Strict Closed Wall**: Interfaces in the `external` zone (`ppp0`, `wan0`) have default `DROP` policies for both `input` and `forward`.
- **Stopped = Closed**: the lockdown ruleset opens nothing from the WAN except host rules marked `keep_on_stop`. Never widen that to forwards or pinholes. A daemon starting with the firewall off removes the leftover table.
- **Per-Forward DNAT Acceptance**: there is no blanket `ct status dnat accept`. Each port forward accepts only its own traffic in `forward`: ingress from its source zone (plus the internal interfaces when hairpin is on), `ct status dnat`, its target address and port. DNAT'd traffic between internal zones is decided by the zone matrix like any other, and packets DNATed by another table (Netavark/Docker) are **dropped** unless a rule authorizes them (`ruleset.rs`, `build_forward_dnat_and_pinholes`).
- **WAN Ingress Authorization**:
  - **Router Host Services**: Controlled strictly by Host Rules in the `external` zone (`input` chain).
  - **Internal LAN Services**: Controlled by explicit Port Forwarding rules (IPv4 DNAT) or routed IPv6 Pinholes (matched directly on target IP and port in `forward`, never NAT66).
- **Unified Port Forwarding**: IPv4 DNAT and IPv6 routed pinholes are managed through a unified model supporting `dev:<name>` target resolution, static lease pinning, and dual-stack rules.
- **Anti-Spoofing (`rpfilter`)**: Every zone interface (WAN included) gets a strict reverse-path filter in the `rpfilter` chain (raw prerouting). Only `0.0.0.0` → UDP 67 and `::` ICMPv6 are exempt; never add interface-less exemptions.
- **In-Place Updates**: Listens for `FirewallEvent::RulesetChanged` to recompile and apply Netlink/nftables rules in-place (~5 ms) without restarting HTTP, DNS, DHCP, or UDS.
- **Rootless Validation & Kernel Tests**:
  - Validate rulesets rootless with `unshare -rn nft -c -f <file>`.
  - Kernel nft/`rpfilter` `#[ignore]` tests share a netfilter table: run inside `unshare -rn` with `--test-threads=1`.
