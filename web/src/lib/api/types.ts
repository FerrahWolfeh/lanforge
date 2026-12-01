// Client-side API helpers. The DTOs themselves are generated from the Rust types into
// `generated.ts` (`cargo test -p lanforge-http ts_bindings`) and re-exported here, so a change
// on the daemon side shows up in `pnpm check`.

import type {
	AdminChange,
	DeviceEvent,
	DnsRecordType,
	HttpEvent,
	LanforgeEvent,
	NetworkChange,
	ServiceBanner,
	StatusResponse
} from './generated';

export type * from './generated';

// ---------------------------------------------------------------------------
// System / Status
// ---------------------------------------------------------------------------

export function normalizeServices(status?: StatusResponse | null): ServiceBanner[] {
	return status?.service_banners ?? [];
}

// ---------------------------------------------------------------------------
// Events (`GET /events` and its SSE stream)
// ---------------------------------------------------------------------------

/** An event as the event pages hold it: the daemon's `HttpEvent` plus a list key. */
export interface SseEvent extends HttpEvent {
	/** Unique for the page's lifetime: the SSE id, or a local one. */
	id: string;
	/** The variant's own fields (`{ mac, hostname }` for `Discovered`); `{}` for a unit variant. */
	data: Record<string, unknown>;
}

/** Ids for events the daemon sends without one; list keys need them unique for the page's lifetime. */
let nextLocalEventId = 0;

/** The value inside an externally tagged enum value (`{ Tag: value }`); `undefined` for a unit variant. */
function untag(value: unknown): unknown {
	return typeof value === 'object' && value !== null ? Object.values(value)[0] : undefined;
}

export function parseTimedEvent(event: HttpEvent, eventId?: string): SseEvent {
	// Not `Date.now() + Math.random()`: near 1.8e12 a double keeps only ~4096 distinct fractions per
	// millisecond, so a history page parsed within one millisecond repeated ids.
	const id = eventId || `local-${++nextLocalEventId}`;
	const fields = untag(untag(event.event));
	const data =
		typeof fields === 'object' && fields !== null && !Array.isArray(fields)
			? (fields as Record<string, unknown>)
			: fields === undefined
				? {}
				: { value: fields };
	return { ...event, id, data };
}

function describeNetworkChange(change: NetworkChange, dev: string): string {
	if ('StatusChanged' in change) {
		const { online, status } = change.StatusChanged;
		if (online || status === 'Online') return `${dev} is now online`;
		return status === 'Stale' ? `${dev} marked as stale` : `${dev} went offline`;
	}
	if ('V4Assigned' in change) return `IPv4 assigned to ${dev}: ${change.V4Assigned.ip}`;
	if ('V6Assigned' in change) return `IPv6 assigned to ${dev}: ${change.V6Assigned.ip}`;
	if ('V6PrefixAssigned' in change) {
		const { prefix, len } = change.V6PrefixAssigned;
		return `IPv6 prefix delegated to ${dev}: ${prefix}/${len}`;
	}
	if ('SlaacObserved' in change) return `Observed SLAAC on ${dev}: ${change.SlaacObserved.addr}`;
	if ('LeaseExpired' in change) return `Lease expired for ${dev}`;
	if ('IpDeleted' in change) return `IP removed from ${dev}: ${change.IpDeleted.ip}`;
	if ('IpOffline' in change) return `IP offline for ${dev}: ${change.IpOffline.ip}`;
	if ('HostnameHint' in change) return `Hostname updated for ${dev}: ${change.HostnameHint.hostname}`;
	if ('HostnameRefused' in change) {
		const { hostname, holder } = change.HostnameRefused;
		return `Hostname "${hostname}" refused for ${dev}: a port forward or DNS rewrite binds it to ${holder} (delete that device or drop the reference to free it)`;
	}
	if ('DuidAssociated' in change) return `DUID associated with ${dev}: ${change.DuidAssociated.duid}`;
	if ('NdpActivity' in change) return `${dev} active on NDP (${change.NdpActivity.ip})`;
	if ('ArpActivity' in change) return `${dev} active on ARP (${change.ArpActivity.ip})`;
	return `Activity detected from ${dev}`;
}

function describeAdminChange(change: AdminChange, dev: string): string {
	if (change === 'CliHostUpdated') return `Host configuration updated for ${dev}`;
	if (change === 'HostRemoved') return `Static host configuration removed for ${dev}`;
	if (change === 'Demoted') return `${dev} is no longer a configured host`;
	if ('HostnameChanged' in change) return `Hostname configured for ${dev}: ${change.HostnameChanged.hostname}`;
	if ('Classified' in change) return `${dev} classified as ${change.Classified.class}`;
	if ('V4StaticChanged' in change) {
		const { ip } = change.V4StaticChanged;
		return ip ? `Static IPv4 set for ${dev}: ${ip}` : `Static IPv4 removed for ${dev}`;
	}
	const { suffix } = change.V6SuffixChanged;
	return suffix ? `Static IPv6 suffix set for ${dev}: ${suffix}` : `Static IPv6 suffix removed for ${dev}`;
}

function describeDeviceEvent(ev: DeviceEvent, dev: string, iface: string | null): string {
	if ('Discovered' in ev) return `New device discovered: ${dev}${iface ? ` on ${iface}` : ''}`;
	if ('NetworkUpdate' in ev) return describeNetworkChange(ev.NetworkUpdate.change, dev);
	if ('NetworkActivity' in ev) return describeNetworkChange(ev.NetworkActivity.change, dev);
	if ('AdminUpdate' in ev) return describeAdminChange(ev.AdminUpdate.change, dev);
	if ('Expired' in ev) return `Device lease expired: ${dev}`;
	if ('Purged' in ev) return `Device record purged: ${dev}`;
	if ('LeaseRelease' in ev) return `Lease released for ${dev}`;
	if ('LeaseRenew' in ev) return `Lease renewed for ${dev}`;
	if ('DhcpV4Transaction' in ev || 'DhcpV6Transaction' in ev) {
		const [proto, tx] =
			'DhcpV4Transaction' in ev ? ['DHCPv4', ev.DhcpV4Transaction] : ['DHCPv6', ev.DhcpV6Transaction];
		const msg = typeof tx.msg_type === 'string' ? tx.msg_type : `type ${tx.msg_type.Unknown}`;
		return `${proto} ${msg} from ${dev}${tx.details ? ` — ${tx.details}` : ''}`;
	}
	const { total, new: found, duration_ms } = ev.NeighborBatchSummary;
	return found > 0
		? `Discovered ${found} new device${found > 1 ? 's' : ''} (${total} total in ${duration_ms}ms)`
		: `Scanned ${total} neighbor${total === 1 ? '' : 's'} in ${duration_ms}ms`;
}

function describeEvent(event: LanforgeEvent, ev: HttpEvent): string {
	const info = ev.device_info;
	const dev = info
		? info.hostname
			? `${info.hostname}${info.ip ? ` (${info.ip})` : ''}`
			: (info.ip ?? info.mac)
		: 'device';

	if ('Device' in event) return describeDeviceEvent(event.Device, dev, info?.iface ?? null);

	if ('Network' in event) {
		const n = event.Network;
		if (n === 'RaTriggerRequested') return 'Router advertisement requested';
		if ('WolTriggered' in n) return `Wake-on-LAN magic packet sent to ${dev}`;
		if ('RsReceived' in n) return `Router Solicitation (RS) received from ${dev}`;
		if ('LeaseRenewRequested' in n) return `Lease renewal requested for ${dev}`;
		if ('LeaseReleaseRequested' in n) return `Lease release requested for ${dev}`;
		if ('PrefixChanged' in n) {
			const { gua, ula } = n.PrefixChanged;
			const prefixes = [gua, ula]
				.filter((p) => p !== null)
				.map((p) => `${p.segments.map((g) => g.toString(16)).join(':')}::/64`);
			return prefixes.length > 0 ? `IPv6 prefix changed: ${prefixes.join(', ')}` : 'IPv6 prefix removed';
		}
		const iface = ev.interface_info;
		const name = iface?.name || `ifindex #${n.InterfaceUpdated.ifindex}`;
		const ip = iface?.ipv4 ? ` (${iface.ipv4})` : '';
		const gua = iface?.gua ? ` [GUA: ${iface.gua}]` : '';
		return `Interface ${name} state updated${ip}${gua}`;
	}

	if ('Firewall' in event) {
		const f = event.Firewall;
		if (f === 'RulesetFlushed') return 'Firewall ruleset flushed';
		if (f === 'RulesetChanged') return 'Firewall configuration changed';
		if ('RulesetApplied' in f) {
			const { rules_count, wan_iface, flow_offload } = f.RulesetApplied;
			return `Firewall ruleset applied: ${rules_count} rules${wan_iface ? ` on ${wan_iface}` : ''}${flow_offload ? ' (flow offload active)' : ''}`;
		}
		if ('ApplyFailed' in f) return `Firewall apply failed: ${f.ApplyFailed.error}`;
		const [action, req] =
			'PortOpenRequested' in f ? ['opened', f.PortOpenRequested] : ['released', f.PortReleaseRequested];
		return `Port ${req.port}/${req.protocol} ${action} for ${req.service}`;
	}

	if ('Pppoe' in event) {
		const p = event.Pppoe;
		if (p === 'KeepaliveRestored') return 'PPPoE: LCP echo replies from the ISP restored';
		if ('SessionUp' in p) {
			const { interface: iface, ipv4 } = p.SessionUp;
			return `PPPoE session up on ${iface}${ipv4 ? ` (${ipv4})` : ''}`;
		}
		if ('SessionDown' in p) return `PPPoE session disconnected: ${p.SessionDown.reason}`;
		if ('Reconnecting' in p) return `PPPoE reconnecting (attempt ${p.Reconnecting.attempt})`;
		if ('AuthFailed' in p) return `PPPoE authentication failed: ${p.AuthFailed.reason}`;
		if ('KeepaliveWarning' in p) {
			const { consecutive_failures, max_failures } = p.KeepaliveWarning;
			return `PPPoE: ${consecutive_failures}/${max_failures} LCP echo replies missed from the ISP`;
		}
		return `PPPoE DNS servers: ${p.DnsServersChanged.servers.join(', ') || 'none'}`;
	}

	if ('System' in event) {
		const s = event.System;
		if (s === 'Shutdown') return 'System daemon shutdown initiated';
		if (s === 'SystemReady') return 'All system services initialized and ready';
		if ('ConfigChanged' in s) {
			// `sections` arrives as bitflags text, e.g. "DHCP_V4_POOLS | RA_SERVER".
			const sections = s.ConfigChanged.sections
				.split('|')
				.map((x) => x.trim().toLowerCase().replaceAll('_', ' '))
				.filter(Boolean);
			return sections.length > 0 ? `Configuration changed: ${sections.join(', ')}` : 'Configuration changed';
		}
		if ('LogFilterSaved' in s) {
			const { filter } = s.LogFilterSaved;
			return filter ? `Log filter saved: ${filter}` : 'Saved log filter removed (back to RUST_LOG)';
		}
		if ('ServiceReady' in s) return `Service '${s.ServiceReady.id}' is ready and operational`;
		if ('ServiceControl' in s) {
			const svc = ev.service_info;
			const state = svc ? ` [${svc.state}]` : '';
			return `Service control command: ${s.ServiceControl.action} -> ${s.ServiceControl.id}${state}`;
		}
		return 'API password changed';
	}

	if ('Traffic' in event) {
		const t = event.Traffic;
		if (t === 'RulesetChanged') return 'Traffic configuration changed';
		if ('TuningApplied' in t) return `Network tuning applied (CPU mask: ${t.TuningApplied.cpu_mask})`;
		if ('SqmApplied' in t) {
			const { interface: iface, download_mbps, upload_mbps } = t.SqmApplied;
			return `SQM active on ${iface} (${download_mbps}M down / ${upload_mbps}M up)`;
		}
		return `SQM queues removed from ${t.SqmCleared.interface}`;
	}

	const s = event.Storage;
	if (s === 'DbLogClean') return 'Event and query logs cleaned';
	if (s === 'DbPrune') return 'Database pruned';
	if (s === 'DbReset') return 'Database reset started';
	if (s === 'DbResetCompleted') return 'Database reset completed';
	return `Storage: ${ev.kind}`;
}

/** One line describing the event, for the event log. */
export function formatEventPayload(ev: HttpEvent): string {
	return describeEvent(ev.event, ev);
}

// ---------------------------------------------------------------------------
// DNS — records
// ---------------------------------------------------------------------------

/** A record type's name: `A`, or `TYPE257` for one the daemon has no name for (`{ Unknown: 257 }`). */
export function recordTypeName(rtype: DnsRecordType): string {
	return typeof rtype === 'string' ? rtype : `TYPE${rtype.Unknown}`;
}

// ---------------------------------------------------------------------------
// DNS — rewrites
// ---------------------------------------------------------------------------

export function formatRewriteAnswer(ans: unknown): string {
	if (!ans) return "";
	if (typeof ans === "string") return ans.trim();
	if (typeof ans === "object" && ans !== null) {
		const obj = ans as Record<string, any>;
		if (typeof obj.a === "string") return obj.a;
		if (typeof obj.aaaa === "string") return obj.aaaa;
		if (typeof obj.cname === "string") return obj.cname;
		if (obj.device) {
			const dev = obj.device;
			const id = typeof dev === "string"
				? dev
				: typeof dev.identifier === "string"
					? dev.identifier
					: typeof dev.identifier === "object" && dev.identifier
						? (dev.identifier.hostname ?? dev.identifier.mac ?? dev.identifier.duid ?? JSON.stringify(dev.identifier))
						: String(dev);
			const fb = dev.fallback ? `|${formatRewriteAnswer(dev.fallback)}` : "";
			return `dev:${id}${fb}`;
		}
		// Single key serde enum fallback e.g. { Cname: "dev:raspie" }
		const keys = Object.keys(obj);
		if (keys.length === 1) {
			const val = obj[keys[0]];
			if (typeof val === "string") return val;
			return formatRewriteAnswer(val);
		}
	}
	return String(ans);
}

/** Splits a `dev:<device>|<fallback>` answer; `null` for a static answer. */
export function splitDeviceAnswer(ans: unknown): { device: string; fallback: string } | null {
	const text = formatRewriteAnswer(ans);
	if (!text.startsWith("dev:")) return null;
	const [device, fallback = ""] = text.slice(4).split("|");
	return { device, fallback };
}
