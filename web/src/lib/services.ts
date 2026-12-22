import type { Component } from 'svelte';
import GlobeIcon from '@lucide/svelte/icons/globe';
import ServerIcon from '@lucide/svelte/icons/server';
import NetworkIcon from '@lucide/svelte/icons/network';
import ZapIcon from '@lucide/svelte/icons/zap';
import RadioIcon from '@lucide/svelte/icons/radio';
import HardDriveIcon from '@lucide/svelte/icons/hard-drive';
import FolderIcon from '@lucide/svelte/icons/folder';
import KeyIcon from '@lucide/svelte/icons/key';
import CpuIcon from '@lucide/svelte/icons/cpu';
import ShieldCheckIcon from '@lucide/svelte/icons/shield-check';
import SlidersIcon from '@lucide/svelte/icons/sliders';

export interface ServiceMeta {
	id: string;
	name: string;
	tag: string;
	proto: string;
	description: string;
	configHref: string;
	configLabel: string;
	icon: Component;
	canControl: boolean;
}

const SERVICE_REGISTRY: Record<string, Omit<ServiceMeta, 'id'>> = {
	pppoe: {
		name: 'PPPoE WAN',
		tag: 'WAN Gateway',
		proto: 'PPP over Ethernet',
		description: 'The internet connection over PPPoE (fiber or DSL): login, session and MSS clamping',
		configHref: '/network/pppoe',
		configLabel: 'PPPoE Settings',
		icon: ZapIcon,
		canControl: true
	},
	ra: {
		name: 'IPv6 Router Advertisements',
		tag: 'RADVD / SLAAC',
		proto: 'ICMPv6 (NDP)',
		description: 'Tells LAN devices the IPv6 prefix, router and DNS server (SLAAC)',
		configHref: '/network/ra',
		configLabel: 'Router Advertisement Settings',
		icon: RadioIcon,
		canControl: true
	},
	dhcpv4: {
		name: 'DHCPv4 Server',
		tag: 'Dynamic Leases',
		proto: 'UDP Port 67',
		description: 'Hands out IPv4 addresses, reservations, gateway and DNS server',
		configHref: '/dhcp/server',
		configLabel: 'DHCPv4 Server Options',
		icon: ServerIcon,
		canControl: true
	},
	dhcpv6: {
		name: 'DHCPv6 Server',
		tag: 'Stateful / Stateless',
		proto: 'UDP Port 547',
		description: 'Hands out IPv6 addresses and delegated prefixes',
		configHref: '/dhcp/scopes',
		configLabel: 'DHCPv6 Scopes',
		icon: ServerIcon,
		canControl: true
	},
	dns: {
		name: 'DNS Resolver',
		tag: 'Recursive & Cache',
		proto: 'UDP/TCP Port 53',
		description: 'Answers DNS for the LAN: upstream servers, cache, local names and adblock',
		configHref: '/dns/resolver',
		configLabel: 'DNS Resolver Settings',
		icon: GlobeIcon,
		canControl: true
	},
	dot: {
		name: 'DNS over TLS (DoT)',
		tag: 'Encrypted Transport',
		proto: 'TCP Port 853',
		description: 'Encrypted DNS over TLS',
		configHref: '/dns/resolver',
		configLabel: 'DNS Transports',
		icon: ShieldCheckIcon,
		canControl: true
	},
	doq: {
		name: 'DNS over QUIC (DoQ)',
		tag: 'QUIC / UDP',
		proto: 'UDP Port 853',
		description: 'Encrypted DNS over QUIC',
		configHref: '/dns/resolver',
		configLabel: 'DNS Transports',
		icon: ShieldCheckIcon,
		canControl: true
	},
	monitor: {
		name: 'Device Discovery',
		tag: 'Kernel Netlink',
		proto: 'RTM_GETNEIGH',
		description: 'Finds devices on the LAN from the ARP/NDP tables and checks they are still there',
		configHref: '/network/devices',
		configLabel: 'Device Inventory',
		icon: NetworkIcon,
		canControl: true
	},
	mdns: {
		name: 'mDNS Names',
		tag: 'ZeroConf / SD',
		proto: 'UDP Port 5353',
		description: 'Asks devices for their names over multicast DNS',
		configHref: '/network/devices',
		configLabel: 'Device Inventory',
		icon: RadioIcon,
		canControl: true
	},
	tftp: {
		name: 'TFTP Server',
		tag: 'PXE Boot',
		proto: 'UDP Port 69',
		description: 'Serves boot files to devices that start from the network (PXE)',
		configHref: '/tftp',
		configLabel: 'TFTP Settings',
		icon: FolderIcon,
		canControl: true
	},
	db: {
		name: 'Database',
		tag: 'Embedded Redb',
		proto: 'ACID Transactions',
		description: 'Stores devices, leases, users and statistics; configuration lives in lanforge.toml',
		configHref: '/system/database',
		configLabel: 'Database Storage',
		icon: HardDriveIcon,
		canControl: false
	},
	control: {
		name: 'CLI Socket',
		tag: 'Admin Interface',
		proto: 'Unix Domain Socket',
		description: 'The Unix socket the lanforge CLI talks to',
		configHref: '/system',
		configLabel: 'System Status',
		icon: KeyIcon,
		canControl: false
	},
	http: {
		name: 'HTTP API & WebUI',
		tag: 'HTTP / REST',
		proto: 'TCP Port 8088',
		description: 'Serves this WebUI, the REST API and Prometheus metrics',
		configHref: '/system',
		configLabel: 'System Status',
		icon: CpuIcon,
		canControl: false
	},
	nft: {
		name: 'Firewall',
		tag: 'nftables',
		proto: 'Netlink',
		description: 'Filters traffic in and out of the router: zones, NAT and port forwards',
		configHref: '/firewall',
		configLabel: 'Firewall Settings',
		icon: ShieldCheckIcon,
		canControl: true
	},
	interfaces: {
		name: 'Interface Monitor',
		tag: 'Netlink',
		proto: 'Netlink',
		description: 'Watches the router\'s interfaces and their addresses',
		configHref: '/system',
		configLabel: 'System Status',
		icon: NetworkIcon,
		canControl: true
	},
	wan: {
		name: 'WAN Monitor',
		tag: 'WAN',
		proto: 'Netlink',
		description: 'Tracks whether the internet connection is up',
		configHref: '/network/traffic',
		configLabel: 'Traffic & SQM',
		icon: GlobeIcon,
		canControl: true
	},
	ipv6_pd: {
		name: 'IPv6 Prefix Client',
		tag: 'DHCPv6-PD',
		proto: 'UDP Port 546',
		description: 'Gets the IPv6 prefix of the LAN from the ISP',
		configHref: '/network/pppoe',
		configLabel: 'PPPoE Settings',
		icon: GlobeIcon,
		canControl: true
	},
	traffic: {
		name: 'Traffic & SQM',
		tag: 'Bufferbloat / CAKE',
		proto: 'Linux TC / Sysfs',
		description: 'CAKE queue management against bufferbloat, and NIC offload tuning',
		configHref: '/network/traffic',
		configLabel: 'Traffic & SQM Settings',
		icon: SlidersIcon,
		canControl: true
	}
};

export function getServiceMeta(id?: string, name?: string): ServiceMeta {
	const rawId = (id || '').toLowerCase().trim();
	const rawName = (name || '').toLowerCase().trim();

	// The daemon's ServiceId names first: the substring heuristics below would map "mdns" to DNS.
	const DAEMON_IDS: Record<string, string> = {
		dhcp4: 'dhcpv4',
		dhcp6: 'dhcpv6',
		discovery: 'monitor',
		uds: 'control',
		mdns: 'mdns'
	};
	const alias = DAEMON_IDS[rawId];
	if (alias && SERVICE_REGISTRY[alias]) return { id: alias, ...SERVICE_REGISTRY[alias] };

	// Match by known ID first
	for (const [key, meta] of Object.entries(SERVICE_REGISTRY)) {
		if (rawId === key || rawName === key) {
			return { id: key, ...meta };
		}
	}

	// Match by heuristic name contains
	if (rawId.includes('pppoe') || rawName.includes('pppoe')) {
		return { id: 'pppoe', ...SERVICE_REGISTRY.pppoe };
	}
	if (rawId.includes('ra') || rawName.includes('router') || rawName.includes('advert')) {
		return { id: 'ra', ...SERVICE_REGISTRY.ra };
	}
	if (rawId.includes('dhcpv6') || rawName.includes('dhcpv6') || rawName.includes('dhcp 6')) {
		return { id: 'dhcpv6', ...SERVICE_REGISTRY.dhcpv6 };
	}
	if (rawId.includes('dhcp') || rawName.includes('dhcp')) {
		return { id: 'dhcpv4', ...SERVICE_REGISTRY.dhcpv4 };
	}
	if (rawId.includes('dot')) return { id: 'dot', ...SERVICE_REGISTRY.dot };
	if (rawId.includes('doq')) return { id: 'doq', ...SERVICE_REGISTRY.doq };
	if (rawId.includes('dns') || rawName.includes('dns')) {
		return { id: 'dns', ...SERVICE_REGISTRY.dns };
	}
	if (rawId.includes('monitor') || rawName.includes('neighbor') || rawName.includes('discovery')) {
		return { id: 'monitor', ...SERVICE_REGISTRY.monitor };
	}
	if (rawId.includes('mdns')) return { id: 'mdns', ...SERVICE_REGISTRY.mdns };
	if (rawId.includes('tftp')) return { id: 'tftp', ...SERVICE_REGISTRY.tftp };
	if (rawId.includes('db')) return { id: 'db', ...SERVICE_REGISTRY.db };
	if (rawId.includes('control')) return { id: 'control', ...SERVICE_REGISTRY.control };
	if (rawId.includes('http')) return { id: 'http', ...SERVICE_REGISTRY.http };

	// Fallback generic meta
	const cleanName = (name || id || 'Unknown Service').replace(/_/g, ' ');
	return {
		id: id || cleanName.toLowerCase().replace(/\s+/g, '-'),
		name: cleanName,
		tag: 'Service',
		proto: '',
		description: 'Background service',
		configHref: '/system',
		configLabel: 'System Status',
		icon: CpuIcon,
		canControl: true
	};
}

/**
 * Why a degraded service is degraded, in plain words, or null. A degraded service still serves,
 * so the daemon sends live numbers as its summary and the reason only in `detail`
 * (`{ degraded: "upstream_unreachable" | ... | { custom: "..." } }`).
 */
export function degradedReason(detail: unknown): string | null {
	if (!detail || typeof detail !== 'object' || !('degraded' in detail)) return null;
	const reason = (detail as { degraded: unknown }).degraded;
	switch (reason) {
		case 'upstream_unreachable':
			return 'WAN is down: upstream servers unreachable';
		case 'interface_flapping':
			return 'Interface link keeps going up and down';
		case 'transport_errors':
			return 'Socket errors outnumber traffic';
	}
	if (reason && typeof reason === 'object' && 'custom' in reason) {
		return String((reason as { custom: unknown }).custom);
	}
	return null;
}
