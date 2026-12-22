<script lang="ts">
	import { page } from "$app/state";
	import { sidebarState } from "$lib/stores/sidebar.svelte";
	import { capabilitiesState } from "$lib/stores/capabilities.svelte";
	import { isNavDebugOnly, isNavVisible, type NavGate } from "$lib/navGate";
	import { formatBuild } from "$lib/utils";
	import NavUser from "./NavUser.svelte";
	import type { Component } from "svelte";

	import LayoutDashboardIcon from "@lucide/svelte/icons/layout-dashboard";
	import MonitorIcon from "@lucide/svelte/icons/monitor";
	import WifiIcon from "@lucide/svelte/icons/wifi";
	import NetworkIcon from "@lucide/svelte/icons/network";
	import PlugZapIcon from "@lucide/svelte/icons/plug-zap";
	import SlidersHorizontalIcon from "@lucide/svelte/icons/sliders-horizontal";
	import GlobeIcon from "@lucide/svelte/icons/globe";
	import ActivityIcon from "@lucide/svelte/icons/activity";
	import ShieldIcon from "@lucide/svelte/icons/shield";
	import ServerIcon from "@lucide/svelte/icons/server";
	import HardDriveDownloadIcon from "@lucide/svelte/icons/hard-drive-download";
	import DatabaseIcon from "@lucide/svelte/icons/database";
	import UsersIcon from "@lucide/svelte/icons/users";
	import ShieldBanIcon from "@lucide/svelte/icons/shield-ban";
	import CpuIcon from "@lucide/svelte/icons/cpu";

	interface Props {
		onNavigate?: () => void;
	}

	interface NavItem extends NavGate {
		title: string;
		href: string;
		icon: Component<Record<string, unknown>>;
	}

	interface NavGroup {
		header: string;
		items: NavItem[];
	}

	let { onNavigate }: Props = $props();

	const currentPath = $derived(page.url.pathname as string);
	const isCollapsed = $derived(onNavigate ? false : sidebarState.isCollapsed);
	const shortVersion = $derived(capabilitiesState.version?.split("+", 1)[0] ?? null);
	// A name shows its first label (`lanforge.example.org` behind a reverse proxy filled the
	// sidebar); an IP address shows whole. The tooltip keeps the full host.
	const shortHost = $derived.by(() => {
		const host = page.url.hostname;
		const isIp = host.startsWith("[") || /^[\d.]+$/.test(host);
		return isIp ? host : host.split(".", 1)[0];
	});
	const subtitle = $derived(
		[shortHost, shortVersion ? `v${shortVersion}` : null]
			.filter(Boolean)
			.join(" · ") || "Router"
	);
	const subtitleTitle = $derived(
		[page.url.hostname, formatBuild(capabilitiesState.version) || null]
			.filter(Boolean)
			.join(" · ") || subtitle
	);

	// Grouped by what the admin is doing, not by daemon module; URLs are unchanged.
	const navGroups: NavGroup[] = [
		{
			header: "OVERVIEW",
			items: [
				{ title: "Dashboard", href: "/", icon: LayoutDashboardIcon },
				{ title: "Devices", href: "/network/devices", icon: MonitorIcon },
			],
		},
		{
			header: "INTERNET",
			items: [
				{ title: "PPPoE WAN", href: "/network/pppoe", icon: PlugZapIcon, cap: "pppoe" },
				{ title: "IPv6 Prefix", href: "/network/ipv6", icon: NetworkIcon },
				{ title: "Firewall", href: "/firewall", icon: ShieldIcon, cap: "firewall" },
				{ title: "Traffic & SQM", href: "/network/traffic", icon: SlidersHorizontalIcon, cap: "traffic" },
			],
		},
		{
			header: "LAN",
			items: [
				{ title: "DHCP", href: "/dhcp/leases", icon: ServerIcon, cap: ["dhcp_v4", "dhcp_v6"] },
				{ title: "IPv6 RA", href: "/network/ra", icon: WifiIcon, cap: "ra" },
				{ title: "TFTP", href: "/tftp", icon: HardDriveDownloadIcon, cap: "tftp" },
			],
		},
		{
			header: "DNS",
			items: [
				{ title: "Resolver", href: "/dns/resolver", icon: GlobeIcon, cap: "dns" },
				{ title: "Query Log", href: "/dns/log", icon: ActivityIcon, cap: "dns" },
				{ title: "Adblock", href: "/dns/adblock", icon: ShieldBanIcon, cap: "adblock" },
			],
		},
		{
			header: "SYSTEM",
			items: [
				{ title: "Status & Services", href: "/system", icon: CpuIcon },
				{ title: "Database", href: "/system/database", icon: DatabaseIcon },
				{ title: "Users & Tokens", href: "/system/users", icon: UsersIcon, perm: "admin" },
			],
		},
	];

	const visibleNavGroups = $derived(
		navGroups
			.map((group) => ({
				...group,
				items: group.items.filter(isNavVisible),
			}))
			.filter((group) => group.items.length > 0)
	);

	function isActive(href: string): boolean {
		if (href === "/") return currentPath === "/";
		if (href === "/system") {
			return (
				currentPath === "/system" ||
				currentPath === "/system/" ||
				currentPath.startsWith("/system/services") ||
				currentPath.startsWith("/system/events")
			);
		}
		if (href === "/system/users") {
			return currentPath.startsWith("/system/users") || currentPath.startsWith("/system/keys");
		}
		if (href === "/network/devices") {
			return currentPath.startsWith("/network/devices") || currentPath.startsWith("/network/hosts");
		}
		if (href === "/dns/resolver") {
			return (
				currentPath === "/dns" ||
				currentPath.startsWith("/dns/resolver") ||
				currentPath.startsWith("/dns/domains") ||
				currentPath.startsWith("/dns/cache") ||
				currentPath.startsWith("/dns/rewrites")
			);
		}
		if (href.startsWith("/dhcp")) return currentPath.startsWith("/dhcp");
		if (href.startsWith("/dns/adblock")) return currentPath.startsWith("/dns/adblock");
		return currentPath === href || currentPath.startsWith(href + "/");
	}
</script>

<aside
	class="sidebar-compositor flex h-full flex-col bg-sidebar text-sidebar-foreground transition-[width] duration-300 ease-in-out overflow-hidden select-none {isCollapsed ? 'w-16' : 'w-64'}"
>
	<!-- Brand Header -->
	<div class="flex h-16 shrink-0 items-center border-b border-sidebar-border/80 px-3 overflow-hidden">
		<a
			href="/"
			class="flex items-center transition-opacity hover:opacity-90 overflow-hidden w-full"
			onclick={onNavigate}
			aria-label="Lanforge Home"
		>
			<div class="size-10 shrink-0 flex items-center justify-center">
				<div class="size-8 rounded-lg bg-brand-gradient flex items-center justify-center text-white">
					<WifiIcon class="size-4.5" />
				</div>
			</div>
			<div
				class="flex flex-col leading-tight overflow-hidden whitespace-nowrap transition-[opacity,max-width,transform] duration-300 ease-in-out {isCollapsed
					? 'opacity-0 max-w-0 pointer-events-none -translate-x-2'
					: 'opacity-100 max-w-[170px] translate-x-0'}"
			>
				<span class="text-sm font-bold tracking-tight text-foreground flex items-center font-sans">
					Lanforge
				</span>
				<span class="text-xs text-muted-foreground font-mono truncate" title={subtitleTitle}>
					{subtitle}
				</span>
			</div>
		</a>
	</div>

	<!-- Navigation Groups -->
	<div class="flex-1 overflow-y-auto px-3 py-4 space-y-4">
		{#each visibleNavGroups as group, groupIdx}
			<div>
				<!-- Group header slot: a fixed height in both states, so the icons below stay put while
				     the header text fades out and the collapsed divider fades in over it. -->
				<div class="relative mb-1.5 h-4">
					<div
						class="absolute inset-0 overflow-hidden px-2 text-[11px] leading-4 font-semibold tracking-wider text-muted-foreground uppercase whitespace-nowrap transition-opacity duration-300 ease-in-out {isCollapsed
							? 'opacity-0'
							: 'opacity-100'}"
					>
						{group.header}
					</div>
					{#if groupIdx > 0}
						<div
							class="absolute inset-x-1 top-1/2 border-t border-sidebar-border/60 transition-opacity duration-300 ease-in-out {isCollapsed
								? 'opacity-100'
								: 'opacity-0'}"
						></div>
					{/if}
				</div>

				<nav class="space-y-1">
					{#each group.items as item}
						{@const active = isActive(item.href)}
						{@const Icon = item.icon}
						{@const isDbgOnly = isNavDebugOnly(item)}

						<a
							href={item.href}
							onclick={onNavigate}
							title={isCollapsed ? (isDbgOnly ? `${item.title} (Debug: Disabled on daemon)` : item.title) : undefined}
							class="group relative flex items-center h-9 w-full rounded-md text-[13px] font-medium overflow-hidden transition-colors duration-200 ease-out {active
								? 'bg-selected text-selected-foreground font-semibold'
								: 'text-sidebar-foreground/80 hover:bg-sidebar-accent hover:text-sidebar-accent-foreground'}"
							aria-label={item.title}
						>
							<div class="size-9 shrink-0 flex items-center justify-center">
								<Icon
									class="size-4 shrink-0 {active
										? 'text-selected-foreground'
										: 'text-muted-foreground group-hover:text-sidebar-accent-foreground'}"
								/>
							</div>
							<span
								class="truncate whitespace-nowrap transition-[opacity,max-width,transform] duration-300 ease-in-out {isCollapsed
									? 'opacity-0 max-w-0 pointer-events-none -translate-x-2'
									: 'opacity-100 max-w-[170px] translate-x-0'}"
							>
								{item.title}
							</span>
							{#if isDbgOnly && !isCollapsed}
								<span
									class="ml-auto mr-2.5 rounded bg-warning/15 px-1 py-0.5 text-[10px] font-mono font-medium text-warning border border-warning/30 shrink-0"
									title="Disabled on daemon, visible due to dev capabilities override"
								>
									dbg
								</span>
							{/if}
						</a>
					{/each}
				</nav>
			</div>
		{/each}
	</div>

	<!-- Footer: NavUser with User/Daemon status and Logout -->
	<div class="border-t border-sidebar-border/80 px-3 py-2 shrink-0 overflow-hidden">
		<NavUser {onNavigate} />
	</div>
</aside>
