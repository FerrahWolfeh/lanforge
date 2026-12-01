<script lang="ts">
import { errorMessage } from "$lib/utils";
	import { auth } from "$lib/stores/auth.svelte";
	import * as Tabs from "$lib/components/ui/tabs";
	import { Button } from "$lib/components/ui/button";
	import { Skeleton } from "$lib/components/ui/skeleton";
	import {
		raStatus,
		raConfig,
		raUpdateConfig,
		raTrigger,
		getSetupStatus,
	} from "$lib/api/client";
	import type {
		RaServerConfig,
		RaStatusResponse,
		RouterPriority,
		RAPrefix,
		RdnssConfig,
		DnsslConfig,
		NetworkInterfaceInfo,
	} from "$lib/api/types";
	import { toast } from "svelte-sonner";
	import { onMount } from "svelte";
	import { capabilitiesState } from "$lib/stores/capabilities.svelte";
	import { createPolling } from "$lib/utils/polling";

	import RadioIcon from "@lucide/svelte/icons/radio";
	import RefreshCwIcon from "@lucide/svelte/icons/refresh-cw";
	import ZapIcon from "@lucide/svelte/icons/zap";
	import SlidersIcon from "@lucide/svelte/icons/sliders";
	import PageHeader from "$lib/components/PageHeader.svelte";
	import StatusBadge from "$lib/components/StatusBadge.svelte";

	import RaStatsCards from "./components/RaStatsCards.svelte";
	import RaStatusTab from "./components/RaStatusTab.svelte";
	import RaConfigTab from "./components/RaConfigTab.svelte";
	import FloatingSaveBar from "$lib/components/FloatingSaveBar.svelte";
	import { Draft } from "$lib/utils/draft.svelte";

	const canEdit = $derived(auth.can("config_write"));

	// Page state
	let status = $state<RaStatusResponse | null>(null);
	let loading = $state(true);
	let triggering = $state(false);
	let availableInterfaces = $state<NetworkInterfaceInfo[]>([]);
	let activeTab = $state("status");

	/** The editable fields as the form shows them: RDNSS/DNSSL flattened to one list each. */
	interface RaForm {
		enabled: boolean;
		iface: string;
		managed: boolean;
		otherConfig: boolean;
		deprecateOnRenumber: boolean;
		hopLimit: number;
		priority: RouterPriority;
		maxInterval: number;
		minInterval: number | null;
		lifetime: number | null;
		reachableTime: number;
		retransTimer: number;
		mtu: number | null;
		prefixes: RAPrefix[];
		rdnss: string[];
		dnssl: string[];
	}

	const ra = new Draft<RaForm>("the Router Advertisement configuration", {
		enabled: true,
		iface: "",
		managed: false,
		otherConfig: false,
		deprecateOnRenumber: true,
		hopLimit: 64,
		priority: "medium",
		maxInterval: 200,
		minInterval: null,
		lifetime: null,
		reachableTime: 0,
		retransTimer: 0,
		mtu: null,
		prefixes: [],
		rdnss: [],
		dnssl: [],
	});

	let interfaceOptions = $derived.by(() => {
		const list = [...availableInterfaces];
		if (ra.form.iface && !list.some((i) => i.name === ra.form.iface)) {
			list.unshift({
				name: ra.form.iface,
				mac: null,
				is_physical: false,
				is_up: true,
				carrier_up: true,
				ips: [],
				bus_type: "configured",
			});
		}
		return list;
	});

	/** Lists without repeats, in order: the daemon may hold one entry per lifetime group. */
	const unique = (items: string[]) => [...new Set(items)];

	function toForm(c: RaServerConfig): RaForm {
		return {
			enabled: c.enabled,
			iface: c.iface ?? "",
			managed: c.managed,
			otherConfig: c.other_config,
			deprecateOnRenumber: c.deprecate_on_renumber ?? true,
			hopLimit: c.hop_limit,
			priority: c.priority,
			maxInterval: c.max_interval_secs,
			minInterval: c.min_interval_secs ?? null,
			lifetime: c.lifetime_secs ?? null,
			reachableTime: c.reachable_time_ms,
			retransTimer: c.retrans_timer_ms,
			mtu: c.mtu ?? null,
			prefixes: c.prefixes || [],
			rdnss: unique((c.rdnss || []).flatMap((r) => r.servers || [])),
			dnssl: unique((c.dnssl || []).flatMap((d) => d.domains || [])),
		};
	}

	// Status is polled; the config (and its form re-sync) refreshes at most this often.
	const CONFIG_REFRESH_MS = 30_000;
	let configLoadedAt = 0;

	async function loadAll(silent = false, withConfig = true) {
		if (!silent) loading = true;
		try {
			const fetchSetup = !silent || availableInterfaces.length === 0;
			const [s, c, setupRes] = await Promise.all([
				raStatus().catch(() => null),
				withConfig ? raConfig().catch(() => null) : Promise.resolve(null),
				fetchSetup ? getSetupStatus().catch(() => null) : Promise.resolve(null),
			]);
			// A failed poll keeps the last status: a null here would read as "Disabled".
			if (s) status = s;
			if (setupRes?.interfaces) {
				availableInterfaces = setupRes.interfaces;
			}
			if (c) {
				configLoadedAt = Date.now();
				ra.load(toForm(c));
			}
		} catch (err) {
			console.error("Failed to load RA data:", err);
			if (!silent) toast.error("Failed to load Router Advertisement details");
		} finally {
			if (!silent) loading = false;
		}
	}

	/** Save hook of the bar: sends the form, then reloads it from the daemon. */
	async function save(f: RaForm): Promise<RaForm> {
		const rdnssObj: RdnssConfig[] =
			f.rdnss.length > 0 ? [{ servers: f.rdnss, lifetime: null }] : [];
		const dnsslObj: DnsslConfig[] =
			f.dnssl.length > 0 ? [{ domains: f.dnssl, lifetime: null }] : [];

		const payload: RaServerConfig = {
			enabled: f.enabled,
			iface: f.iface.trim() || null,
			managed: f.managed,
			other_config: f.otherConfig,
			deprecate_on_renumber: f.deprecateOnRenumber,
			// 0 is a legal value (RFC 4861: unspecified); only an empty field takes the default.
			hop_limit: Number.isFinite(f.hopLimit) ? f.hopLimit : 64,
			priority: f.priority,
			max_interval_secs: Number(f.maxInterval) || 200,
			min_interval_secs: f.minInterval ?? null,
			lifetime_secs: f.lifetime ?? null,
			reachable_time_ms: Number(f.reachableTime) || 0,
			retrans_timer_ms: Number(f.retransTimer) || 0,
			mtu: f.mtu ?? null,
			prefixes: f.prefixes,
			rdnss: rdnssObj,
			dnssl: dnsslObj,
		};

		await raUpdateConfig(payload);
		toast.success("Router Advertisement configuration saved!");
		const c = await raConfig();
		configLoadedAt = Date.now();
		return toForm(c);
	}

	async function handleTriggerBurst() {
		triggering = true;
		try {
			await raTrigger();
			toast.success("RA multicast burst packet triggered!");
			await loadAll(true);
		} catch (err) {
			toast.error(errorMessage(err, "Failed to trigger RA burst"));
		} finally {
			triggering = false;
		}
	}

	onMount(() => {
		loadAll();
		const stopPolling = createPolling(
			() => loadAll(true, Date.now() - configLoadedAt >= CONFIG_REFRESH_MS),
			5000
		);
		return () => {
			stopPolling();
		};
	});
</script>

<svelte:head>
	<title>IPv6 Router Advertisement — Lanforge</title>
</svelte:head>

<div class="flex flex-col gap-6 w-full">
	<!-- Page Header -->
	<PageHeader
		title="IPv6 Router Advertisements"
		description="How devices on the LAN learn the IPv6 prefix, router and DNS server."
		icon={RadioIcon}
	>
		{#snippet badge()}
			{#if status?.enabled}
				<StatusBadge variant="online" showDot={true} pulse={true} text="Active" />
			{:else if status}
				<StatusBadge variant="dormant" text="Idle / Disabled" />
			{/if}
		{/snippet}
		{#snippet actions()}
			<Button
				variant="outline"
				size="sm"
				onclick={() => loadAll()}
				disabled={loading}
				class="h-8 text-xs gap-1.5"
			>
				<RefreshCwIcon class="size-3.5 {loading ? 'animate-spin' : ''}" />
				<span>Refresh</span>
			</Button>

			{#if canEdit}
			<Button
				size="sm"
				onclick={handleTriggerBurst}
				disabled={triggering || !status?.enabled}
				class="h-8 text-xs gap-1.5"
			>
				<ZapIcon class="size-3.5 {triggering ? 'animate-pulse' : ''}" />
				<span>Trigger Burst</span>
			</Button>
			{/if}
		{/snippet}
	</PageHeader>

	{#if capabilitiesState.isLoaded && !capabilitiesState.isActualEnabled("ra")}
		<div class="rounded-lg border border-warning/30 bg-warning/10 p-4 text-warning flex items-start gap-3">
			<RadioIcon class="size-5 text-muted-foreground shrink-0 mt-0.5" />
			<div class="flex flex-col gap-1 text-xs">
				<div class="flex items-center gap-2">
					<span class="font-semibold text-sm">Router Advertisement (RA) Module is Disabled</span>
					{#if capabilitiesState.debugMode}
						<span class="rounded bg-warning/20 px-1.5 py-0.5 text-xs font-mono font-medium text-warning border border-warning/30">
							DEV OVERRIDE
						</span>
					{/if}
				</div>
				<p class="leading-relaxed opacity-90">
					IPv6 Router Advertisements are currently disabled in the daemon configuration or not compiled into this binary build. To advertise IPv6 prefixes and enable autonomous SLAAC addressing, activate the RA module in your <code class="rounded bg-muted/60 px-1 py-0.5 font-mono">/etc/lanforge/lanforge.toml</code> configuration file.
				</p>
			</div>
		</div>
	{/if}

	{#if loading && !status}
		<div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
			<Skeleton class="h-28 w-full rounded-lg" />
			<Skeleton class="h-28 w-full rounded-lg" />
			<Skeleton class="h-28 w-full rounded-lg" />
			<Skeleton class="h-28 w-full rounded-lg" />
		</div>
		<Skeleton class="h-96 w-full rounded-lg" />
	{:else}
		<!-- KPI Stats Cards -->
		<RaStatsCards {status} />

		<!-- Tabs Layout -->
		<Tabs.Root bind:value={activeTab} class="w-full flex flex-col gap-6">
			<div class="flex items-center justify-between">
				<Tabs.List class="grid grid-cols-2 w-full sm:w-[320px]">
					<Tabs.Trigger value="status" class="flex items-center gap-2">
						<RadioIcon class="size-4" />
						Live State
					</Tabs.Trigger>
					<Tabs.Trigger value="config" class="flex items-center gap-2">
						<SlidersIcon class="size-4" />
						Configuration
						{#if ra.dirty}
							<span class="size-2 rounded-full bg-warning animate-pulse"></span>
						{/if}
					</Tabs.Trigger>
				</Tabs.List>
			</div>

			<!-- TAB 1: Live State -->
			<Tabs.Content value="status">
				<RaStatusTab {status} />
			</Tabs.Content>

			<!-- TAB 2: Runtime Configuration -->
			<Tabs.Content value="config">
				<fieldset disabled={!canEdit} class="contents">
				<RaConfigTab
					bind:formEnabled={ra.form.enabled}
					bind:formIface={ra.form.iface}
					bind:formManaged={ra.form.managed}
					bind:formOtherConfig={ra.form.otherConfig}
					bind:formDeprecateOnRenumber={ra.form.deprecateOnRenumber}
					bind:formHopLimit={ra.form.hopLimit}
					bind:formPriority={ra.form.priority}
					bind:formMaxInterval={ra.form.maxInterval}
					bind:formMinInterval={ra.form.minInterval}
					bind:formLifetime={ra.form.lifetime}
					bind:formReachableTime={ra.form.reachableTime}
					bind:formRetransTimer={ra.form.retransTimer}
					bind:formMtu={ra.form.mtu}
					bind:formPrefixes={ra.form.prefixes}
					bind:formRdnss={ra.form.rdnss}
					bind:formDnssl={ra.form.dnssl}
					{interfaceOptions}
				/>
				</fieldset>
				<FloatingSaveBar
					draft={ra}
					onSave={save}
					title="Unsaved RA Changes"
					description="Configuration differs from active runtime parameters"
					saveLabel="Save Configuration"
					savingLabel="Applying..."
				/>
			</Tabs.Content>
		</Tabs.Root>
	{/if}
</div>
