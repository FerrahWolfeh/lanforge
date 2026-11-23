<script lang="ts">
	import { auth } from "$lib/stores/auth.svelte";
	import FloatingSaveBar from "$lib/components/FloatingSaveBar.svelte";
	import { Draft } from "$lib/utils/draft.svelte";
	import {
		trafficTelemetryFeed,
		trafficConfig,
		trafficUpdateConfig,
		getSetupStatus,
		pppoeConfig,
	} from "$lib/api/client";
	import type {
		TrafficConfig,
		TrafficTelemetryResponse,
		NetworkInterfaceInfo,
		SetupStatusResponse,
		PppoeConfig,
		SqmOverhead,
		SqmDiffserv,
	} from "$lib/api/types";
	import { toast } from "svelte-sonner";
	import { onMount } from "svelte";
	import { createPolling } from "$lib/utils/polling";
	import { useTrafficStatus } from "../trafficStatusContext.svelte";
	import RefreshCwIcon from "@lucide/svelte/icons/refresh-cw";

	import TrafficSqmTab from "../components/TrafficSqmTab.svelte";

	const trafficTelemetry = trafficTelemetryFeed();

	const canEdit = $derived(auth.can("config_write"));

	const shared = useTrafficStatus();
	const status = $derived(shared.value);
	let telemetry = $state<TrafficTelemetryResponse | null>(null);
	let serverConfig = $state<TrafficConfig | null>(null);
	let availableInterfaces = $state<NetworkInterfaceInfo[]>([]);
	let setupStatus = $state<SetupStatusResponse | null>(null);
	let pppoeCfg = $state<PppoeConfig | null>(null);

	let loading = $state(true);

	/** The SQM fields as the form shows them ("auto" for an unset interface/overhead). */
	interface SqmForm {
		enabled: boolean;
		interface: string;
		downloadMbps: number;
		uploadMbps: number;
		overhead: SqmOverhead;
		diffserv: SqmDiffserv;
		perHostIsolation: boolean;
		rttMs: number | null;
		ingressDevice: string;
	}

	const d = new Draft<SqmForm>("the SQM configuration");

	function toForm(c: TrafficConfig): SqmForm {
		return {
			enabled: c.sqm.enabled,
			interface: c.sqm.interface || "auto",
			downloadMbps: c.sqm.download_mbps,
			uploadMbps: c.sqm.upload_mbps,
			overhead: c.sqm.overhead || "auto",
			diffserv: c.sqm.diffserv || "diffserv4",
			perHostIsolation: c.sqm.per_host_isolation ?? true,
			rttMs: c.sqm.rtt_ms ?? null,
			ingressDevice: c.sqm.ingress_device || "ifb4lanforge",
		};
	}

	// Physical LAN port
	const detectedLan = $derived(
		setupStatus?.detected_lan_iface ||
		status?.tuned_interfaces?.find((i) => i.startsWith("lan") || i === "eth0") ||
		"lan0"
	);

	// Physical WAN port
	const physicalWan = $derived.by(() => {
		if (pppoeCfg?.wan_iface) return pppoeCfg.wan_iface;
		const tunedWan = status?.tuned_interfaces?.find((i) => i !== detectedLan && !i.startsWith("ppp"));
		if (tunedWan) return tunedWan;
		const found = availableInterfaces.find((i) => i.is_physical && i.name !== detectedLan && !i.name.startsWith("ppp"));
		return found?.name || "wan0";
	});

	// Shaping WAN port (prefers active PPPoE session e.g. ppp0, otherwise physical WAN)
	const shapingWan = $derived(
		status?.wan_interface || (pppoeCfg?.enabled ? "ppp0" : physicalWan)
	);

	async function loadAll(silent = false) {
		if (!silent) loading = true;
		try {
			const fetchSetup = !silent || availableInterfaces.length === 0;
			const [c, setupRes, pppoeRes, telemRes] = await Promise.all([
				trafficConfig().catch(() => null),
				fetchSetup ? getSetupStatus().catch(() => null) : Promise.resolve(null),
				// The PPPoE config holds the password (config_write); it only names the WAN here.
				canEdit ? pppoeConfig().catch(() => null) : Promise.resolve(null),
				trafficTelemetry().catch(() => null),
			]);
			if (setupRes) setupStatus = setupRes;
			pppoeCfg = pppoeRes;
			telemetry = telemRes;

			if (setupRes?.interfaces) {
				availableInterfaces = setupRes.interfaces;
			}
			if (c) {
				serverConfig = c;
				d.load(toForm(c));
			}
		} catch {
			if (!silent) toast.error("Failed to load SQM configuration");
		} finally {
			if (!silent) loading = false;
		}
	}

	let refreshTimer: ReturnType<typeof setTimeout> | undefined;

	/** Save hook of the bar: sends the SQM part, keeps the tuning part as loaded. */
	async function save(f: SqmForm): Promise<SqmForm | void> {
		if (!serverConfig) return;
		const payload: TrafficConfig = {
			sqm: {
				enabled: f.enabled,
				interface: f.interface === "auto" ? "" : f.interface,
				download_mbps: Number(f.downloadMbps) || 0,
				upload_mbps: Number(f.uploadMbps) || 0,
				overhead: f.overhead,
				diffserv: f.diffserv,
				per_host_isolation: f.perHostIsolation,
				rtt_ms: f.rttMs ? Number(f.rttMs) : null,
				ingress_device: f.ingressDevice || "ifb4lanforge",
				raw_cake_args: serverConfig.sqm.raw_cake_args ?? null,
			},
			tuning: serverConfig.tuning,
		};

		await trafficUpdateConfig(payload);
		serverConfig = payload;
		toast.success("SQM CAKE configuration applied successfully");

		refreshTimer = setTimeout(async () => {
			const [, t] = await Promise.all([
				shared.refresh(),
				trafficTelemetry().catch(() => null),
			]);
			if (t) telemetry = t;
		}, 600);
		return toForm(payload);
	}

	onMount(() => {
		loadAll(false);
		const stopPolling = createPolling(
			() =>
				trafficTelemetry()
					.then((t) => (telemetry = t))
					.catch(() => {}),
			3000
		);
		return () => {
			stopPolling();
			clearTimeout(refreshTimer);
		};
	});
</script>

<div class="flex flex-col gap-6 w-full">
	{#if loading && !serverConfig}
		<div class="flex items-center justify-center p-12 text-muted-foreground text-sm">
			<RefreshCwIcon class="size-5 animate-spin mr-2" />
			Loading SQM configuration...
		</div>
	{:else if serverConfig}
		<fieldset disabled={!canEdit} class="contents">
		<TrafficSqmTab
			bind:enabled={d.form.enabled}
			bind:downloadMbps={d.form.downloadMbps}
			bind:uploadMbps={d.form.uploadMbps}
			bind:interface={d.form.interface}
			bind:overhead={d.form.overhead}
			bind:diffserv={d.form.diffserv}
			bind:perHostIsolation={d.form.perHostIsolation}
			bind:rttMs={d.form.rttMs}
			bind:ingressDevice={d.form.ingressDevice}
			{availableInterfaces}
			detectedWan={shapingWan}
			{telemetry}
		/>
		</fieldset>
	{/if}

	<!-- Floating Save / Discard Bar -->
	<FloatingSaveBar draft={d} onSave={save} />
</div>
