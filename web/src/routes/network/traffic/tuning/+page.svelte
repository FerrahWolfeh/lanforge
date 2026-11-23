<script lang="ts">
	import { auth } from "$lib/stores/auth.svelte";
	import FloatingSaveBar from "$lib/components/FloatingSaveBar.svelte";
	import { Draft } from "$lib/utils/draft.svelte";
	import {
		trafficConfig,
		trafficUpdateConfig,
		getSetupStatus,
		pppoeConfig,
	} from "$lib/api/client";
	import type {
		TrafficConfig,
		NetworkInterfaceInfo,
		SetupStatusResponse,
		PppoeConfig,
	} from "$lib/api/types";
	import { toast } from "svelte-sonner";
	import { onMount } from "svelte";
	import { useTrafficStatus } from "../trafficStatusContext.svelte";
	import RefreshCwIcon from "@lucide/svelte/icons/refresh-cw";

	import TrafficTuningTab from "../components/TrafficTuningTab.svelte";

	const canEdit = $derived(auth.can("config_write"));

	const shared = useTrafficStatus();
	const status = $derived(shared.value);
	let serverConfig = $state<TrafficConfig | null>(null);
	let availableInterfaces = $state<NetworkInterfaceInfo[]>([]);
	let setupStatus = $state<SetupStatusResponse | null>(null);
	let pppoeCfg = $state<PppoeConfig | null>(null);

	let loading = $state(true);

	/** The tuning fields as the form shows them ("auto" for unset masks and rings). */
	interface TuningForm {
		enabled: boolean;
		interfaces: string[];
		cpuMask: string;
		rxRing: string;
		txRing: string;
		disableEee: boolean;
		udpGroForwarding: boolean;
		rpsFlowEntries: number;
		rpsFlowCnt: number;
	}

	const d = new Draft<TuningForm>("the tuning configuration");

	function toForm(c: TrafficConfig): TuningForm {
		return {
			enabled: c.tuning.enabled,
			interfaces: [...(c.tuning.interfaces || [])],
			cpuMask: c.tuning.cpu_mask || "auto",
			rxRing: c.tuning.rx_ring || "auto",
			txRing: c.tuning.tx_ring || "auto",
			disableEee: c.tuning.disable_eee ?? true,
			udpGroForwarding: c.tuning.udp_gro_forwarding ?? true,
			rpsFlowEntries: c.tuning.rps_flow_entries || 32768,
			rpsFlowCnt: c.tuning.rps_flow_cnt || 4096,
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

	async function loadAll(silent = false) {
		if (!silent) loading = true;
		try {
			const [c, setupRes, pppoeRes] = await Promise.all([
				trafficConfig().catch(() => null),
				getSetupStatus().catch(() => null),
				// The PPPoE config holds the password (config_write); it only names the WAN here.
				canEdit ? pppoeConfig().catch(() => null) : Promise.resolve(null),
			]);
			setupStatus = setupRes;
			pppoeCfg = pppoeRes;

			if (setupRes?.interfaces) {
				availableInterfaces = setupRes.interfaces;
			}
			if (c) {
				serverConfig = c;
				d.load(toForm(c));
			}
		} catch {
			if (!silent) toast.error("Failed to load hardware tuning configuration");
		} finally {
			if (!silent) loading = false;
		}
	}

	let refreshTimer: ReturnType<typeof setTimeout> | undefined;

	/** Save hook of the bar: sends the tuning part, keeps the SQM part as loaded. */
	async function save(f: TuningForm): Promise<TuningForm | void> {
		if (!serverConfig) return;
		const payload: TrafficConfig = {
			sqm: serverConfig.sqm,
			tuning: {
				enabled: f.enabled,
				interfaces: f.interfaces,
				cpu_mask: f.cpuMask || "auto",
				rx_ring: f.rxRing || "auto",
				tx_ring: f.txRing || "auto",
				disable_eee: f.disableEee,
				udp_gro_forwarding: f.udpGroForwarding,
				rps_flow_entries: Number(f.rpsFlowEntries) || 32768,
				rps_flow_cnt: Number(f.rpsFlowCnt) || 4096,
			},
		};

		await trafficUpdateConfig(payload);
		serverConfig = payload;
		toast.success("Hardware NIC tuning applied successfully");

		refreshTimer = setTimeout(async () => {
			await shared.refresh();
		}, 600);
		return toForm(payload);
	}

	onMount(() => {
		loadAll(false);
		return () => clearTimeout(refreshTimer);
	});
</script>

<div class="flex flex-col gap-6 w-full">
	{#if loading && !serverConfig}
		<div class="flex items-center justify-center p-12 text-muted-foreground text-sm">
			<RefreshCwIcon class="size-5 animate-spin mr-2" />
			Loading tuning configuration...
		</div>
	{:else if serverConfig}
		<fieldset disabled={!canEdit} class="contents">
		<TrafficTuningTab
			bind:enabled={d.form.enabled}
			bind:interfaces={d.form.interfaces}
			bind:cpuMask={d.form.cpuMask}
			bind:rxRing={d.form.rxRing}
			bind:txRing={d.form.txRing}
			bind:disableEee={d.form.disableEee}
			bind:udpGroForwarding={d.form.udpGroForwarding}
			bind:rpsFlowEntries={d.form.rpsFlowEntries}
			bind:rpsFlowCnt={d.form.rpsFlowCnt}
			{availableInterfaces}
			effectiveCpuMask={status?.effective_cpu_mask}
			{detectedLan}
			detectedWan={physicalWan}
		/>
		</fieldset>
	{/if}

	<!-- Floating Save / Discard Bar -->
	<FloatingSaveBar draft={d} onSave={save} />
</div>
