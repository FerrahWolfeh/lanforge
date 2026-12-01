<script lang="ts">
import { errorMessage } from "$lib/utils";
	import { auth } from "$lib/stores/auth.svelte";
	import * as Tabs from "$lib/components/ui/tabs";
	import { Button } from "$lib/components/ui/button";
	import {
		pppoeStatus,
		pppoeConfig,
		pppoeUpdateConfig,
		pppoeReconnect,
		pppoeDisconnect,
		getSetupStatus,
	} from "$lib/api/client";
	import type {
		PppoeConfig,
		PppoeStatusResponse,
		AuthMethod,
		NetworkInterfaceInfo,
	} from "$lib/api/types";
	import { toast } from "svelte-sonner";
	import { onMount } from "svelte";
	import { createPolling } from "$lib/utils/polling";

	import PlugZapIcon from "@lucide/svelte/icons/plug-zap";
	import RefreshCwIcon from "@lucide/svelte/icons/refresh-cw";
	import PlayIcon from "@lucide/svelte/icons/play";
	import XCircleIcon from "@lucide/svelte/icons/x-circle";

	import PppoeStatsCards from "./components/PppoeStatsCards.svelte";
	import PppoeConnectionTab from "./components/PppoeConnectionTab.svelte";
	import PppoeTimersTab from "./components/PppoeTimersTab.svelte";
	import FloatingSaveBar from "$lib/components/FloatingSaveBar.svelte";
	import { Draft } from "$lib/utils/draft.svelte";
	import PageHeader from "$lib/components/PageHeader.svelte";
	import StatusBadge from "$lib/components/StatusBadge.svelte";

	import StopImpactDialog from "$lib/components/StopImpactDialog.svelte";
	let stopDialog = $state<StopImpactDialog>();

	// The config holds the PPPoE password: reading it, saving and dialing need config_write.
	const canEdit = $derived(auth.can("config_write"));

	// Page state
	let status = $state<PppoeStatusResponse | null>(null);
	let config = $state<PppoeConfig | null>(null);
	let loading = $state(true);
	let reconnecting = $state(false);
	let disconnecting = $state(false);
	let availableInterfaces = $state<NetworkInterfaceInfo[]>([]);
	let activeTab = $state("connection");

	// Derived list of selectable interfaces ensuring currently selected iface is present
	let interfaceOptions = $derived.by(() => {
		const list = [...availableInterfaces];
		if (form.wanIface && !list.some((i) => i.name === form.wanIface)) {
			list.unshift({
				name: form.wanIface,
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

	/** The editable fields, as the form shows them (empty strings for unset names). */
	interface PppoeForm {
		enabled: boolean;
		wanIface: string;
		username: string;
		password: string;
		auth: AuthMethod;
		serviceName: string;
		acName: string;
		mru: number;
		echoInterval: number;
		echoMaxFailures: number;
		reconnectDelay: number;
		sendPadt: boolean;
		padiRetries: number;
		padiTimeout: number;
		probeEnabled: boolean;
		probeTargetIp: string;
		probeSenderIp: string;
		probeIface: string;
		probeTimeoutMs: number;
		probePollIntervalSecs: number;
		probeMaxWaitSecs: number;
	}

	const pp = new Draft<PppoeForm>("the PPPoE configuration", {
		enabled: false,
		wanIface: "eth1",
		username: "",
		password: "",
		auth: "chap_md5",
		serviceName: "",
		acName: "",
		mru: 1492,
		echoInterval: 20,
		echoMaxFailures: 5,
		reconnectDelay: 10,
		sendPadt: true,
		padiRetries: 5,
		padiTimeout: 3,
		probeEnabled: false,
		probeTargetIp: "192.168.1.1",
		probeSenderIp: "",
		probeIface: "",
		probeTimeoutMs: 1000,
		probePollIntervalSecs: 2,
		probeMaxWaitSecs: 10,
	});
	const form = $derived(pp.form);

	function toForm(c: PppoeConfig): PppoeForm {
		const rawAuth = String(c.auth || "chap_md5").toLowerCase();
		const tp = c.terminal_probe;
		return {
			enabled: c.enabled,
			wanIface: c.wan_iface || availableInterfaces[0]?.name || "eth1",
			username: c.username,
			password: c.password,
			auth: (rawAuth === "chapmd5" ? "chap_md5" : rawAuth) as AuthMethod,
			serviceName: c.service_name ?? "",
			acName: c.ac_name ?? "",
			mru: c.mru,
			echoInterval: c.lcp_echo_interval_secs,
			echoMaxFailures: c.lcp_echo_max_failures,
			reconnectDelay: c.reconnect_delay_secs,
			sendPadt: c.send_padt_on_shutdown,
			padiRetries: c.discovery_padi_retries,
			padiTimeout: c.discovery_padi_timeout_secs,
			probeEnabled: tp?.enabled ?? false,
			probeTargetIp: tp?.target_ip ?? "192.168.1.1",
			probeSenderIp: tp?.sender_ip ?? "",
			probeIface: tp?.iface ?? "",
			probeTimeoutMs: tp?.timeout_ms ?? 1000,
			probePollIntervalSecs: tp?.poll_interval_secs ?? 2,
			probeMaxWaitSecs: tp?.max_wait_secs ?? 10,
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
				pppoeStatus().catch(() => null),
				canEdit && withConfig ? pppoeConfig().catch(() => null) : Promise.resolve(null),
				fetchSetup ? getSetupStatus().catch(() => null) : Promise.resolve(null),
			]);
			status = s;

			if (setupRes?.interfaces) {
				availableInterfaces = setupRes.interfaces;
			}

			if (c) {
				configLoadedAt = Date.now();
				config = c;
				pp.load(toForm(c));
			}
		} catch {
			if (!silent) toast.error("Failed to load PPPoE configuration");
		} finally {
			if (!silent) loading = false;
		}
	}

	// An empty field takes the default; anything typed is sent as is, so the daemon refuses a
	// value it cannot run on (with its reason) instead of the form swapping it silently.
	const num = (value: unknown, fallback: number): number =>
		value === null || value === undefined || value === "" ? fallback : Number(value);

	/** Save hook of the bar: sends the form, then reloads it from the daemon. */
	async function save(f: PppoeForm): Promise<PppoeForm | void> {
		// 0 turns the LCP keepalive off in the daemon; that stays a config-file-only choice.
		if (num(f.echoInterval, 20) < 1 || num(f.echoMaxFailures, 5) < 1) {
			toast.error(
				"LCP echo interval and max failures must be at least 1 (0 = off is set in the config file)",
			);
			return;
		}
		const payload: PppoeConfig = {
			enabled: f.enabled,
			wan_iface: f.wanIface.trim(),
			username: f.username.trim(),
			password: f.password,
			service_name: f.serviceName.trim() ? f.serviceName.trim() : null,
			ac_name: f.acName.trim() ? f.acName.trim() : null,
			auth: f.auth,
			mru: num(f.mru, 1492),
			lcp_echo_interval_secs: num(f.echoInterval, 20),
			lcp_echo_max_failures: num(f.echoMaxFailures, 5),
			reconnect_delay_secs: num(f.reconnectDelay, 10),
			send_padt_on_shutdown: f.sendPadt,
			discovery_padi_retries: num(f.padiRetries, 5),
			discovery_padi_timeout_secs: num(f.padiTimeout, 3),
			terminal_probe: {
				enabled: f.probeEnabled,
				target_ip: f.probeTargetIp.trim() || "192.168.1.1",
				sender_ip: f.probeSenderIp.trim() ? f.probeSenderIp.trim() : null,
				iface: f.probeIface.trim() ? f.probeIface.trim() : null,
				timeout_ms: num(f.probeTimeoutMs, 1000),
				poll_interval_secs: num(f.probePollIntervalSecs, 2),
				max_wait_secs: num(f.probeMaxWaitSecs, 10),
			},
			nftables: config?.nftables ?? {
				enabled: true,
				table_name: "lanforge_pppoe",
				flow_offload: true,
				mss_clamping: true,
				bypass_dns: true,
				bypass_vowifi: true,
				masquerade: true,
				lan_ifaces: [],
			},
		};

		await pppoeUpdateConfig(payload);
		toast.success("PPPoE configuration saved and reloaded");
		const c = await pppoeConfig();
		configLoadedAt = Date.now();
		config = c;
		return toForm(c);
	}

	async function handleConnectOrReconnect() {
		reconnecting = true;
		try {
			await pppoeReconnect();
			toast.success(
				status?.state === "connected"
					? "PPPoE reconnection triggered"
					: "PPPoE connection initiated",
			);
			await loadAll(true);
		} catch {
			toast.error("Failed to trigger PPPoE connection");
		} finally {
			reconnecting = false;
		}
	}

	async function handleDisconnect() {
		try {
			if (!(await stopDialog?.confirmStop("pppoe"))) return;
		} catch (err) {
			toast.error(`Could not check what disconnecting affects: ${err instanceof Error ? err.message : String(err)}`);
			return;
		}
		disconnecting = true;
		try {
			await pppoeDisconnect();
			toast.success("PPPoE disconnection triggered");
			await loadAll(true);
		} catch {
			toast.error("Failed to disconnect PPPoE session");
		} finally {
			disconnecting = false;
		}
	}

	onMount(() => {
		loadAll();
		const stopPolling = createPolling(
			() => loadAll(true, Date.now() - configLoadedAt >= CONFIG_REFRESH_MS),
			4000
		);
		return () => {
			stopPolling();
		};
	});
</script>

<div class="flex flex-col gap-6 w-full">
	<!-- Page Header -->
	<PageHeader
		title="PPPoE WAN"
		description="The internet connection: login, session and link settings."
		icon={PlugZapIcon}
	>
		{#snippet badge()}
			{#if status?.state === "connected"}
				<StatusBadge
					variant="online"
					showDot={true}
					pulse={true}
					text="Connected"
				/>
			{:else if status?.state === "reconnecting"}
				<StatusBadge
					variant="starting"
					showDot={true}
					pulse={true}
					text="Reconnecting"
				/>
			{:else if status?.state === "authenticating"}
				<StatusBadge
					variant="warning"
					showDot={true}
					pulse={true}
					text="Authenticating"
				/>
			{:else if status?.state === "discovering"}
				<StatusBadge
					variant="starting"
					showDot={true}
					pulse={true}
					text="Discovering BNG"
				/>
			{:else if status?.state === "waiting_for_carrier"}
				<StatusBadge
					variant="warning"
					showDot={true}
					pulse={true}
					text="Waiting for Carrier"
				/>
			{:else if status?.state === "waiting_for_terminal"}
				<StatusBadge
					variant="warning"
					showDot={true}
					pulse={true}
					text="Waiting for ONT"
				/>
			{:else}
				<StatusBadge
					variant="dormant"
					text="Disconnected"
				/>
			{/if}
		{/snippet}

		{#snippet actions()}
			<Button
				variant="outline"
				size="sm"
				onclick={() => loadAll()}
				disabled={loading}
				class="h-8 text-xs gap-1.5 transition-transform duration-150 active:scale-95 transform-gpu"
			>
				<RefreshCwIcon class={loading ? "animate-spin size-3.5" : "size-3.5"} data-icon="inline-start" />
				<span>Refresh</span>
			</Button>

			{#if canEdit}
			<Button
				variant={status?.state === "connected" ? "outline" : "default"}
				size="sm"
				onclick={handleConnectOrReconnect}
				disabled={reconnecting || loading}
				class="h-8 text-xs gap-1.5 transition-transform duration-150 active:scale-95 transform-gpu"
			>
				{#if reconnecting}
					<RefreshCwIcon class="animate-spin size-3.5" data-icon="inline-start" />
					<span>Connecting...</span>
				{:else if status?.state === "connected"}
					<RefreshCwIcon class="size-3.5" data-icon="inline-start" />
					<span>Reconnect</span>
				{:else}
					<PlayIcon class="size-3.5" data-icon="inline-start" />
					<span>Connect</span>
				{/if}
			</Button>

			<Button
				variant="destructive"
				size="sm"
				onclick={handleDisconnect}
				disabled={disconnecting || loading || status?.state === "disconnected"}
				class="h-8 text-xs gap-1.5 transition-transform duration-150 active:scale-95 transform-gpu"
			>
				{#if disconnecting}
					<RefreshCwIcon class="animate-spin size-3.5" data-icon="inline-start" />
					<span>Disconnecting...</span>
				{:else}
					<XCircleIcon class="size-3.5" data-icon="inline-start" />
					<span>Disconnect</span>
				{/if}
			</Button>
			{/if}
		{/snippet}
	</PageHeader>

	<!-- Top Stats Overview Grid -->
	<PppoeStatsCards
		{status}
		{config}
		formWanIface={form.wanIface}
		formAuth={form.auth}
		formServiceName={form.serviceName}
	/>

	{#if !canEdit}
		<p class="text-xs text-muted-foreground">
			The PPPoE configuration holds the account password: viewing or changing it needs configuration access.
		</p>
	{:else}
	<!-- Configuration Tabs -->
	<Tabs.Root bind:value={activeTab} class="w-full">
		<Tabs.List class="flex w-full overflow-x-auto justify-start sm:inline-flex sm:w-auto p-1 mb-4 no-scrollbar">
			<Tabs.Trigger value="connection">Uplink & Credentials</Tabs.Trigger>
			<Tabs.Trigger value="timers">Parameters & Timers</Tabs.Trigger>
		</Tabs.List>

		<Tabs.Content value="connection">
			<PppoeConnectionTab
				bind:formEnabled={pp.form.enabled}
				bind:formWanIface={pp.form.wanIface}
				bind:formAuth={pp.form.auth}
				bind:formUsername={pp.form.username}
				bind:formPassword={pp.form.password}
				bind:formServiceName={pp.form.serviceName}
				bind:formAcName={pp.form.acName}
				{interfaceOptions}
				bind:formProbeEnabled={pp.form.probeEnabled}
				bind:formProbeTargetIp={pp.form.probeTargetIp}
				bind:formProbeSenderIp={pp.form.probeSenderIp}
				bind:formProbeIface={pp.form.probeIface}
				bind:formProbeTimeoutMs={pp.form.probeTimeoutMs}
				bind:formProbePollIntervalSecs={pp.form.probePollIntervalSecs}
				bind:formProbeMaxWaitSecs={pp.form.probeMaxWaitSecs}
			/>
		</Tabs.Content>

		<Tabs.Content value="timers">
			<PppoeTimersTab
				bind:formMru={pp.form.mru}
				bind:formEchoInterval={pp.form.echoInterval}
				bind:formEchoMaxFailures={pp.form.echoMaxFailures}
				bind:formReconnectDelay={pp.form.reconnectDelay}
				bind:formSendPadt={pp.form.sendPadt}
				bind:formPadiRetries={pp.form.padiRetries}
				bind:formPadiTimeout={pp.form.padiTimeout}
			/>
		</Tabs.Content>
	</Tabs.Root>

	<!-- Floating GPU-Accelerated Save/Discard Action Island -->
	<FloatingSaveBar
		draft={pp}
		onSave={save}
		title="Unsaved PPPoE Changes"
		description="Configuration differs from active runtime parameters"
		saveLabel="Save Configuration"
		disabled={loading}
	/>
	{/if}
</div>

<StopImpactDialog bind:this={stopDialog} />
