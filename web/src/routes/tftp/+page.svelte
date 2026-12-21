<script lang="ts">
	import { createTimers, errorMessage } from "$lib/utils";
	import { auth } from "$lib/stores/auth.svelte";
	import { onDestroy, onMount } from "svelte";
	import { Button } from "$lib/components/ui/button";
	import RefreshCwIcon from "@lucide/svelte/icons/refresh-cw";
	import { toast } from "svelte-sonner";
	import HelpPopover from "$lib/components/HelpPopover.svelte";
	import HardDriveDownloadIcon from "@lucide/svelte/icons/hard-drive-download";
	import PageHeader from "$lib/components/PageHeader.svelte";
	import StatusBadge from "$lib/components/StatusBadge.svelte";
	import FloatingSaveBar from "$lib/components/FloatingSaveBar.svelte";
	import { Draft } from "$lib/utils/draft.svelte";

	import TftpVitalsCards from "./components/TftpVitalsCards.svelte";
	import TftpServerCard from "./components/TftpServerCard.svelte";
	import TftpNetbootCard from "./components/TftpNetbootCard.svelte";

	import {
		dhcpOptionsGet,
		dhcpOptionsUpdate,
		status as getSystemStatus,
		serviceBanners,
		controlService,
	} from "$lib/api/client";
	import type {
		DhcpOptionsConfig,
		StatusResponse,
		ServiceBanner,
	} from "$lib/api/types";

	import StopImpactDialog from "$lib/components/StopImpactDialog.svelte";
	let stopDialog = $state<StopImpactDialog>();

	// The TFTP and PXE settings are written through the DHCP options (config_write).
	const canEdit = $derived(auth.can("config_write"));

	let loading = $state(true);
	let serviceActionLoading = $state<string | null>(null);

	let systemStatus = $state<StatusResponse | null>(null);
	let tftpBanner = $state<ServiceBanner | null>(null);

	function findTftpBanner(banners: ServiceBanner[]): ServiceBanner | null {
		return (
			banners.find((b) => b.id?.toLowerCase() === "tftp" || b.name.toLowerCase().includes("tftp")) ?? null
		);
	}

	/** The TFTP server and its DHCP boot options (66/67), as the form shows them. */
	interface TftpForm {
		enabled: boolean;
		listenAddr: string;
		rootDir: string;
		blockSize: number;
		timeoutSecs: number;
		maxRetries: number;
		dhcpV4TftpServer: string;
		dhcpV4BootFile: string;
		dhcpV6BootFile: string;
	}

	const d = new Draft<TftpForm>("the TFTP configuration", {
		enabled: false,
		listenAddr: "0.0.0.0:69",
		rootDir: "/var/lib/lanforge/tftp",
		blockSize: 512,
		timeoutSecs: 5,
		maxRetries: 3,
		dhcpV4TftpServer: "",
		dhcpV4BootFile: "",
		dhcpV6BootFile: "",
	});
	const f = $derived(d.form);

	function toForm(opts: DhcpOptionsConfig): TftpForm {
		const tftp = opts.tftp;
		return {
			enabled: tftp?.enabled ?? false,
			listenAddr: tftp?.listen_addr || "0.0.0.0:69",
			rootDir: tftp?.root_dir || "/var/lib/lanforge/tftp",
			blockSize: tftp?.block_size ?? 512,
			timeoutSecs: tftp?.timeout ?? 5,
			maxRetries: tftp?.max_retries ?? 3,
			dhcpV4TftpServer: opts.v4?.tftp_server || "",
			dhcpV4BootFile: opts.v4?.boot_file || "",
			dhcpV6BootFile: opts.v6?.boot_file || "",
		};
	}

	function intIssue(value: number, min: number, max: number) {
		const n = Number(value);
		return Number.isInteger(n) && n >= min && n <= max ? null : `Enter a whole number from ${min} to ${max}`;
	}

	// RFC 2348 limits block size to 8..65464; timeout and retries follow the server limits.
	const tftpIssues = $derived({
		blockSize: intIssue(f.blockSize, 8, 65464),
		timeoutSecs: intIssue(f.timeoutSecs, 1, 60),
		maxRetries: intIssue(f.maxRetries, 1, 10),
	});

	async function loadAllData() {
		loading = true;
		try {
			const [optsRes, sysRes, bannersRes] = await Promise.allSettled([
				dhcpOptionsGet(),
				getSystemStatus(),
				serviceBanners(),
			]);

			if (optsRes.status === "rejected") {
				toast.error(`Failed to load TFTP settings: ${errorMessage(optsRes.reason, "unknown error")}`);
			}
			if (sysRes.status === "rejected") {
				toast.error(`Failed to load system status: ${errorMessage(sysRes.reason, "unknown error")}`);
			}
			if (bannersRes.status === "rejected") {
				toast.error(`Failed to load service status: ${errorMessage(bannersRes.reason, "unknown error")}`);
			}

			if (optsRes.status === "fulfilled") {
				d.load(toForm(optsRes.value));
			}
			if (sysRes.status === "fulfilled") {
				systemStatus = sysRes.value;
			}

			if (bannersRes.status === "fulfilled") {
				tftpBanner = findTftpBanner(bannersRes.value);
			}
		} catch (err: unknown) {
			const msg = err instanceof Error ? err.message : "Failed to load TFTP data.";
			toast.error(`Failed to load TFTP configuration: ${msg}`);
		} finally {
			loading = false;
		}
	}

	/** Save hook of the bar: merges into the daemon's current options (the DHCP page edits them too). */
	async function save(form: TftpForm): Promise<TftpForm | void> {
		const issue = tftpIssues.blockSize ?? tftpIssues.timeoutSecs ?? tftpIssues.maxRetries;
		if (issue) {
			toast.error("Fix the highlighted TFTP transmission settings before saving");
			return;
		}
		const base = await dhcpOptionsGet();
		await dhcpOptionsUpdate({
			...base,
			tftp: {
				enabled: form.enabled,
				listen_addr: form.listenAddr.trim() || "0.0.0.0:69",
				// Set in lanforge.toml only: the daemon refuses a change.
				root_dir: base.tftp.root_dir,
				block_size: Number(form.blockSize),
				timeout: Number(form.timeoutSecs),
				max_retries: Number(form.maxRetries),
			},
			v4: {
				...base.v4,
				tftp_server: form.dhcpV4TftpServer.trim() || null,
				boot_file: form.dhcpV4BootFile.trim() || null,
			},
			v6: {
				...base.v6,
				boot_file: form.dhcpV6BootFile.trim() || null,
			},
		});
		toast.success("TFTP and PXE server settings saved successfully");

		// Refresh banners to sync state
		later(async () => {
			try {
				tftpBanner = findTftpBanner(await serviceBanners());
			} catch {
				// non-critical
			}
		}, 750);
		return toForm(await dhcpOptionsGet());
	}

	// Pending banner refreshes, cleared on unmount.
	const { later, clear: clearTimers } = createTimers();
	onDestroy(clearTimers);

	async function handleServiceControl(action: "Start" | "Stop" | "Restart") {
		if (action === "Stop") {
			try {
				if (!(await stopDialog?.confirmStop("tftp"))) return;
			} catch (err) {
				toast.error(`Could not check what stopping '${"tftp"}' affects: ${err instanceof Error ? err.message : String(err)}`);
				return;
			}
		}
		serviceActionLoading = action;
		try {
			await controlService("tftp", action);
			toast.success(`TFTP service received ${action.toLowerCase()} command`);
			later(async () => {
				try {
					tftpBanner = findTftpBanner(await serviceBanners());
				} catch {
					// non-critical
				} finally {
					serviceActionLoading = null;
				}
			}, 750);
		} catch (err: unknown) {
			serviceActionLoading = null;
			const msg = err instanceof Error ? err.message : "Unknown error";
			toast.error(`Failed to execute ${action.toLowerCase()} on TFTP service: ${msg}`);
		}
	}

	function useLanforgeIp() {
		const ip = systemStatus?.network?.lan_ipv4;
		if (ip) {
			d.form.dhcpV4TftpServer = ip;
			toast.success(`Option 66 set to Lanforge IP: ${ip}`);
		} else {
			toast.error("Lanforge LAN IPv4 address unavailable in system status");
		}
	}

	onMount(loadAllData);

	const serviceState = $derived(tftpBanner?.state?.toLowerCase() ?? (f.enabled ? "active" : "inactive"));
	const isServiceActive = $derived(serviceState === "active" || serviceState === "online");
</script>

<svelte:head>
	<title>TFTP Server — Lanforge</title>
</svelte:head>

<div class="flex flex-col gap-6">
	<!-- Page Header -->
	<PageHeader
		title="TFTP Server"
		description="Serves boot files to devices that start from the network (PXE)."
		icon={HardDriveDownloadIcon}
	>
		{#snippet badge()}
			<StatusBadge
				variant={isServiceActive ? "online" : "dormant"}
				text={serviceState}
				showDot
			/>
			<HelpPopover
				title="TFTP Netboot Setup"
				description="TFTP (Trivial File Transfer Protocol) server for PXE/UEFI network boot and automated operating system provisioning."
			>
				{#snippet children()}
					<div class="flex flex-col gap-2.5 text-xs text-muted-foreground">
						<div class="flex flex-col gap-0.5 border-l-2 border-primary/50 pl-2">
							<span class="font-semibold text-foreground">1. Root Directory</span>
							<span>Copy kernels or bootloaders (e.g. <code class="text-foreground">ipxe.efi</code>) to <code class="text-foreground">{f.rootDir}</code>.</span>
						</div>
						<div class="flex flex-col gap-0.5 border-l-2 border-primary/50 pl-2">
							<span class="font-semibold text-foreground">2. Active Daemon</span>
							<span>Enable the TFTP server. Ensure UDP port 69 is accessible.</span>
						</div>
						<div class="flex flex-col gap-0.5 border-l-2 border-primary/50 pl-2">
							<span class="font-semibold text-foreground">3. DHCP Options 66 & 67</span>
							<span>Option 66 points to the Lanforge IP and Option 67 specifies the NBP executable.</span>
						</div>
						<div class="flex flex-col gap-0.5 border-l-2 border-primary/50 pl-2">
							<span class="font-semibold text-foreground">4. PXE Client Boot</span>
							<span>BIOS/UEFI clients configured for network boot will load the bootloader automatically.</span>
						</div>
					</div>
				{/snippet}
			</HelpPopover>
		{/snippet}

		{#snippet actions()}
			<Button
				variant="outline"
				size="sm"
				class="cursor-pointer"
				onclick={loadAllData}
				disabled={loading}
			>
				<RefreshCwIcon
					data-icon="inline-start"
					class={loading ? "animate-spin" : ""}
				/>
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Vitals / Stat Cards -->
	<TftpVitalsCards
		{loading}
		{isServiceActive}
		{serviceState}
		enabled={f.enabled}
		listenAddr={f.listenAddr}
		rootDir={f.rootDir}
		{serviceActionLoading}
		onServiceControl={auth.can("admin") ? handleServiceControl : undefined}
	/>

	<!-- Main Workspace Grid: TFTP Server Config (Col 1) + DHCP PXE Integration (Col 2) -->
	<fieldset disabled={!canEdit} class="contents">
	<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
		<TftpServerCard
			{loading}
			bind:enabled={d.form.enabled}
			rootDir={d.form.rootDir}
			bind:listenAddr={d.form.listenAddr}
			bind:blockSize={d.form.blockSize}
			bind:timeoutSecs={d.form.timeoutSecs}
			bind:maxRetries={d.form.maxRetries}
			issues={tftpIssues}
		/>

		<TftpNetbootCard
			{loading}
			bind:dhcpV4TftpServer={d.form.dhcpV4TftpServer}
			bind:dhcpV4BootFile={d.form.dhcpV4BootFile}
			bind:dhcpV6BootFile={d.form.dhcpV6BootFile}
			lanIpv4={systemStatus?.network?.lan_ipv4}
			onUseLanforgeIp={useLanforgeIp}
		/>
	</div>
	</fieldset>
</div>

{#if canEdit}
	<FloatingSaveBar
		draft={d}
		onSave={save}
		title="Unsaved TFTP Changes"
		description="TFTP server and DHCP boot options 66/67"
		saveLabel="Save Changes"
		disabled={loading}
	/>
{/if}

<StopImpactDialog bind:this={stopDialog} />
