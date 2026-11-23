<script lang="ts">
	import { auth } from "$lib/stores/auth.svelte";
	import { onMount } from "svelte";
	import { Skeleton } from "$lib/components/ui/skeleton";
	import { toast } from "svelte-sonner";
	import { toastReconcileResult } from "../reconcile";
	import { dhcpOptionsGet, dhcpOptionsUpdate, dhcpReconcile } from "$lib/api/client";
	import { errorMessage, parseCsvList as parseList } from "$lib/utils";
	import type { DhcpOptionsConfig } from "$lib/api/types";
	import FloatingSaveBar from "$lib/components/FloatingSaveBar.svelte";
	import { Draft } from "$lib/utils/draft.svelte";

	import DhcpServerHeader from "./components/DhcpServerHeader.svelte";
	import DhcpV4OptionsCard from "./components/DhcpV4OptionsCard.svelte";
	import DhcpV6OptionsCard from "./components/DhcpV6OptionsCard.svelte";
	import DhcpNetbootCard from "./components/DhcpNetbootCard.svelte";
	import DhcpRawOptionsCard from "./components/DhcpRawOptionsCard.svelte";

	const canEdit = $derived(auth.can("config_write"));

	let loading = $state(true);
	let reconciling = $state(false);

	/** The editable options as the form shows them: lists as comma-separated text. */
	interface DhcpServerForm {
		v4Enabled: boolean;
		v4Router: string;
		v4SubnetMask: string;
		v4DnsStr: string;
		v4DomainName: string;
		v4SearchDomainsStr: string;
		v4NtpStr: string;
		v4LeaseTime: number;
		v4TftpServer: string;
		v4BootFile: string;
		v6Enabled: boolean;
		v6LeaseTime: number;
		v6DnsStr: string;
		v6SearchDomainsStr: string;
		v6NtpStr: string;
		v6BootFile: string;
		v4RawOptions: Array<{ code: number; value: string }>;
		v6RawOptions: Array<{ code: number; value: string }>;
	}

	const d = new Draft<DhcpServerForm>("the DHCP server options", {
		v4Enabled: true,
		v4Router: "",
		v4SubnetMask: "255.255.255.0",
		v4DnsStr: "",
		v4DomainName: "",
		v4SearchDomainsStr: "",
		v4NtpStr: "",
		v4LeaseTime: 86400,
		v4TftpServer: "",
		v4BootFile: "",
		v6Enabled: true,
		v6LeaseTime: 86400,
		v6DnsStr: "",
		v6SearchDomainsStr: "",
		v6NtpStr: "",
		v6BootFile: "",
		v4RawOptions: [],
		v6RawOptions: [],
	});
	const f = $derived(d.form);

	const rawList = (raw: Record<string, string> | undefined) =>
		Object.entries(raw ?? {}).map(([k, v]) => ({ code: Number(k), value: v }));

	function toForm(opts: DhcpOptionsConfig): DhcpServerForm {
		return {
			v4Enabled: opts.v4?.enabled ?? true,
			v4Router: opts.v4?.router ?? "",
			v4SubnetMask: opts.v4?.subnet_mask ?? "255.255.255.0",
			v4DnsStr: (opts.v4?.dns_servers ?? []).join(", "),
			v4DomainName: opts.v4?.domain_name ?? "",
			v4SearchDomainsStr: (opts.v4?.search_domains ?? []).join(", "),
			v4NtpStr: (opts.v4?.ntp_servers ?? []).join(", "),
			v4LeaseTime: opts.v4?.lease_time ?? 86400,
			v4TftpServer: opts.v4?.tftp_server ?? "",
			v4BootFile: opts.v4?.boot_file ?? "",
			v6Enabled: opts.v6?.enabled ?? true,
			v6LeaseTime: opts.v6?.lease_time ?? 86400,
			v6DnsStr: (opts.v6?.dns_servers ?? []).join(", "),
			v6SearchDomainsStr: (opts.v6?.search_domains ?? []).join(", "),
			v6NtpStr: (opts.v6?.ntp_servers ?? []).join(", "),
			v6BootFile: opts.v6?.boot_file ?? "",
			v4RawOptions: rawList(opts.v4?.raw_options),
			v6RawOptions: rawList(opts.v6?.raw_options),
		};
	}

	/** The options to send: the form over `base`, the daemon's current options (TFTP kept). */
	function toPayload(form: DhcpServerForm, base: DhcpOptionsConfig): DhcpOptionsConfig {
		const rawMap = (list: Array<{ code: number; value: string }>) => {
			const map: Record<number, string> = {};
			for (const opt of list) {
				if (opt.code) map[opt.code] = opt.value;
			}
			return map;
		};
		return {
			...base,
			v4: {
				...base.v4,
				enabled: form.v4Enabled,
				lease_time: Number(form.v4LeaseTime),
				router: form.v4Router.trim() || null,
				subnet_mask: form.v4SubnetMask.trim() || null,
				dns_servers: parseList(form.v4DnsStr),
				domain_name: form.v4DomainName.trim() || null,
				search_domains: parseList(form.v4SearchDomainsStr),
				ntp_servers: parseList(form.v4NtpStr),
				tftp_server: form.v4TftpServer.trim() || null,
				boot_file: form.v4BootFile.trim() || null,
				raw_options: rawMap(form.v4RawOptions),
			},
			v6: {
				...base.v6,
				enabled: form.v6Enabled,
				lease_time: Number(form.v6LeaseTime),
				dns_servers: parseList(form.v6DnsStr),
				search_domains: parseList(form.v6SearchDomainsStr),
				ntp_servers: parseList(form.v6NtpStr),
				boot_file: form.v6BootFile.trim() || null,
				raw_options: rawMap(form.v6RawOptions),
			},
		};
	}

	// Subnet Mask calculation helper
	const subnetInfo = $derived.by(() => {
		const trimmed = f.v4SubnetMask.trim();
		const parts = trimmed.split(".").map(Number);
		if (parts.length === 4 && parts.every((p) => !isNaN(p) && p >= 0 && p <= 255)) {
			const u32 =
				((parts[0] << 24) |
					(parts[1] << 16) |
					(parts[2] << 8) |
					parts[3]) >>>
				0;
			let ones = 0;
			let bit = 31;
			while (bit >= 0 && (u32 & (1 << bit)) !== 0) {
				ones++;
				bit--;
			}
			let valid = true;
			while (bit >= 0) {
				if ((u32 & (1 << bit)) !== 0) {
					valid = false;
					break;
				}
				bit--;
			}

			if (valid) {
				const totalHosts = Math.pow(2, 32 - ones);
				const usable = Math.max(0, totalHosts - 2);
				return {
					valid: true,
					cidr: `/${ones}`,
					totalHosts,
					usableHosts: usable,
				};
			}
		}
		return { valid: false, cidr: "", totalHosts: 0, usableHosts: 0 };
	});

	const humanLeaseDuration = $derived.by(() => {
		const secs = Number(f.v4LeaseTime) || 0;
		if (secs <= 0) return "invalid (needs at least 1 second)";
		const d = Math.floor(secs / 86400);
		const h = Math.floor((secs % 86400) / 3600);
		const m = Math.floor((secs % 3600) / 60);

		const parts: string[] = [];
		if (d > 0) parts.push(`${d} ${d === 1 ? "day" : "days"}`);
		if (h > 0) parts.push(`${h} ${h === 1 ? "hour" : "hours"}`);
		if (m > 0 && d === 0) parts.push(`${m} ${m === 1 ? "min" : "mins"}`);
		return parts.join(", ") || `${secs}s`;
	});

	async function loadOptions() {
		loading = true;
		try {
			d.load(toForm(await dhcpOptionsGet()));
		} catch (err) {
			toast.error(`Failed to load DHCP server options: ${errorMessage(err, String(err))}`);
		} finally {
			loading = false;
		}
	}

	// DHCP lease times are 32-bit seconds (RFC 2131 section 3.3); 0 is not a usable lease.
	function validLease(secs: number) {
		return Number.isInteger(secs) && secs >= 1 && secs <= 0xffffffff;
	}

	/** Save hook of the bar: merges into the daemon's current options (the TFTP page edits them too). */
	async function save(form: DhcpServerForm): Promise<DhcpServerForm | void> {
		if (!validLease(Number(form.v4LeaseTime))) {
			toast.error("IPv4 lease duration must be a whole number of seconds, at least 1");
			return;
		}
		if (!validLease(Number(form.v6LeaseTime))) {
			toast.error("IPv6 lease duration must be a whole number of seconds, at least 1");
			return;
		}
		await dhcpOptionsUpdate(toPayload(form, await dhcpOptionsGet()));
		toast.success("DHCP server options saved and propagated successfully");
		return toForm(await dhcpOptionsGet());
	}

	async function reconcileLeases() {
		reconciling = true;
		try {
			const res = await dhcpReconcile();
			toastReconcileResult(res);
		} catch (err) {
			toast.error(`Failed to reconcile leases: ${errorMessage(err, String(err))}`);
		} finally {
			reconciling = false;
		}
	}

	onMount(() => {
		loadOptions();
	});
</script>

<div class="flex flex-col gap-6 w-full">
	<!-- Action Header -->
	<DhcpServerHeader
		isDirty={d.dirty}
		{loading}
		{reconciling}
		onReconcile={auth.can("device_write") ? reconcileLeases : undefined}
		onRefresh={loadOptions}
	/>

	{#if loading}
		<div class="grid grid-cols-1 md:grid-cols-2 gap-6">
			<Skeleton class="h-96 rounded-lg" />
			<Skeleton class="h-96 rounded-lg" />
		</div>
	{:else}
		<fieldset disabled={!canEdit} class="contents">
		<!-- 1. PRIMARY IPv4 SERVER OPTIONS -->
		<DhcpV4OptionsCard
			bind:v4Enabled={d.form.v4Enabled}
			bind:v4Router={d.form.v4Router}
			bind:v4SubnetMask={d.form.v4SubnetMask}
			bind:v4DnsStr={d.form.v4DnsStr}
			bind:v4DomainName={d.form.v4DomainName}
			bind:v4SearchDomainsStr={d.form.v4SearchDomainsStr}
			bind:v4NtpStr={d.form.v4NtpStr}
			bind:v4LeaseTime={d.form.v4LeaseTime}
			{subnetInfo}
			{humanLeaseDuration}
		/>

		<!-- 2. PRIMARY IPv6 SERVER OPTIONS -->
		<DhcpV6OptionsCard
			bind:v6Enabled={d.form.v6Enabled}
			bind:v6LeaseTime={d.form.v6LeaseTime}
			bind:v6DnsStr={d.form.v6DnsStr}
			bind:v6SearchDomainsStr={d.form.v6SearchDomainsStr}
			bind:v6NtpStr={d.form.v6NtpStr}
		/>

		<!-- 3. PXE & NETWORK BOOT OPTIONS -->
		<DhcpNetbootCard
			bind:v4TftpServer={d.form.v4TftpServer}
			bind:v4BootFile={d.form.v4BootFile}
			bind:v6BootFile={d.form.v6BootFile}
		/>

		<!-- 4. CUSTOM RAW OPTIONS -->
		<DhcpRawOptionsCard
			bind:v4RawOptions={d.form.v4RawOptions}
			bind:v6RawOptions={d.form.v6RawOptions}
		/>
		</fieldset>
	{/if}

	{#if canEdit}
		<FloatingSaveBar
			draft={d}
			onSave={save}
			title="Unsaved DHCP Server Changes"
			description="Global options sent to every DHCP client"
			saveLabel="Save Options"
			disabled={loading}
		/>
	{/if}
</div>
