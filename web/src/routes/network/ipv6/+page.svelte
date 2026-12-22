<script lang="ts">
	import { errorMessage, formatUptime } from "$lib/utils";
	import { auth } from "$lib/stores/auth.svelte";
	import * as Card from "$lib/components/ui/card";
	import { Input } from "$lib/components/ui/input";
	import { Label } from "$lib/components/ui/label";
	import { Switch } from "$lib/components/ui/switch";
	import { ipv6Pd, ipv6PdUpdate } from "$lib/api/client";
	import type { Ipv6PdConfig, Ipv6PdStatus } from "$lib/api/types";
	import { toast } from "svelte-sonner";
	import { onMount } from "svelte";
	import { createPolling } from "$lib/utils/polling";
	import { Draft } from "$lib/utils/draft.svelte";
	import FloatingSaveBar from "$lib/components/FloatingSaveBar.svelte";
	import PageHeader from "$lib/components/PageHeader.svelte";
	import StatStrip from "$lib/components/StatStrip.svelte";
	import StatusBadge from "$lib/components/StatusBadge.svelte";
	import StatusLine from "$lib/components/StatusLine.svelte";
	import NetworkIcon from "@lucide/svelte/icons/network";

	const canEdit = $derived(auth.can("config_write"));

	let status = $state<Ipv6PdStatus | null>(null);
	let failed = $state("");
	const pd = new Draft<Ipv6PdConfig>("the IPv6 prefix settings", { enabled: false, prefix_hint: 56 });

	const enabled = $derived(status?.config.enabled ?? false);
	const prefix = $derived(
		status?.delegated ? `${status.delegated.prefix}/${status.delegated.prefix_len}` : null
	);
	const expires = $derived.by(() => {
		if (!status?.delegated) return "—";
		return status.delegated.valid_secs === null ? "Never" : formatUptime(status.delegated.valid_secs);
	});

	async function load() {
		try {
			const s = await ipv6Pd();
			status = s;
			failed = "";
			pd.load(s.config);
		} catch (err) {
			// A failed poll keeps the last status.
			if (!status) failed = errorMessage(err, "the router did not answer");
		}
	}

	async function save(form: Ipv6PdConfig): Promise<Ipv6PdConfig> {
		await ipv6PdUpdate({ enabled: form.enabled, prefix_hint: Number(form.prefix_hint) });
		toast.success("IPv6 prefix settings saved");
		status = await ipv6Pd();
		return status.config;
	}

	onMount(() => {
		load();
		return createPolling(load, 5000);
	});
</script>

<svelte:head>
	<title>IPv6 Prefix — Lanforge</title>
</svelte:head>

<div class="flex flex-col gap-6 w-full">
	<PageHeader
		title="IPv6 Prefix"
		description="Where the IPv6 addresses of the LAN come from."
		icon={NetworkIcon}
	>
		{#snippet badge()}
			{#if status && !enabled}
				<StatusBadge variant="dormant" text="Off" />
			{:else if prefix}
				<StatusBadge variant="online" text="Delegated" />
			{:else if status}
				<StatusBadge variant="starting" text="No prefix yet" />
			{/if}
		{/snippet}
	</PageHeader>

	{#if failed}
		<StatusLine tone="danger" title="Could not load the IPv6 prefix settings:" text=" {failed}" />
	{:else if status?.problem}
		<StatusLine
			tone="warning"
			title="IPv6 prefix:"
			text=" {status.problem}"
			href="/system/services"
			linkLabel="Services"
		/>
	{/if}

	{#if !failed}
		<StatStrip
			items={[
				{ label: "Prefix from the ISP", value: status ? (prefix ?? (enabled ? "None" : "Not requested")) : null },
				{ label: "Expires in, unless renewed", value: status ? expires : null },
			]}
		/>

		{#if status?.lan_gua}
			<p class="text-sm text-muted-foreground">
				Router's address on the LAN:
				<span class="font-mono text-foreground break-all">{status.lan_gua}</span>{enabled
					? ""
					: ", from the operating system"}
			</p>
		{/if}

		<fieldset disabled={!canEdit || !pd.loaded} class="contents">
			<Card.Root>
				<Card.Header class="pb-3 border-b border-border/50">
					<Card.Title class="text-base font-semibold">Prefix client</Card.Title>
					<Card.Description class="text-xs">
						Asks the ISP for an IPv6 prefix (DHCPv6-PD) and gives the LAN addresses from it.
					</Card.Description>
				</Card.Header>
				<Card.Content class="p-4 flex flex-col gap-5">
					<div class="flex items-center justify-between gap-4">
						<div class="flex flex-col gap-1">
							<Label for="pd_enabled" class="text-xs font-semibold">Get the prefix from the ISP</Label>
							<p class="text-xs text-muted-foreground">
								Leave it off if the operating system (for example systemd-networkd) already does.
							</p>
						</div>
						<Switch id="pd_enabled" bind:checked={pd.form.enabled} disabled={!canEdit || !pd.loaded} />
					</div>

					{#if pd.loaded && pd.form.enabled && !enabled}
						<StatusLine tone="warning" title="Before you turn it on:">
							turn off the operating system's own prefix client, only one may ask the ISP. Devices on
							the LAN will change their IPv6 addresses once.
						</StatusLine>
					{:else if pd.loaded && !pd.form.enabled && enabled}
						<StatusLine tone="warning" title="Turning it off">
							gives the prefix back to the ISP. The LAN loses its IPv6 internet access unless the
							operating system gets a prefix.
						</StatusLine>
					{/if}

					<div class="flex flex-col gap-1.5 sm:max-w-xs">
						<Label for="pd_hint" class="text-xs font-semibold">Prefix length to ask for</Label>
						<Input
							id="pd_hint"
							type="number"
							min="32"
							max="64"
							bind:value={pd.form.prefix_hint}
							class="h-9 font-mono text-xs"
						/>
						<p class="text-xs text-muted-foreground">
							32 to 64, usually 56. Only a wish: whatever the ISP delegates is used.
						</p>
					</div>
				</Card.Content>
			</Card.Root>
		</fieldset>

		<FloatingSaveBar draft={pd} onSave={save} description="" />
	{/if}
</div>
