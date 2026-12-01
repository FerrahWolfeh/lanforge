<script lang="ts">
	import { createTimers, errorMessage } from "$lib/utils";
	import { onDestroy } from "svelte";
	import * as Dialog from "$lib/components/ui/dialog";
	import * as Select from "$lib/components/ui/select";
	import { Input } from "$lib/components/ui/input";
	import { Button } from "$lib/components/ui/button";
	import { Label } from "$lib/components/ui/label";
	import LinkIcon from "@lucide/svelte/icons/link";
	import { toast } from "svelte-sonner";
	import { dnsAdblockUrlAdd } from "$lib/api/client";
	import type { AdblockSourceFormat } from "$lib/api/types";

	let {
		open = $bindable(false),
		groups = [],
		onAdded = () => {},
	}: {
		open?: boolean;
		/** Groups a list can be added to instead of the global layer. */
		groups?: string[];
		onAdded?: () => void;
	} = $props();

	/** "" = the global layer (every client). */
	let target = $state("");

	let name = $state("");
	let url = $state("");
	let kind = $state<"blocklist" | "allowlist">("blocklist");
	let format = $state<AdblockSourceFormat>("auto");
	let submitting = $state(false);

	// Pending follow-up refreshes, cleared on unmount.
	const { later, clear: clearTimers } = createTimers();
	onDestroy(clearTimers);

	async function handleSubmit(e: Event) {
		e.preventDefault();
		const trimmedUrl = url.trim();
		if (!trimmedUrl) {
			toast.error("Please enter a valid list URL");
			return;
		}

		if (!trimmedUrl.startsWith("http://") && !trimmedUrl.startsWith("https://")) {
			toast.error("URL must begin with http:// or https://");
			return;
		}

		submitting = true;
		try {
			const trimmedName = name.trim();
			await dnsAdblockUrlAdd(
				{
					id: null,
					name: trimmedName || null,
					url: trimmedUrl,
					kind,
					format,
				},
				target || null,
			);
			toast.success(`Added ${kind}: ${trimmedName || trimmedUrl}. Compiling rules in background...`);
			name = "";
			url = "";
			format = "auto";
			open = false;
			// The daemon loads a new source on its own (the others are only revalidated); a
			// forced reload would download every list again.
			onAdded();
			later(onAdded, 1500);
			later(onAdded, 3500);
		} catch (err) {
			toast.error(errorMessage(err, "Failed to add source URL"));
		} finally {
			submitting = false;
		}
	}
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<div class="flex items-center gap-2">
				<div class="p-2 rounded-lg bg-primary/10 text-primary">
					<LinkIcon class="size-4" />
				</div>
				<Dialog.Title>Add Filter List URL</Dialog.Title>
			</div>
			<Dialog.Description class="text-xs">
				Enter a remote URL containing adblock rules, host-formatted lists, or plain domains.
			</Dialog.Description>
		</Dialog.Header>

		<form onsubmit={handleSubmit} class="flex flex-col gap-4 py-2">
			<!-- Source Name / Label -->
			<div class="flex flex-col gap-1.5">
				<Label for="source-name" class="text-xs font-semibold">List Name / Label (Optional)</Label>
				<Input
					id="source-name"
					placeholder="e.g. StevenBlack Unified or custom-adblock"
					bind:value={name}
					class="text-xs"
				/>
				<p class="text-xs text-muted-foreground">
					Friendly identifier used in TOML configuration and dashboard views.
				</p>
			</div>

			<!-- Source URL -->
			<div class="flex flex-col gap-1.5">
				<Label for="source-url" class="text-xs font-semibold">List Source URL</Label>
				<Input
					id="source-url"
					placeholder="https://example.com/hosts.txt"
					bind:value={url}
					required
					class="font-mono text-xs"
				/>
				<p class="text-xs text-muted-foreground">
					Must be publicly accessible via HTTP/HTTPS.
				</p>
			</div>

			{#if groups.length > 0}
				<!-- Layer -->
				<div class="flex flex-col gap-1.5">
					<Label for="source-target" class="text-xs font-semibold">Applies to</Label>
					<Select.Root type="single" value={target} onValueChange={(val) => (target = val)}>
						<Select.Trigger class="w-full text-xs">
							{target ? `Group: ${target}` : "Global (every client)"}
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="" class="text-xs">Global (every client)</Select.Item>
							{#each groups as g (g)}
								<Select.Item value={g} class="text-xs font-mono">Group: {g}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
			{/if}

			<!-- List Type -->
			<div class="flex flex-col gap-1.5">
				<Label for="source-kind" class="text-xs font-semibold">List Purpose</Label>
				<Select.Root
					type="single"
					value={kind}
					onValueChange={(val) => {
						if (val === "blocklist" || val === "allowlist") kind = val;
					}}
				>
					<Select.Trigger class="w-full text-xs">
						{kind === "blocklist" ? "Blocklist (Sinkhole domains)" : "Allowlist (Whitelist exceptions)"}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="blocklist" class="text-xs">
							Blocklist (Sinkhole domains)
						</Select.Item>
						<Select.Item value="allowlist" class="text-xs">
							Allowlist (Whitelist exceptions)
						</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<!-- List Format -->
			<div class="flex flex-col gap-1.5">
				<Label for="source-format" class="text-xs font-semibold">List Format</Label>
				<Select.Root
					type="single"
					value={format}
					onValueChange={(val) => {
						if (
							val === "auto" ||
							val === "adblock" ||
							val === "hosts" ||
							val === "domains" ||
							val === "wildcard_domains"
						) {
							format = val;
						}
					}}
				>
					<Select.Trigger class="w-full text-xs">
						{#if format === "auto"}
							Auto-detect (Recommended)
						{:else if format === "adblock"}
							Adblock Syntax (||domain^, @@, $important)
						{:else if format === "hosts"}
							Standard Hosts (0.0.0.0 domain)
						{:else if format === "domains"}
							Plain Domains (one domain per line)
						{:else if format === "wildcard_domains"}
							Wildcard Domains (*.domain or .domain)
						{/if}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="auto" class="text-xs">
							Auto-detect (Recommended)
						</Select.Item>
						<Select.Item value="adblock" class="text-xs">
							Adblock Syntax (||domain^, @@, $important)
						</Select.Item>
						<Select.Item value="hosts" class="text-xs">
							Standard Hosts (0.0.0.0 domain)
						</Select.Item>
						<Select.Item value="domains" class="text-xs">
							Plain Domains (one domain per line)
						</Select.Item>
						<Select.Item value="wildcard_domains" class="text-xs">
							Wildcard Domains (*.domain or .domain)
						</Select.Item>
					</Select.Content>
				</Select.Root>
				<p class="text-xs text-muted-foreground">
					Auto-detection inspects headers and content during download.
				</p>
			</div>

			<Dialog.Footer class="pt-2">
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={() => (open = false)}
					disabled={submitting}
				>
					Cancel
				</Button>
				<Button type="submit" size="sm" disabled={submitting}>
					{#if submitting}
						Adding...
					{:else}
						Add Source
					{/if}
				</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>
