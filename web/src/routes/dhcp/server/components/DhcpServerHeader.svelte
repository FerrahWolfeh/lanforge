<script lang="ts">
	import { Button } from "$lib/components/ui/button";
	import ShieldCheckIcon from "@lucide/svelte/icons/shield-check";
	import RefreshCwIcon from "@lucide/svelte/icons/refresh-cw";

	let {
		loading = false,
		reconciling = false,
		// Reconcile is hidden when left out (the session may not do it). Saving is the save bar's.
		onReconcile,
		onRefresh = () => {},
	}: {
		loading?: boolean;
		reconciling?: boolean;
		onReconcile?: () => void;
		onRefresh?: () => void;
	} = $props();
</script>

<div class="flex flex-wrap items-center justify-end gap-2">
	{#if onReconcile}
	<Button
		variant="outline"
		size="sm"
		onclick={onReconcile}
		disabled={reconciling || loading}
		title="Check dynamic leases against the current subnet and pools, and ask devices outside them to renew"
		class="h-8 text-xs"
	>
		<ShieldCheckIcon
			class={`size-3.5 mr-1.5 ${reconciling ? "animate-spin text-primary" : "text-muted-foreground"}`}
		/>
		{reconciling ? "Checking..." : "Reconcile Leases"}
	</Button>
	{/if}

	<Button
		variant="outline"
		size="sm"
		onclick={onRefresh}
		disabled={loading || reconciling}
		class="h-8 text-xs"
	>
		<RefreshCwIcon class={`size-3.5 mr-1.5 ${loading ? "animate-spin" : ""}`} />
		Refresh
	</Button>
</div>
