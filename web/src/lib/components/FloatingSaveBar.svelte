<script lang="ts" generics="T extends object">
	import { fly } from "svelte/transition";
	import { cubicOut } from "svelte/easing";
	import { Portal } from "bits-ui";
	import { toast } from "svelte-sonner";
	import { Button } from "$lib/components/ui/button";
	import type { Draft } from "$lib/utils/draft.svelte";
	import RotateCcwIcon from "@lucide/svelte/icons/rotate-ccw";
	import SaveIcon from "@lucide/svelte/icons/save";
	import RefreshCwIcon from "@lucide/svelte/icons/refresh-cw";
	import type { Component } from "svelte";

	interface Props {
		/** The page's settings: the bar shows while it differs from what was loaded. */
		draft: Draft<T>;
		/** Applies the form (see `Draft.save`); resolve to the reloaded form to re-sync. */
		onSave: (form: T) => Promise<T | void>;
		/** Hides the bar while the page shows its own dialog for the change. */
		hidden?: boolean;
		disabled?: boolean;
		title?: string;
		description?: string;
		saveLabel?: string;
		savingLabel?: string;
		discardLabel?: string;
		saveIcon?: Component<Record<string, unknown>>;
	}

	let {
		draft,
		onSave,
		hidden = false,
		disabled = false,
		title = "",
		description = "Review and apply to commit new parameters to the daemon",
		saveLabel = "Save & Apply",
		savingLabel = "Saving...",
		discardLabel = "Discard",
		saveIcon: CustomSaveIcon,
	}: Props = $props();

	const displayTitle = $derived(
		title || `${draft.changes} unsaved change${draft.changes === 1 ? "" : "s"}`
	);

	function discard() {
		draft.discard();
		toast.info("Changes discarded");
	}
</script>

{#if draft.dirty && !hidden}
	<Portal>
		<div
			transition:fly={{ y: 24, duration: 220, easing: cubicOut }}
			class="fixed bottom-4 left-1/2 -translate-x-1/2 z-50 flex items-center justify-between p-3 sm:p-3.5 rounded-lg border bg-card/95 backdrop-blur-md border-primary/40 gap-4 w-[92vw] max-w-3xl pointer-events-auto"
		>
			<div class="flex items-center gap-2.5 min-w-0">
				<span class="relative flex size-2.5 shrink-0">
					<span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-warning opacity-75"></span>
					<span class="relative inline-flex rounded-full size-2.5 bg-warning"></span>
				</span>
				<div class="flex flex-col sm:flex-row sm:items-center sm:gap-2 truncate">
					<span class="text-xs font-semibold text-foreground truncate">
						{displayTitle}
					</span>
					{#if description}
						<span class="text-xs text-muted-foreground hidden sm:inline truncate">
							{description}
						</span>
					{/if}
				</div>
			</div>

			<div class="flex items-center gap-2 shrink-0">
				<Button
					variant="outline"
					size="sm"
					onclick={discard}
					disabled={draft.saving || disabled}
					class="h-8 text-xs transition-transform duration-150 active:scale-95 transform-gpu cursor-pointer"
				>
					<RotateCcwIcon class="size-3.5" data-icon="inline-start" />
					{discardLabel}
				</Button>

				<Button
					variant="default"
					size="sm"
					onclick={() => draft.save(onSave)}
					disabled={draft.saving || disabled}
					class="h-8 text-xs transition-all duration-150 active:scale-95 transform-gpu cursor-pointer"
				>
					{#if draft.saving}
						<RefreshCwIcon class="animate-spin size-3.5" data-icon="inline-start" />
						{savingLabel}
					{:else}
						{#if CustomSaveIcon}
							<CustomSaveIcon class="size-3.5" data-icon="inline-start" />
						{:else}
							<SaveIcon class="size-3.5" data-icon="inline-start" />
						{/if}
						{saveLabel}
					{/if}
				</Button>
			</div>
		</div>
	</Portal>
{/if}
