<script lang="ts">
	import { formatNumber } from "$lib/utils";
	import * as Card from "$lib/components/ui/card";
	import { Badge } from "$lib/components/ui/badge";
	import { Skeleton } from "$lib/components/ui/skeleton";
	import * as Empty from "$lib/components/ui/empty";
	import UsersIcon from "@lucide/svelte/icons/users";
	import type { DnsAnalyticsResponse } from "$lib/api/types";

	let {
		loading = true,
		analyticsData = null,
	}: {
		loading?: boolean;
		analyticsData?: DnsAnalyticsResponse | null;
	} = $props();

	const topClientsList = $derived(analyticsData?.top_clients ?? []);

	const maxClientQueries = $derived.by(() => {
		if (topClientsList.length === 0) return 1;
		return Math.max(1, ...topClientsList.map((c) => c.count));
	});

	const totalClientQueries = $derived.by(() => {
		if (topClientsList.length === 0) return 1;
		return topClientsList.reduce((acc, c) => acc + c.count, 0);
	});
</script>

<Card.Root class="flex flex-col overflow-hidden">
	<Card.Header class="pb-3 border-b border-border/50">
		<div class="flex items-center justify-between">
			<div class="flex items-center gap-2">
				<UsersIcon class="size-4 text-success" />
				<Card.Title class="text-base">Top DNS Clients</Card.Title>
			</div>
			<div class="flex items-center gap-2.5">
				<div class="hidden sm:flex items-center gap-2 text-xs font-mono text-muted-foreground">
					<span class="flex items-center gap-1">
						<span class="size-1.5 rounded-full bg-success"></span> Resolved
					</span>
					<span class="flex items-center gap-1">
						<span class="size-1.5 rounded-full bg-danger"></span> Blocked
					</span>
				</div>
				<Badge variant="outline" class="text-xs font-mono">
					{topClientsList.length} Active Clients
				</Badge>
			</div>
		</div>
	</Card.Header>
	<Card.Content class="p-4">
		{#if loading}
			<div class="flex flex-col gap-3">
				{#each { length: 5 } as _, i (i)}
					<Skeleton class="h-10 w-full" />
				{/each}
			</div>
		{:else if topClientsList.length === 0}
			<Empty.Root class="py-8">
				<Empty.Header>
					<Empty.Media>
						<UsersIcon class="size-8 text-muted-foreground/40" />
					</Empty.Media>
					<Empty.Title>No Client Activity Recorded</Empty.Title>
					<Empty.Description>
						Active LAN client queries will appear here
						automatically.
					</Empty.Description>
				</Empty.Header>
			</Empty.Root>
		{:else}
			<div class="flex flex-col gap-3 max-h-[380px] overflow-y-auto pr-1">
				{#each topClientsList as client, i (client.ip + i)}
					{@const blocked = client.blocked_count ?? 0}
					{@const allowed = Math.max(0, client.count - blocked)}
					{@const pct = Math.round(
						(client.count / Math.max(1, totalClientQueries)) * 100,
					)}
					{@const blockedPct = client.count > 0 ? Math.round((blocked / client.count) * 100) : 0}
					{@const allowedBarPct = Math.round((allowed / maxClientQueries) * 100)}
					{@const blockedBarPct = Math.round((blocked / maxClientQueries) * 100)}
					<div
						class="flex flex-col gap-1.5 p-2.5 rounded-lg bg-muted/20 hover:bg-muted/40 transition-colors border border-border/40"
					>
						<div class="flex items-center justify-between gap-2">
							<div class="flex items-center gap-2.5 min-w-0">
								<div
									class="flex size-7 shrink-0 items-center justify-center rounded-md border bg-success/10 border-success/20 text-success font-mono text-xs font-bold"
								>
									#{i + 1}
								</div>
								<div class="flex flex-col min-w-0">
									{#if client.mac}
										<a
											href={`/network/devices/${encodeURIComponent(client.mac)}`}
											class="font-semibold text-xs text-foreground truncate hover:underline"
										>
											{client.hostname || client.ip}
										</a>
									{:else}
										<span
											class="font-semibold text-xs text-foreground truncate"
										>
											{client.hostname || client.ip}
										</span>
									{/if}
									{#if client.hostname}
										{@const others = (client.addresses?.length ?? 1) - 1}
										<span
											class="text-xs font-mono text-muted-foreground truncate"
											title={client.addresses?.join("\n")}
										>
											{client.ip}{others > 0 ? ` +${others} more` : ""}
										</span>
									{/if}
								</div>
							</div>
							<div class="flex flex-col items-end shrink-0">
								<span
									class="font-mono text-xs font-bold text-foreground"
								>
									{formatNumber(client.count)} queries
								</span>
								<div class="flex items-center gap-1.5 text-xs font-mono">
									{#if blocked > 0}
										<span class="text-danger font-medium">
											{formatNumber(blocked)} blocked ({blockedPct}%)
										</span>
										<span class="text-muted-foreground/50">•</span>
									{/if}
									<span class="text-muted-foreground">
										{pct}% of traffic
									</span>
								</div>
							</div>
						</div>
						<!-- Progress Bar: Two-tone Allowed (Emerald/Sky) vs Blocked (Rose) -->
						<div
							class="flex w-full h-1.5 rounded-full bg-muted overflow-hidden"
							title="{formatNumber(allowed)} resolved, {formatNumber(blocked)} blocked"
						>
							{#if allowedBarPct > 0}
								<div
									class="h-full bg-success transition-all {blockedBarPct > 0 ? 'rounded-l-full' : 'rounded-full'}"
									style="width: {allowedBarPct}%"
								></div>
							{/if}
							{#if blockedBarPct > 0}
								<div
									class="h-full bg-danger transition-all {allowedBarPct > 0 ? 'rounded-r-full' : 'rounded-full'}"
									style="width: {blockedBarPct}%"
								></div>
							{/if}
						</div>
					</div>
				{/each}
			</div>
		{/if}
	</Card.Content>
</Card.Root>
