<script lang="ts">
	import { formatNumber } from "$lib/utils";
	import * as Chart from "$lib/components/ui/chart/index.js";
	import { BarChart } from "layerchart";
	import type { DeviceDnsBucket } from "$lib/api/types";

	/** Hourly bars over the last day: allowed queries in the brand gradient stacked on the blocked ones. */
	let { rate, ariaLabel }: { rate: DeviceDnsBucket[]; ariaLabel?: string } = $props();

	const uid = $props.id();
	const gradientId = $derived(`dns-bar-${uid}`);
	/** The gradient spans the whole chart: `100%` would resolve against the zero-size defs `<svg>`. */
	let width = $state(0);
	const hourFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

	const chartConfig = {
		allowed: { label: "Allowed", color: "var(--brand-from)" },
		blocked: { label: "Blocked", color: "var(--danger)" },
	} satisfies Chart.ChartConfig;

	// Keyed by timestamp, not the hour label: the first and last hour of a day share a label.
	const points = $derived(
		rate.map((b) => ({ timestamp: b.timestamp, allowed: Math.max(0, b.total - b.blocked), blocked: b.blocked })),
	);
	const busiest = $derived(Math.max(0, ...rate.map((b) => b.total)));

	// Blocked first so it sits on the baseline; the last stacked series gets the rounded top.
	const series = $derived([
		{ key: "blocked", label: chartConfig.blocked.label, color: chartConfig.blocked.color },
		{
			key: "allowed",
			label: chartConfig.allowed.label,
			color: chartConfig.allowed.color,
			props: { fill: `url(#${gradientId})` },
		},
	]);
</script>

{#if points.length}
	<div class="px-3 pt-3" bind:clientWidth={width}>
		<svg width="0" height="0" class="absolute" aria-hidden="true">
			<defs>
				<linearGradient id={gradientId} gradientUnits="userSpaceOnUse" x1="0" x2={width} y1="0" y2="0">
					<stop offset="0" stop-color="var(--brand-from)" />
					<stop offset="1" stop-color="var(--brand-to)" />
				</linearGradient>
			</defs>
		</svg>
		<Chart.Container
			config={chartConfig}
			class="aspect-auto h-24 w-full"
			role="img"
			aria-label={ariaLabel ?? `Queries per hour over the last 24 hours, busiest hour ${busiest}`}
		>
			<BarChart
				data={points}
				x="timestamp"
				{series}
				seriesLayout="stack"
				axis={false}
				grid={false}
				bandPadding={0.25}
				props={{ bars: { stroke: "none" } }}
			>
				{#snippet tooltip()}
					<Chart.Tooltip
						labelFormatter={(v) => hourFormat.format(new Date(Number(v) * 1000))}
						valueFormatter={(v) => formatNumber(Number(v))}
					/>
				{/snippet}
			</BarChart>
		</Chart.Container>
		<div class="mt-1 flex justify-between text-xs text-muted-foreground">
			<span>24 h ago</span>
			<span class="flex items-center gap-3">
				<span class="flex items-center gap-1"><span class="bg-brand-gradient inline-block size-2.5 rounded-[2px]"></span>allowed</span>
				<span class="flex items-center gap-1"><span class="inline-block size-2.5 rounded-[2px] bg-danger"></span>blocked</span>
			</span>
			<span>now</span>
		</div>
	</div>
{/if}
