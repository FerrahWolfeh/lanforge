<script lang="ts">
	import { auth } from "$lib/stores/auth.svelte";
	import { onMount, onDestroy } from "svelte";
	import { toast } from "svelte-sonner";
	import {
		listDevices,
		whois,
		ApiError,
		purge,
		wol,
		scan,
		eventsUrl,
		openEventStream,
		type EventStream,
		dnsAnalytics,
	} from "$lib/api/client";
	import type { DeviceEntry, TopClientEntry } from "$lib/api/types";
	import { createDebounce, createPolling, errorMessage } from "$lib/utils";

	import DeviceTable from "./components/DeviceTable.svelte";
	import MonitorIcon from "@lucide/svelte/icons/monitor";
	import NavTabs from "$lib/components/NavTabs.svelte";
	import { lanTabs } from "../tabs";
	import PageHeader from "$lib/components/PageHeader.svelte";

	let devices = $state<DeviceEntry[]>([]);
	let meta = $state<{ total: number; online: number } | null>(null);
	let loading = $state(true);
	let scanning = $state(false);

	// The daemon's DNS analytics, one row per client device, over its hourly stats (about 7 days).
	let dnsRows = $state<TopClientEntry[]>([]);
	let stopDnsPolling: (() => void) | null = null;

	/** Maps each device to its DNS counts: a row matches a device when any address is the device's. */
	function dnsByDevice(list: DeviceEntry[], rows: TopClientEntry[]) {
		const rowOf = new Map<string, number>();
		rows.forEach((row, i) => {
			for (const addr of [row.ip, ...(row.addresses ?? [])]) {
				const key = addr?.toLowerCase();
				if (key && !rowOf.has(key)) rowOf.set(key, i);
			}
		});
		const out = new Map<string, { count: number; blocked: number }>();
		for (const dev of list) {
			const addrs = [
				dev.primary_v4,
				dev.v4?.ip,
				dev.primary_v6,
				dev.v6?.ip,
				...dev.ipv6_addrs.map((a) => a.addr),
				...(dev.linked_addresses ?? []),
			];
			// A device can own addresses in more than one row; each row counts once.
			const hits = new Set<number>();
			for (const addr of addrs) {
				const i = addr ? rowOf.get(addr.toLowerCase()) : undefined;
				if (i !== undefined) hits.add(i);
			}
			if (hits.size === 0) continue;
			let count = 0;
			let blocked = 0;
			for (const i of hits) {
				count += rows[i].count;
				blocked += rows[i].blocked_count ?? 0;
			}
			out.set(dev.mac, { count, blocked });
		}
		return out;
	}

	const dnsByMac = $derived(dnsByDevice(devices, dnsRows));

	async function loadDns() {
		try {
			const res = await dnsAnalytics(500);
			dnsRows = res.top_clients ?? [];
		} catch {
			// The columns stay empty; the device list does not depend on DNS analytics.
			dnsRows = [];
		}
	}

	let eventSource: EventStream | null = null;

	async function loadDevices(showSpinner = true) {
		if (showSpinner) loading = true;
		try {
			const res = await listDevices();
			devices = res.devices;
			meta = res.meta;
		} catch (err) {
			if (showSpinner) {
				toast.error(errorMessage(err, "Failed to load devices"));
			}
		} finally {
			if (showSpinner) loading = false;
		}
	}

	async function triggerScan() {
		scanning = true;
		try {
			await scan();
			await loadDevices();
			toast.success("Network devices refreshed");
		} catch (err) {
			toast.error(errorMessage(err, "Failed to refresh devices"));
		} finally {
			scanning = false;
		}
	}

	async function handleWol(mac: string) {
		try {
			await wol(mac);
			toast.success(`Wake-on-LAN packet transmitted to ${mac}`);
		} catch (err) {
			toast.error(errorMessage(err, "Failed to transmit WoL magic packet"));
		}
	}

	async function handlePurge(mac: string) {
		if (!confirm(`Forget ${mac}? Its addresses and history are removed; it comes back when seen again.`)) return;
		try {
			await purge(mac);
			toast.success(`${mac} forgotten`);
			await loadDevices();
		} catch (err) {
			toast.error(errorMessage(err, "Failed to forget the device"));
		}
	}

	// MACs named by device events since the last refresh; `null` when an event named none.
	let pending: Set<string> | null = new Set();
	// Past this many changed devices one list request is cheaper than one request each.
	const PATCH_LIMIT = 16;

	/** Refetches only the devices events named; a device the daemon no longer knows is dropped. */
	async function refreshPending() {
		const macs = pending;
		pending = new Set();
		if (macs === null || macs.size > PATCH_LIMIT) {
			await loadDevices(false);
			return;
		}
		const fetched = await Promise.all(
			[...macs].map(async (mac) => {
				try {
					return { mac, entry: (await whois(mac)).entry, failed: false };
				} catch (err) {
					const gone = err instanceof ApiError && err.status === 404;
					return { mac, entry: null, failed: !gone };
				}
			})
		);
		if (fetched.some((f) => f.failed)) {
			await loadDevices(false);
			return;
		}
		const next = [...devices];
		for (const { mac, entry } of fetched) {
			const i = next.findIndex((d) => d.mac.toLowerCase() === mac);
			if (!entry) {
				if (i >= 0) next.splice(i, 1);
			} else if (i >= 0) {
				next[i] = entry;
			} else {
				next.push(entry);
			}
		}
		devices = next;
		// The list is never paginated here, so its counts follow from the rows.
		meta = { total: next.length, online: next.filter((d) => d.online).length };
	}

	const debouncedLoad = createDebounce(() => {
		refreshPending();
	}, 300);

	onMount(() => {
		loadDevices();
		loadDns();
		stopDnsPolling = createPolling(loadDns, 60_000);

		try {
			const url = eventsUrl({ filter: "device" });
			eventSource = openEventStream(url, {
				onmessage: (e) => {
				try {
					// The stream carries device events only (`filter: device`); those about one
					// device name it in `device_info`.
					const data = JSON.parse(e.data);
					const mac = data?.device_info?.mac;
					if (typeof mac === "string") {
						pending?.add(mac.toLowerCase());
					} else {
						pending = null;
					}
					debouncedLoad();
				} catch {
					// silent parse error
				}
				},
			});
		} catch {
			// SSE unsupported
		}
	});

	onDestroy(() => {
		debouncedLoad.cancel();
		stopDnsPolling?.();
		stopDnsPolling = null;
		if (eventSource) {
			eventSource.close();
			eventSource = null;
		}
	});

	const onlineCount = $derived(
		meta?.online ?? devices.filter((d) => d.online).length
	);
	const totalCount = $derived(meta?.total ?? devices.length);
</script>

<svelte:head>
	<title>Devices — Lanforge</title>
</svelte:head>

<div class="flex flex-col gap-5">
	<!-- Page Header -->
	<PageHeader
		title="Devices"
		description="Everything seen on the LAN through ARP, NDP and DHCP."
		icon={MonitorIcon}
	/>

	<!-- LAN Inventory Tabs -->
	<NavTabs tabs={lanTabs} ariaLabel="LAN inventory navigation" />


	<!-- Device Table with integrated DataTableCard -->
	<DeviceTable
		{devices}
		dns={dnsByMac}
		{totalCount}
		{onlineCount}
		{loading}
		{scanning}
		onRefresh={loadDevices}
		onScan={auth.can("admin") ? triggerScan : undefined}
		onWol={auth.can("device_write") ? handleWol : undefined}
		onPurge={auth.can("device_write") ? handlePurge : undefined}
	/>
</div>
