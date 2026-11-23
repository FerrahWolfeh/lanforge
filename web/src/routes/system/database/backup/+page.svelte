<script lang="ts">
	import { downloadBlob, errorMessage } from "$lib/utils";
	import { toast } from "svelte-sonner";
	import { auth } from "$lib/stores/auth.svelte";
	import { backupBundle, exportSystemConfigToml, restoreBundle } from "$lib/api/client";
	import * as AlertDialog from "$lib/components/ui/alert-dialog";
	import * as Card from "$lib/components/ui/card";
	import { Button } from "$lib/components/ui/button";
	import { Input } from "$lib/components/ui/input";
	import { Label } from "$lib/components/ui/label";
	import FileDownIcon from "@lucide/svelte/icons/file-down";
	import FileUpIcon from "@lucide/svelte/icons/file-up";
	import FileTextIcon from "@lucide/svelte/icons/file-text";
	import LockIcon from "@lucide/svelte/icons/lock";
	import UploadIcon from "@lucide/svelte/icons/upload";
	import { dbState, formatBytes } from "../dbState.svelte";

	// The backup holds password hashes and token digests: the daemon serves it to admins only.
	const isAdmin = $derived(auth.can("admin"));

	let exportingToml = $state(false);

	// Backup: sealed here, so the password never leaves the browser.
	let backupPassword = $state("");
	let backupConfirm = $state("");
	let backingUp = $state(false);
	const backupProblem = $derived(
		backupPassword === ""
			? "Enter a password"
			: backupPassword !== backupConfirm
				? "The passwords differ"
				: null
	);

	// Restore: opened here, the plain bundle goes to the daemon.
	let restoreFile = $state<File | null>(null);
	let restoreInput = $state<HTMLInputElement | null>(null);
	let restorePassword = $state("");
	let restoring = $state(false);
	let confirmRestoreOpen = $state(false);

	const stamp = () => new Date().toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");

	async function handleExportToml() {
		exportingToml = true;
		try {
			const tomlStr = await exportSystemConfigToml();
			downloadBlob(tomlStr, `lanforge-${stamp()}.toml`, "text/plain;charset=utf-8");
			toast.success("lanforge.toml downloaded");
		} catch (e) {
			toast.error("Export failed", { description: errorMessage(e, "Internal server error") });
		} finally {
			exportingToml = false;
		}
	}

	async function handleBackup() {
		if (backupProblem) return;
		backingUp = true;
		try {
			const [{ sealBackup }, bundle] = await Promise.all([
				import("$lib/crypto/backup"),
				backupBundle(),
			]);
			const sealed = await sealBackup(backupPassword, bundle);
			downloadBlob(sealed, `lanforge-backup-${stamp()}.json`, "application/json");
			backupPassword = "";
			backupConfirm = "";
			toast.success("Encrypted backup downloaded", {
				description: "Keep the password: the backup cannot be opened without it.",
			});
		} catch (e) {
			toast.error("Backup failed", { description: errorMessage(e, "Internal server error") });
		} finally {
			backingUp = false;
		}
	}

	function handleFileSelected(event: Event) {
		restoreFile = (event.target as HTMLInputElement).files?.[0] ?? null;
	}

	async function handleRestore() {
		if (!restoreFile || !restorePassword) return;
		restoring = true;
		try {
			const { openBackup } = await import("$lib/crypto/backup");
			const bundle = await openBackup(restorePassword, await restoreFile.text());
			const message = await restoreBundle(bundle);
			toast.success("Backup restored", { description: message });
			restorePassword = "";
			restoreFile = null;
			if (restoreInput) restoreInput.value = "";
			await dbState.loadAll(true);
		} catch (e) {
			toast.error("Restore failed", { description: errorMessage(e, "Internal server error") });
		} finally {
			restoring = false;
		}
	}
</script>

<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
	<Card.Root>
		<Card.Header>
			<Card.Title class="flex items-center gap-2 text-base font-semibold">
				<FileDownIcon class="size-5 text-primary" />
				Backup
			</Card.Title>
			<Card.Description class="text-xs leading-relaxed mt-1">
				An encrypted file with the configuration files, users, API tokens and the settings made by
				hand on known devices, the same as <code>lanforge config backup</code>. It is encrypted in
				this browser: the password never reaches the router.
			</Card.Description>
		</Card.Header>
		<Card.Content class="space-y-4">
			{#if isAdmin}
				<form
					class="space-y-3"
					onsubmit={(e) => {
						e.preventDefault();
						handleBackup();
					}}
				>
					<div class="space-y-1.5">
						<Label for="backup-password" class="text-xs font-medium">Backup password</Label>
						<Input
							id="backup-password"
							type="password"
							autocomplete="new-password"
							bind:value={backupPassword}
							class="h-9 text-xs"
						/>
					</div>
					<div class="space-y-1.5">
						<Label for="backup-confirm" class="text-xs font-medium">Repeat the password</Label>
						<Input
							id="backup-confirm"
							type="password"
							autocomplete="new-password"
							bind:value={backupConfirm}
							class="h-9 text-xs"
						/>
						{#if backupPassword && backupProblem}
							<p class="text-xs text-muted-foreground">{backupProblem}</p>
						{/if}
					</div>
					<Button type="submit" class="w-full gap-2 text-xs" disabled={backingUp || !!backupProblem}>
						<LockIcon class={backingUp ? "animate-pulse size-4" : "size-4"} />
						{backingUp ? "Encrypting..." : "Download encrypted backup"}
					</Button>
				</form>
			{:else}
				<p class="text-xs text-muted-foreground">
					The backup holds password hashes and token digests: making one needs an admin.
				</p>
			{/if}

			<div class="flex items-center justify-between gap-3 rounded-lg border p-3">
				<p class="text-xs text-muted-foreground">
					Only the configuration file, as written (secrets included, not encrypted).
				</p>
				<Button
					variant="outline"
					size="sm"
					class="gap-2 text-xs shrink-0"
					onclick={handleExportToml}
					disabled={exportingToml}
				>
					<FileTextIcon class={exportingToml ? "animate-spin size-4" : "size-4"} />
					lanforge.toml
				</Button>
			</div>
		</Card.Content>
	</Card.Root>

	{#if isAdmin}
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2 text-base font-semibold">
					<FileUpIcon class="size-5 text-primary" />
					Restore
				</Card.Title>
				<Card.Description class="text-xs leading-relaxed mt-1">
					Opens a backup from this page or from <code>lanforge config backup</code> and applies it in
					place, without a restart.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<form
					class="space-y-3"
					onsubmit={(e) => {
						e.preventDefault();
						confirmRestoreOpen = true;
					}}
				>
					<div class="space-y-1.5">
						<Label for="restore-file" class="text-xs font-medium">Backup file</Label>
						<input
							id="restore-file"
							type="file"
							accept=".json,application/json"
							bind:this={restoreInput}
							onchange={handleFileSelected}
							class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1.5 text-xs file:border-0 file:bg-transparent file:text-xs file:font-medium cursor-pointer"
						/>
						{#if restoreFile}
							<p class="text-xs text-muted-foreground">
								{restoreFile.name} ({formatBytes(restoreFile.size)})
							</p>
						{/if}
					</div>
					<div class="space-y-1.5">
						<Label for="restore-password" class="text-xs font-medium">Backup password</Label>
						<Input
							id="restore-password"
							type="password"
							autocomplete="off"
							bind:value={restorePassword}
							class="h-9 text-xs"
						/>
					</div>
					<Button
						type="submit"
						class="w-full gap-2 text-xs"
						disabled={restoring || !restoreFile || !restorePassword}
					>
						<UploadIcon class={restoring ? "animate-pulse size-4" : "size-4"} />
						{restoring ? "Restoring..." : "Restore backup"}
					</Button>
				</form>
			</Card.Content>
		</Card.Root>
	{/if}
</div>

<AlertDialog.Root bind:open={confirmRestoreOpen}>
	<AlertDialog.Content class="rounded-lg">
		<AlertDialog.Header>
			<AlertDialog.Title class="text-base font-bold text-foreground">Restore this backup?</AlertDialog.Title>
			<AlertDialog.Description class="text-xs">
				The configuration files, users and API tokens are replaced by the backup's, and the
				configuration is reloaded in place. If your user or its password differs in the backup, you
				are signed out. This cannot be undone.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel class="cursor-pointer text-xs">Cancel</AlertDialog.Cancel>
			<AlertDialog.Action
				class="cursor-pointer text-xs bg-destructive text-destructive-foreground hover:bg-destructive/90"
				onclick={handleRestore}
			>
				Restore
			</AlertDialog.Action>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
