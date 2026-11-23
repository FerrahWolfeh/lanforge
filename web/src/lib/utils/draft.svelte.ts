import { toast } from "svelte-sonner";
import { errorMessage } from "./format";

/**
 * JSON with object keys sorted: the same value gives the same text whichever order its keys were
 * built in (a dialog rebuilding a list entry, the daemon's field order).
 */
function canonical(value: unknown): string {
	return JSON.stringify(value, (_key, v) =>
		v && typeof v === "object" && !Array.isArray(v)
			? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
			: v,
	);
}

/**
 * The editable copy of a settings page: the whole form is one object (`form`), compared with the
 * form made from the last value loaded from the daemon. Comparing form with form (never with the
 * raw server value) means a field typed back to what it was is clean again, whatever defaults
 * or normalisation the page applies when it builds the form.
 *
 * - `load(value)` takes a fresh value (in form shape); unsaved edits survive it.
 * - `discard()` goes back to the last loaded value.
 * - `save(action)` runs `action` with a plain copy of the form; when it resolves to a form value
 *   (the daemon's state after the change), that becomes both the loaded value and the form.
 */
export class Draft<T extends object> {
	form = $state<T>({} as T);
	saving = $state(false);
	#base = $state<string | null>(null);

	/**
	 * `what` names the settings in the error toast ("Failed to save <what>"); `initial` is the
	 * form shown before the first load (inputs bound to its fields need a value).
	 */
	constructor(
		private readonly what: string,
		initial?: T,
	) {
		if (initial) this.form = initial;
	}

	readonly loaded = $derived(this.#base !== null);
	readonly dirty = $derived(this.#base !== null && canonical(this.form) !== this.#base);

	/** Top-level fields that differ from the loaded value. */
	readonly changes = $derived.by(() => {
		if (!this.dirty || this.#base === null) return 0;
		const base = JSON.parse(this.#base) as Record<string, unknown>;
		const form = this.form as Record<string, unknown>;
		const keys = new Set([...Object.keys(base), ...Object.keys(form)]);
		let n = 0;
		for (const key of keys) {
			if (canonical(base[key]) !== canonical(form[key])) n++;
		}
		return Math.max(n, 1);
	});

	load(value: T) {
		const keepEdits = this.dirty;
		this.#base = canonical(value);
		if (!keepEdits) this.form = JSON.parse(this.#base);
	}

	discard() {
		if (this.#base !== null) this.form = JSON.parse(this.#base);
	}

	async save(action: (form: T) => Promise<T | void>) {
		if (this.saving || !this.dirty) return;
		this.saving = true;
		try {
			const saved = await action($state.snapshot(this.form) as T);
			if (saved) {
				this.#base = canonical(saved);
				this.form = JSON.parse(this.#base);
			}
		} catch (err) {
			toast.error(errorMessage(err, `Failed to save ${this.what}`));
		} finally {
			this.saving = false;
		}
	}
}
