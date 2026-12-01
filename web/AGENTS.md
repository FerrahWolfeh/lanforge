# WebUI Guidelines (`web/`)

SvelteKit + shadcn-svelte + Tailwind CSS SPA embedded via `crates/webui/lanforge-webui`. See [docs/WEBUI.md](../docs/WEBUI.md) and the `shadcn-svelte` skill.

## Commands
- `pnpm --prefix web dev` — local hot-reloading dev server.
- `pnpm --prefix web build` — build production static bundle (also invoked by `lanforge-webui`'s `build.rs`).
- `pnpm --prefix web check` — run `svelte-check` and TypeScript diagnostics.

## Strict English Only
- All user-facing text in `web/` (labels, placeholders, tooltips, modals/dialogs, toast notifications, table headers, descriptions, and code comments) must be written **exclusively in English**.

## API & Wire Contracts
- `web/src/lib/api/generated.ts` is **generated** from the Rust HTTP/JSON DTOs (`cargo test -p lanforge-http ts_bindings`); never edit it. `types.ts` re-exports it and holds client-only types and helpers. After a DTO change, regenerate and run `pnpm check`: it points at every UI use that no longer fits.
- JavaScript numbers are **53-bit**: never expect or send 64-bit IDs as JSON numbers (use string representations or text/hash endpoints where provided).

## WebUI-Only Releases
- Changes confined to `web/` do **not** bump the Rust workspace version: bump `version` in `web/package.json` (`chore(webui): release X.Y.Z`) and tag `lanforge-web-vX.Y.Z` on `main`. The daemon build still distinguishes builds by commit hash.
