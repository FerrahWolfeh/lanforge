# WebUI Guidelines (`web/`)

SvelteKit + shadcn-svelte + Tailwind CSS SPA embedded via `crates/webui/lanforge-webui`. See [docs/WEBUI.md](../docs/WEBUI.md) and the `shadcn-svelte` skill.

## Commands
- `pnpm --prefix web dev` — local hot-reloading dev server.
- `pnpm --prefix web build` — build production static bundle (also invoked by `lanforge-webui`'s `build.rs`).
- `pnpm --prefix web check` — run `svelte-check` and TypeScript diagnostics.

## Strict English Only
- All user-facing text in `web/` (labels, placeholders, tooltips, modals/dialogs, toast notifications, table headers, descriptions, and code comments) must be written **exclusively in English**.

## API & Wire Contracts
- `web/src/lib/api/` TypeScript types are **hand-written mirrors** of Rust HTTP/JSON DTOs: a backend serde rename, removed field, or changed shape breaks the UI silently and `pnpm check` cannot detect it.
- JavaScript numbers are **53-bit**: never expect or send 64-bit IDs as JSON numbers (use string representations or text/hash endpoints where provided).

## WebUI-Only Releases
- Changes confined to `web/` do **not** bump the Rust workspace version: bump `version` in `web/package.json` (`chore(webui): release X.Y.Z`) and tag `lanforge-web-vX.Y.Z` on `main`. The daemon build still distinguishes builds by commit hash.
