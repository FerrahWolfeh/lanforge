# Developer Workflow, Recipes & Refactor Rules

Detailed commands and refactoring checklists referenced from root [`AGENTS.md`](../AGENTS.md).

## Feature Matrices & Size Budget (CI Checks)
- `./scripts/check-dns-features.sh` — `lanforge-dns` feature matrix (run when touching DNS features/cfgs).
- `./scripts/check-daemon-features.sh` — `lanforge` daemon feature matrix: each service alone, profiles, no services (run when touching `#[cfg(feature = ...)]` in `crates/bin/lanforge`).
- `./scripts/check-cli-features.sh` — `lanforge-cli` feature matrix: without `remote`, each crypto provider (run when touching `#[cfg(feature = ...)]` in `crates/bin/lanforge-cli`).
- `./scripts/check-size.sh` — release binaries against `scripts/size-budget` (`SKIP_BUILD=1` checks already-built binaries). Any deliberate growth over 5% raises the budget in the same commit.

## Rootless Dev Daemon, CLI & Kernel Testing
- **Rootless dev daemon (WebUI/API checks):**
  ```bash
  lanforged --dev -c <tmp>/lanforge.toml \
    --config-db-path memory --runtime-db-path memory \
    --http-listen 127.0.0.1:18096 --control-socket /tmp/lf.sock
  ```
  The TOML file needs `[dns] listen = "127.0.0.1:15353"`. Create the first user via `POST /api/v1/users`; stop with `pkill -x lanforged`. The daemon is API-only by default: add `--features webui` to serve the embedded WebUI (its build script runs `pnpm` automatically), or run `pnpm dev` with `VITE_API_TARGET` pointing at the dev daemon.
- **CLI binary tests:** Must set `HOME` and `XDG_DATA_HOME` to a nonexistent directory and drop `LANFORGE_REMOTE_URL` / `LANFORGE_TOKEN` (otherwise the CLI's saved remote login can contact a live router).
- **Raw-socket tests without root:** Build the test binary first, then run:
  ```bash
  unshare -rn sh -c 'ip link set lo up && <test-binary> --ignored <name>'
  ```
- **nftables ruleset validation without root:**
  ```bash
  unshare -rn nft -c -f <file>
  ```

## Large Mechanical Refactors (Lints, Style Passes, Renames)
- **Behaviour-preserving only.** Never mix a logic change, bug fix, or "while I'm here" cleanup into a style commit; report out-of-scope findings with `file:line` instead.
- **Crate by crate:** One lint/rule per commit, rolled out per crate; every commit builds and passes `cargo clippy --workspace --all-targets` plus tests of the touched crates.
- **Never edit a test assertion to make a refactor pass.** A failing test means the refactor changed behaviour: undo it and investigate.
- **Serialized shapes are contracts.** Never rename, reorder, or retype fields/variants or add/remove `#[serde(...)]` attributes on serialized types:
  - TOML file forms (`config_file/`): renames break existing config files.
  - redb records: renames/reorders break databases on disk (postcard is positional).
  - UDS DTOs (postcard, positional): field order is the wire format; CLI and daemon must agree.
  - HTTP/JSON DTOs: WebUI types (`web/src/lib/api/`) are hand-written mirrors (`pnpm check` misses backend drift).
- **Lint suppressions:** No blanket crate-level `#![allow(...)]`. Use targeted `#[expect(clippy::lint, reason = "...")]` on the smallest item only when the fix would be worse.
- **Removing `.unwrap()` in production:** Replace with `?` if the caller already returns a fitting error, otherwise `.expect("<the invariant that makes this infallible>")`. Never change public signatures just to add `?`.
- **Bulk edits (`sed`/scripts/`clippy --fix`):** Run per crate, scope test edits strictly to the target function, and read the entire diff before committing.
