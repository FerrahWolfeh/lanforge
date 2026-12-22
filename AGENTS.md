# AGENTS.md

**Lanforge** is a Rust router and LAN orchestration platform (DHCPv4/v6, RA, DNS/adblock, PPPoE, Netlink/nftables, SQM, discovery, TFTP, redb state, UDS/HTTP APIs, CLI, SvelteKit WebUI).

## Operational Safety & Core Rules
- **Local overrides:** If `AGENTS.local.md` exists at repo root, read it next — it takes precedence.
- **Stability before style work or new features.** A broken build or bad deploy takes a real LAN offline.
- **Running instances:** Never deploy, restart a daemon, or run state-changing commands against a running lanforge unless asked (a restart briefly drops LAN services; PPPoE survives it through the session handoff, and reconnects — renumbering the LAN IPv6 prefix — only when the handoff is refused: `SessionRecord` `RECORD_VERSION` bump, a major PPPoE config change, or an ISP-side failure). Validate offline first (`::inert()`, dev daemon, `nft -c`); prefer in-place mechanisms. With every behaviour-changing commit, state a short post-deploy check and whether it needs a restart, and a PPPoE reconnect only if one of those cases applies.
- **Language:** Code, identifiers, comments, commits, docs, and WebUI text must be **English only**.
- **Scope & findings:** Do only what the task asks; do not refactor unrelated code. Report out-of-scope bugs/smells with `file:line` instead of fixing silently. If a doc/decision conflict or uncovered design choice blocks you, stop and ask.

## Serialized Contracts & Known Traps
- **Serialized shapes are contracts** (never rename/reorder/retype or alter `#[serde(...)]` on existing fields/variants):
  - TOML file forms (`config_file/`), redb records (positional postcard), UDS RPC DTOs (positional postcard — **never** add `#[serde(skip_serializing_if = ...)]`; fine on TOML file forms), and HTTP/JSON DTOs (`#[derive(TS)]`; `cargo test -p lanforge-http ts_bindings` regenerates `web/src/lib/api/generated.ts` and fails until it is committed — a type reachable from a new route needs a root there).
- **JS 53-bit numbers:** Never send 64-bit IDs to the WebUI as JSON numbers.
- **Status banners come from a non-serving instance:** `ServiceRegistry::register` keeps a `factory()` instance as the status provider while the supervisor spawns a separate serving instance. `stats()`/`transport_snapshot()` must read live data through `ctx` (shared `Arc`s/snapshots), never fields mutated only inside `serve`.
- **API errors:** Bad input must map to `Response::Rejected` / `NotFound` (HTTP 4xx), never 500.

## Architecture & Invariants
- **Crate tiers:** `L0` `lanforge-types` (must **never** depend on any workspace crate), `lanforge-macros`; `L1` `lanforge-core`, `lanforge-crypto`, `lanforge-transport` (incl. WoL), `lanforge-api`; `L2` `lanforge-{dhcp,ra,dns,dns-wire,pppoe,nft,discovery,traffic,tftp,api-dispatch,uds,http,db,db-core,db-redb,webui}`; `L3` `bin/{lanforge,lanforge-cli,lanforge-lab}`; `web/`.
- **Golden Rule of Isolation:** Config changes, module reconnects, or single-service bounces must never reboot the daemon or tear down unrelated services.
  - `lanforge reload` goes through `handle_reload` (`crates/api/lanforge-api-dispatch/src/handlers/system/reload.rs`); nothing in production publishes `SystemEvent::ReloadConfig`.
  - Firewall (`FirewallEvent::RulesetChanged`), DHCP, RA, DNS, and PPPoE (`ServiceAction::Restart` + PADT) absorb changes in place. Disabled/dormant services return `Ok(())` (`ServiceState::Inactive`), never `std::future::pending::<()>()`.
- **Supervisor & EventBus (`crates/bin/lanforge/src/supervisor/`):**
  - Typed edges `Requires` / `Wants` / `After`: losing `Requires` never stops/restarts dependents — it applies `LossPolicy` (`Continue`/`Degrade`/`Pause`) and sends `ServiceCommand::{DependencyLost, DependencyRestored}`.
  - `ServiceSpec.condition` re-evaluates on `SystemEvent::ConfigChanged` (never poll config).
  - Services handle admin commands solely via `h.next_command()` (`ServiceCommand::{Stop, Restart}`), never `SystemEvent::ServiceControl` on the bus; consume live config via `ctx.config_subscription::<T>()`; subscribe to domain bus topics only (`subscribe_system`, `subscribe_network`, `subscribe_dns`, `subscribe_firewall`).
  - Register sockets via `ctx.set_service_transports` (runner samples every 10 s and sets `Degraded(TransportErrors)` via `TransportSnapshot::failing_since`; rate-limited drops never count).
  - Shutdown calls `ctx.terminate()` before `SystemEvent::Shutdown`. Both `Online` and settled `Inactive` satisfy `SystemReady`.
- **Async hygiene:** Never poll inside `select!` (`yield_now`/`has_changed` loops). Keep socket child tasks in an owned `JoinSet` (`abort()` + await before rebind). Exit loops on `RecvError::Closed` (skip only `Lagged`). Use a `watch` epoch (not `Notify::notify_waiters`) when wake-ups must not be lost. **Subscribe first, then read current state** (`borrow_and_update()` / `ctx`) before looping so services starting after WAN/PPPoE-up never miss state.
- **State (`LanforgeContext`):** Read via `ctx.with_state` / `ctx.with_config`; mutate only via `ctx.apply(DeviceUpdate::...)` (double-buffered: the spare copy catches up from tracked fields, `state/tracked.rs`). `InterfaceIpsChanged` carries a **full snapshot** (missing = removed). `NetworkEvent::PrefixChanged` carries `ifindex` — filter on the served interface; LAN prefix = OS-delegated LAN GUA, never the WAN link.
- **Files are config, redb is state:** `/etc/lanforge/lanforge.toml` (+ `adblock/*.rules`) is the single config source; `redb` holds state only (devices, leases, users, tokens, stats, last known GUA, per-device UI/logging flags). No TOML⇄redb sync.
  - File-owned sections: `SectionSet::FILE_OWNED` (`crates/api/lanforge-api/src/config_file/section.rs`); derived values in `effective.rs` (never written back); API writes go through `change_*` (`config_write.rs`) under `ctx.config_change_lock()`.
  - Bad config skips invalid entries (`config_issues`); unreadable sections are *set aside* (`None`, keeping live state) and **never overwritten** (including by startup heal writers). Removing a host demotes it, never deletes it. Grep every reader/writer before changing a key.
  - IPv6 addressing: links, IPv4 and ULA on physical interfaces belong to the OS; detect them, never configure or generate them. Single exception (opt-in `[ipv6_pd]`): the LAN GUA and `unreachable` route of a prefix lanforge itself obtained, marked with protocol 76; the lease is the truth, the kernel state its effect (`pd/host.rs` `ensure`).
- **Transport, Host Seams & Idioms:**
  - Dual-stack native "Y" (`UdpTransport`, `DualTcpListener`, `Icmp6Transport` — no `IPV6_V6ONLY = false`). Zero-mock services using `::inert()` / `Service::with_transport` and host traits (`PppoeHost`, `NftApplier`, `TrafficHost` — test stand-ins behind `inert` feature or tests, never `is_inert()` flags). Raw syscalls live exclusively in `lanforge_transport::sys` (no `unsafe` in service crates).
  - Prefer `parking_lot` (unless held across `.await`), stack/zero-copy packet paths, and batched DB writes (`DbWorker`). Keep DSL crates (`lanforge-types`, `lanforge-api`) to methods/trait impls on their types (no `utils` modules). Monomorphize only on per-packet hot paths (`dyn` elsewhere, no `impl Into<T>`). **RFCs are the spec**, not current code.

## Tests: Distrust, Then Prove
- Existing tests may assert buggy behaviour; derive expected behaviour from RFCs and `docs/`.
- **Every bug fix needs a regression test failing on the old code.** Prove via `git worktree add --detach <dir> <hash>` with its own `CARGO_TARGET_DIR`, watch it fail, then remove worktree and `cargo clean -p <touched crates>`.
- Test the **real entry point** (`serve`, API handlers); reproduce hardware bugs with `::inert()` / `with_transport`. Scope script edits in tests to the target function.
- **One test binary per crate:** Integration tests live in `src/integration_tests/` (shared helpers in `common/`), not `tests/` (except `CARGO_BIN_EXE_*` or `#[global_allocator]`); run one module via `cargo test -p <crate> integration_tests::<mod>::`.
- **Write tests that earn their keep (anti-bloat gates):**
  - **Zero new tests is valid** for refactors, wiring, or code already covered by existing tests — never add tests just to pad a PR.
  - **Extend before adding (budget):** default to adding a case/row to an existing test rather than a new `#[test]` (and never a new file for 1–2 tests). Budget: 1 regression test per bug fix; 1–2 invariant tests per feature (group by lifecycle/invariant, never 1 `#[test]` per field, flag, or enum variant).
  - **Prove falsifiability:** every test must call real production code and be able to fail for a specific regression. Every negative assertion (`is_none`, `is_empty`, `!contains`) must prove the positive precondition first (e.g., seed before delete; assert the exact format appears when enabled). Never inline-mirror production logic inside a test.
  - **No dead-code life support:** when deleting or replacing production callers, delete their tests too — never keep production methods alive solely for tests.
  - **Skip noise:** never test `Default`/constructors/getters/setters, trivial `Display`/`FromStr`, zero-assertion stdout `render_*` smoke tests, `clap` derives, stdlib/crate mechanics (`serde`, `AtomicU64`, `broadcast`, `Vec`), or `inert()` channel plumbing. Test once at the owning layer; use `#[tokio::test(start_paused = true)]` over wall-clock `sleep`s; skip `DbWorker`/Argon2id when unneeded.

## Commits, Releases & Commands
- Work on a branch, never `main`; never push/rewrite published history unless asked; never bypass commit signing/hooks. One coherent, revertible Conventional Commit per fix/feature (must build & pass tests).
- Workspace shares one `0.x` version (`chore: release X.Y.Z`, `git merge --no-ff`, tag `vX.Y.Z` on `main`; WebUI-only uses `web/package.json` + `lanforge-web-vX.Y.Z`). Merges and versions are the maintainer's call.
- Iterate with `cargo check --all-targets -p <crate>` and `cargo test -p <crate>` (prefer `-p` over `--workspace`); `cargo fmt --all` and `cargo clippy --workspace --all-targets` before release/refactor commits.
- **Read on demand:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/NETWORKING_ARCH.md](docs/NETWORKING_ARCH.md) · [docs/DEV_WORKFLOW.md](docs/DEV_WORKFLOW.md) (feature-matrix/size scripts, dev daemon, `unshare -rn`, mechanical refactors) · [crates/net/lanforge-nft/AGENTS.md](crates/net/lanforge-nft/AGENTS.md) (firewall security model) · [web/AGENTS.md](web/AGENTS.md) (WebUI & `pnpm`).
