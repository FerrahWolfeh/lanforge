# Lanforge Deployment Guide (Systemd & Linux Edge Gateways)

This directory contains production deployment configurations, scripts, and systemd units for deploying **Lanforge** on Linux edge gateways and SBC routers (e.g. Fedora Server, Debian/Ubuntu, Arch Linux ARM).

---

## 1. Systemd Integration & Architecture

1. **Native Systemd Signaling (`Type=notify`)**:
   - The `lanforged` daemon integrates directly with `sd-notify`.
   - Emits `READY=1` and status metrics only after **all internal subsystems** (DHCP, DNS, RA, DB worker, UDS, HTTP) have successfully initialized and bound their respective sockets.
2. **Systemd Watchdog Supervision (`WatchdogSec=30s`)**:
   - The daemon automatically detects `WATCHDOG_USEC` injected by systemd.
   - A dedicated heartbeat worker emits `WATCHDOG=1` every 15 seconds. If the async runtime or main thread encounters a deadlock, systemd restarts the daemon automatically.
3. **Graceful Teardown (`STOPPING=1`)**:
   - Upon receiving `SIGTERM` or `SIGINT`, the daemon signals `STOPPING=1`, cooperatively shuts down active services, commits persistent state to `redb`, and terminates cleanly.
4. **Atomic In-Place Binaries Replacement**:
   - Update scripts download release binaries to `/tmp` and perform atomic installations via `install -Dm755` (preventing `Text file busy` errors) with near-instantaneous service restarts (< 200ms).
5. **Unprivileged CLI Administration**:
   - The UDS control socket at `/run/lanforge/control.sock` is owned by group `lanforge` with permissions `0660`. Local users in the `lanforge` group can execute `lanforge status`, `lanforge dhcp leases`, `lanforge devices`, etc. without requiring `sudo`.
   - The socket has no roles: every member of `lanforge` is a full administrator (it can change the firewall, PPPoE credentials and users), like the `docker` group. Add only users you would give `sudo`. Role-based access is the HTTP API's job.

---

## 2. Directory Hierarchy (FHS Compliance)

| Component | Filesystem Path | Permissions | Description |
|:----------|:----------------|:------------|:------------|
| **Daemon** | `/usr/local/bin/lanforged` | `0755 root:root` | Core router and orchestration daemon. |
| **CLI Client** | `/usr/local/bin/lanforge` | `0755 root:root` | Command-line management client. |
| **Updater** | `/usr/local/bin/lanforge-update` | `0755 root:root` | Script for atomic workstation pull updates. |
| **Configuration** | `/etc/lanforge/lanforge.toml` | `0640 root:lanforge` | Primary configuration file (default HTTP port 8088). |
| **Environment** | `/etc/lanforge/lanforge.env` | `0640 root:lanforge` | Environment variables and build station configuration. |
| **Persistent DB** | `/var/lib/lanforge/state.redb` | `0750 root:lanforge` | Persistent state storage (devices, leases, users, API tokens, statistics); legacy `config.redb` is kept on upgrade. |
| **Runtime Socket** | `/run/lanforge/control.sock` | `0660 root:lanforge` | Local UDS control socket in `tmpfs` (inside `/run/lanforge`, `0750`). |

With the RPM (section 3), the binaries live in `/usr/bin` and the unit in `/usr/lib/systemd/system`; the
`/usr/local/bin` and `/etc/systemd/system` paths above belong to the script-based install (`install.sh`).

---

## 3. Remote Deployment Workflows

Two choices, in any combination: how the binaries get there, and where the WebUI lives.

| `deploy-remote.sh` | WebUI embedded | WebUI on another web server (`WEBUI_DEST=<dir>`) | No WebUI |
|:-------------------|:---------------|:-------------------------------------------------|:---------|
| **RPM** | `--rpm --webui=embedded` | `--rpm --webui=separate` | `--rpm` |
| **Binaries** | `--all --webui=embedded` | `--all --webui=separate` | `--all --webui=none` |
| **WebUI alone** | `--ui` (binaries again) | `--ui` (no restart) | |

Without `--webui`, binaries take `separate` when `WEBUI_DEST` is set and `embedded` otherwise; `--rpm` is API-only and
does not touch a separate WebUI. A gateway that runs the RPM refuses the binaries: remove the package first.

### RPM on Fedora (Recommended)

`packaging/fedora/` builds one package with the daemon and the CLI, so the two always match. The daemon serves the
WebUI itself; built with `--no-webui` it is API-only, for a WebUI served by another web server. It
ships the systemd unit, the sysusers file and the PPPoE fd store SELinux module, which `%post` loads. It never
creates or owns `/etc/lanforge/lanforge.toml`: `sudo lanforge setup` writes it, the daemon waits for it without
touching the network, and upgrades or removals leave it alone. A commented example is in `/usr/share/lanforge/`.

```bash
# Build the RPM from HEAD (uncommitted changes are left out) and install it on the gateway
TARGET=user@gateway ./deploy/deploy-remote.sh --rpm --webui=embedded   # everything in the package
TARGET=user@gateway ./deploy/deploy-remote.sh --rpm                    # API-only

# Only build it (output: /mnt/ram/lanforge-rpm/RPMS, or ~/rpmbuild without /mnt/ram)
./packaging/fedora/build-rpm.sh
./packaging/fedora/build-rpm.sh --no-webui
```

The build needs `rpm-build` and `systemd-rpm-macros` and runs with the workstation's rustup toolchain; the
gateway must run the same Fedora release. A commit tagged `vX.Y.Z` builds `lanforge-X.Y.Z-1`; any other
commit builds `X.Y.Z-1.<timestamp>.g<hash>`, which sorts after that release and before the next one.

On the gateway, `install-rpm.sh` (copied over by `--rpm`):
1. Keeps the package in `/var/cache/lanforge-rpms` (the last 5).
2. Runs `rpm -U`; an upgrade restarts `lanforge` once (the PPPoE session is handed over through the fd store).
3. On the first run, migrates a script-based install: removes `/usr/local/bin/lanforge{d,,-update}` (they
   shadow `/usr/bin` in `PATH`) and the `/etc/systemd/system/lanforge.service` copy (it overrides the packaged
   unit), keeps the service enabled (Fedora's preset would disable it) and restarts it on the new binary.

Roll back to a previous build:

```bash
sudo bash install-rpm.sh /var/cache/lanforge-rpms/lanforge-<older>.rpm
```

### Mode A: Direct PULL from the Gateway (script-based install)

From an SSH session on the gateway router:

```bash
sudo lanforge-update user@workstation
# Or bare 'sudo lanforge-update' if BUILD_HOST is set in /etc/lanforge/lanforge.env
```

The updater script:
1. Connects via SCP to the designated workstation build directory.
2. Retrieves newly compiled `lanforged` and `lanforge` release binaries.
3. Validates binary integrity.
4. Installs binaries atomically to `/usr/local/bin/`.
5. Restores SELinux labels (`restorecon`).
6. Restarts the service with minimal downtime (`systemctl restart lanforge`).

### Mode B: Direct PUSH from Workstation (script-based install)

From your local development machine:

```bash
# Build and deploy both daemon and CLI to the gateway
TARGET=user@gateway ./deploy/deploy-remote.sh

# Rebuild the WebUI, embed it, and deploy daemon + CLI (WEBUI_DEST unset)
TARGET=user@gateway ./deploy/deploy-remote.sh --ui

# API-only daemon, WebUI served by a separate web server (no sudo needed on WEBUI_DEST):
# the default run also syncs web/build there; --ui ships the WebUI alone, without a restart.
# nginx/SWAG example: deploy/config/swag-lanforge.subdomain.conf.sample
WEBUI_DEST=/srv/swag/www/lanforge TARGET=user@gateway ./deploy/deploy-remote.sh
WEBUI_DEST=/srv/swag/www/lanforge TARGET=user@gateway ./deploy/deploy-remote.sh --ui

# Deploy daemon + CLI, never the WebUI (with WEBUI_DEST unset the current web/build stays embedded)
WEBUI_DEST=/srv/swag/www/lanforge TARGET=user@gateway ./deploy/deploy-remote.sh --bins

# Deploy only the daemon binary
TARGET=user@gateway ./deploy/deploy-remote.sh --daemon

# Deploy only the CLI binary
TARGET=user@gateway ./deploy/deploy-remote.sh --cli

# Apply the SELinux policy (ports, file contexts, PPPoE fd store module); no restart
TARGET=user@gateway ./deploy/deploy-remote.sh --selinux
```

---

## 4. Initial Gateway Setup

To bootstrap a clean Linux machine from scratch:

```bash
# Option 1: Remote push from development workstation
TARGET=user@gateway ./deploy/deploy-remote.sh --setup

# Option 2: Locally on the gateway machine
sudo ./deploy/install.sh
```

The automated installer:
- Creates the system `lanforge` group.
- Adds the current user to the `lanforge` group.
- Creates `/etc/lanforge` and `/var/lib/lanforge` directories with secure permissions.
- Installs the systemd unit `lanforge.service`.
- Configures SELinux network policies and FHS contexts.
- Reloads the systemd daemon.

`install.sh` does not create `/etc/lanforge/lanforge.toml`. On the gateway, the next step is:

```bash
sudo lanforge setup
```

For a step-by-step walkthrough, see [docs/GETTING_STARTED.md](../docs/GETTING_STARTED.md).

---

## 5. Operations & Monitoring

```bash
# Enable and start service on boot
sudo systemctl enable --now lanforge

# Inspect service status and watchdog health
systemctl status lanforge

# Follow system logs in real-time
journalctl -u lanforge -f

# Run unprivileged CLI commands (for users in the lanforge group)
lanforge status
lanforge dhcp leases
lanforge devices --online
```
