#!/usr/bin/env bash
set -euo pipefail

# Automated Push Deployment Script from Development Workstation to Edge Gateway
# Usage:
#   TARGET=user@gateway ./deploy/deploy-remote.sh --rpm      # Fedora: build the RPM (lanforged + CLI) from HEAD and install it
#   TARGET=user@gateway ./deploy/deploy-remote.sh            # Build and deploy lanforged + lanforge (CLI), plus the WebUI with WEBUI_DEST
#   TARGET=user@gateway ./deploy/deploy-remote.sh --bins     # Build and deploy lanforged + lanforge (CLI), never the WebUI
#   TARGET=user@gateway ./deploy/deploy-remote.sh --daemon   # Build and deploy lanforged daemon only
#   TARGET=user@gateway ./deploy/deploy-remote.sh --cli      # Build and deploy lanforge CLI only
#   TARGET=user@gateway ./deploy/deploy-remote.sh --ui       # WebUI only (with WEBUI_DEST; else rebuild + embed + full deploy)
#   TARGET=user@gateway ./deploy/deploy-remote.sh --setup    # Run full initial installer on gateway
#   TARGET=user@gateway ./deploy/deploy-remote.sh --selinux  # Apply the SELinux policy only (no restart)
#
# WebUI placement:
#   WEBUI_DEST unset: the daemon is built with the `webui` feature and serves the WebUI embedded.
#   WEBUI_DEST=/path/on/gateway: the daemon is built API-only and the static WebUI bundle is synced
#     to that directory as the SSH user (no sudo) for a separate web server to serve, proxying
#     /api to lanforge. `--ui` then ships the WebUI alone, without touching the daemon.
#     Example: WEBUI_DEST=/srv/swag/www/lanforge

TARGET="${TARGET:-${GATEWAY_HOST:-}}"
WEBUI_DEST="${WEBUI_DEST:-}"
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -z "$TARGET" ]; then
    echo "Error: Remote target not configured!" >&2
    echo "Set TARGET in the environment or run passing the host:" >&2
    echo "  TARGET=user@gateway $0 [options]" >&2
    exit 1
fi

# Locate compiled binaries (CARGO_TARGET_DIR, or the default target directory)
TARGET_DIR="${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}"

BIN_DIR="$TARGET_DIR/release"
if [ ! -d "$BIN_DIR" ] && [ -d "$TARGET_DIR/target/release" ]; then
    BIN_DIR="$TARGET_DIR/target/release"
fi

echo "======================================================"
echo "    Lanforge Deployment (Push) -> $TARGET"
echo "======================================================"

build_ui() {
    echo ""
    echo "==> [WebUI] Building static SvelteKit frontend bundle..."
    (cd "$PROJECT_ROOT/web" && pnpm build)
    echo "==> [WebUI] Frontend built."
}

deploy_ui() {
    build_ui
    echo "==> [WebUI] Syncing web/build to $TARGET:$WEBUI_DEST/ ..."
    ssh "$TARGET" "mkdir -p '$WEBUI_DEST'"
    # --delay-updates swaps the files in at the end, so the directory is never half-written.
    rsync -a --delete --delay-updates --chmod=D755,F644 \
        "$PROJECT_ROOT/web/build/" "$TARGET:$WEBUI_DEST/"
    echo "==> [WebUI] WebUI deployed (daemon untouched)."
}

build_binaries() {
    local packages=("$@")
    echo ""
    echo "==> [Build] Compiling ${packages[*]} in release mode..."
    cd "$PROJECT_ROOT"
    local build_args=("--release" "--locked")
    if [ -z "$WEBUI_DEST" ] && [[ " ${packages[*]} " == *" lanforge "* ]]; then
        build_args+=("--features" "lanforge/webui")
    fi
    for pkg in "${packages[@]}"; do
        build_args+=("-p" "$pkg")
    done
    cargo build "${build_args[@]}"
}

deploy_daemon() {
    local binary="$BIN_DIR/lanforged"
    if [ ! -f "$binary" ]; then
        echo "Error: Binary not found at $binary" >&2
        exit 1
    fi

    echo "==> [Daemon] Uploading lanforged to $TARGET:/tmp/..."
    scp "$binary" "$TARGET:/tmp/lanforged.new"

    echo "==> [Daemon] Installing and restarting service on gateway..."
    ssh -t "$TARGET" "
        sudo install -m 0755 /tmp/lanforged.new /usr/local/bin/lanforged && \
        rm -f /tmp/lanforged.new && \
        sudo restorecon -v /usr/local/bin/lanforged && \
        sudo systemctl restart lanforge && \
        systemctl status lanforge --no-pager
    "
    echo "==> [Daemon] Daemon deployment completed successfully!"
}

deploy_cli() {
    local binary="$BIN_DIR/lanforge"
    if [ ! -f "$binary" ]; then
        echo "Error: Binary not found at $binary" >&2
        exit 1
    fi

    echo "==> [CLI] Uploading lanforge (CLI) to $TARGET:/tmp/..."
    scp "$binary" "$TARGET:/tmp/lanforge.new"

    echo "==> [CLI] Installing to /usr/local/bin/..."
    ssh -t "$TARGET" "
        sudo install -m 0755 /tmp/lanforge.new /usr/local/bin/lanforge && \
        rm -f /tmp/lanforge.new && \
        sudo restorecon -v /usr/local/bin/lanforge
    "
    echo "==> [CLI] CLI deployment completed successfully!"
}

deploy_all() {
    build_binaries "lanforge" "lanforge-cli"

    local bin_daemon="$BIN_DIR/lanforged"
    local bin_cli="$BIN_DIR/lanforge"

    if [ ! -f "$bin_daemon" ] || [ ! -f "$bin_cli" ]; then
        echo "Error: Binaries not found in $BIN_DIR" >&2
        exit 1
    fi

    echo "==> Uploading lanforged and lanforge (CLI) to $TARGET:/tmp/..."
    scp "$bin_daemon" "$TARGET:/tmp/lanforged.new"
    scp "$bin_cli" "$TARGET:/tmp/lanforge.new"

    echo "==> Installing binaries and restarting service on gateway..."
    ssh -t "$TARGET" "
        sudo install -m 0755 /tmp/lanforged.new /usr/local/bin/lanforged && \
        sudo install -m 0755 /tmp/lanforge.new /usr/local/bin/lanforge && \
        rm -f /tmp/lanforged.new /tmp/lanforge.new && \
        sudo restorecon -v /usr/local/bin/lanforged /usr/local/bin/lanforge && \
        sudo systemctl restart lanforge && \
        systemctl status lanforge --no-pager
    "
    echo "==> [Full] Full deployment completed successfully!"
}

deploy_setup() {
    echo ""
    echo "==> [Initial Setup] Packaging deploy/ directory..."
    local tmp_tar="/tmp/lanforge-deploy-bundle-$$.tar.gz"
    tar -czf "$tmp_tar" -C "$PROJECT_ROOT" deploy contrib/lanforge.toml contrib/adblock

    echo "==> [Initial Setup] Uploading to $TARGET:/tmp/..."
    scp "$tmp_tar" "$TARGET:/tmp/lanforge-deploy-bundle.tar.gz"
    rm -f "$tmp_tar"

    echo "==> [Initial Setup] Running install.sh on gateway..."
    ssh -t "$TARGET" "
        cd /tmp && \
        tar -xzf lanforge-deploy-bundle.tar.gz && \
        sudo ./deploy/install.sh && \
        rm -rf lanforge-deploy-bundle.tar.gz deploy
    "
    echo "==> [Initial Setup] Remote setup completed!"
}

deploy_rpm() {
    echo ""
    echo "==> [RPM] Building the package from HEAD..."
    local rpm_file
    rpm_file="$("$PROJECT_ROOT/packaging/fedora/build-rpm.sh" | tail -n 1)"
    local name
    name="$(basename "$rpm_file")"

    echo "==> [RPM] Uploading $name to $TARGET:/tmp/..."
    scp "$rpm_file" "$TARGET:/tmp/$name"
    scp "$PROJECT_ROOT/packaging/fedora/install-rpm.sh" "$TARGET:/tmp/lanforge-install-rpm.sh"

    # Keeps the package in /var/cache/lanforge-rpms, upgrades (one restart), migrates a
    # script-based install on the first run.
    echo "==> [RPM] Installing on gateway..."
    # bash -c: the gateway's login shell may not be POSIX (e.g. fish).
    ssh -t "$TARGET" "bash -c 'sudo bash /tmp/lanforge-install-rpm.sh /tmp/$name; rc=\$?; rm -f /tmp/$name /tmp/lanforge-install-rpm.sh; exit \$rc'"
    echo "==> [RPM] Package deployment completed successfully!"
}

deploy_selinux() {
    echo ""
    echo "==> [SELinux] Packaging deploy/selinux..."
    local tmp_tar="/tmp/lanforge-selinux-bundle-$$.tar.gz"
    tar -czf "$tmp_tar" -C "$PROJECT_ROOT/deploy" selinux

    echo "==> [SELinux] Uploading to $TARGET:/tmp/..."
    scp "$tmp_tar" "$TARGET:/tmp/lanforge-selinux-bundle.tar.gz"
    rm -f "$tmp_tar"

    # Idempotent and leaves the daemon running: ports, file contexts and policy modules only.
    echo "==> [SELinux] Running install-selinux.sh on gateway..."
    ssh -t "$TARGET" "
        cd /tmp && \
        rm -rf lanforge-selinux && mkdir lanforge-selinux && \
        tar -xzf lanforge-selinux-bundle.tar.gz -C lanforge-selinux && \
        sudo bash lanforge-selinux/selinux/install-selinux.sh && \
        sudo semodule -l | grep lanforge; \
        rm -rf lanforge-selinux-bundle.tar.gz lanforge-selinux
    "
    echo "==> [SELinux] Policy applied (no restart)."
}

ACTION="${1:---all}"

case "$ACTION" in
    --rpm|-r)
        # Daemon + CLI as one package; the WebUI ships separately with --ui.
        deploy_rpm
        ;;
    --bins|-b)
        # Without WEBUI_DEST the daemon still embeds the current web/build, unrebuilt.
        deploy_all
        ;;
    --daemon|-d)
        build_binaries "lanforge"
        deploy_daemon
        ;;
    --cli|-c)
        build_binaries "lanforge-cli"
        deploy_cli
        ;;
    --ui|-u)
        if [ -n "$WEBUI_DEST" ]; then
            deploy_ui
        else
            build_ui
            deploy_all
        fi
        ;;
    --setup)
        deploy_setup
        ;;
    --selinux|-s)
        deploy_selinux
        ;;
    --all|-a)
        deploy_all
        if [ -n "$WEBUI_DEST" ]; then
            deploy_ui
        fi
        ;;
    *)
        echo "Unknown option: $ACTION"
        echo "Usage: $0 [--rpm | --all | --bins | --daemon | --cli | --ui | --setup | --selinux]"
        exit 1
        ;;
esac

echo ""
echo "======================================================"
echo "    Deployment finished on $TARGET!"
echo "======================================================"
