#!/usr/bin/env bash
set -euo pipefail

# Automated Push Deployment Script from Development Workstation to Edge Gateway
# Usage: TARGET=user@gateway ./deploy/deploy-remote.sh [WHAT] [--webui=WHERE]
#
# WHAT (default --all):
#   --rpm      Fedora: build the RPM (lanforged + CLI) from HEAD and install it
#   --all      Build lanforged + lanforge (CLI) and copy the binaries
#   --bins     Same, but never syncs a separate WebUI
#   --daemon   lanforged only
#   --cli      lanforge (CLI) only
#   --ui       The WebUI only (embedded: rebuilds it and copies the binaries again)
#   --setup    Run the full initial installer on the gateway (binaries, not RPM)
#   --selinux  Apply the SELinux policy only (no restart)
#
# WHERE the WebUI goes:
#   embedded   Inside lanforged, which serves it
#   separate   Synced to WEBUI_DEST (a directory on the gateway, written as the SSH user, no sudo)
#              for another web server that proxies /api to lanforge; lanforged is API-only
#   none       Nowhere; lanforged is API-only
# Default: `separate` with WEBUI_DEST set, else `embedded`. --rpm alone is always API-only and
# leaves a separate WebUI alone; ask for the rest: --rpm --webui=embedded, --rpm --webui=separate.
#
# Examples:
#   TARGET=user@gateway ./deploy/deploy-remote.sh --rpm --webui=embedded
#   TARGET=user@gateway WEBUI_DEST=/srv/swag/www/lanforge ./deploy/deploy-remote.sh --ui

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
    if [ "$WEBUI" = embedded ] && [[ " ${packages[*]} " == *" lanforge "* ]]; then
        # Without this a failed or missing web build would ship a placeholder page.
        build_ui
        build_args+=("--features" "lanforge/webui")
    fi
    for pkg in "${packages[@]}"; do
        build_args+=("-p" "$pkg")
    done
    cargo build "${build_args[@]}"
}

# Binaries in /usr/local/bin would shadow the package's CLI while its unit keeps running
# /usr/bin/lanforged.
refuse_over_rpm() {
    if ssh "$TARGET" "rpm -q lanforge >/dev/null 2>&1"; then
        echo "Error: $TARGET runs the lanforge RPM. Use --rpm, or remove the package there first." >&2
        exit 1
    fi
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
    local build_args=()
    [ "$WEBUI" = embedded ] || build_args+=(--no-webui)
    rpm_file="$("$PROJECT_ROOT/packaging/fedora/build-rpm.sh" "${build_args[@]}" | tail -n 1)"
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

usage() {
    echo "Usage: $0 [--rpm | --all | --bins | --daemon | --cli | --ui | --setup | --selinux] [--webui=embedded|separate|none]" >&2
    exit 1
}

ACTION=""
WEBUI=""
for arg in "$@"; do
    case "$arg" in
        --webui=embedded | --webui=separate | --webui=none) WEBUI="${arg#--webui=}" ;;
        --webui | --webui=*) usage ;;
        *)
            [ -z "$ACTION" ] || usage
            ACTION="$arg"
            ;;
    esac
done
ACTION="${ACTION:---all}"
if [ -z "$WEBUI" ]; then
    case "$ACTION" in
        --rpm | -r) WEBUI=none ;;
        *) if [ -n "$WEBUI_DEST" ]; then WEBUI=separate; else WEBUI=embedded; fi ;;
    esac
fi
if [ "$WEBUI" = separate ] && [ -z "$WEBUI_DEST" ]; then
    echo "Error: --webui=separate needs WEBUI_DEST, the directory the web server on the gateway serves." >&2
    exit 1
fi

case "$ACTION" in
    --rpm|-r)
        deploy_rpm
        if [ "$WEBUI" = separate ]; then
            deploy_ui
        fi
        ;;
    --bins|-b)
        refuse_over_rpm
        deploy_all
        ;;
    --daemon|-d)
        refuse_over_rpm
        build_binaries "lanforge"
        deploy_daemon
        ;;
    --cli|-c)
        refuse_over_rpm
        build_binaries "lanforge-cli"
        deploy_cli
        ;;
    --ui|-u)
        case "$WEBUI" in
            separate) deploy_ui ;;
            embedded)
                refuse_over_rpm
                deploy_all
                ;;
            none) usage ;;
        esac
        ;;
    --setup)
        deploy_setup
        ;;
    --selinux|-s)
        deploy_selinux
        ;;
    --all|-a)
        refuse_over_rpm
        deploy_all
        if [ "$WEBUI" = separate ]; then
            deploy_ui
        fi
        ;;
    *)
        usage
        ;;
esac

echo ""
echo "======================================================"
echo "    Deployment finished on $TARGET!"
echo "======================================================"
