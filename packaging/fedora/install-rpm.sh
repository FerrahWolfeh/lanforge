#!/usr/bin/env bash
# Installs or upgrades the lanforge RPM on the gateway (run as root):
#   sudo ./install-rpm.sh /path/to/lanforge-X.Y.Z-R.fcNN.x86_64.rpm
#
# The RPM is kept in /var/cache/lanforge-rpms; roll back with
#   sudo ./install-rpm.sh /var/cache/lanforge-rpms/<older>.rpm
#
# The first run also migrates a script-based install (deploy/install.sh): it removes
# /usr/local/bin/lanforge{d,,-update} (they shadow /usr/bin in PATH) and the
# /etc/systemd/system/lanforge.service copy (it overrides the packaged unit).
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Error: run as root (sudo)." >&2
    exit 1
fi
rpm_in="${1:?usage: $0 <lanforge.rpm>}"

cache=/var/cache/lanforge-rpms
keep=5
install -dm0755 "$cache"
rpm_file="$cache/$(basename "$rpm_in")"
if [ "$(realpath "$rpm_in")" != "$(realpath -m "$rpm_file")" ]; then
    install -m0644 "$rpm_in" "$rpm_file"
fi

was_enabled=no
systemctl -q is-enabled lanforge 2>/dev/null && was_enabled=yes
status=0
was_active=no
systemctl -q is-active lanforge 2>/dev/null && was_active=yes
installed=yes
rpm -q lanforge >/dev/null 2>&1 || installed=no

echo "--> Installing $(basename "$rpm_file")..."
# An upgrade restarts lanforge once, from %postun (PPPoE is handed off). rpm, not dnf:
# no repository access while the router is being swapped. --replacepkgs reinstalls the
# same build, --oldpackage allows a rollback. Local builds are unsigned (rpm 6 refuses
# those by default); the package comes from the build workstation over SSH.
rpm -U --nosignature --replacepkgs --oldpackage "$rpm_file"

migrated=no
if [ -e /etc/systemd/system/lanforge.service ] \
    && grep -q '/usr/local/bin/lanforged' /etc/systemd/system/lanforge.service; then
    echo "--> Removing the script-installed unit /etc/systemd/system/lanforge.service..."
    rm -f /etc/systemd/system/lanforge.service
    migrated=yes
fi
for bin in lanforged lanforge lanforge-update; do
    if [ -e "/usr/local/bin/$bin" ]; then
        echo "--> Removing /usr/local/bin/$bin..."
        rm -f "/usr/local/bin/$bin"
        migrated=yes
    fi
done
systemctl daemon-reload

# A first install runs the distribution preset ("disable *" on Fedora), which drops
# the enable symlink; keep the service starting at boot.
if [ "$was_enabled" = yes ]; then
    systemctl reenable lanforge
fi
# A first install (or a migration) gets no restart from the package: the old binary
# would keep running until the next reboot.
if [ "$was_active" = yes ] && { [ "$installed" = no ] || [ "$migrated" = yes ]; }; then
    echo "--> Restarting lanforge on the packaged binary..."
    systemctl restart lanforge || status=1
fi

# Keep the last $keep packages for rollbacks.
ls -1t "$cache"/lanforge-*.rpm | tail -n +$((keep + 1)) | xargs -r rm -f

echo ""
rpm -q lanforge
systemctl status lanforge --no-pager || true
exit "$status"
