#!/usr/bin/env bash
# Builds the lanforge RPM (daemon + CLI, no WebUI) from the last commit;
# uncommitted changes are left out. Needs: sudo dnf install rpm-build systemd-rpm-macros
#
# Output in $LANFORGE_RPM_TOPDIR: by default /mnt/ram/lanforge-rpm (RAM disk), or
# ~/rpmbuild without /mnt/ram. The cargo target dir lives there too ("target"),
# so later builds only recompile the workspace crates.
# Prints the path of the built RPM as the last line of output.
set -euo pipefail

repo=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
cd "$repo"

if [ -z "${LANFORGE_RPM_TOPDIR:-}" ] && [ -d /mnt/ram ] && [ -w /mnt/ram ]; then
    topdir=/mnt/ram/lanforge-rpm
else
    topdir=${LANFORGE_RPM_TOPDIR:-$HOME/rpmbuild}
fi

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
if [ -z "$version" ]; then
    echo "error: workspace version not found in Cargo.toml" >&2
    exit 1
fi

# A release tag gets Release 1; anything else sorts after that release and
# before the next version.
if git tag --points-at HEAD | grep -qx "v$version"; then
    release=1
else
    release="1.$(git log -1 --format=%cd --date=format:%Y%m%d%H%M HEAD).g$(git rev-parse --short HEAD)"
fi

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "warning: uncommitted changes; the package uses only the last commit ($(git rev-parse --short HEAD))" >&2
fi

mkdir -p "$topdir"/{SOURCES,SPECS}
git archive --format=tar.gz --prefix="lanforge-$version/" \
    -o "$topdir/SOURCES/lanforge-$version.tar.gz" HEAD
cp packaging/fedora/lanforge.spec "$topdir/SPECS/"
# The build runs --offline: make sure the cargo cache has every crate.
cargo fetch --locked

# No %changelog: file timestamps come from the commit instead (reproducible builds).
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
export SOURCE_DATE_EPOCH
rpmbuild --define "_topdir $topdir" \
    --define "source_date_epoch_from_changelog 0" \
    --define "lf_version $version" \
    --define "lf_release $release" \
    --define "lf_target_dir $topdir/target" \
    -bb "$topdir/SPECS/lanforge.spec" >&2

rpm_file=$(ls -1 "$topdir"/RPMS/*/lanforge-"$version"-"$release".*.rpm)
echo "$rpm_file"
