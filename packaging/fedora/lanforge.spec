# Fedora package for lanforged (daemon) and lanforge (CLI). Built by
# packaging/fedora/build-rpm.sh from the last commit, with the user's rustup
# toolchain, so cargo/rust are not BuildRequires (nor pnpm, for the WebUI).
# The daemon serves the WebUI itself, unless built with `--without webui`: then
# it is API-only and the WebUI ships on its own (deploy/deploy-remote.sh --ui).
%bcond webui 1

# Release binaries are stripped by the cargo profile: no -debuginfo package.
%global debug_package %{nil}

# build-rpm.sh passes these: lf_version (the workspace version), lf_release
# ("1" on a release tag, "1.<stamp>.g<hash>" otherwise, so a dev build sorts
# after its release and before the next one) and lf_target_dir (a cargo target
# dir outside the build tree, so dependencies stay cached between builds).
%{!?lf_release: %global lf_release 1}
%{!?lf_target_dir: %global lf_target_dir %{_builddir}/cargo-target}

Name:           lanforge
Version:        %{lf_version}
Release:        %{lf_release}%{?dist}
Summary:        Router and LAN orchestration daemon (DHCP, RA, DNS, PPPoE, nftables)
License:        GPL-3.0-or-later
URL:            https://github.com/FerrahWolfeh/lanforge
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  systemd-rpm-macros
# The firewall applies its rules through `nft`.
Requires:       nftables
# Tunes the network ports; without it they keep the driver's defaults.
Recommends:     ethtool
Requires(post): policycoreutils
Requires(postun): policycoreutils

%description
lanforge turns a Linux machine into a home router: DHCPv4/v6, router
advertisements, a caching DNS resolver with ad blocking, PPPoE, an nftables
firewall, SQM and device discovery, managed from the lanforge CLI or the
HTTP API.
%if %{with webui}
This package ships the daemon with the WebUI in it, and the CLI;
%else
This package ships the daemon (API-only, no WebUI) and the CLI;
%endif
the PPPoE session survives a service restart through systemd's fd store.

%prep
%autosetup -p1

%build
# Same binaries as a plain `cargo build --release`: Fedora's default RUSTFLAGS
# (opt-level=3, no strip) and C flags would override the release profile.
unset RUSTFLAGS CFLAGS CXXFLAGS LDFLAGS
export CARGO_TARGET_DIR="%{lf_target_dir}"
# The sources carry the date of their commit and the target dir is shared between builds: after
# building a newer commit, cargo would take its crates for up to date and mix them in.
find crates -type f -exec touch {} +
%if %{with webui}
# Built here, not by the crate's build script: that one embeds a placeholder when pnpm fails.
(cd web && pnpm install --frozen-lockfile --prefer-offline && pnpm build)
export LANFORGE_SKIP_WEB_BUILD=1
%endif
cargo build --release --locked --offline -p lanforge -p lanforge-cli %{?with_webui:--features lanforge/webui}

%install
install -Dpm0755 -t %{buildroot}%{_bindir} \
    "%{lf_target_dir}/release/lanforged" "%{lf_target_dir}/release/lanforge"
install -dm0755 %{buildroot}%{_unitdir}
sed 's|/usr/local/bin/|%{_bindir}/|g' deploy/systemd/lanforge.service \
    > %{buildroot}%{_unitdir}/lanforge.service
install -Dpm0644 deploy/systemd/lanforge.sysusers %{buildroot}%{_sysusersdir}/lanforge.conf
install -Dpm0644 deploy/selinux/lanforge_fdstore.cil \
    %{buildroot}%{_datadir}/lanforge/selinux/lanforge_fdstore.cil
# Templates only: the live config is written by `lanforge setup` (without it the daemon waits
# to be set up), so the package never creates, owns, replaces or removes it.
install -Dpm0644 contrib/lanforge.toml %{buildroot}%{_datadir}/lanforge/lanforge.toml.example
install -Dpm0644 contrib/adblock/global.rules %{buildroot}%{_datadir}/lanforge/adblock/global.rules
install -Dpm0644 deploy/config/lanforge.env %{buildroot}%{_datadir}/lanforge/lanforge.env.example
install -dm0755 %{buildroot}%{_sysconfdir}/lanforge

%post
%systemd_post lanforge.service
# Lets systemd (init_t) receive the PPPoE descriptors, so a restart keeps the session.
if [ -x /usr/sbin/selinuxenabled ] && /usr/sbin/selinuxenabled; then
    semodule -i %{_datadir}/lanforge/selinux/lanforge_fdstore.cil >/dev/null 2>&1 || \
        echo "warning: lanforge_fdstore not installed; a restart will reconnect PPPoE" >&2
fi

%preun
%systemd_preun lanforge.service

%postun
# Upgrade: one restart, after the new files are in place (PPPoE handed off via the fd store).
%systemd_postun_with_restart lanforge.service
if [ $1 -eq 0 ] && [ -x /usr/sbin/selinuxenabled ] && /usr/sbin/selinuxenabled; then
    semodule -r lanforge_fdstore >/dev/null 2>&1 || :
fi

%files
%license LICENSE
%doc README.md
%{_bindir}/lanforged
%{_bindir}/lanforge
%{_unitdir}/lanforge.service
%{_sysusersdir}/lanforge.conf
%{_datadir}/lanforge/
%dir %attr(0755,root,lanforge) %{_sysconfdir}/lanforge
