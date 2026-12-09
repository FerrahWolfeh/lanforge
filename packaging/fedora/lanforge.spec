# Fedora package for lanforged (daemon) and lanforge (CLI). Built by
# packaging/fedora/build-rpm.sh from the last commit, with the user's rustup
# toolchain, so cargo/rust are not BuildRequires. The WebUI is not in here: it
# ships on its own (deploy/deploy-remote.sh --ui) and the daemon is API-only.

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
Requires(post): policycoreutils
Requires(postun): policycoreutils

%description
lanforge turns a Linux machine into a home router: DHCPv4/v6, router
advertisements, a caching DNS resolver with ad blocking, PPPoE, an nftables
firewall, SQM and device discovery, managed from the lanforge CLI or the
HTTP API. This package ships the daemon (API-only, no embedded WebUI) and the
CLI; the PPPoE session survives a service restart through systemd's fd store.

%prep
%autosetup -p1

%build
# Same binaries as a plain `cargo build --release`: Fedora's default RUSTFLAGS
# (opt-level=3, no strip) and C flags would override the release profile.
unset RUSTFLAGS CFLAGS CXXFLAGS LDFLAGS
export CARGO_TARGET_DIR="%{lf_target_dir}"
cargo build --release --locked --offline -p lanforge -p lanforge-cli

%install
install -Dpm0755 -t %{buildroot}%{_bindir} \
    "%{lf_target_dir}/release/lanforged" "%{lf_target_dir}/release/lanforge"
install -dm0755 %{buildroot}%{_unitdir}
sed 's|/usr/local/bin/|%{_bindir}/|g' deploy/systemd/lanforge.service \
    > %{buildroot}%{_unitdir}/lanforge.service
install -Dpm0644 deploy/systemd/lanforge.sysusers %{buildroot}%{_sysusersdir}/lanforge.conf
install -Dpm0644 deploy/selinux/lanforge_fdstore.cil \
    %{buildroot}%{_datadir}/lanforge/selinux/lanforge_fdstore.cil
# Templates only: the live config is the admin's (and the daemon writes to it),
# so %post seeds it once and the package never owns, replaces or removes it.
install -Dpm0644 contrib/lanforge.toml %{buildroot}%{_datadir}/lanforge/lanforge.toml.example
install -Dpm0644 contrib/adblock/global.rules %{buildroot}%{_datadir}/lanforge/adblock/global.rules
install -Dpm0644 deploy/config/lanforge.env %{buildroot}%{_datadir}/lanforge/lanforge.env.example
install -dm0755 %{buildroot}%{_sysconfdir}/lanforge

%post
%systemd_post lanforge.service
if [ ! -e %{_sysconfdir}/lanforge/lanforge.toml ]; then
    install -m0640 -g lanforge %{_datadir}/lanforge/lanforge.toml.example \
        %{_sysconfdir}/lanforge/lanforge.toml || :
fi
if [ ! -e %{_sysconfdir}/lanforge/adblock/global.rules ]; then
    install -Dm0640 -g lanforge %{_datadir}/lanforge/adblock/global.rules \
        %{_sysconfdir}/lanforge/adblock/global.rules || :
fi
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
