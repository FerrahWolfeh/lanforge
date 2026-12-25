use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::mem;
use std::path::{Path, PathBuf};

use lanforge_api::api::Response;
use lanforge_api::config_file::{
    AdblockFile, AdblockGroup, AdblockSettings, ConfigFile, DhcpSettings, DnsFile, DnsSettings,
    FirewallFile, NamedUpstream, RaFile, SecretsFile, SecretsState, Section, SectionSet,
    persist_sections, without_secrets, write_toml_atomically,
};
use lanforge_core::context::ConfigPatch;
use lanforge_core::setup::PendingSetup;
use lanforge_crypto::stable_id_or_hash;
use lanforge_types::device::{Origin, StaticHost};
use lanforge_types::identifiers::DeviceIdentifier;
use lanforge_types::network::dns::adblock::{ClientSelector, RewriteAnswer};
use lanforge_types::network::firewall::{FirewallConfig, ForwardTarget};
use lanforge_types::network::ipv6_pd::Ipv6PdConfig;
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::ra::RaServerConfig;

use crate::ClientContext;

/// Why a configuration change was not made: nothing was written nor applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// The value is refused (the file form cannot hold it, a conflict): the caller's to fix.
    Rejected(String),
    /// The item the change names does not exist.
    NotFound(String),
    /// The configuration file could not be written: the server's failure.
    Failed(String),
}

impl ChangeError {
    /// The reason, for the user.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::Rejected(e) | Self::NotFound(e) | Self::Failed(e) => e,
        }
    }

    /// The API reply, its reason prefixed with `context` ("DNS configuration not saved", ...).
    /// A failure to write is logged: it is the server's, not the user's.
    #[must_use]
    pub fn response_in(self, context: &str) -> Response {
        let error = format!("{context}: {}", self.reason());
        match self {
            Self::Rejected(_) => Response::Rejected { error },
            Self::NotFound(_) => Response::NotFound { error },
            Self::Failed(_) => {
                tracing::error!("{error}");
                Response::Error { error }
            }
        }
    }
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl From<ChangeError> for Response {
    fn from(e: ChangeError) -> Self {
        match e {
            ChangeError::Rejected(error) => Self::Rejected { error },
            ChangeError::NotFound(error) => Self::NotFound { error },
            ChangeError::Failed(error) => {
                tracing::error!("configuration not saved: {error}");
                Self::Error { error }
            }
        }
    }
}

/// Whether a config change reached the config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Persisted {
    /// Written to the config file.
    File,
    /// The config file is read-only (or unknown): the change lives in memory only.
    MemoryOnly,
}

impl Persisted {
    /// The success message for a change of `what`.
    #[must_use]
    pub fn message(self, what: &str) -> String {
        match self {
            Self::File => format!("{what} updated successfully"),
            Self::MemoryOnly => format!(
                "{what} updated in memory only, not saved: the configuration file is read-only or not set"
            ),
        }
    }
}

impl ClientContext {
    /// Writes the `sections` set by `fill` into the config file (file-owned sections, see
    /// `phase-7-config-storage`). Call it **before** applying the change in memory: an error
    /// means nothing was written and the change must be rejected.
    pub fn persist_config_sections(
        &self,
        sections: SectionSet,
        fill: impl FnOnce(&mut ConfigFile),
    ) -> Result<Persisted, ChangeError> {
        if self.ctx.get_shared::<PendingSetup>().is_some() {
            // A file with this one section would pass for a finished setup.
            return Err(ChangeError::Rejected(
                "lanforge is not set up yet: run `sudo lanforge setup` first".to_string(),
            ));
        }
        if !self.ctx.is_config_writable() {
            return Ok(Persisted::MemoryOnly);
        }
        let Some(path) = self.ctx.config_path() else {
            return Ok(Persisted::MemoryOnly);
        };
        let mut cfg = ConfigFile::default();
        fill(&mut cfg);
        let _file_guard = self.ctx.config_file_lock();
        if sections.contains(SectionSet::PPPOE) {
            // The password goes to secrets.toml first: if the config file then fails to write,
            // the old inline value is shadowed by the new secret, never the other way round.
            Self::persist_pppoe_password(&path, &cfg.pppoe.password)?;
        }
        persist_sections(&path, &cfg, sections)
            .map(|()| Persisted::File)
            .map_err(|e| ChangeError::Failed(format!("cannot write {}: {e}", path.display())))
    }

    /// Writes the `PPPoE` password to `secrets.toml` next to the config file at `path`. A secrets
    /// file that was refused at load is never written over.
    fn persist_pppoe_password(path: &Path, password: &str) -> Result<(), ChangeError> {
        let mut secrets = match SecretsFile::load(path) {
            SecretsState::SetAside(reason) => {
                return Err(ChangeError::Rejected(format!(
                    "secrets file refused, fix it first: {reason}"
                )));
            }
            SecretsState::Missing if password.is_empty() => return Ok(()),
            SecretsState::Missing => SecretsFile::default(),
            SecretsState::Loaded(file) => file,
        };
        secrets.pppoe.password = Some(password.to_string());
        secrets.write(path).map_err(|e| {
            ChangeError::Failed(format!(
                "cannot write {}: {e}",
                SecretsFile::path_for(path).display()
            ))
        })
    }

    /// Changes the `PPPoE` client configuration: the password is written to `secrets.toml`, the
    /// rest to `[pppoe]` (see [`Self::persist_config_sections`]), then applied.
    pub fn change_pppoe(&self, cfg: PppoeConfig) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        let persisted =
            self.persist_config_sections(SectionSet::PPPOE, |file| file.pppoe = cfg.clone())?;
        self.ctx.apply_config(ConfigPatch::new().with_pppoe(cfg));
        Ok(persisted)
    }

    /// Writes `fw` to `[firewall]` (see [`Self::persist_config_sections`]). Zones are keyed by
    /// name in the file, so a zone defined twice cannot be written and is refused.
    pub fn persist_firewall(&self, fw: &FirewallConfig) -> Result<Persisted, ChangeError> {
        let mut seen = HashSet::new();
        if let Some(dup) = fw.zones.iter().find(|z| !seen.insert(z.name.as_str())) {
            return Err(ChangeError::Rejected(format!(
                "zone '{}' is defined twice",
                dup.name
            )));
        }
        self.persist_config_sections(SectionSet::FIREWALL, |file| {
            file.firewall = FirewallFile::from_config(fw);
        })
    }

    /// Changes the DHCP options and/or pools: `change` edits the live settings, the result is
    /// written to `[dhcp]` and `[tftp]` (see [`Self::persist_config_sections`]) and then
    /// applied as the file now holds it (unnamed pools are named, repeated names made unique).
    /// A value the file form cannot hold (a pool whose first address is past its last, ...) is
    /// refused: nothing written, nothing applied.
    pub fn change_dhcp(
        &self,
        change: impl FnOnce(&mut DhcpSettings),
    ) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        let live = DhcpSettings {
            options: self.ctx.get_dhcp_options(),
            v4_pools: self.ctx.get_dhcp_v4_pools(),
            v6_pools: self.ctx.get_dhcp_v6_pools(),
        };
        let mut wanted = live.clone();
        change(&mut wanted);
        // The daemon reads files as root and the TFTP server hands them to the whole LAN
        // unauthenticated: a root aimed at /etc/lanforge or /var/lib/lanforge would serve the
        // secrets and the user database. Only whoever edits the file (root already) moves it.
        if wanted.options.tftp.root_dir != live.options.tftp.root_dir {
            return Err(ChangeError::Rejected(
                "tftp.root_dir is set in lanforge.toml only".into(),
            ));
        }
        let mut file = ConfigFile::default();
        file.set_dhcp_settings(&wanted);
        let (dhcp, issues) = file.dhcp_settings();
        if !issues.is_empty() {
            return Err(ChangeError::Rejected(issues.join("; ")));
        }
        let persisted = self.persist_config_sections(SectionSet::DHCP | SectionSet::TFTP, |f| {
            f.dhcp = file.dhcp;
            f.tftp = file.tftp;
        })?;
        let mut patch = ConfigPatch::new();
        if dhcp.options != live.options {
            patch = patch.with_dhcp_options(dhcp.options);
        }
        if dhcp.v4_pools != live.v4_pools {
            patch = patch.with_dhcp_v4_pools(dhcp.v4_pools);
        }
        if dhcp.v6_pools != live.v6_pools {
            patch = patch.with_dhcp_v6_pools(dhcp.v6_pools);
        }
        self.ctx.apply_config(patch);
        Ok(persisted)
    }

    /// Changes the RA configuration: `change` edits the live one, the result is written to
    /// `[ra]` (see [`Self::persist_config_sections`]) and then applied as the file now holds it.
    /// The LAN interface the daemon fills in is not written (the file follows `[system] iface`).
    /// A value the file form cannot hold (a prefix address that is not IPv6, ...) is refused:
    /// nothing written, nothing applied.
    pub fn change_ra(
        &self,
        change: impl FnOnce(&mut RaServerConfig),
    ) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        let mut wanted = self.ctx.get_ra_server_config();
        change(&mut wanted);
        let lan_iface = self.ctx.target_interface_name();
        if wanted.iface.is_some() && wanted.iface == lan_iface {
            wanted.iface = None;
        }
        let file = RaFile::from_config(&wanted);
        let (mut ra, issues) = file.to_config();
        if !issues.is_empty() {
            return Err(ChangeError::Rejected(issues.join("; ")));
        }
        let persisted = self.persist_config_sections(SectionSet::RA, |f| f.ra = file)?;
        if ra.iface.is_none() {
            ra.iface = lan_iface;
        }
        self.ctx.apply_config(ConfigPatch::new().with_ra(ra));
        Ok(persisted)
    }

    /// Changes the `DHCPv6-PD` client's settings (`[ipv6_pd]`), written before they apply.
    pub fn change_ipv6_pd(&self, cfg: Ipv6PdConfig) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        if cfg.checked().0 != cfg {
            return Err(ChangeError::Rejected(format!(
                "the prefix length must be 32 to 64, not {}",
                cfg.prefix_hint
            )));
        }
        let persisted = self.persist_config_sections(SectionSet::IPV6_PD, |f| f.ipv6_pd = cfg)?;
        self.ctx.apply_config(ConfigPatch::new().with_ipv6_pd(cfg));
        Ok(persisted)
    }

    /// Why `[hosts]` must not be rewritten from the live hosts now, if so: the section on disk
    /// holds what the daemon left out (an entry it refused, the router, a section it could not
    /// read) or hand edits not reloaded yet. Rewriting it would silently drop them.
    fn hosts_file_unwritable(&self) -> Option<String> {
        if !self.ctx.is_config_writable() {
            return None;
        }
        let path = self.ctx.config_path()?;
        let text = fs::read_to_string(&path).ok()?;
        let fix = "fix the [hosts] section of the config file first";
        let (file, set_aside) = match ConfigFile::parse_lenient(&text) {
            Ok(parsed) => parsed,
            Err(e) => return Some(format!("the config file cannot be read ({e}); {fix}")),
        };
        if let Some((_, e)) = set_aside.iter().find(|(sec, _)| *sec == Section::Hosts) {
            return Some(format!("[hosts] cannot be read ({e}); {fix}"));
        }
        let (mut on_disk, issues) = file.static_hosts();
        if !issues.is_empty() {
            return Some(format!(
                "[hosts] has problems ({}); {fix}",
                issues.join("; ")
            ));
        }
        if let Some(router) = on_disk.iter().find(|h| {
            self.ctx
                .get_device(&h.mac)
                .is_some_and(|d| d.origin == Origin::System)
        }) {
            return Some(format!("[hosts] lists this router ({}); {fix}", router.mac));
        }
        let mut live = self.ctx.static_hosts();
        on_disk.sort_by_key(|h| h.mac);
        live.sort_by_key(|h| h.mac);
        (on_disk != live).then(|| {
            "[hosts] was edited in the config file and not reloaded; run `lanforge reload` first"
                .to_string()
        })
    }

    /// Changes the static hosts: `change` edits the live ones (`ctx.static_hosts`), the result is
    /// written to `[hosts]` (see [`Self::persist_config_sections`]) and the device table is made
    /// to follow it (`apply_static_hosts`: a host left out becomes a discovered device again).
    /// A host the file form cannot hold, or the router itself, is refused: nothing written,
    /// nothing applied.
    pub fn change_hosts(
        &self,
        change: impl FnOnce(&mut Vec<StaticHost>),
    ) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        if let Some(why) = self.hosts_file_unwritable() {
            return Err(ChangeError::Rejected(why));
        }
        let mut wanted = self.ctx.static_hosts();
        change(&mut wanted);
        if let Some(router) = wanted.iter().find(|h| {
            self.ctx
                .get_device(&h.mac)
                .is_some_and(|d| d.origin == Origin::System)
        }) {
            return Err(ChangeError::Rejected(format!(
                "{} is this router; not a static host",
                router.mac
            )));
        }
        let mut file = ConfigFile::default();
        file.set_static_hosts(&wanted);
        let (hosts, issues) = file.static_hosts();
        if !issues.is_empty() {
            return Err(ChangeError::Rejected(issues.join("; ")));
        }

        // A renamed host keeps what names it: `dev:<old name>` in port forwards, DNS rewrites
        // and adblock selectors becomes `dev:<new name>`, written with the hosts and applied
        // with them.
        let renames = renamed_hosts(&self.ctx.static_hosts(), &hosts);
        let mut sections = SectionSet::HOSTS;
        let mut firewall = self.ctx.get_firewall_config();
        let mut dns = None;
        let mut adblock = None;
        if !renames.is_empty() {
            if let Some(fw) = firewall.as_mut()
                && rename_all(
                    &renames,
                    fw.port_forwards.iter_mut().map(|pf| &mut pf.internal_ip),
                    ForwardTarget::rename_device,
                )
            {
                sections |= SectionSet::FIREWALL;
            }
            let mut live_dns = self.live_dns_settings();
            if rename_all(
                &renames,
                live_dns.rewrites.iter_mut().map(|r| &mut r.answer),
                RewriteAnswer::rename_device,
            ) {
                sections |= SectionSet::DNS;
                dns = Some(live_dns);
            }
            let mut live_adblock = self.live_adblock_settings();
            let selectors = live_adblock.bypass.iter_mut().chain(
                live_adblock
                    .groups
                    .iter_mut()
                    .flat_map(|g| g.clients.iter_mut()),
            );
            if rename_all(&renames, selectors, ClientSelector::rename_device) {
                sections |= SectionSet::ADBLOCK;
                adblock = Some(live_adblock);
            }
        }
        let firewall = firewall.filter(|_| sections.contains(SectionSet::FIREWALL));

        let persisted = self.persist_config_sections(sections, |f| {
            f.hosts = file.hosts;
            if let Some(fw) = &firewall {
                f.firewall = FirewallFile::from_config(fw);
            }
            if let Some(dns) = &dns {
                f.dns = DnsFile::from_config(dns);
            }
            if let Some(adblock) = &adblock {
                f.adblock = AdblockFile::from_config(adblock);
            }
        })?;
        let _ = self.ctx.apply_static_hosts(&hosts);
        let mut patch = ConfigPatch::new();
        if let Some(fw) = firewall {
            patch = patch.with_firewall(fw);
        }
        if let Some(dns) = dns {
            patch = self.dns_settings_patch(patch, dns);
        }
        if let Some(adblock) = adblock {
            let path = self.writable_config_path();
            patch = self
                .adblock_policy_patch(patch, &adblock, path.as_deref())
                .0;
        }
        self.ctx.apply_config(patch);
        Ok(persisted)
    }

    /// The DNS settings running now, as `[dns]` holds them: upstreams, mode, rewrites and
    /// reverse resolvers are the live ones; the listeners, the cache, the bootstrap resolvers and the upstream group names
    /// are not kept in memory as `[dns]` has them and come from the file (an upstream it does not name is named after the
    /// domain it forwards, else `default`).
    pub(crate) fn live_dns_settings(&self) -> DnsSettings {
        let file = self
            .ctx
            .config_path()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|text| ConfigFile::parse_lenient(&text).ok())
            .map(|(cfg, _)| cfg.dns.to_config().0)
            .unwrap_or_default();
        let upstreams = self
            .ctx
            .get_dns_upstreams()
            .into_iter()
            .map(|target| NamedUpstream {
                name: file
                    .upstreams
                    .iter()
                    .find(|u| u.target == target)
                    .map(|u| u.name.clone())
                    .or_else(|| target.domain.clone())
                    .unwrap_or_else(|| "default".to_string()),
                target,
            })
            .collect();
        DnsSettings {
            enabled: file.enabled,
            listen: file.listen,
            dot_listen: file.dot_listen,
            doq_listen: file.doq_listen,
            cache_size: file.cache_size,
            cache_min_ttl: file.cache_min_ttl,
            upstream_mode: self.ctx.get_dns_upstream_mode(),
            bootstrap: file.bootstrap,
            upstreams,
            reverse: self.ctx.all_reverse_resolvers(),
            rewrites: self.ctx.get_dns_rewrites(),
        }
    }

    /// Changes the DNS settings: `change` edits the live ones, the result is written to `[dns]`
    /// (see [`Self::persist_config_sections`]) and then applied as the file now holds it. A value
    /// the file form cannot hold (a rewrite whose type does not fit its answer, ...) is refused:
    /// nothing written, nothing applied.
    pub fn change_dns(
        &self,
        change: impl FnOnce(&mut DnsSettings),
    ) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        let mut wanted = self.live_dns_settings();
        change(&mut wanted);
        let file = DnsFile::from_config(&wanted);
        let (dns, issues) = file.to_config();
        if !issues.is_empty() {
            return Err(ChangeError::Rejected(issues.join("; ")));
        }
        let persisted = self.persist_config_sections(SectionSet::DNS, |f| f.dns = file)?;
        self.apply_dns_settings(dns);
        Ok(persisted)
    }

    /// Applies the parts of `dns` that differ from the live settings. The listener is bound at
    /// start-up and is not changed here.
    pub fn apply_dns_settings(&self, dns: DnsSettings) {
        self.ctx
            .apply_config(self.dns_settings_patch(ConfigPatch::new(), dns));
    }

    /// `patch` plus the upstreams, mode, rewrites and reverse resolvers of `dns` that differ from
    /// the live ones.
    pub(crate) fn dns_settings_patch(
        &self,
        mut patch: ConfigPatch,
        dns: DnsSettings,
    ) -> ConfigPatch {
        let upstreams: Vec<_> = dns.upstreams.into_iter().map(|u| u.target).collect();
        if self.ctx.get_dns_upstreams() != upstreams {
            patch = patch.with_dns_upstreams(upstreams);
        }
        if self.ctx.get_dns_upstream_mode() != dns.upstream_mode {
            patch = patch.with_dns_upstream_mode(dns.upstream_mode);
        }
        if self.ctx.get_dns_rewrites() != dns.rewrites {
            patch = patch.with_dns_rewrites(dns.rewrites);
        }
        if self.ctx.all_reverse_resolvers() != dns.reverse {
            patch = patch.with_dns_reverse(dns.reverse);
        }
        patch
    }

    /// The adblock settings running now, as `[adblock]` holds them: the filter settings, the
    /// global layer (its sources, in order), the groups (their lists and clients) and `bypass`
    /// are the live ones; the rules files' paths and the sources no layer uses are not kept in
    /// memory and come from the file.
    pub(crate) fn live_adblock_settings(&self) -> AdblockSettings {
        let mut adblock = self
            .ctx
            .config_path()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|text| ConfigFile::parse_lenient(&text).ok())
            .map(|(cfg, _)| cfg.adblock.to_config().0)
            .unwrap_or_default();
        let mut sources: Vec<_> = self
            .ctx
            .get_dns_adblock_urls()
            .into_iter()
            .map(|mut s| {
                s.id = None;
                s.name = Some(stable_id_or_hash(
                    s.name.as_deref(),
                    s.url.as_bytes(),
                    "src",
                ));
                s
            })
            .collect();
        adblock.lists = sources.iter().filter_map(|s| s.name.clone()).collect();
        for unused in mem::take(&mut adblock.sources) {
            if !sources
                .iter()
                .any(|s| s.url == unused.url || s.name == unused.name)
            {
                sources.push(unused);
            }
        }
        adblock.sources = sources;
        adblock.config = self.ctx.get_dns_adblock();

        let policy = self.ctx.get_dns_adblock_policy();
        let file_groups = mem::take(&mut adblock.groups);
        for source in policy.groups.iter().flat_map(|g| &g.sources) {
            if !adblock.sources.iter().any(|s| s.url == source.url) {
                adblock.sources.push(source.clone());
            }
        }
        adblock.groups = policy
            .groups
            .iter()
            .map(|g| AdblockGroup {
                name: g.name.clone(),
                lists: g.sources.iter().filter_map(|s| s.name.clone()).collect(),
                rules: file_groups
                    .iter()
                    .find(|f| f.name == g.name)
                    .and_then(|f| f.rules.clone()),
                clients: g.clients.clone(),
            })
            .collect();
        adblock.bypass = policy.bypass;
        adblock
    }

    /// Changes the adblock settings: `change` edits the live ones, the result is written to
    /// `[adblock]` (see [`Self::persist_config_sections`]) and then applied as the file now holds
    /// it. A value the file form refuses (a source without an http(s) URL, a list name that is
    /// not a source, ...) is refused: nothing written, nothing applied. Issues the file already
    /// had (a hand-written source no layer uses) do not block an unrelated change. A source the
    /// change leaves unused (its last group deleted or detached) is removed with it.
    pub fn change_adblock(
        &self,
        change: impl FnOnce(&mut AdblockSettings),
    ) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        let live = self.live_adblock_settings();
        let (_, known) = AdblockFile::from_config(&live).to_config();
        let uses = |a: &AdblockSettings, name: &str| {
            a.lists
                .iter()
                .chain(a.groups.iter().flat_map(|g| &g.lists))
                .any(|l| l == name)
        };
        let was_used: HashSet<String> = live
            .sources
            .iter()
            .filter_map(|s| s.name.clone())
            .filter(|n| uses(&live, n))
            .collect();
        let mut wanted = live;
        change(&mut wanted);
        // A source goes with its last use (a group deleted, a list taken out of a group); one
        // no layer used before the change (hand-written) stays as it is.
        let unused: Vec<String> = was_used.into_iter().filter(|n| !uses(&wanted, n)).collect();
        wanted
            .sources
            .retain(|s| s.name.as_ref().is_none_or(|n| !unused.contains(n)));
        let file = AdblockFile::from_config(&wanted);
        let (adblock, issues) = file.to_config();
        let new: Vec<String> = issues.into_iter().filter(|i| !known.contains(i)).collect();
        if !new.is_empty() {
            return Err(ChangeError::Rejected(new.join("; ")));
        }
        let persisted = self.persist_config_sections(SectionSet::ADBLOCK, |f| f.adblock = file)?;
        self.apply_adblock_settings(&adblock);
        Ok(persisted)
    }

    /// Applies the filter settings, the global layer's sources and the groups/`bypass` of
    /// `adblock` that differ from the live ones. The global rules file is applied by
    /// [`Self::change_adblock_rules`] / the reload; the groups' rules files are read here.
    pub fn apply_adblock_settings(&self, adblock: &AdblockSettings) {
        let patch = self.adblock_settings_patch(ConfigPatch::new(), adblock);
        let path = self.writable_config_path();
        let (patch, _) = self.adblock_policy_patch(patch, adblock, path.as_deref());
        self.ctx.apply_config(patch);
    }

    /// `patch` plus the groups and `bypass` of `adblock` when they differ from the live ones
    /// (see [`AdblockSettings::policy`]), and the issues of the groups' rules files.
    pub(crate) fn adblock_policy_patch(
        &self,
        patch: ConfigPatch,
        adblock: &AdblockSettings,
        config_path: Option<&Path>,
    ) -> (ConfigPatch, Vec<String>) {
        let live = self.ctx.get_dns_adblock_policy();
        let (policy, issues) = adblock.policy(config_path, &live);
        if live == policy {
            (patch, issues)
        } else {
            (patch.with_dns_adblock_policy(policy), issues)
        }
    }

    /// `patch` plus the filter settings and global sources of `adblock` that differ from the
    /// live ones.
    pub(crate) fn adblock_settings_patch(
        &self,
        mut patch: ConfigPatch,
        adblock: &AdblockSettings,
    ) -> ConfigPatch {
        let sources: Vec<_> = adblock.global_sources().cloned().collect();
        if self.ctx.get_dns_adblock() != adblock.config {
            patch = patch.with_dns_adblock(adblock.config.clone());
        }
        if self.ctx.get_dns_adblock_urls() != sources {
            patch = patch.with_dns_adblock_urls(sources);
        }
        patch
    }

    /// Changes an adblock rules file: the global one (`group` `None`) or a group's. `change`
    /// gets the live text and returns the new one, or `None` when nothing changes. The file the
    /// config names is written before the text applies; without one, `adblock/global.rules` (a
    /// group: `adblock/<group>.rules`) is created and named in `[adblock]`. A read-only config
    /// applies in memory only. An unknown group is `NotFound`.
    pub fn change_adblock_rules(
        &self,
        group: Option<&str>,
        change: impl FnOnce(&str) -> Result<Option<String>, ChangeError>,
    ) -> Result<Persisted, ChangeError> {
        let _serial = self.ctx.config_change_lock();
        let mut policy = self.ctx.get_dns_adblock_policy();
        let live = match group {
            None => self.ctx.get_dns_adblock_rules(),
            Some(name) => policy
                .groups
                .iter()
                .find(|g| g.name == name)
                .map(|g| g.rules.clone())
                .ok_or_else(|| {
                    ChangeError::NotFound(format!("adblock group \"{name}\" not found"))
                })?,
        };
        let Some(text) = change(&live)? else {
            return Ok(Persisted::File);
        };
        let persisted = match self.ctx.config_path() {
            Some(path) if self.ctx.is_config_writable() => {
                let mut adblock = self.live_adblock_settings();
                let (slot, default) = match group {
                    None => (
                        &mut adblock.rules,
                        Some(AdblockSettings::DEFAULT_RULES.to_string()),
                    ),
                    Some(name) => {
                        let g = adblock
                            .groups
                            .iter_mut()
                            .find(|g| g.name == name)
                            .ok_or_else(|| {
                                ChangeError::NotFound(format!("adblock group \"{name}\" not found"))
                            })?;
                        let default = g.default_rules();
                        (&mut g.rules, default)
                    }
                };
                let named = slot.is_some();
                let relative = match slot.clone().or(default) {
                    Some(relative) => relative,
                    None => {
                        return Err(ChangeError::Rejected(format!(
                            "adblock group \"{}\" has no rules file and its name cannot name one; set `rules` in its section",
                            group.unwrap_or_default()
                        )));
                    }
                };
                *slot = Some(relative.clone());
                let rules_path = path.parent().unwrap_or(Path::new(".")).join(&relative);
                if let Some(dir) = rules_path.parent() {
                    fs::create_dir_all(dir).map_err(|e| {
                        ChangeError::Failed(format!("cannot create {}: {e}", dir.display()))
                    })?;
                }
                write_toml_atomically(&rules_path, &text).map_err(|e| {
                    ChangeError::Failed(format!("cannot write {}: {e}", rules_path.display()))
                })?;
                if !named {
                    let file = AdblockFile::from_config(&adblock);
                    self.persist_config_sections(SectionSet::ADBLOCK, |f| f.adblock = file)?;
                }
                Persisted::File
            }
            _ => Persisted::MemoryOnly,
        };
        let patch = match group {
            None => ConfigPatch::new().with_dns_adblock_rules(text),
            Some(name) => {
                if let Some(g) = policy.groups.iter_mut().find(|g| g.name == name) {
                    g.rules = text;
                }
                ConfigPatch::new().with_dns_adblock_policy(policy)
            }
        };
        self.ctx.apply_config(patch);
        Ok(persisted)
    }

    /// The configuration file as it is on disk: every section lives in it (the adblock rules
    /// have their own file), so it is the whole configuration.
    pub fn export_system_config_toml(&self) -> Result<String, String> {
        let path = self
            .resolve_config_path()
            .ok_or_else(|| "no configuration file".to_string())?;
        fs::read_to_string(&path)
            .map(|text| without_secrets(&text))
            .map_err(|e| format!("cannot read {}: {e}", path.display()))
    }

    /// The configuration file the API writes, `None` when it keeps changes in memory (no file,
    /// or a read-only one): rules files are read back from it only when it holds what runs.
    pub(super) fn writable_config_path(&self) -> Option<PathBuf> {
        self.ctx
            .is_config_writable()
            .then(|| self.ctx.config_path())
            .flatten()
    }

    /// Resolves the candidate configuration file path for writes.
    #[must_use]
    pub fn resolve_config_path(&self) -> Option<PathBuf> {
        if let Some(p) = self.ctx.config_path() {
            if let Some(parent) = p.parent() {
                if parent.as_os_str().is_empty() || parent.exists() {
                    return Some(p);
                }
            } else {
                return Some(p);
            }
        }

        let candidates = ["/etc/lanforge/lanforge.toml", "lanforge.toml"];
        for c in candidates {
            let p = Path::new(c);
            if p.exists() {
                return Some(p.to_path_buf());
            }
        }
        None
    }
}

/// `(old name, new name)` of every static host whose name changed (same MAC) to one a `dev:`
/// reference can hold.
fn renamed_hosts(before: &[StaticHost], after: &[StaticHost]) -> Vec<(String, DeviceIdentifier)> {
    before
        .iter()
        .filter_map(|old| {
            let new = after.iter().find(|h| h.mac == old.mac)?;
            if old.hostname.is_empty() || new.hostname.eq_ignore_ascii_case(&old.hostname) {
                return None;
            }
            match new.hostname.parse::<DeviceIdentifier>() {
                Ok(id @ DeviceIdentifier::Name(_)) => Some((old.hostname.clone(), id)),
                _ => None,
            }
        })
        .collect()
}

/// Applies every rename to every reference; whether any changed.
fn rename_all<'a, T: 'a>(
    renames: &[(String, DeviceIdentifier)],
    refs: impl Iterator<Item = &'a mut T>,
    rename: impl Fn(&mut T, &str, &DeviceIdentifier) -> bool,
) -> bool {
    let mut changed = false;
    for item in refs {
        for (old, new) in renames {
            changed |= rename(item, old, new);
        }
    }
    changed
}
