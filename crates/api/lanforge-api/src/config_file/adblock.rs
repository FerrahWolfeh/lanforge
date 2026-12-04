//! `[adblock]`, in its own file form: the filter settings, the list sources, the global layer
//! (`lists` + the `rules` file every client gets) and the per-client overlays (`groups`,
//! `bypass`). A source is active by being named in `lists` or in a group; there is no
//! per-source `enabled`. Manual rules live in line files (`adblock/*.rules`), not here.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use lanforge_types::network::dns::AdblockUrlEntry;
use lanforge_types::network::dns::adblock::rules_file::RulesFile;
use lanforge_types::network::dns::adblock::{
    AdblockDbConfig, AdblockGroupPolicy, AdblockPolicy, AdblockSourceFormat, AdblockUrlKind,
    BlockingMode, ClientSelector, TimeOfDay,
};
use serde::{Deserialize, Serialize};

use super::sections::named_tables;

/// Lists `[adblock]` can use, global and groups together: the engine keeps one bit per list in
/// a `u64`.
pub const MAX_LISTS: usize = 64;

fn default_blocking_mode() -> String {
    BlockingMode::default().to_string()
}

fn default_refresh_time() -> String {
    TimeOfDay::DEFAULT.to_string()
}

/// The adblock settings `[adblock]` describes, as the daemon runs them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdblockSettings {
    pub config: AdblockDbConfig,
    /// `[adblock.sources.<name>]` in file order; `name` is always set and `id` never (the id is
    /// derived from the URL, which names the compiled list on disk).
    pub sources: Vec<AdblockUrlEntry>,
    /// The global layer: the names of the sources every client gets, in order.
    pub lists: Vec<String>,
    /// The global rules file, relative to the directory of `lanforge.toml`.
    pub rules: Option<String>,
    /// Clients that are never filtered.
    pub bypass: Vec<ClientSelector>,
    pub groups: Vec<AdblockGroup>,
}

/// An overlay on the global layer for some clients: it adds lists and rules, never removes any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdblockGroup {
    pub name: String,
    pub lists: Vec<String>,
    pub rules: Option<String>,
    pub clients: Vec<ClientSelector>,
}

impl AdblockGroup {
    /// Whether `name` can name a group the API creates: letters, digits, `-` and `_` (it names
    /// the group's rules file and appears in URLs).
    #[must_use]
    pub fn is_valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    /// The rules file the API creates for this group when it has none: `adblock/<name>.rules`,
    /// when the name can name a file.
    #[must_use]
    pub fn default_rules(&self) -> Option<String> {
        Self::is_valid_name(&self.name).then(|| format!("adblock/{}.rules", self.name))
    }
}

impl AdblockSettings {
    /// The default global rules file, as the API creates it.
    pub const DEFAULT_RULES: &str = "adblock/global.rules";

    /// The global rules file's path: `rules` taken from the directory of `lanforge.toml`.
    #[must_use]
    pub fn rules_path(&self, config_path: &Path) -> Option<PathBuf> {
        let rules = self.rules.as_deref()?;
        Some(config_path.parent().unwrap_or(Path::new(".")).join(rules))
    }

    /// The global rules file's text and one issue per line it ignores. Without `rules`, no
    /// rules. A file that cannot be read is an issue and `None`: not "no rules" — a reload keeps
    /// the rules that run, a boot starts without any.
    #[must_use]
    pub fn load_rules(&self, config_path: &Path) -> (Option<String>, Vec<String>) {
        let (Some(rules), Some(path)) = (self.rules.as_deref(), self.rules_path(config_path))
        else {
            return (Some(String::new()), Vec::new());
        };
        let at = format!("[adblock] rules \"{rules}\"");
        match fs::read_to_string(&path) {
            Ok(text) => {
                let issues = RulesFile::new(&text).issues(&at);
                (Some(text), issues)
            }
            Err(e) => (
                None,
                vec![format!("{at} cannot be read ({}: {e})", path.display())],
            ),
        }
    }

    /// The groups and `bypass` as the filter runs them, each group with its sources and the
    /// text of its rules file, plus one issue per rules line it ignores. A group rules file that
    /// cannot be read is an issue and keeps the text `live` has for that group: a reload keeps
    /// the rules that run, a boot starts the group without any. Without a config file to read
    /// (`config_path` `None`: none, or a read-only one whose edits live in memory) no rules
    /// file is read and the groups keep their live rules.
    #[must_use]
    pub fn policy(
        &self,
        config_path: Option<&Path>,
        live: &AdblockPolicy,
    ) -> (AdblockPolicy, Vec<String>) {
        let live_rules = |name: &str| {
            live.groups
                .iter()
                .find(|g| g.name == name)
                .map(|g| g.rules.clone())
                .unwrap_or_default()
        };
        let mut issues = Vec::new();
        let mut groups = Vec::with_capacity(self.groups.len());
        for group in &self.groups {
            let rules = match (group.rules.as_deref(), config_path) {
                (_, None) => live_rules(&group.name),
                (None, Some(_)) => String::new(),
                (Some(rules), Some(config_path)) => {
                    let at = format!("[adblock.groups.\"{}\"] rules \"{rules}\"", group.name);
                    let path = config_path.parent().unwrap_or(Path::new(".")).join(rules);
                    match fs::read_to_string(&path) {
                        Ok(text) => {
                            issues.extend(RulesFile::new(&text).issues(&at));
                            text
                        }
                        Err(e) => {
                            issues.push(format!("{at} cannot be read ({}: {e})", path.display()));
                            live_rules(&group.name)
                        }
                    }
                }
            };
            groups.push(AdblockGroupPolicy {
                name: group.name.clone(),
                sources: group
                    .lists
                    .iter()
                    .filter_map(|name| {
                        self.sources
                            .iter()
                            .find(|s| s.name.as_deref() == Some(name))
                    })
                    .cloned()
                    .collect(),
                rules,
                clients: group.clients.clone(),
            });
        }
        (
            AdblockPolicy {
                bypass: self.bypass.clone(),
                groups,
            },
            issues,
        )
    }

    /// The sources of the global layer, in `lists` order.
    pub fn global_sources(&self) -> impl Iterator<Item = &AdblockUrlEntry> {
        self.lists.iter().filter_map(|name| {
            self.sources
                .iter()
                .find(|s| s.name.as_deref() == Some(name))
        })
    }
}

/// `[adblock]` as written in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdblockFile {
    #[serde(default)]
    pub enabled: bool,
    /// `nxdomain`, `null_ip`, `custom_ip` or `refused`.
    #[serde(default = "default_blocking_mode")]
    pub blocking_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_ip_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_ip_v6: Option<String>,
    /// `HH:MM`, local time of the daily list update.
    #[serde(default = "default_refresh_time")]
    pub refresh_time: String,
    /// Most domains (block and allow rules) one list may compile to; a longer list is refused
    /// whole. Absent: no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_domains: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass: Vec<String>,
    /// `[adblock.sources.<name>]`, in file order.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "named_tables")]
    pub sources: Vec<(String, AdblockSourceFile)>,
    /// `[adblock.groups.<name>]`, in file order.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "named_tables")]
    pub groups: Vec<(String, AdblockGroupFile)>,
}

impl Default for AdblockFile {
    fn default() -> Self {
        Self {
            enabled: false,
            blocking_mode: default_blocking_mode(),
            blocking_ip_v4: None,
            blocking_ip_v6: None,
            refresh_time: default_refresh_time(),
            max_domains: None,
            lists: Vec::new(),
            rules: None,
            bypass: Vec::new(),
            sources: Vec::new(),
            groups: Vec::new(),
        }
    }
}

/// A downloaded list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdblockSourceFile {
    pub url: String,
    /// `adblock`, `hosts`, `domains` or `wildcard_domains`; absent = detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// `blocklist` (absent) or `allowlist`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// `[adblock.groups.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdblockGroupFile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
    #[serde(default)]
    pub clients: Vec<String>,
}

/// A rules file path: relative to the config directory, never leaving it.
fn rules_path(at: &str, text: Option<&String>, issues: &mut Vec<String>) -> Option<String> {
    let text = text?;
    let inside = !text.trim().is_empty()
        && Path::new(text)
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    if inside {
        Some(text.clone())
    } else {
        issues.push(format!(
            "{at} rules = \"{text}\" is not a path inside the config directory (e.g. \"adblock/global.rules\"); no rules read"
        ));
        None
    }
}

fn selectors(
    at: &str,
    key: &str,
    texts: &[String],
    issues: &mut Vec<String>,
) -> Vec<ClientSelector> {
    texts
        .iter()
        .filter_map(|text| {
            ClientSelector::from_str(text)
                .map_err(|e| issues.push(format!("{at} {key} \"{text}\": {e}; left out")))
                .ok()
        })
        .collect()
}

impl AdblockFile {
    /// The file form of `adblock`, losing nothing (source ids are derived from the URL).
    #[must_use]
    pub fn from_config(adblock: &AdblockSettings) -> Self {
        let cfg = &adblock.config;
        Self {
            enabled: cfg.enabled,
            blocking_mode: cfg.blocking_mode.to_string(),
            blocking_ip_v4: cfg.blocking_ip_v4.map(|ip| ip.to_string()),
            blocking_ip_v6: cfg.blocking_ip_v6.map(|ip| ip.to_string()),
            refresh_time: cfg.refresh_time.to_string(),
            max_domains: cfg.max_domains,
            lists: adblock.lists.clone(),
            rules: adblock.rules.clone(),
            bypass: adblock.bypass.iter().map(ToString::to_string).collect(),
            sources: adblock
                .sources
                .iter()
                .map(|s| {
                    let name = lanforge_crypto::stable_id_or_hash(
                        s.name.as_deref(),
                        s.url.as_bytes(),
                        "src",
                    );
                    let file = AdblockSourceFile {
                        url: s.url.clone(),
                        format: (s.format != AdblockSourceFormat::Auto)
                            .then(|| s.format.to_string()),
                        kind: (s.kind != AdblockUrlKind::Blocklist).then(|| s.kind.to_string()),
                    };
                    (name, file)
                })
                .collect(),
            groups: adblock
                .groups
                .iter()
                .map(|g| {
                    let file = AdblockGroupFile {
                        lists: g.lists.clone(),
                        rules: g.rules.clone(),
                        clients: g.clients.iter().map(ToString::to_string).collect(),
                    };
                    (g.name.clone(), file)
                })
                .collect(),
        }
    }

    /// The adblock settings this file describes, plus one message per value it gets wrong. A
    /// wrong source, list name or client is left out — never guessed — and the rest applies; a
    /// wrong `blocking_mode` or `refresh_time` falls back to the default.
    #[must_use]
    pub fn to_config(&self) -> (AdblockSettings, Vec<String>) {
        let mut issues = Vec::new();

        let blocking_mode = BlockingMode::from_str(&self.blocking_mode).unwrap_or_else(|_| {
            issues.push(format!(
                "[adblock] blocking_mode = \"{}\" is not nxdomain, null_ip, custom_ip or refused; using \"nxdomain\"",
                self.blocking_mode
            ));
            BlockingMode::default()
        });
        let blocking_ip_v4 = self.blocking_ip_v4.as_deref().and_then(|text| {
            Ipv4Addr::from_str(text.trim())
                .map_err(|_| {
                    issues.push(format!(
                        "[adblock] blocking_ip_v4 = \"{text}\" is not an IPv4 address; left out"
                    ));
                })
                .ok()
        });
        let blocking_ip_v6 = self.blocking_ip_v6.as_deref().and_then(|text| {
            Ipv6Addr::from_str(text.trim())
                .map_err(|_| {
                    issues.push(format!(
                        "[adblock] blocking_ip_v6 = \"{text}\" is not an IPv6 address; left out"
                    ));
                })
                .ok()
        });
        let refresh_time = TimeOfDay::from_str(&self.refresh_time).unwrap_or_else(|_| {
            issues.push(format!(
                "[adblock] refresh_time = \"{}\" is not HH:MM; using \"03:00\"",
                self.refresh_time
            ));
            TimeOfDay::DEFAULT
        });

        let mut sources: Vec<AdblockUrlEntry> = Vec::with_capacity(self.sources.len());
        for (name, file) in &self.sources {
            let at = format!("[adblock.sources.\"{name}\"]");
            let url = file.url.trim();
            let lower = url.to_ascii_lowercase();
            if !(lower.starts_with("https://") || lower.starts_with("http://")) || url.len() < 9 {
                issues.push(format!(
                    "{at} url = \"{}\" is not an http(s) URL; source left out",
                    file.url
                ));
                continue;
            }
            if let Some(other) = sources.iter().find(|s| s.url == url) {
                issues.push(format!(
                    "{at} has the same url as \"{}\"; source left out",
                    other.name.as_deref().unwrap_or_default()
                ));
                continue;
            }
            let format = match file.format.as_deref().map(AdblockSourceFormat::from_str) {
                None => AdblockSourceFormat::Auto,
                Some(Ok(format)) => format,
                Some(Err(_)) => {
                    issues.push(format!(
                        "{at} format = \"{}\" is not adblock, hosts, domains or wildcard_domains; source left out",
                        file.format.as_deref().unwrap_or_default()
                    ));
                    continue;
                }
            };
            let kind = match file.kind.as_deref().map(AdblockUrlKind::from_str) {
                None => AdblockUrlKind::Blocklist,
                Some(Ok(kind)) => kind,
                Some(Err(_)) => {
                    issues.push(format!(
                        "{at} kind = \"{}\" is not blocklist or allowlist; source left out",
                        file.kind.as_deref().unwrap_or_default()
                    ));
                    continue;
                }
            };
            sources.push(AdblockUrlEntry {
                id: None,
                name: Some(name.clone()),
                url: url.to_string(),
                kind,
                format,
            });
        }

        // Names a layer may use: known sources, once each, at most MAX_LISTS distinct ones over
        // all layers (`used`).
        let mut used: Vec<String> = Vec::new();
        let mut known = |at: &str, names: &[String], issues: &mut Vec<String>| {
            let mut out: Vec<String> = Vec::with_capacity(names.len());
            for name in names {
                if !sources
                    .iter()
                    .any(|s| s.name.as_deref() == Some(name.as_str()))
                {
                    issues.push(format!("{at} lists \"{name}\" is not a source; left out"));
                } else if out.contains(name) {
                    issues.push(format!("{at} lists \"{name}\" is listed twice; left out"));
                } else if !used.contains(name) && used.len() >= MAX_LISTS {
                    issues.push(format!(
                        "{at} lists \"{name}\": more than {MAX_LISTS} lists in [adblock]; left out"
                    ));
                } else {
                    if !used.contains(name) {
                        used.push(name.clone());
                    }
                    out.push(name.clone());
                }
            }
            out
        };

        let lists = known("[adblock]", &self.lists, &mut issues);
        let rules = rules_path("[adblock]", self.rules.as_ref(), &mut issues);
        let bypass = selectors("[adblock]", "bypass", &self.bypass, &mut issues);

        let mut groups = Vec::with_capacity(self.groups.len());
        for (name, file) in &self.groups {
            let at = format!("[adblock.groups.\"{name}\"]");
            let own: Vec<String> = file
                .lists
                .iter()
                .filter(|n| !lists.contains(n))
                .cloned()
                .collect();
            if own.len() < file.lists.len() {
                issues.push(format!(
                    "{at} lists repeats lists of the global layer; those are left out (every client has them)"
                ));
            }
            let group_lists = known(&at, &own, &mut issues);
            // A group without clients is valid (created first, members added later).
            let clients = selectors(&at, "clients", &file.clients, &mut issues);
            groups.push(AdblockGroup {
                name: name.clone(),
                lists: group_lists,
                rules: rules_path(&at, file.rules.as_ref(), &mut issues),
                clients,
            });
        }

        for source in &sources {
            let name = source.name.as_deref().unwrap_or_default();
            let used = lists.iter().any(|n| n == name)
                || groups.iter().any(|g| g.lists.iter().any(|n| n == name));
            if !used {
                issues.push(format!(
                    "[adblock.sources.\"{name}\"] is not in `lists` nor in a group; not downloaded"
                ));
            }
        }

        (
            AdblockSettings {
                config: AdblockDbConfig {
                    enabled: self.enabled,
                    blocking_mode,
                    blocking_ip_v4,
                    blocking_ip_v6,
                    refresh_time,
                    max_domains: self.max_domains,
                },
                sources,
                lists,
                rules,
                bypass,
                groups,
            },
            issues,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Root {
        adblock: AdblockFile,
    }

    fn parse(text: &str) -> AdblockFile {
        toml::from_str::<Root>(text)
            .unwrap_or_else(|e| panic!("{e}\n{text}"))
            .adblock
    }

    fn render(file: &AdblockFile) -> String {
        #[derive(Serialize)]
        struct Out<'a> {
            adblock: &'a AdblockFile,
        }
        toml::to_string(&Out { adblock: file }).unwrap()
    }

    fn source(name: &str, url: &str) -> AdblockUrlEntry {
        AdblockUrlEntry {
            id: None,
            name: Some(name.into()),
            url: url.into(),
            kind: AdblockUrlKind::Blocklist,
            format: AdblockSourceFormat::Auto,
        }
    }

    const STEVENBLACK: &str = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";

    /// The owner's `[adblock]` in the approved file form (2026-10-28): one hosts list, the
    /// Bradesco allows in the global rules file.
    const OWNER_FILE: &str = r#"
[adblock]
enabled = true
blocking_mode = "nxdomain"
refresh_time = "03:00"
lists = ["src-7cc6f305"]
rules = "adblock/global.rules"

[adblock.sources.src-7cc6f305]
url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
format = "hosts"
"#;

    fn owner_settings() -> AdblockSettings {
        AdblockSettings {
            config: AdblockDbConfig {
                enabled: true,
                ..AdblockDbConfig::default()
            },
            sources: vec![AdblockUrlEntry {
                format: AdblockSourceFormat::Hosts,
                ..source("src-7cc6f305", STEVENBLACK)
            }],
            lists: vec!["src-7cc6f305".into()],
            rules: Some("adblock/global.rules".into()),
            bypass: Vec::new(),
            groups: Vec::new(),
        }
    }

    /// The compiled list on the owner's box is `1023162918584372960.block.fst`: the file keeps no
    /// id, so the one derived from the URL must be that one or the first boot downloads again.
    #[test]
    fn owner_adblock_file_and_source_id_roundtrip() {
        let (adblock, issues) = parse(OWNER_FILE).to_config();
        assert_eq!(issues, Vec::<String>::new());
        assert_eq!(adblock, owner_settings());

        let ids: Vec<i64> = adblock
            .global_sources()
            .map(AdblockUrlEntry::source_id)
            .collect();
        assert_eq!(ids, vec![1_023_162_918_584_372_960]);

        let text = render(&AdblockFile::from_config(&owner_settings()));
        assert_eq!(parse(&text), parse(OWNER_FILE));
        let (back, issues) = parse(&text).to_config();
        assert_eq!(issues, Vec::<String>::new());
        assert_eq!(back, owner_settings());
    }

    #[test]
    fn every_field_survives_the_file() {
        let adblock = AdblockSettings {
            config: AdblockDbConfig {
                enabled: true,
                blocking_mode: BlockingMode::CustomIp,
                blocking_ip_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
                blocking_ip_v6: Some("2001:db8::1".parse().unwrap()),
                refresh_time: TimeOfDay::new(4, 30).unwrap(),
                max_domains: Some(500_000),
            },
            sources: vec![
                // File order, not name order.
                source("zeta", "https://example.com/z.txt"),
                AdblockUrlEntry {
                    kind: AdblockUrlKind::Allowlist,
                    format: AdblockSourceFormat::Adblock,
                    ..source("allow", "https://example.com/allow.txt")
                },
                AdblockUrlEntry {
                    format: AdblockSourceFormat::WildcardDomains,
                    ..source("nsfw", "http://example.com/nsfw.txt")
                },
            ],
            lists: vec!["zeta".into(), "allow".into()],
            rules: Some("adblock/global.rules".into()),
            bypass: vec!["dev:notebook-trabalho".parse().unwrap()],
            groups: vec![
                AdblockGroup {
                    name: "kids".into(),
                    lists: vec!["nsfw".into()],
                    rules: None,
                    clients: vec![
                        "192.168.1.64/28".parse().unwrap(),
                        "dev:aa:bb:cc:dd:ee:ff".parse().unwrap(),
                        "dev:galaxy-tab".parse().unwrap(),
                        "fd00::64".parse().unwrap(),
                    ],
                },
                AdblockGroup {
                    name: "bradesco".into(),
                    lists: Vec::new(),
                    rules: Some("adblock/bradesco.rules".into()),
                    clients: vec!["dev:pixel-faiko".parse().unwrap()],
                },
            ],
        };
        let text = render(&AdblockFile::from_config(&adblock));
        let (back, issues) = parse(&text).to_config();
        assert_eq!(issues, Vec::<String>::new(), "{text}");
        assert_eq!(back, adblock, "{text}");
        assert!(
            text.contains("\"fd00::64\""),
            "a host is written bare:\n{text}"
        );
    }

    #[test]
    fn the_rules_file_is_read_next_to_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("lanforge.toml");
        fs::create_dir(dir.path().join("adblock")).unwrap();
        fs::write(
            dir.path().join("adblock/global.rules"),
            "@@||ok.com^\n||client.com^$client=10.0.0.1\n",
        )
        .unwrap();
        let mut adblock = owner_settings();
        let (text, issues) = adblock.load_rules(&config);
        assert_eq!(
            text.as_deref(),
            Some("@@||ok.com^\n||client.com^$client=10.0.0.1\n")
        );
        assert_eq!(
            issues,
            vec![
                "[adblock] rules \"adblock/global.rules\" line 2: \"||client.com^$client=10.0.0.1\": unsupported syntax (regex, or a modifier other than $important); ignored"
            ]
        );

        adblock.rules = Some("adblock/missing.rules".into());
        let (text, issues) = adblock.load_rules(&config);
        assert_eq!(text, None, "unreadable is not empty");
        assert_eq!(issues.len(), 1);
        assert!(issues[0].starts_with("[adblock] rules \"adblock/missing.rules\" cannot be read"));

        adblock.rules = None;
        assert_eq!(
            adblock.load_rules(&config),
            (Some(String::new()), Vec::new())
        );
    }

    /// A group without clients is a valid state (the `WebUI` creates a group, then adds devices,
    /// or removes its last member): not an issue, it just applies to nobody.
    #[test]
    fn lists_order_and_empty_group_are_valid() {
        let (adblock, _) = parse(
            r#"
[adblock]
lists = ["b", "a"]
[adblock.sources.a]
url = "https://example.com/a"
[adblock.sources.b]
url = "https://example.com/b"
"#,
        )
        .to_config();
        let urls: Vec<&str> = adblock.global_sources().map(|s| s.url.as_str()).collect();
        assert_eq!(urls, vec!["https://example.com/b", "https://example.com/a"]);

        let (empty, issues) = parse("[adblock.groups.empty]\n").to_config();
        assert_eq!(issues, Vec::<String>::new());
        assert_eq!(empty.groups.len(), 1);
        assert!(empty.groups[0].clients.is_empty());
    }

    #[test]
    fn wrong_entries_are_left_out_and_reported() {
        let (adblock, issues) = parse(
            r#"
[adblock]
enabled = true
blocking_mode = "sinkhole"
blocking_ip_v4 = "fd00::1"
blocking_ip_v6 = "nope"
refresh_time = "25:00"
lists = ["ok", "missing", "ok", "ftp", "badkind", "badfmt", "dup"]
rules = "../etc/shadow"
bypass = ["dev:", "10.0.0.0/33", "192.168.1.9"]

[adblock.sources.ok]
url = "https://example.com/ok"
[adblock.sources.ftp]
url = "ftp://example.com/list"
[adblock.sources.badkind]
url = "https://example.com/k"
kind = "denylist"
[adblock.sources.badfmt]
url = "https://example.com/f"
format = "regex"
[adblock.sources.dup]
url = "https://example.com/ok"
[adblock.sources.unused]
url = "https://example.com/unused"

[adblock.groups.kids]
lists = ["ok", "unknown"]
rules = "/etc/lanforge/kids.rules"
clients = ["dev:galaxy tab"]
"#,
        )
        .to_config();
        assert_eq!(adblock.config.blocking_mode, BlockingMode::NxDomain);
        assert_eq!(adblock.config.blocking_ip_v4, None);
        assert_eq!(adblock.config.blocking_ip_v6, None);
        assert_eq!(adblock.config.refresh_time, TimeOfDay::DEFAULT);
        assert_eq!(
            adblock.sources,
            vec![
                source("ok", "https://example.com/ok"),
                source("unused", "https://example.com/unused")
            ]
        );
        assert_eq!(adblock.lists, vec!["ok".to_string()]);
        assert_eq!(adblock.rules, None);
        assert_eq!(adblock.bypass, vec!["192.168.1.9".parse().unwrap()]);
        assert_eq!(
            adblock.groups,
            vec![AdblockGroup {
                name: "kids".into(),
                lists: Vec::new(),
                rules: None,
                clients: Vec::new(),
            }]
        );
        let expected = [
            "blocking_mode = \"sinkhole\"",
            "blocking_ip_v4 = \"fd00::1\"",
            "blocking_ip_v6 = \"nope\"",
            "refresh_time = \"25:00\"",
            "[adblock.sources.\"ftp\"] url",
            "[adblock.sources.\"badkind\"] kind = \"denylist\"",
            "[adblock.sources.\"badfmt\"] format = \"regex\"",
            "[adblock.sources.\"dup\"] has the same url as \"ok\"",
            "[adblock] lists \"missing\" is not a source",
            "[adblock] lists \"ok\" is listed twice",
            "[adblock] lists \"ftp\" is not a source",
            "[adblock] lists \"badkind\" is not a source",
            "[adblock] lists \"badfmt\" is not a source",
            "[adblock] lists \"dup\" is not a source",
            "[adblock] rules = \"../etc/shadow\"",
            "[adblock] bypass \"dev:\"",
            "[adblock] bypass \"10.0.0.0/33\"",
            "[adblock.groups.\"kids\"] lists repeats lists of the global layer",
            "[adblock.groups.\"kids\"] lists \"unknown\" is not a source",
            "[adblock.groups.\"kids\"] clients \"dev:galaxy tab\"",
            "[adblock.groups.\"kids\"] rules = \"/etc/lanforge/kids.rules\"",
            "[adblock.sources.\"unused\"] is not in `lists` nor in a group; not downloaded",
        ];
        for key in expected {
            assert!(
                issues.iter().any(|i| i.contains(key)),
                "no issue with {key:?} in {issues:#?}"
            );
        }
        assert_eq!(issues.len(), expected.len(), "{issues:#?}");
    }

    /// The engine indexes every list once, global and groups together: at most 64 lists across
    /// `[adblock]` and groups; a list shared by two groups counts once.
    #[test]
    fn adblock_list_limit_is_64_shared_across_global_and_groups() {
        use std::ops::Range;

        let mut text = String::from("[adblock]\nlists = [");
        for i in 0..=MAX_LISTS {
            text.push_str(&format!("\"l{i}\", "));
        }
        text.push_str("]\n");
        for i in 0..=MAX_LISTS {
            text.push_str(&format!(
                "[adblock.sources.l{i}]\nurl = \"https://example.com/{i}\"\n"
            ));
        }
        text.push_str("[adblock.groups.g]\nlists = [\"l64\"]\nclients = [\"10.0.0.1\"]\n");
        let (adblock, issues) = parse(&text).to_config();
        assert_eq!(adblock.lists.len(), MAX_LISTS);
        assert_eq!(adblock.groups[0].lists, Vec::<String>::new());
        assert_eq!(
            issues,
            vec![
                format!(
                    "[adblock] lists \"l64\": more than {MAX_LISTS} lists in [adblock]; left out"
                ),
                format!(
                    "[adblock.groups.\"g\"] lists \"l64\": more than {MAX_LISTS} lists in [adblock]; left out"
                ),
                "[adblock.sources.\"l64\"] is not in `lists` nor in a group; not downloaded"
                    .to_string(),
            ]
        );

        let mut shared = String::from("[adblock]\n");
        for i in 0..66 {
            shared.push_str(&format!(
                "[adblock.sources.l{i}]\nurl = \"https://example.com/{i}\"\n"
            ));
        }
        let names = |range: Range<usize>| {
            range
                .map(|i| format!("\"l{i}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        shared.push_str(&format!(
            "[adblock.groups.a]\nlists = [{}]\nclients = [\"10.0.0.1\"]\n",
            names(0..33)
        ));
        shared.push_str(&format!(
            "[adblock.groups.b]\nlists = [{}, \"l0\"]\nclients = [\"10.0.0.2\"]\n",
            names(33..66)
        ));
        let (adblock, issues) = parse(&shared).to_config();
        assert_eq!(adblock.groups[0].lists.len(), 33);
        // l33..l63 fit (64 in all), l64 and l65 do not; l0 is already indexed.
        assert_eq!(adblock.groups[1].lists.len(), 32);
        assert!(adblock.groups[1].lists.contains(&"l0".to_string()));
        let over: Vec<_> = issues.iter().filter(|i| i.contains("more than")).collect();
        assert_eq!(over.len(), 2, "{issues:#?}");
        assert!(over[0].contains("\"l64\"") && over[1].contains("\"l65\""));
    }

    /// The old form (`allowlist`, `[adblock.rules."<domain>"]`, per-source `enabled`) is not
    /// this form: such a file is set aside, never read as something else.
    #[test]
    fn the_old_file_form_does_not_parse() {
        for old in [
            "[adblock]\nallowlist = [\"x.com\"]\n",
            "[adblock.rules.\"x.com\"]\naction = \"block\"\n",
            "[adblock.sources.s]\nurl = \"https://example.com\"\nenabled = true\n",
        ] {
            assert!(toml::from_str::<Root>(old).is_err(), "{old}");
        }
    }
}
