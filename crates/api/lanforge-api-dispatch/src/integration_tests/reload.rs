//! `lanforge reload` (`handle_reload`): the file-owned sections apply as the boot applies them.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::AtomicUsize;
use std::thread;
#[cfg(feature = "adblock")]
use std::time::Duration;

use tokio::runtime::Builder;
use tokio::time::timeout;

use crate::ClientContext;
use lanforge_api::api::Response;
use lanforge_core::bus::EventBus;
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::service::{AsyncService, ServiceHandle};
use lanforge_db::config::DatabaseConfig;
use lanforge_db::engine::LanforgeDb;
use lanforge_db::log_engine::LogDb;
use lanforge_db::worker::DbWorker;
use lanforge_types::device::{Origin, StaticHost};
use lanforge_types::identifiers::{DeviceIdentifier, MacAddr};
use lanforge_types::network::WanSnapshot;
use lanforge_types::network::dns::upstream::UpstreamTarget;
use lanforge_types::network::firewall::{FirewallConfig, L4Protocol, PortForwardRule};
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::ra::PrefixLifetime;
use lanforge_types::system::ServiceId;
use tempfile::TempDir;

/// A client with in-memory storage whose config file holds `text`. Only the backup tests need
/// the storage worker; the reload tests use [`offline_file`].
pub(super) fn with_file(text: &str) -> (ClientContext, TempDir, PathBuf) {
    let out = offline_file(text);
    let ctx = out.0.ctx.clone();
    let db = Arc::new(
        LanforgeDb::open(&DatabaseConfig {
            config_path: "memory".to_string(),
            ..Default::default()
        })
        .unwrap(),
    );
    let log_db = Arc::new(LogDb::open_in_memory());
    let mut worker = DbWorker::new(DatabaseConfig::default(), ctx.clone(), db, log_db);
    tokio::spawn(async move {
        let h = ServiceHandle::new(ServiceId::Db, ctx.clone());
        let _ = worker.serve(&ctx, &h).await;
    });
    out
}

/// A client without storage (config reload and the config writers need none) whose config file
/// holds `text`.
fn offline_file(text: &str) -> (ClientContext, TempDir, PathBuf) {
    let ctx = LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lanforge.toml");
    fs::write(&path, text).unwrap();
    ctx.set_config_path(&path);
    ctx.set_config_writable(true);
    let client = ClientContext {
        current_gua: None,
        uptime_secs: 100,
        ctx,
        active_clients: Arc::new(AtomicUsize::new(1)),
    };
    (client, dir, path)
}

async fn reload(client: &ClientContext) {
    let res = client.handle_reload().await;
    assert!(matches!(res, Response::Success(_)), "{res:?}");
}

/// One reload of a file that edits every section: each applies (with what the daemon derives),
/// a wrong entry inside a section is left out and reported while the rest of it applies, values
/// the client cannot run on are replaced by the default (0 for the echo interval stays: off),
/// the file is not rewritten, and the whole reload is ONE `ConfigChanged` naming every changed
/// section, so no service sees half of the new file.
#[tokio::test]
async fn reload_applies_every_edited_section_as_one_change_and_leaves_out_wrong_entries() {
    use lanforge_core::bus::{LanforgeEvent, SystemEvent};
    use lanforge_types::config::DomainSet;
    use lanforge_types::network::dns::upstream::UpstreamMode;

    let text = concat!(
        "[system]\nsearch_domains = [\"home.arpa\"]\n\n",
        "[pppoe]\nenabled = true\nusername = \"new-user\"\nmru = 0\n",
        "discovery_padi_retries = 0\nlcp_echo_interval_secs = 0\n\n",
        "[pppoe.nftables]\nbypass_dns = false\n\n",
        "[traffic.sqm]\nenabled = true\ndownload_mbps = 700\nrtt_ms = 30\n\n",
        "[dhcp.v4]\nlease = \"12h\"\nntp = []\n\n",
        "[dhcp.v4.pools.lan]\nrange = \"192.168.1.100-192.168.1.200\"\n\n",
        "[dhcp.v4.pools.typo]\nrange = \"192.168.1.10-192.168.1.300\"\n\n",
        "[tftp]\nenabled = true\nblock_size = 1468\n\n",
        "[firewall.port_forwards.game]\nproto = \"udp\"\nport = 7777\nto = \"192.0.2.7\"\n\n",
        "[firewall.port_forwards.typo]\nport = 445\nto = \"192.0.2.300\"\n\n",
        "[ra]\nmtu = 1492\n\n",
        "[ra.prefixes.ula]\nprefix = \"fd00:1::/64\"\nvalid_lifetime = \"infinity\"\n\n",
        "[ra.prefixes.typo]\nprefix = \"fd00:zz::/64\"\n\n",
        "[dns]\nupstream_mode = \"parallel\"\n\n",
        "[dns.upstreams.default]\naddresses = [\"udp://9.9.9.9:53\"]\n\n",
        "[dns.reverse]\n\"10.8.0.0/24\" = \"udp://10.8.0.1:53\"\n\n",
        "[dns.rewrites]\n\"nas.lan\" = \"192.0.2.10\"\n\"bad.lan\" = \"pixie\"\n",
    );
    let (client, _dir, path) = offline_file(text);
    let ctx = &client.ctx;
    ctx.set_target_interface_name("lan0".into());
    ctx.update_firewall_config(FirewallConfig::default());
    let mut sys = ctx.bus().subscribe_system();
    reload(&client).await;

    let mut changes = Vec::new();
    while let Ok(ev) = sys.try_recv() {
        if let LanforgeEvent::System(SystemEvent::ConfigChanged { sections }) = ev.event {
            changes.push(sections);
        }
    }
    assert_eq!(
        changes.len(),
        1,
        "one change for the whole reload: {changes:?}"
    );
    let want = DomainSet::PPPOE | DomainSet::TRAFFIC | DomainSet::DNS_UPSTREAMS;
    assert!(
        changes[0].contains(want),
        "all sections in it: {:?}",
        changes[0]
    );

    // [pppoe]: nested fields apply; MRU 0 and no PADI are replaced by the default.
    let pppoe = ctx.get_pppoe_config().expect("applied");
    let default = PppoeConfig::default();
    assert_eq!(pppoe.username, "new-user");
    assert!(!pppoe.nftables.bypass_dns, "nested fields are applied too");
    assert_eq!(pppoe.mru, default.mru);
    assert_eq!(pppoe.discovery_padi_retries, default.discovery_padi_retries);
    assert_eq!(pppoe.lcp_echo_interval_secs, 0, "0 turns the echo off");

    // [traffic]
    let traffic = ctx.get_traffic_config().expect("applied");
    assert!(traffic.sqm.enabled);
    assert_eq!(traffic.sqm.download_mbps, 700);
    assert_eq!(traffic.sqm.rtt_ms, Some(30));

    // [dhcp] and [tftp]: the wrong pool is left out, no address is leased from it.
    let options = ctx.get_dhcp_options();
    assert_eq!(options.v4.lease_time, 43200);
    assert!(
        options.v4.ntp_servers.is_empty(),
        "ntp = [] advertises none"
    );
    assert!(options.tftp.enabled);
    assert_eq!(options.tftp.block_size, 1468);
    let pools = ctx.get_dhcp_v4_pools();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].name.as_deref(), Some("lan"));

    // [firewall]: nothing is opened for the wrong entry.
    let fw = ctx.get_firewall_config().unwrap();
    assert_eq!(fw.port_forwards.len(), 1);
    assert_eq!(fw.port_forwards[0].external_port, 7777);

    // [ra]: what the daemon derives (interface, DNSSL from the search domains) is kept.
    let ra = ctx.get_ra_server_config();
    assert_eq!(ra.mtu, Some(1492));
    assert_eq!(ra.iface.as_deref(), Some("lan0"));
    assert_eq!(ra.prefixes.len(), 1);
    assert_eq!(ra.prefixes[0].valid_lifetime, PrefixLifetime::Infinity);
    assert_eq!(ra.dnssl[0].domains, ["home.arpa", "lan"], "derived");

    // [dns] and `[system] search_domains` (DNS reads them in place; the site rule appends `lan`).
    assert_eq!(ctx.get_dns_upstream_mode(), UpstreamMode::Parallel);
    assert_eq!(
        ctx.get_dns_upstreams(),
        vec!["udp://9.9.9.9:53".parse().unwrap()]
    );
    assert_eq!(ctx.all_reverse_resolvers().len(), 1);
    let rewrites = ctx.get_dns_rewrites();
    assert_eq!(rewrites.len(), 1, "{rewrites:?}");
    assert_eq!(rewrites[0].domain, "nas.lan");
    assert_eq!(ctx.get_site_domains().0, ["home.arpa", "lan"]);

    // Exactly the wrong entries are reported, each against its own section.
    let issues = ctx.config_issues();
    assert_eq!(issues.len(), 6, "{issues:?}");
    assert_eq!(
        issues.iter().filter(|i| i.starts_with("[pppoe]")).count(),
        2,
        "{issues:?}"
    );
    for needle in ["typo", "typo", "typo", "\"bad.lan\""] {
        assert!(issues.iter().any(|i| i.contains(needle)), "{issues:?}");
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), text, "file untouched");
}

/// A section that does not fit its type is set aside: the running state of that section stays
/// (its default would disable PPPOE, drop every port forward, demote every static host, lose the
/// upstreams), it is reported, and the valid sections still apply.
#[tokio::test]
async fn unreadable_sections_are_set_aside_and_keep_the_running_state() {
    let (client, _dir, _) = offline_file(concat!(
        "[pppoe]\nmru = \"big\"\n\n[traffic.sqm]\nenabled = true\n\n",
        "[firewall]\nenabled = \"yes\"\n\n[hosts.archie]\nmac = 7\n\n[dns]\nupstreams = 7\n",
    ));
    let ctx = &client.ctx;
    let pppoe = PppoeConfig {
        enabled: true,
        username: "working".into(),
        ..Default::default()
    };
    ctx.update_pppoe_config(pppoe.clone());
    let mut firewall = FirewallConfig::default();
    firewall.port_forwards.push(PortForwardRule {
        comment: Some("kept".into()),
        src_zone: "external".into(),
        internal_ip: "192.0.2.9".parse().unwrap(),
        external_port: 9999,
        internal_port: 9999,
        protocol: L4Protocol::Tcp,
        enable_hairpin: true,
        family: None,
    });
    ctx.update_firewall_config(firewall.clone());
    let hosts = vec![static_host("bc:fc:e7:8a:a9:73", "archie")];
    let _ = ctx.apply_static_hosts(&hosts);
    let upstreams: Vec<UpstreamTarget> = vec!["udp://1.1.1.1:53".parse().unwrap()];
    ctx.update_dns_upstreams(upstreams.clone());

    reload(&client).await;

    assert_eq!(ctx.get_pppoe_config(), Some(pppoe));
    assert_eq!(ctx.get_firewall_config(), Some(firewall));
    assert_eq!(ctx.static_hosts(), hosts);
    assert_eq!(ctx.get_dns_upstreams(), upstreams);
    assert!(ctx.get_traffic_config().is_some_and(|t| t.sqm.enabled));
    let issues = ctx.config_issues();
    assert_eq!(issues.len(), 4, "{issues:?}");
    for section in ["[pppoe]", "[firewall]", "[hosts]", "[dns]"] {
        assert!(
            issues.iter().any(|i| i.starts_with(section)),
            "{section} not reported: {issues:?}"
        );
    }
}

/// `[firewall]` asks for offload while SQM is on: the daemon runs without it (CAKE must see
/// every packet) and with the LAN interface in `internal`, while the config it serves and the
/// file keep what the admin wrote — so switching SQM off brings the offload back. The status
/// reports the offload as suspended, not disabled.
#[tokio::test]
async fn reload_keeps_the_admins_firewall_and_runs_the_effective_one() {
    let text = "# mine\n[traffic.sqm]\nenabled = true # keep\n\n\
                [firewall]\nflow_offload = true # mine too\n";
    let (client, _dir, path) = offline_file(text);
    client.ctx.set_target_interface_name("lan0".into());
    reload(&client).await;

    let configured = client.ctx.get_firewall_config().unwrap();
    assert!(configured.flow_offload, "the admin's setting is kept");
    let Response::FirewallConfig(served) = client.handle_firewall_config().await else {
        panic!("firewall config");
    };
    assert!(served.flow_offload, "the WebUI edits what the file says");

    let running = client.ctx.running_firewall_config();
    assert!(!running.flow_offload, "offload off under SQM");
    let internal = running.zones.iter().find(|z| z.name == "internal").unwrap();
    assert!(internal.interfaces.iter().any(|i| i == "lan0"));

    let Response::FirewallStatus(status) = client.handle_firewall_status().await else {
        panic!("firewall status");
    };
    assert!(status.flow_offload_suspended, "suspended by SQM");
    assert_eq!(status.last_applied_secs_ago, None, "no firewall runs here");
    client.ctx.set_firewall_left(None);
    client.ctx.set_wan_snapshot(WanSnapshot {
        ifname: Some("ppp0".into()),
        ..WanSnapshot::default()
    });
    let Response::FirewallStatus(live) = client.handle_firewall_status().await else {
        panic!("firewall status");
    };
    assert!(live.last_applied_secs_ago.is_some());
    assert_eq!(
        live.active_wan.as_deref(),
        Some("ppp0"),
        "not the zone's port"
    );
    assert!(!status.flow_offload_active);
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

#[tokio::test]
async fn invalid_file_applies_nothing() {
    let (client, _dir, _) = offline_file("[pppoe\nusername = \"x\"\n");
    let before = client.ctx.get_pppoe_config();
    let res = client.handle_reload().await;
    assert!(matches!(res, Response::Error { .. }), "{res:?}");
    assert_eq!(client.ctx.get_pppoe_config(), before);
}

/// Reloading an unchanged file keeps what the daemon derived (here the DNSSL): the lists are
/// not imported raw over the live ones.
#[tokio::test]
async fn an_unchanged_ra_reload_keeps_the_derived_lists() {
    let (client, _dir, _) = offline_file(
        "[system]\nsearch_domains = [\"home.arpa\"]\n\n[ra.prefixes.gua]\nsource = \"auto_gua\"\n",
    );
    reload(&client).await;
    let first = client.ctx.get_ra_server_config();
    assert_eq!(first.dnssl[0].domains, ["home.arpa", "lan"]);
    reload(&client).await;
    assert_eq!(client.ctx.get_ra_server_config(), first);
}

fn static_host(mac: &str, name: &str) -> StaticHost {
    StaticHost {
        mac: MacAddr::parse(mac).unwrap(),
        hostname: name.into(),
        v4: None,
        v6: None,
        boot_file: None,
    }
}

/// A host taken out of `[hosts]` offline becomes a discovered device on reload; the others
/// stay reserved.
#[tokio::test]
async fn reload_demotes_a_host_taken_out_of_the_file() {
    let (client, _dir, _) =
        offline_file("[hosts.archie]\nmac = \"bc:fc:e7:8a:a9:73\"\nv4 = \"192.168.0.2\"\n");
    let solarium = static_host("04:d9:f5:0a:25:94", "solarium");
    let _ = client
        .ctx
        .apply_static_hosts(&[static_host("bc:fc:e7:8a:a9:73", "archie"), solarium.clone()]);
    reload(&client).await;
    let hosts = client.ctx.static_hosts();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].v4, Some("192.168.0.2".parse().unwrap()));
    let dev = client
        .ctx
        .get_device(&solarium.mac)
        .expect("the device stays");
    assert_eq!(dev.origin, Origin::Dynamic);
}

/// `[dns]`'s listeners (plain, `DoT`, `DoQ`), cache and `enabled` apply on reload only when
/// they changed (the DNS service alone restarts or goes dormant). The file is their source: a
/// `DoT` listener the file does not name is off.
#[tokio::test]
async fn reload_applies_the_dns_listener_only_when_it_changed() {
    use lanforge_types::config::DnsListenConfig;
    use std::time::Duration;

    let (client, _dir, path) = offline_file(
        "[dns]\nlisten = \"127.0.0.1:5353\"\ndot_listen = \"[::]:853\"\n\
         cache_size = 20000\ncache_min_ttl = \"1m\"\n",
    );
    let ctx = &client.ctx;
    // The TLS identity is `[system]`'s: a reload of `[dns]` keeps it.
    ctx.update_dns_listen(DnsListenConfig {
        tls_cert: Some("/etc/lanforge/cert.pem".into()),
        ..DnsListenConfig::default()
    });
    reload(&client).await;
    let live = ctx.get_dns_listen();
    assert_eq!(live.listen.to_string(), "127.0.0.1:5353");
    assert!(live.enabled);
    assert_eq!(live.dot_listen, Some("[::]:853".parse().unwrap()));
    assert!(live.dot_enabled);
    assert!(live.doq_listen.is_none() && !live.doq_enabled);
    assert_eq!((live.cache_size, live.cache_min_ttl), (20_000, 60));
    assert_eq!(live.tls_cert.as_deref(), Some("/etc/lanforge/cert.pem"));

    // Unchanged: the listener is not touched (no DNS restart).
    let mut sub = ctx.config_subscription::<DnsListenConfig>();
    reload(&client).await;
    assert!(
        timeout(Duration::from_millis(50), sub.next())
            .await
            .is_err(),
        "an unchanged listener must not restart DNS"
    );

    fs::write(
        &path,
        "[dns]\nenabled = false\nlisten = \"127.0.0.1:5353\"\n",
    )
    .unwrap();
    reload(&client).await;
    let live = ctx.get_dns_listen();
    assert!(!live.enabled, "disabled by the file");
    assert!(
        live.dot_listen.is_none() && !live.dot_enabled,
        "DoT left the file"
    );
    assert_eq!(live.cache_size, DnsListenConfig::DEFAULT_CACHE_SIZE);
}

/// A `[dns]` change from the API/WebUI (here a rewrite) rewrites the section from the live
/// settings: the listeners and the cache it does not touch stay in the file as written.
#[tokio::test]
async fn a_dns_change_keeps_the_listeners_and_cache_in_the_file() {
    use lanforge_types::network::dns::DnsRecordType;
    use lanforge_types::network::dns::adblock::{RewriteAnswer, RewriteRule};

    let (client, _dir, path) = offline_file(
        "[dns]\ndot_listen = \"[::]:853\"\ndoq_listen = \"[::]:853\"\ncache_size = 20000\n\
         cache_min_ttl = \"1m\"\n",
    );
    reload(&client).await;
    client
        .change_dns(|dns| {
            dns.rewrites.push(RewriteRule {
                id: None,
                domain: "nas.lan".into(),
                rtype: DnsRecordType::A,
                answer: RewriteAnswer::A("192.0.2.10".parse().unwrap()),
            });
        })
        .expect("dns change");
    let written = fs::read_to_string(&path).unwrap();
    for line in [
        "dot_listen = \"[::]:853\"",
        "doq_listen = \"[::]:853\"",
        "cache_size = 20000",
        "\"nas.lan\"",
    ] {
        assert!(written.contains(line), "{line} missing:\n{written}");
    }
    assert!(written.contains("cache_min_ttl = "), "{written}");
}

/// `[adblock]`, its global rules file, its groups and `bypass` apply on reload, each group with
/// its own lists and rules file; a rules file (global or a group's) that cannot be read keeps the
/// rules that run (an unread file is not an empty one). A `WebUI` change to `[adblock]` keeps the
/// groups running.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn reload_applies_adblock_and_keeps_rules_it_cannot_read() {
    let file = "[adblock]\nenabled = true\nlists = [\"g\"]\nbypass = [\"dev:notebook\"]\n\
                rules = \"adblock/global.rules\"\n\n\
                [adblock.sources.g]\nurl = \"https://example.com/g\"\n\n\
                [adblock.sources.k]\nurl = \"https://example.com/k\"\n\n\
                [adblock.groups.bradesco]\nrules = \"adblock/bradesco.rules\"\nclients = [\"dev:pixel-faiko\"]\n\n\
                [adblock.groups.kids]\nlists = [\"k\"]\nclients = [\"192.168.1.64/28\"]\n";
    let (client, dir, _path) = offline_file(file);
    fs::create_dir(dir.path().join("adblock")).unwrap();
    fs::write(
        dir.path().join("adblock/global.rules"),
        "@@||bank.example^\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("adblock/bradesco.rules"),
        "@@||app-measurement.com^\n",
    )
    .unwrap();

    reload(&client).await;
    assert!(client.ctx.get_dns_adblock().enabled);
    assert_eq!(client.ctx.get_dns_adblock_rules(), "@@||bank.example^\n");
    // The global layer is only `lists`.
    let urls = client.ctx.get_dns_adblock_urls();
    assert_eq!(urls.len(), 1);
    assert_eq!(urls[0].url, "https://example.com/g");
    let policy = client.ctx.get_dns_adblock_policy();
    let bypass: Vec<String> = policy.bypass.iter().map(ToString::to_string).collect();
    assert_eq!(bypass, ["dev:notebook"]);
    let [bradesco, kids] = &policy.groups[..] else {
        panic!("two groups: {policy:?}");
    };
    assert_eq!(bradesco.name, "bradesco");
    assert_eq!(bradesco.rules, "@@||app-measurement.com^\n");
    assert_eq!(bradesco.clients[0].to_string(), "dev:pixel-faiko");
    assert!(bradesco.sources.is_empty());
    assert_eq!(kids.sources.len(), 1);
    assert_eq!(kids.sources[0].url, "https://example.com/k");

    for rules in ["global.rules", "bradesco.rules"] {
        fs::remove_file(dir.path().join("adblock").join(rules)).unwrap();
        fs::create_dir(dir.path().join("adblock").join(rules)).unwrap();
    }
    let _ = client.handle_reload().await;
    assert_eq!(
        client.ctx.get_dns_adblock_rules(),
        "@@||bank.example^\n",
        "an unreadable rules file must not drop the rules"
    );
    assert_eq!(
        client.ctx.get_dns_adblock_policy().groups[0].rules,
        "@@||app-measurement.com^\n",
        "an unreadable group rules file must not drop the group's rules"
    );
    let issues = client.ctx.config_issues();
    assert_eq!(
        issues
            .iter()
            .filter(|i| i.contains("cannot be read") && !i.contains("[adblock.groups"))
            .count(),
        1,
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|i| i.contains("[adblock.groups.\"bradesco\"] rules")
                && i.contains("cannot be read")),
        "{issues:?}"
    );

    client
        .change_adblock(|a| a.config.enabled = false)
        .expect("adblock change");
    assert_eq!(client.ctx.get_dns_adblock_policy().groups.len(), 2);
    assert_eq!(client.ctx.get_dns_adblock_policy().bypass.len(), 1);
}

/// The `WebUI` loads the firewall, edits it and sends it back to be written to the file: the GET
/// must not fill an empty `external` zone with the WAN interface (the ruleset binds the active
/// WAN itself), or `wan0`/`ppp0` lands in the file as if the admin had written it.
#[tokio::test]
async fn firewall_get_serves_an_empty_external_zone_as_written() {
    let text = "[pppoe]\nenabled = true\nwan_iface = \"wan0\"\n\n\
                [firewall.zones.external]\ninput = \"drop\"\n\n\
                [firewall.zones.internal]\ninterfaces = [\"lan0\"]\ninput = \"accept\"\n";
    let (client, _dir, _path) = offline_file(text);
    reload(&client).await;
    let Response::FirewallConfig(served) = client.handle_firewall_config().await else {
        panic!("firewall config");
    };
    let external = served.zones.iter().find(|z| z.name == "external").unwrap();
    assert!(external.interfaces.is_empty(), "{:?}", external.interfaces);
}

/// An API write rebuilds `[hosts]` from the live hosts, so it must not run while the section
/// on disk holds what the daemon left out (an entry it refused) or hand edits not reloaded:
/// they were silently dropped from the file.
#[tokio::test]
async fn hosts_are_not_rewritten_over_what_the_daemon_left_out() {
    let nas = "[hosts.nas]\nmac = \"02:00:00:00:05:01\"\nv4 = \"192.168.0.128\"\n";
    let broken = format!("{nas}\n[hosts.tv]\nmac = \"not-a-mac\"\n");
    let (client, _dir, path) = offline_file(&broken);
    reload(&client).await;
    assert_eq!(
        client.ctx.static_hosts().len(),
        1,
        "the broken entry is left out"
    );
    let rename = |c: &ClientContext| c.change_hosts(|h| h[0].hostname = "storage".to_string());

    assert!(
        rename(&client).is_err(),
        "refused while [hosts] has a problem"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), broken, "file untouched");

    fs::write(&path, nas).unwrap();
    reload(&client).await;
    rename(&client).expect("fixed and reloaded: written");
    assert!(fs::read_to_string(&path).unwrap().contains("storage"));

    // A hand edit not reloaded yet is not overwritten either.
    let edited = format!(
        "{}\n[hosts.tv]\nmac = \"02:00:00:00:05:02\"\n",
        fs::read_to_string(&path).unwrap()
    );
    fs::write(&path, &edited).unwrap();
    assert!(client.change_hosts(|h| h.clear()).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), edited);
}

/// Two edits of different fields of one host at the same time both land: each applies to the
/// host as it is under the config change lock, not as it was read before.
#[test]
fn concurrent_host_field_edits_both_land() {
    let mac: MacAddr = "02:00:00:00:05:01".parse().unwrap();
    let rt = || Builder::new_current_thread().build().unwrap();
    let (client, _dir, _path) = offline_file("[hosts.nas]\nmac = \"02:00:00:00:05:01\"\n");
    rt().block_on(reload(&client));
    for round in 1..=20u8 {
        let ip = format!("192.168.0.{round}");
        let name = format!("nas{round}");
        let start = Barrier::new(2);
        thread::scope(|s| {
            for (field, value) in [("v4", &ip), ("hostname", &name)] {
                let (client, start) = (client.clone(), &start);
                s.spawn(move || {
                    start.wait();
                    rt().block_on(client.handle_host_set(mac, field.into(), value.clone()))
                });
            }
        });
        let host = client.ctx.static_hosts().remove(0);
        assert_eq!(
            (host.hostname, host.v4.map(|v| v.to_string())),
            (name, Some(ip)),
            "round {round}"
        );
    }
}

/// Renaming a static host keeps everything that names it: `dev:<old>` in port forwards, DNS
/// rewrites and adblock groups becomes `dev:<new>`, in the file and in what runs.
#[tokio::test]
async fn renaming_a_host_moves_its_dev_references() {
    use lanforge_types::network::dns::adblock::RewriteAnswer;
    use lanforge_types::network::firewall::ForwardTarget;

    let text = "[hosts.nas]\nmac = \"02:00:00:00:05:01\"\nv4 = \"192.168.0.128\"\n\n\
                [firewall.port_forwards.qbt]\nport = 6881\nto = \"dev:nas\"\n\n\
                [dns.rewrites]\n\"files.lan\" = \"dev:nas\"\n\n\
                [adblock.groups.servers]\nclients = [\"dev:nas\", \"192.168.0.0/28\"]\n";
    let (client, _dir, path) = offline_file(text);
    reload(&client).await;
    assert_eq!(client.ctx.static_hosts()[0].hostname, "nas");

    client
        .change_hosts(|hosts| hosts[0].hostname = "storage".to_string())
        .expect("renamed");

    let written = fs::read_to_string(&path).unwrap();
    assert!(!written.contains("dev:nas"), "{written}");
    assert_eq!(written.matches("dev:storage").count(), 3, "{written}");
    assert!(
        written.contains("192.168.0.0/28"),
        "other selectors kept: {written}"
    );

    let storage: DeviceIdentifier = "storage".parse().unwrap();
    let fw = client.ctx.get_firewall_config().expect("firewall");
    assert_eq!(
        fw.port_forwards[0].internal_ip,
        ForwardTarget::Device(storage.clone())
    );
    let rewrites = client.ctx.get_dns_rewrites();
    assert!(matches!(
        &rewrites[0].answer,
        RewriteAnswer::Device { identifier, .. } if *identifier == storage
    ));
    let clients: Vec<String> = client.ctx.get_dns_adblock_policy().groups[0]
        .clients
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(clients, ["dev:storage", "192.168.0.0/28"]);
}

/// The adblock groups API (the `WebUI`'s): create an empty group, give it rules (its own rules
/// file, named in `[adblock]`) and a list, put a device in it from the device side, move it to
/// `bypass`, delete the group. Everything lands in the files and in what runs.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn adblock_groups_are_managed_through_the_api() {
    use lanforge_api::api::Response;
    use lanforge_types::network::dns::adblock::AdblockUrlKind;
    use lanforge_types::update::DeviceUpdate;
    use std::time::SystemTime;

    let file = "[adblock]\nenabled = true\nlists = [\"g\"]\n\n\
                [adblock.sources.g]\nurl = \"https://example.com/g\"\n";
    let (client, dir, path) = offline_file(file);
    reload(&client).await;
    let mac = MacAddr::parse("aa:aa:aa:aa:aa:01").unwrap();
    let _ = client.ctx.apply(DeviceUpdate::V4LeaseGranted {
        mac,
        ip: "192.168.1.17".parse().unwrap(),
        expires: SystemTime::now() + Duration::from_secs(3600),
    });
    let _ = client.ctx.apply(DeviceUpdate::DhcpHostnameHint {
        mac,
        hostname: "galaxy".into(),
    });
    let ok = |res: Response| assert!(matches!(res, Response::Success(_)), "{res:?}");
    let groups = || async {
        let Response::DnsAdblockGroups(g) = client.handle_dns_adblock_groups().await else {
            panic!("groups");
        };
        g
    };

    // Bad names, then an empty group (valid: members come later).
    for bad in ["", "a b", "../x"] {
        let res = client
            .handle_dns_adblock_group_create(bad.into(), Vec::new(), Vec::new())
            .await;
        assert!(matches!(res, Response::Rejected { .. }), "{bad:?}: {res:?}");
    }
    ok(client
        .handle_dns_adblock_group_create("bradesco".into(), Vec::new(), Vec::new())
        .await);
    let res = client
        .handle_dns_adblock_group_create("bradesco".into(), Vec::new(), Vec::new())
        .await;
    assert!(matches!(res, Response::Rejected { .. }), "{res:?}");
    assert_eq!(
        client.ctx.get_dns_adblock_policy().groups[0].name,
        "bradesco"
    );

    // A rule of the group: its own file, named in `[adblock]`, running at once.
    ok(client
        .handle_dns_adblock_rule_add(
            "app-measurement.com".into(),
            "allow".into(),
            Some("bradesco".into()),
        )
        .await);
    let rules = fs::read_to_string(dir.path().join("adblock/bradesco.rules")).unwrap();
    assert!(rules.contains("@@||app-measurement.com^"), "{rules}");
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .contains("rules = \"adblock/bradesco.rules\"")
    );
    assert!(
        client.ctx.get_dns_adblock_policy().groups[0]
            .rules
            .contains("@@||app-measurement.com^")
    );
    let Response::DnsAdblockRules(listed) = client
        .handle_dns_adblock_rules(Some("bradesco".into()))
        .await
    else {
        panic!("group rules");
    };
    assert_eq!(listed.rules.len(), 1);
    assert!(
        client.ctx.get_dns_adblock_rules().is_empty(),
        "global untouched"
    );
    let res = client.handle_dns_adblock_rules(Some("nope".into())).await;
    assert!(matches!(res, Response::NotFound { .. }), "{res:?}");

    // The device side: in the group by name, then bypassed instead.
    ok(client
        .handle_dns_adblock_device_set(mac, vec!["bradesco".into()], false)
        .await);
    ok(client
        .handle_dns_adblock_device_set(mac, vec!["bradesco".into()], false)
        .await);
    let g = groups().await;
    assert_eq!(g.groups[0].clients.len(), 1, "added once");
    assert_eq!(g.groups[0].clients[0].selector, "dev:galaxy");
    assert_eq!(g.groups[0].clients[0].devices[0].mac, mac);
    assert_eq!((g.groups[0].allow_rules, g.groups[0].block_rules), (1, 0));
    ok(client
        .handle_dns_adblock_device_set(mac, Vec::new(), true)
        .await);
    let g = groups().await;
    assert!(g.groups[0].clients.is_empty());
    assert_eq!(g.bypass[0].selector, "dev:galaxy");
    assert_eq!(client.ctx.get_dns_adblock_policy().bypass.len(), 1);

    // A list for the group only, then removed (a group-only source used to be "not found").
    ok(client
        .handle_dns_adblock_url_add(
            Some("kids".into()),
            "https://example.com/k".into(),
            AdblockUrlKind::Blocklist,
            None,
            Some("bradesco".into()),
        )
        .await);
    assert_eq!(groups().await.groups[0].lists, ["kids"]);
    assert_eq!(client.ctx.get_dns_adblock_urls().len(), 1, "not global");
    assert_eq!(
        client.ctx.get_dns_adblock_policy().groups[0].sources.len(),
        1
    );
    ok(client
        .handle_dns_adblock_url_remove("https://example.com/k".into())
        .await);
    assert!(groups().await.groups[0].lists.is_empty());

    // Delete: gone from `[adblock]`, and its rules file with it.
    ok(client
        .handle_dns_adblock_group_delete("bradesco".into())
        .await);
    assert!(groups().await.groups.is_empty());
    assert!(client.ctx.get_dns_adblock_policy().groups.is_empty());
    assert!(!dir.path().join("adblock/bradesco.rules").exists());
    assert!(!fs::read_to_string(&path).unwrap().contains("bradesco"));
    let res = client
        .handle_dns_adblock_group_delete("bradesco".into())
        .await;
    assert!(matches!(res, Response::NotFound { .. }), "{res:?}");
}

/// A read-only configuration keeps adblock group changes in memory: each change builds on the
/// running groups (not on the file, which does not have them), so a rule added to a group
/// survives a later change of its clients, and the listing shows what runs.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn adblock_group_changes_add_up_on_a_read_only_config() {
    use lanforge_api::api::Response;

    let (client, _dir, path) = offline_file("[adblock]\nenabled = true\n");
    reload(&client).await;
    client.ctx.set_config_writable(false);
    let ok = |res: Response| assert!(matches!(res, Response::Success(_)), "{res:?}");
    ok(client
        .handle_dns_adblock_group_create("kids".into(), Vec::new(), Vec::new())
        .await);
    ok(client
        .handle_dns_adblock_rule_add("games.example".into(), "block".into(), Some("kids".into()))
        .await);
    ok(client
        .handle_dns_adblock_group_update("kids".into(), Vec::new(), vec!["10.0.0.0/24".into()])
        .await);
    ok(client
        .handle_dns_adblock_group_create("guests".into(), Vec::new(), Vec::new())
        .await);

    let policy = client.ctx.get_dns_adblock_policy();
    let names: Vec<&str> = policy.groups.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["kids", "guests"]);
    assert!(
        policy.groups[0].rules.contains("||games.example^"),
        "{policy:?}"
    );
    assert_eq!(policy.groups[0].clients[0].to_string(), "10.0.0.0/24");
    let Response::DnsAdblockGroups(listed) = client.handle_dns_adblock_groups().await else {
        panic!("groups");
    };
    assert_eq!(listed.groups.len(), 2);
    assert_eq!(listed.groups[0].block_rules, 1);
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "[adblock]\nenabled = true\n",
        "read-only: file untouched"
    );
}

/// Deleting a group removes its rules file only when nothing else names it: a file the global
/// layer or another group also uses stays, a file named by the deleted group alone goes.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn deleting_an_adblock_group_keeps_a_rules_file_still_in_use() {
    use lanforge_api::api::Response;

    let file = "[adblock]\nenabled = true\nrules = \"adblock/shared.rules\"\n\n\
                [adblock.groups.a]\nrules = \"adblock/shared.rules\"\n\n\
                [adblock.groups.b]\nrules = \"adblock/b.rules\"\n\n\
                [adblock.groups.c]\nrules = \"adblock/b.rules\"\n";
    let (client, dir, _path) = offline_file(file);
    fs::create_dir_all(dir.path().join("adblock")).unwrap();
    fs::write(dir.path().join("adblock/shared.rules"), "||a.example^\n").unwrap();
    fs::write(dir.path().join("adblock/b.rules"), "||b.example^\n").unwrap();
    reload(&client).await;
    let ok = |res: Response| assert!(matches!(res, Response::Success(_)), "{res:?}");

    ok(client.handle_dns_adblock_group_delete("a".into()).await);
    assert!(
        dir.path().join("adblock/shared.rules").exists(),
        "global uses it"
    );
    ok(client.handle_dns_adblock_group_delete("b".into()).await);
    assert!(
        dir.path().join("adblock/b.rules").exists(),
        "group c uses it"
    );
    ok(client.handle_dns_adblock_group_delete("c".into()).await);
    assert!(
        !dir.path().join("adblock/b.rules").exists(),
        "nothing uses it now"
    );
    assert!(dir.path().join("adblock/shared.rules").exists());
}

/// A source only a group uses goes with the group's last use of it: deleting the group, or
/// replacing its lists, used to be refused ("not in `lists` nor in a group") and left the group
/// in place. A source the global layer or another group still uses stays.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn a_group_change_drops_the_sources_nothing_uses_any_more() {
    use lanforge_api::api::Response;

    let file = "[adblock]\nenabled = true\nlists = [\"g\"]\n\n\
                [adblock.sources.g]\nurl = \"https://example.com/g\"\n\n\
                [adblock.sources.k]\nurl = \"https://example.com/k\"\n\n\
                [adblock.sources.s]\nurl = \"https://example.com/s\"\n\n\
                [adblock.groups.kids]\nlists = [\"k\", \"s\", \"g\"]\n\n\
                [adblock.groups.teens]\nlists = [\"s\"]\n";
    let (client, _dir, path) = offline_file(file);
    reload(&client).await;
    let ok = |res: Response| assert!(matches!(res, Response::Success(_)), "{res:?}");

    ok(client
        .handle_dns_adblock_group_update("teens".into(), Vec::new(), Vec::new())
        .await);
    let text = fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("[adblock.sources.s]"),
        "kids still uses s: {text}"
    );
    ok(client.handle_dns_adblock_group_delete("kids".into()).await);
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains("[adblock.sources.k]"), "{text}");
    assert!(!text.contains("[adblock.sources.s]"), "{text}");
    assert!(
        text.contains("[adblock.sources.g]"),
        "global uses g: {text}"
    );
    assert_eq!(client.ctx.get_dns_adblock_urls().len(), 1);
    let names: Vec<String> = client
        .ctx
        .get_dns_adblock_policy()
        .groups
        .iter()
        .map(|g| g.name.clone())
        .collect();
    assert_eq!(names, ["teens"]);
}

/// The incremental adblock calls (the CLI's): a group gains and loses lists (by name or URL) and
/// clients one at a time, `bypass` likewise, a device joins and leaves groups without touching
/// the others, and block/allow/unallow/allowlist work on a group's rules file. Taking out what
/// is not there is `NotFound`, never a silent success.
#[cfg(feature = "adblock")]
#[tokio::test]
async fn adblock_groups_change_one_member_at_a_time() {
    use lanforge_api::api::{AdblockGroupChange, Response};
    use lanforge_types::update::DeviceUpdate;
    use std::time::SystemTime;

    let file = "[adblock]\nenabled = true\nlists = [\"g\"]\n\n\
                [adblock.sources.g]\nurl = \"https://example.com/g\"\n\n\
                [adblock.sources.k]\nurl = \"https://example.com/k\"\n\n\
                [adblock.groups.kids]\nclients = [\"192.168.1.64/28\"]\n\n\
                [adblock.groups.bank]\n";
    let (client, dir, path) = offline_file(file);
    reload(&client).await;
    let mac = MacAddr::parse("aa:aa:aa:aa:aa:02").unwrap();
    let _ = client.ctx.apply(DeviceUpdate::V4LeaseGranted {
        mac,
        ip: "192.168.1.18".parse().unwrap(),
        expires: SystemTime::now() + Duration::from_secs(3600),
    });
    let _ = client.ctx.apply(DeviceUpdate::DhcpHostnameHint {
        mac,
        hostname: "tablet".into(),
    });
    let ok = |res: Response| assert!(matches!(res, Response::Success(_)), "{res:?}");
    let not_found = |res: Response| assert!(matches!(res, Response::NotFound { .. }), "{res:?}");
    let policy = || client.ctx.get_dns_adblock_policy();
    let clients = |group: usize| -> Vec<String> {
        policy().groups[group]
            .clients
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let change = |add_lists: &[&str], remove_lists: &[&str], add: &[&str], remove: &[&str]| {
        let v = |s: &[&str]| s.iter().map(ToString::to_string).collect();
        AdblockGroupChange {
            add_lists: v(add_lists),
            remove_lists: v(remove_lists),
            add_clients: v(add),
            remove_clients: v(remove),
        }
    };

    // A list by URL lands as its name; a client is added once; the other member stays.
    ok(client
        .handle_dns_adblock_group_change(
            "kids".into(),
            change(
                &["https://example.com/k"],
                &[],
                &["10.0.0.5", "10.0.0.5"],
                &[],
            ),
        )
        .await);
    assert_eq!(policy().groups[0].sources[0].url, "https://example.com/k");
    assert_eq!(clients(0), ["192.168.1.64/28", "10.0.0.5"]);
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .contains("lists = [\"k\"]")
    );
    // Taking out one member keeps the rest.
    ok(client
        .handle_dns_adblock_group_change(
            "kids".into(),
            change(&[], &["k"], &[], &["192.168.1.64/28"]),
        )
        .await);
    assert!(policy().groups[0].sources.is_empty());
    assert_eq!(clients(0), ["10.0.0.5"]);
    // Not there, unknown group, bad selector, unknown list.
    not_found(
        client
            .handle_dns_adblock_group_change("kids".into(), change(&[], &[], &[], &["10.9.9.9"]))
            .await,
    );
    not_found(
        client
            .handle_dns_adblock_group_change("kids".into(), change(&[], &["g"], &[], &[]))
            .await,
    );
    let res = client
        .handle_dns_adblock_group_change("nope".into(), change(&[], &[], &["10.0.0.1"], &[]))
        .await;
    assert!(
        matches!(&res, Response::NotFound { error } if error == "adblock group \"nope\" not found"),
        "the CLI prints this text as is: {res:?}"
    );
    let res = client
        .handle_dns_adblock_group_change("kids".into(), change(&[], &[], &["dev:"], &[]))
        .await;
    assert!(matches!(res, Response::Rejected { .. }), "{res:?}");
    let res = client
        .handle_dns_adblock_group_change("kids".into(), change(&["missing"], &[], &[], &[]))
        .await;
    assert!(matches!(res, Response::Rejected { .. }), "{res:?}");
    assert_eq!(clients(0), ["10.0.0.5"], "refused changes apply nothing");

    // bypass: add two, take one out, a missing one is NotFound.
    ok(client
        .handle_dns_adblock_bypass_change(vec!["10.0.0.7".into(), "dev:tv".into()], Vec::new())
        .await);
    ok(client
        .handle_dns_adblock_bypass_change(Vec::new(), vec!["10.0.0.7".into()])
        .await);
    let bypass: Vec<String> = policy().bypass.iter().map(ToString::to_string).collect();
    assert_eq!(bypass, ["dev:tv"]);
    not_found(
        client
            .handle_dns_adblock_bypass_change(Vec::new(), vec!["10.0.0.7".into()])
            .await,
    );

    // The device side: join one group, then the other, the first membership stays.
    ok(client
        .handle_dns_adblock_device_change(mac, vec!["kids".into()], Vec::new(), None)
        .await);
    ok(client
        .handle_dns_adblock_device_change(mac, vec!["bank".into()], Vec::new(), Some(true))
        .await);
    assert_eq!(clients(0), ["10.0.0.5", "dev:tablet"]);
    assert_eq!(clients(1), ["dev:tablet"]);
    assert!(
        policy()
            .bypass
            .iter()
            .any(|c| c.to_string() == "dev:tablet")
    );
    ok(client
        .handle_dns_adblock_device_change(mac, Vec::new(), vec!["kids".into()], Some(false))
        .await);
    assert_eq!(clients(0), ["10.0.0.5"]);
    assert_eq!(clients(1), ["dev:tablet"], "bank untouched");
    assert!(
        !policy()
            .bypass
            .iter()
            .any(|c| c.to_string() == "dev:tablet")
    );
    // Leaving a group that does not name it, an unknown group, an unknown device.
    not_found(
        client
            .handle_dns_adblock_device_change(mac, Vec::new(), vec!["kids".into()], None)
            .await,
    );
    not_found(
        client
            .handle_dns_adblock_device_change(mac, vec!["nope".into()], Vec::new(), None)
            .await,
    );
    not_found(
        client
            .handle_dns_adblock_device_change(
                MacAddr::parse("aa:aa:aa:aa:aa:99").unwrap(),
                vec!["kids".into()],
                Vec::new(),
                None,
            )
            .await,
    );

    // block/allow/unallow/allowlist on a group's rules file, the global one untouched.
    ok(client
        .handle_dns_allow("bank.example".into(), Some("bank".into()))
        .await);
    ok(client
        .handle_dns_block("ads.example".into(), Some("bank".into()))
        .await);
    let rules = fs::read_to_string(dir.path().join("adblock/bank.rules")).unwrap();
    assert!(
        rules.contains("@@||bank.example^") && rules.contains("||ads.example^"),
        "{rules}"
    );
    assert!(
        client.ctx.get_dns_adblock_rules().is_empty(),
        "global untouched"
    );
    let Response::DnsAllowlist(list) = client.handle_dns_allowlist(Some("bank".into())).await
    else {
        panic!("group allowlist");
    };
    assert_eq!(list.allowlist.len(), 1);
    assert_eq!(list.allowlist[0].domain, "bank.example");
    let Response::DnsAllowlist(global) = client.handle_dns_allowlist(None).await else {
        panic!("global allowlist");
    };
    assert!(global.allowlist.is_empty());
    not_found(client.handle_dns_allowlist(Some("nope".into())).await);
    ok(client
        .handle_dns_unallow("bank.example".into(), Some("bank".into()))
        .await);
    assert!(!policy().groups[1].rules.contains("@@||bank.example^"));
    not_found(
        client
            .handle_dns_unallow("bank.example".into(), Some("bank".into()))
            .await,
    );
}

// ---- secrets.toml ----

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const PPPOE_INLINE: &str = "[pppoe]\nenabled = true\nusername = \"u\"\npassword = \"inline-pw\"\n";

fn write_secrets(path: &Path, mode: u32, text: &str) -> PathBuf {
    let secrets = path.with_file_name("secrets.toml");
    fs::write(&secrets, text).unwrap();
    fs::set_permissions(&secrets, fs::Permissions::from_mode(mode)).unwrap();
    secrets
}

fn live_password(client: &ClientContext) -> String {
    client.ctx.get_pppoe_config().expect("applied").password
}

fn pppoe_update(password: &str) -> PppoeConfig {
    PppoeConfig {
        enabled: true,
        username: "u".into(),
        password: password.into(),
        ..PppoeConfig::default()
    }
}

/// `secrets.toml` on reload: the private file's password wins over an inline one (reported); an
/// inline password still works and is reported (and the TOML export hides it); a file that is
/// not private (0o640) or not parseable is refused and set aside: the live password is kept, not
/// emptied, even when the main file no longer carries an inline fallback.
#[tokio::test]
async fn reload_reads_the_pppoe_password_from_the_private_secrets_file_only() {
    // The secrets file wins over the inline password.
    let (client, _dir, path) = offline_file(PPPOE_INLINE);
    write_secrets(&path, 0o600, "[pppoe]\npassword = \"secret-pw\"\n");
    reload(&client).await;
    assert_eq!(live_password(&client), "secret-pw");
    let issues = client.ctx.config_issues();
    assert!(
        issues
            .iter()
            .any(|i| i.contains("[pppoe] password") && i.contains("secrets.toml")),
        "{issues:?}"
    );

    // An inline password still works and is reported; the export never carries it.
    let (client, _dir, _) = offline_file(PPPOE_INLINE);
    let exported = client.export_system_config_toml().unwrap();
    assert!(
        !exported.contains("inline-pw") && exported.contains("username"),
        "{exported}"
    );
    reload(&client).await;
    assert_eq!(live_password(&client), "inline-pw");
    let issues = client.ctx.config_issues();
    assert!(issues.iter().any(|i| i.contains("move it")), "{issues:?}");

    // A group-readable or unparseable secrets file is refused; the live password stays.
    for (mode, text) in [
        (0o640, "[pppoe]\npassword = \"secret-pw\"\n"),
        (0o600, "[pppoe\n"),
    ] {
        let (client, _dir, path) = offline_file(PPPOE_INLINE);
        reload(&client).await;
        assert_eq!(live_password(&client), "inline-pw");
        write_secrets(&path, mode, text);
        reload(&client).await;
        assert_eq!(live_password(&client), "inline-pw", "{mode:o} {text}");
        let issues = client.ctx.config_issues();
        assert!(
            issues
                .iter()
                .any(|i| i.contains("secrets.toml") && i.contains("refused")),
            "{issues:?}"
        );

        // No inline fallback either: the live password is kept, not emptied.
        fs::write(&path, "[pppoe]\nenabled = true\nusername = \"u\"\n").unwrap();
        reload(&client).await;
        assert_eq!(live_password(&client), "inline-pw", "{mode:o} {text}");
    }
}

/// Updating `[pppoe]` through the API: the password goes to a private (0o600) `secrets.toml`,
/// never to the main file (the inline one is stripped), and the next reload reads it back clean.
/// While the secrets file is set aside (0o644) the update is refused and nothing is written.
#[tokio::test]
async fn updating_pppoe_keeps_the_password_in_a_private_secrets_file() {
    let (client, _dir, path) = offline_file(PPPOE_INLINE);
    reload(&client).await;
    let res = client
        .handle_update_pppoe_config(pppoe_update("new-pw"))
        .await;
    assert!(matches!(res, Response::Success(_)), "{res:?}");

    let secrets = path.with_file_name("secrets.toml");
    let mode = fs::metadata(&secrets).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(fs::read_to_string(&secrets).unwrap().contains("new-pw"));
    let main = fs::read_to_string(&path).unwrap();
    assert!(
        !main.contains("password") && !main.contains("inline-pw") && !main.contains("new-pw"),
        "{main}"
    );
    assert_eq!(live_password(&client), "new-pw");

    // The next reload reads the same password back.
    reload(&client).await;
    assert_eq!(live_password(&client), "new-pw");
    assert!(
        client.ctx.config_issues().is_empty(),
        "{:?}",
        client.ctx.config_issues()
    );
    // And the TOML export never carries it.
    let exported = client.export_system_config_toml().unwrap();
    assert!(!exported.contains("new-pw"));

    // A set-aside secrets file refuses the update and nothing is touched.
    let (client, _dir, path) = offline_file(PPPOE_INLINE);
    reload(&client).await;
    let secrets = write_secrets(&path, 0o644, "[pppoe]\npassword = \"keep\"\n");
    let before_main = fs::read_to_string(&path).unwrap();
    let res = client
        .handle_update_pppoe_config(pppoe_update("new-pw"))
        .await;
    assert!(matches!(res, Response::Rejected { .. }), "{res:?}");
    assert_eq!(
        fs::read_to_string(&secrets).unwrap(),
        "[pppoe]\npassword = \"keep\"\n"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), before_main);
    assert_eq!(live_password(&client), "inline-pw");
}
