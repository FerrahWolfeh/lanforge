//! Lanforge Firewall & Router Orchestrator Service.
//!
//! Subscribes to dynamic port registrations, `PPPoE` session events, and configuration
//! updates to atomically compile and apply `table inet lanforge` via `nftables-rs`.

use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(any(test, feature = "inert"))]
use crate::applier::RecordingNft;
use crate::applier::{KernelNft, NftApplier};

use tokio::sync::broadcast::error::RecvError;
use tokio::task;
use tokio::time::{Instant, sleep_until};

use lanforge_core::context::LanforgeContext;
use lanforge_core::error::CoreError;
use lanforge_core::service::{
    Activation, AsyncService, Condition, Edge, LanforgeService, LossPolicy, RestartPolicy,
    RuntimeClass, ServiceCommand, ServiceHandle, ServiceSpec,
};
use lanforge_types::config::ConfigDomain;
use lanforge_types::events::LanforgeEvent;
use lanforge_types::events::device::DeviceEvent;
use lanforge_types::events::firewall::{FirewallAppliedSummary, FirewallEvent};
use lanforge_types::events::network::NetworkEvent;
use lanforge_types::events::pppoe::PppoeEvent;
use lanforge_types::events::system::SystemEvent;
use lanforge_types::identifiers::DeviceIdentifier;
use lanforge_types::network::TrafficConfig;
use lanforge_types::network::firewall::{
    DynamicPortRequest, FirewallConfig, FirewallMode, FirewallStopAction, ForwardAddrs,
    ForwardTarget,
};
use lanforge_types::network::pppoe::PppoeConfig;
use lanforge_types::network::snapshot::WanSnapshot;
use lanforge_types::system::{DegradedReason, DormantReason, ServiceId};
use nftables::batch::Batch;
use nftables::helper::NftablesError;
use nftables::schema::{NfListObject, Nftables, Table};
use nftables::types::NfFamily;
use tracing::{debug, error, info, trace, warn};

use crate::ruleset::RulesetBuilder;
use crate::text;

/// Backoff between retries of a ruleset the kernel refused.
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);

const FIREWALL_DEPS: &[Edge] = &[
    Edge::requires(ServiceId::Interfaces, LossPolicy::Continue),
    Edge::wants(ServiceId::Wan),
];

#[derive(Clone)]
pub struct NftService<A: NftApplier = KernelNft> {
    active_wan: Option<String>,
    /// The WAN's IPv4 address, for the hairpin rules.
    wan_v4: Option<Ipv4Addr>,
    /// Where compiled rulesets go: the kernel, or a recorder in rootless tests.
    applier: A,
    /// Our table is in the kernel (a ruleset or the lockdown was applied, not deleted since).
    applied: bool,
    /// The running firewall ([`LanforgeContext::running_firewall_config`]) the last ruleset was
    /// compiled from.
    compiled: Option<FirewallConfig>,
    /// The addresses `dev:` port forwards resolved to in the last ruleset.
    compiled_addrs: HashMap<DeviceIdentifier, ForwardAddrs>,
    /// The kernel refused the last ruleset (it keeps the previous one): the service is degraded
    /// until a ruleset applies.
    apply_failed: bool,
    /// Why the `custom_rules_file` last failed, so the same failure is logged once.
    custom_rules_error: Option<String>,
}

impl NftService<KernelNft> {
    /// The production service: rulesets go to the kernel.
    #[must_use]
    pub fn new() -> Self {
        Self::with_applier(KernelNft)
    }

    /// Removes the table from the kernel. For a daemon that starts with the firewall off: the
    /// service never runs then, and the previous run may have left its lockdown.
    pub async fn cleanup_table(table_name: &str) {
        delete_table(KernelNft, table_name).await;
    }
}

#[cfg(any(test, feature = "inert"))]
impl NftService<RecordingNft> {
    /// A service whose rulesets are compiled and recorded in memory, never applied (rootless).
    #[must_use]
    pub fn inert() -> Self {
        Self::with_applier(RecordingNft::default())
    }

    /// The last ruleset applied, as pretty JSON; `None` once the table was deleted.
    #[must_use]
    pub fn last_applied_payload(&self) -> Option<String> {
        self.applier.payload()
    }
}

impl<A: NftApplier> NftService<A> {
    /// Static identifier for the service.
    pub const SERVICE_ID: ServiceId = ServiceId::Nft;

    /// A service applying its rulesets through `applier`.
    #[must_use]
    pub fn with_applier(applier: A) -> Self {
        Self {
            active_wan: None,
            wan_v4: None,
            applier,
            applied: false,
            apply_failed: false,
            custom_rules_error: None,
            compiled: None,
            compiled_addrs: HashMap::new(),
        }
    }

    /// Takes the WAN's interface and IPv4 address; whether either is new to the ruleset.
    fn follow_wan(&mut self, ifname: Option<String>, v4: Option<Ipv4Addr>) -> bool {
        let changed = self.active_wan != ifname || self.wan_v4 != v4;
        self.active_wan = ifname;
        self.wan_v4 = v4;
        changed
    }

    /// [`Self::follow_wan`] with a snapshot.
    fn follow_wan_snapshot(&mut self, wan: WanSnapshot) -> bool {
        self.follow_wan(wan.ifname, wan.v4.map(|(addr, _)| addr))
    }

    /// Deletes the table: nothing of ours is left in the kernel.
    async fn remove_table(&mut self, table_name: &str) {
        delete_table(self.applier.clone(), table_name).await;
        self.applied = false;
    }

    /// Leaves the kernel in the state `cfg.on_stop` asks for once the service stops.
    ///
    /// Only a full firewall locks down: `Minimal` is a policy-accept helper next to another
    /// firewall, and a disabled config is the admin explicitly handing the host over.
    async fn stop_firewall(&mut self, ctx: &LanforgeContext) {
        let cfg = ctx.running_firewall_config();
        let lockdown = cfg.enabled
            && cfg.mode == FirewallMode::Full
            && cfg.on_stop == FirewallStopAction::Lockdown;
        if lockdown {
            self.apply_lockdown(ctx, &cfg).await;
        } else {
            info!(table = %cfg.table_name, on_stop = cfg.on_stop.as_str(), mode = ?cfg.mode, "Firewall stopping, removing nftables table from kernel");
            self.remove_table(&cfg.table_name).await;
            ctx.set_firewall_left(Some(FirewallStopAction::Remove));
        }
    }

    /// Replaces the live ruleset with the closed-WAN lockdown in one atomic batch. On failure the
    /// previous ruleset stays in place: never fall back to deleting the table.
    async fn apply_lockdown(&mut self, ctx: &LanforgeContext, cfg: &FirewallConfig) {
        let primary_lan = ctx.target_interface_name();
        let dynamic_ports = ctx.registered_service_ports();
        let ruleset = RulesetBuilder::new(cfg)
            .with_active_wan(self.active_wan.as_deref())
            .with_primary_lan(primary_lan.as_deref())
            .with_dynamic_ports(&dynamic_ports)
            .build_lockdown();

        if tracing::enabled!(tracing::Level::TRACE) {
            trace!(payload = %serde_json::to_string_pretty(&ruleset).unwrap_or_default(), "Applying lockdown ruleset payload");
        }
        let applier = self.applier.clone();
        let res = task::spawn_blocking(move || applier.apply(&ruleset)).await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                error!(table = %cfg.table_name, error = %e, "Failed to apply firewall lockdown; keeping the previous ruleset");
                return;
            }
            Err(e) => {
                error!(table = %cfg.table_name, error = %e, "Firewall lockdown task panicked; keeping the previous ruleset");
                return;
            }
        }
        self.applied = true;
        ctx.set_firewall_left(Some(FirewallStopAction::Lockdown));
        info!(
            table = %cfg.table_name,
            wan = ?self.active_wan,
            "Firewall stopped; WAN locked down (on_stop = \"remove\" deletes the table instead)"
        );
    }

    async fn reapply(&mut self, ctx: &LanforgeContext, reason: &'static str) {
        let cfg = ctx.running_firewall_config();
        let dynamic_ports = ctx.registered_service_ports();
        let addrs = Self::device_addrs(ctx, &cfg);
        Self::log_unresolved(&cfg, &addrs);
        self.apply_ruleset_internal(ctx, &cfg, &dynamic_ports, &addrs, reason)
            .await;
        self.compiled = Some(cfg);
        self.compiled_addrs = addrs;
    }

    /// The current addresses of every device a port forward names (`dev:`); an unknown device
    /// is left out.
    fn device_addrs(
        ctx: &LanforgeContext,
        cfg: &FirewallConfig,
    ) -> HashMap<DeviceIdentifier, ForwardAddrs> {
        let mut addrs = HashMap::new();
        for pf in &cfg.port_forwards {
            if let ForwardTarget::Device(id) = &pf.internal_ip
                && !addrs.contains_key(id)
                && let Some(found) = ctx.forward_addresses(id)
            {
                addrs.insert(id.clone(), found);
            }
        }
        addrs
    }

    /// Says which `dev:` forwards have nowhere to go for a family they forward: the rule is left
    /// out for it until the device has a predictable address.
    fn log_unresolved(cfg: &FirewallConfig, addrs: &HashMap<DeviceIdentifier, ForwardAddrs>) {
        for pf in &cfg.port_forwards {
            let ForwardTarget::Device(id) = &pf.internal_ip else {
                continue;
            };
            let found = addrs.get(id);
            let (v4, v6) = pf.families();
            if v4 && found.and_then(|a| a.v4).is_none() {
                warn!(target = %pf.internal_ip, port = pf.external_port, "Port forward: no IPv4 reservation or lease for the device; IPv4 not forwarded");
            }
            if v6 && found.is_none_or(|a| a.v6.is_empty()) {
                warn!(target = %pf.internal_ip, port = pf.external_port, "Port forward: no predictable GUA for the device (fixed suffix or DHCPv6 lease); IPv6 pinhole not opened");
            }
        }
    }

    /// Recompiles when a `dev:` port forward now resolves to other addresses (renumbered LAN
    /// prefix, new lease, a host coming or going).
    async fn reapply_if_targets_moved(&mut self, ctx: &LanforgeContext) {
        let Some(cfg) = self.compiled.as_ref() else {
            return;
        };
        if !cfg
            .port_forwards
            .iter()
            .any(|pf| matches!(pf.internal_ip, ForwardTarget::Device(_)))
        {
            return;
        }
        if Self::device_addrs(ctx, cfg) != self.compiled_addrs {
            self.reapply(ctx, "forward_target_moved").await;
        }
    }

    /// Recompiles when another section changed what the firewall runs (SQM on/off turns the
    /// flowtable off/on, the `PPPoE` dataplane flags): the firewall section itself is unchanged.
    async fn reapply_if_changed(&mut self, ctx: &LanforgeContext, reason: &'static str) {
        if self.compiled.as_ref() != Some(&ctx.running_firewall_config()) {
            self.reapply(ctx, reason).await;
        }
    }

    fn publish_ruleset_applied(
        ctx: &LanforgeContext,
        reason: &'static str,
        zones: usize,
        summary: FirewallAppliedSummary,
    ) {
        info!(
            reason,
            table = %summary.table,
            zones,
            port_rules = summary.rules_count,
            wan = ?summary.wan_iface,
            flow_offload = summary.flow_offload,
            "Firewall ruleset applied"
        );
        let _ = ctx
            .bus()
            .publish(LanforgeEvent::Firewall(FirewallEvent::RulesetApplied(
                Box::new(summary),
            )));
    }

    #[allow(clippy::too_many_lines)]
    async fn apply_ruleset_internal(
        &mut self,
        ctx: &LanforgeContext,
        cfg: &FirewallConfig,
        dynamic_ports: &[DynamicPortRequest],
        device_addrs: &HashMap<DeviceIdentifier, ForwardAddrs>,
        reason: &'static str,
    ) {
        if !cfg.enabled || cfg.mode == FirewallMode::Disabled {
            // The supervisor stops the service on the same change (its condition is dormant).
            info!(reason, table = %cfg.table_name, "Firewall disabled; removing nftables table");
            self.apply_failed = false;
            self.remove_table(&cfg.table_name).await;
            ctx.set_firewall_left(Some(FirewallStopAction::Remove));
            return;
        }

        let primary_lan = ctx.target_interface_name();
        let ruleset = RulesetBuilder::new(cfg)
            .with_active_wan(self.active_wan.as_deref())
            .with_wan_v4(self.wan_v4)
            .with_primary_lan(primary_lan.as_deref())
            .with_dynamic_ports(dynamic_ports)
            .with_device_addrs(device_addrs)
            .build();

        let json_payload = if tracing::enabled!(tracing::Level::TRACE) {
            serde_json::to_string_pretty(&ruleset).unwrap_or_default()
        } else {
            String::new()
        };
        if !json_payload.is_empty() {
            trace!(payload = %json_payload, "Applying nftables ruleset payload");
        }

        let table = cfg.table_name.clone();
        let active_wan = self.active_wan.clone();
        let flow_offload = cfg.flow_offload;
        #[allow(clippy::cast_possible_truncation)]
        let rules_count = (cfg.port_forwards.len() + dynamic_ports.len()) as u32;

        // Not for the lockdown table: it keeps the WAN closed.
        let custom_file = cfg
            .custom_rules_file
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(ToString::to_string);
        let file = custom_file.clone();
        let applier = self.applier.clone();
        let res = task::spawn_blocking(move || {
            let (result, custom) = apply_with_custom_rules(&applier, &ruleset, file.as_deref());
            let result = result.map_err(|e| {
                let payload = if json_payload.is_empty() {
                    serde_json::to_string_pretty(&ruleset).unwrap_or_default()
                } else {
                    json_payload
                };
                (e, payload)
            });
            (result, custom)
        })
        .await;
        let (result, custom) = match res {
            Ok(results) => results,
            Err(e) => {
                let err_msg = format!("Firewall task panicked: {e}");
                error!(reason, error = %err_msg, "Firewall worker panicked");
                self.apply_failed = true;
                let _ = ctx
                    .bus()
                    .publish(LanforgeEvent::Firewall(FirewallEvent::ApplyFailed {
                        error: err_msg,
                    }));
                return;
            }
        };

        match result {
            Ok(()) => {
                self.applied = true;
                self.apply_failed = false;
                ctx.set_firewall_left(None);
                self.report_custom_rules(custom_file.as_deref(), custom);
                Self::publish_ruleset_applied(
                    ctx,
                    reason,
                    cfg.zones.len(),
                    FirewallAppliedSummary {
                        table,
                        wan_iface: active_wan,
                        rules_count,
                        flow_offload,
                    },
                );
            }
            Err((e, payload)) => {
                let err_msg = format!("Failed to apply nftables ruleset: {e}");
                warn!(
                    reason,
                    table = %table,
                    payload_bytes = payload.len(),
                    error = %err_msg,
                    "Firewall ruleset application failed"
                );
                self.apply_failed = true;
                let _ = ctx
                    .bus()
                    .publish(LanforgeEvent::Firewall(FirewallEvent::ApplyFailed {
                        error: err_msg,
                    }));
            }
        }
    }
}

/// Applies `ruleset` and, when there is one, the admin's `custom_rules_file` (nft text syntax).
/// Our table is rebuilt every time, so the rules the file adds to it are added again: in the same
/// transaction, or they would be missing in between.
///
/// A file that cannot be read or that nft refuses never keeps our ruleset out: that one is
/// applied alone, then the file, whose result (with nft's message on the file's own lines) is
/// the second value.
fn apply_with_custom_rules<A: NftApplier>(
    applier: &A,
    ruleset: &Nftables<'static>,
    file: Option<&str>,
) -> (Result<(), NftablesError>, Option<Result<(), String>>) {
    let Some(file) = file else {
        return (applier.apply(ruleset), None);
    };
    let script = fs::read_to_string(file).map_err(|e| format!("cannot read it: {e}"));
    if let Ok(script) = &script
        && let Some(ours) = text::script(ruleset)
    {
        match applier.apply_script(&(ours + script)) {
            Ok(()) => return (Ok(()), Some(Ok(()))),
            Err(e) => {
                debug!(error = %e, "Ruleset with the custom rules refused; applying them apart");
            }
        }
    }
    let result = applier.apply(ruleset);
    let custom = result
        .is_ok()
        .then(|| script.and_then(|script| applier.apply_script(&script)));
    (result, custom)
}

impl<A: NftApplier> NftService<A> {
    /// Logs how the `custom_rules_file` went, a failure once until it changes; never retried in a
    /// loop.
    fn report_custom_rules(&mut self, file: Option<&str>, result: Option<Result<(), String>>) {
        let shown = file.unwrap_or_default();
        self.custom_rules_error = match result {
            Some(Ok(())) => {
                info!(file = %shown, "Custom nftables rules applied");
                None
            }
            Some(Err(e)) => {
                if self.custom_rules_error.as_deref() != Some(e.as_str()) {
                    error!(file = %shown, error = %e, "Custom nftables rules not applied; the lanforge ruleset stays");
                }
                Some(e)
            }
            None => None,
        };
    }
}

/// Deletes the `inet` table `table_name` (default `lanforge`) through `applier`. A table that
/// does not exist is not an error.
async fn delete_table<A: NftApplier>(applier: A, table_name: &str) {
    let table = {
        let t = table_name.trim();
        if t.is_empty() { "lanforge" } else { t }
    };

    let mut batch = Batch::new();
    batch.delete(NfListObject::Table(Table {
        family: NfFamily::INet,
        name: table.to_string().into(),
        handle: None,
    }));
    let ruleset = batch.to_nftables();

    let table_owned = table.to_string();
    let result = task::spawn_blocking(move || applier.apply(&ruleset)).await;
    match result {
        Ok(Ok(())) => {
            info!(table = table_owned, "Flushed and removed firewall table");
        }
        Ok(Err(NftablesError::NftFailed { .. })) => {
            // Table may not exist or was already removed; ignore silently.
        }
        Ok(Err(NftablesError::NftExecution { inner, .. }))
            if inner.kind() == ErrorKind::NotFound => {}
        Ok(Err(e)) => {
            warn!(table = table_owned, error = %e, "Failed to delete firewall table");
        }
        Err(e) => {
            warn!(table = table_owned, error = %e, "Firewall cleanup task panicked");
        }
    }
}

impl Default for NftService<KernelNft> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: NftApplier> LanforgeService for NftService<A> {
    fn spec(&self) -> ServiceSpec {
        ServiceSpec {
            id: Self::SERVICE_ID,
            display_name: "Firewall",
            runtime: RuntimeClass::Shared,
            restart: RestartPolicy {
                base_backoff: Duration::from_secs(5),
                max_backoff: Duration::from_secs(10),
                max_retries: 0,
                healthy_uptime: Duration::from_secs(30),
            },
            shutdown_timeout: Duration::from_secs(5),
            deps: FIREWALL_DEPS,
            condition: Condition {
                sections: &[ConfigDomain::Firewall],
                eval: |ctx| match ctx.get_firewall_config() {
                    Some(c) if !c.enabled => {
                        Activation::Dormant(DormantReason::disabled("firewall.enabled"))
                    }
                    Some(c) if c.mode == FirewallMode::Disabled => {
                        Activation::Dormant(DormantReason::disabled("firewall.mode"))
                    }
                    _ => Activation::Active,
                },
            },
        }
    }

    fn describe(&self) -> String {
        "nftables Host & Gateway Firewall".to_string()
    }
}

impl<A: NftApplier> AsyncService for NftService<A> {
    fn init(
        &mut self,
        ctx: &LanforgeContext,
    ) -> impl Future<Output = Result<(), CoreError>> + Send {
        let ctx = ctx.clone();
        async move {
            // WAN events only report changes: a firewall (re)started while the WAN is already up
            // would otherwise compile without it until the next reconnect.
            self.follow_wan_snapshot(ctx.wan_snapshot());
            let fw_cfg = ctx.get_firewall_config().unwrap_or_default();
            if fw_cfg.enabled && fw_cfg.mode != FirewallMode::Disabled {
                self.reapply(&ctx, "startup").await;
            }
            Ok(())
        }
    }

    #[allow(clippy::too_many_lines)]
    fn serve(
        &mut self,
        ctx: &LanforgeContext,
        h: &ServiceHandle,
    ) -> impl Future<Output = Result<(), CoreError>> + Send {
        let mut pppoe_rx = ctx.bus_ref().subscribe_pppoe();
        let mut fw_rx = ctx.bus_ref().subscribe_firewall();
        let mut sys_rx = ctx.bus_ref().subscribe_system();
        // `dev:` port forwards follow their device's addresses and the LAN prefix.
        let mut net_rx = ctx.bus_ref().subscribe_network();
        let mut dev_rx = ctx.bus_ref().subscribe_device();
        let mut wan_rx = ctx.watch_wan();
        let mut traffic_sub = ctx.config_subscription::<TrafficConfig>();
        let mut pppoe_sub = ctx.config_subscription::<PppoeConfig>();
        let ctx = ctx.clone();
        let h = h.clone();
        // Before the dormant checks: a stopped firewall may still have left a table to list.
        let applier = self.applier.clone();
        ctx.set_ruleset_lister(Arc::new(move |table, format| {
            applier.list_table(table, format)
        }));

        async move {
            let fw_cfg = ctx.get_firewall_config().unwrap_or_default();
            if !fw_cfg.enabled {
                h.dormant(DormantReason::disabled("firewall.enabled"));
                return Ok(());
            }
            if fw_cfg.mode == FirewallMode::Disabled {
                h.dormant(DormantReason::disabled("firewall.mode"));
                return Ok(());
            }

            // The WAN may have changed between `init` and this subscription.
            let live_wan = wan_rx.borrow_and_update().clone();
            if self.follow_wan_snapshot(live_wan) {
                self.reapply(&ctx, "wan_generation").await;
            } else if !self.applied {
                self.reapply(&ctx, "startup").await;
            } else {
                // SQM or the PPPoE dataplane may have changed since `init` compiled.
                self.reapply_if_changed(&ctx, "config_changed").await;
            }

            let mut reported_failed = None;
            let mut retry_delay = RETRY_MIN;
            let mut retry_at: Option<Instant> = None;
            loop {
                // Every arm ends here (`continue` included): report what the last apply left,
                // and schedule a retry of a refused ruleset (backoff, reset once one applies).
                if reported_failed != Some(self.apply_failed) {
                    reported_failed = Some(self.apply_failed);
                    if self.apply_failed {
                        h.degraded(DegradedReason::custom("ruleset refused by the kernel"));
                    } else {
                        h.ready();
                    }
                }
                if !self.apply_failed {
                    retry_at = None;
                    retry_delay = RETRY_MIN;
                } else if retry_at.is_none() {
                    retry_at = Some(Instant::now() + retry_delay);
                    retry_delay = (retry_delay * 2).min(RETRY_MAX);
                }
                tokio::select! {
                    () = sleep_until(retry_at.unwrap_or_else(Instant::now)), if retry_at.is_some() => {
                        retry_at = None;
                        self.reapply(&ctx, "retry").await;
                    }
                    cmd = h.next_command() => {
                        match cmd {
                            // `cleanup()` locks the WAN down once serve returns.
                            ServiceCommand::Stop | ServiceCommand::Shutdown => break,
                            // Reapplied in place: tearing the table down first would leave the
                            // gateway without a firewall for the duration of the restart.
                            ServiceCommand::Start | ServiceCommand::Restart => {
                                info!("Firewall service received Start/Restart command");
                                self.reapply(&ctx, "service_control").await;
                            }
                            _ => {}
                        }
                    }
                    Ok(()) = wan_rx.changed() => {
                        let snap = wan_rx.borrow().clone();
                        let (generation, state) = (snap.generation, snap.state);
                        if self.follow_wan_snapshot(snap) {
                            debug!(
                                generation,
                                ?state,
                                "WAN interface or address changed; recompiling firewall ruleset in-place"
                            );
                            self.reapply(&ctx, "wan_generation").await;
                        }
                    }

                    // Sections that change what the firewall runs without touching it.
                    delta = traffic_sub.next() => {
                        if delta.is_none() {
                            break;
                        }
                        self.reapply_if_changed(&ctx, "sqm_changed").await;
                    }
                    delta = pppoe_sub.next() => {
                        if delta.is_none() {
                            break;
                        }
                        self.reapply_if_changed(&ctx, "pppoe_dataplane_changed").await;
                    }

                    // PPPoE WAN state updates
                    event_res = pppoe_rx.recv() => {
                        let event = match event_res {
                            Ok(event) => event,
                            // A missed SessionUp/Down: take the WAN from the live snapshot.
                            Err(RecvError::Lagged(_)) => {
                                self.follow_wan_snapshot(ctx.wan_snapshot());
                                self.reapply(&ctx, "bus_lagged").await;
                                continue;
                            }
                            Err(RecvError::Closed) => break,
                        };
                        match &event.event {
                            LanforgeEvent::Pppoe(PppoeEvent::SessionUp(session)) => {
                                if self.follow_wan(Some(session.interface.clone()), session.ipv4) {
                                    debug!(wan = %session.interface, "WAN session is up; applying firewall ruleset");
                                    self.reapply(&ctx, "wan_up").await;
                                }
                            }
                            LanforgeEvent::Pppoe(PppoeEvent::SessionDown { reason })
                                if self.active_wan.is_some() =>
                            {
                                debug!(%reason, "WAN session is down; applying firewall ruleset");
                                self.follow_wan(None, None);
                                self.reapply(&ctx, "wan_down").await;
                            }
                            _ => {}
                        }
                    }

                    // Firewall events: dynamic port open/release requests or config changes
                    event_res = net_rx.recv() => {
                        match event_res {
                            // A missed event may have been the prefix change: compare anyway.
                            Ok(ev) if matches!(ev.event, LanforgeEvent::Network(NetworkEvent::PrefixChanged(_))) => {
                                self.reapply_if_targets_moved(&ctx).await;
                            }
                            Err(RecvError::Lagged(_)) => self.reapply_if_targets_moved(&ctx).await,
                            Ok(_) => {}
                            Err(RecvError::Closed) => break,
                        }
                    }

                    event_res = dev_rx.recv() => {
                        match event_res {
                            Ok(ev) if matches!(
                                ev.event,
                                LanforgeEvent::Device(
                                    DeviceEvent::NetworkUpdate { .. }
                                        | DeviceEvent::AdminUpdate { .. }
                                        | DeviceEvent::Discovered { .. }
                                        | DeviceEvent::Expired { .. }
                                        | DeviceEvent::Purged { .. }
                                )
                            ) => {
                                self.reapply_if_targets_moved(&ctx).await;
                            }
                            Err(RecvError::Lagged(_)) => self.reapply_if_targets_moved(&ctx).await,
                            Ok(_) => {}
                            Err(RecvError::Closed) => break,
                        }
                    }

                    event_res = fw_rx.recv() => {
                        let event = match event_res {
                            Ok(event) => event,
                            // Whatever was missed (config change, port open/release), the
                            // current state is authoritative: reapplying is idempotent. Resubscribe
                            // first: the reapply publishes `RulesetApplied` on this very topic, and
                            // into a full ring that evicts the oldest unread event again, so the
                            // next `recv` lags by one, reapplies, lags... for as long as the ring
                            // stays full.
                            Err(RecvError::Lagged(_)) => {
                                fw_rx = ctx.bus_ref().subscribe_firewall();
                                self.reapply(&ctx, "bus_lagged").await;
                                continue;
                            }
                            Err(RecvError::Closed) => break,
                        };
                        match &event.event {
                            LanforgeEvent::Firewall(FirewallEvent::PortOpenRequested(req)) => {
                                debug!(
                                    service = %req.service,
                                    zone = %req.zone,
                                    port = req.port,
                                    proto = ?req.protocol,
                                    "Dynamic port open requested"
                                );
                                self.reapply(&ctx, "port_open").await;
                            }
                            LanforgeEvent::Firewall(FirewallEvent::RulesetChanged) => {
                                debug!("Firewall configuration changed; applying ruleset in-place");
                                self.reapply(&ctx, "config_changed").await;
                            }
                            LanforgeEvent::Firewall(FirewallEvent::PortReleaseRequested { service, port, protocol }) => {
                                debug!(
                                    %service,
                                    port,
                                    proto = ?protocol,
                                    "Dynamic port release requested"
                                );
                                self.reapply(&ctx, "port_release").await;
                            }
                            _ => {}
                        }
                    }

                    // System events: shutdown
                    event_res = sys_rx.recv() => {
                        let event = match event_res {
                            Ok(event) => event,
                            Err(RecvError::Lagged(_)) => continue,
                            Err(RecvError::Closed) => break,
                        };
                        if matches!(event.event, LanforgeEvent::System(SystemEvent::Shutdown)) {
                            info!("Firewall service received shutdown signal, terminating event loop");
                            break;
                        }
                    }
                }
            }

            Ok(())
        }
    }

    fn cleanup(
        &mut self,
        ctx: &LanforgeContext,
    ) -> impl Future<Output = Result<(), CoreError>> + Send {
        let ctx = ctx.clone();
        async move {
            self.stop_firewall(&ctx).await;
            Ok(())
        }
    }
}
