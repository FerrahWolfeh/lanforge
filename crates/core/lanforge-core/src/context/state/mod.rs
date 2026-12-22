//! `State` — Central Lanforge device and interface state.

pub mod cache;
pub mod handlers;
pub mod indices;
#[cfg(test)]
pub mod jit_tests;
pub mod linked;
pub mod names;
pub mod network;
#[cfg(test)]
pub mod tests;
pub mod tracked;

use crate::bus::{AdminChange, DeviceEvent, LanforgeEvent, NetworkChange};
use lanforge_types::device::{
    Device, DeviceClass, DeviceStatus, IPv4State, IPv6State, Ipv6AddrOrSuffix, Origin,
    TransientHost,
};
use lanforge_types::events::EventVec;
use lanforge_types::identifiers::{Duid, MacAddr};
use lanforge_types::network::Ipv6Prefix;
use lanforge_types::update::{
    CliHostUpdate, DeviceUpdate, FieldUpdate, InterfaceState, LeaseTarget,
};
use lanforge_types::utils::network::ip_matches_prefix;
use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub use self::cache::DiscoveryStore;
pub use self::indices::Indices;
pub use self::network::NetworkState;
pub use self::tracked::{KeyChanges, Tracked, TrackedMap};

// ---------------------------------------------------------------------------
// DeviceUpdate Dispatch
// ---------------------------------------------------------------------------

impl State {
    pub fn apply_update(&mut self, update: DeviceUpdate, discovery: &DiscoveryStore) -> EventVec {
        match update {
            DeviceUpdate::V4LeaseGranted { .. }
            | DeviceUpdate::V6LeaseGranted(_)
            | DeviceUpdate::V6PrefixAssigned(_)
            | DeviceUpdate::SlaacObserved { .. }
            | DeviceUpdate::LeaseReleased { .. }
            | DeviceUpdate::IpDeleted { .. }
            | DeviceUpdate::IpOffline { .. } => self.apply_addressing_update(update, discovery),

            DeviceUpdate::NdpSeen { .. }
            | DeviceUpdate::ArpSeen { .. }
            | DeviceUpdate::NeighborBatch { .. }
            | DeviceUpdate::DeviceInterfaceSeen { .. } => {
                self.apply_discovery_update(update, discovery)
            }

            DeviceUpdate::DhcpHostnameHint { .. }
            | DeviceUpdate::MdnsHostnameHint { .. }
            | DeviceUpdate::DuidAssociated { .. }
            | DeviceUpdate::CliHostUpdated { .. }
            | DeviceUpdate::IgnoreDnsLogSet { .. }
            | DeviceUpdate::IgnoredLogDomainsSet { .. }
            | DeviceUpdate::LinkedAddressesSet { .. }
            | DeviceUpdate::ClassHint { .. } => self.apply_host_meta_update(update, discovery),

            DeviceUpdate::HostRemoved { .. }
            | DeviceUpdate::HostDemoted { .. }
            | DeviceUpdate::InterfaceIpsChanged { .. }
            | DeviceUpdate::DelegatedGuaChanged { .. }
            | DeviceUpdate::TransientHostResolved(_) => {
                self.apply_system_service_update(update, discovery)
            }
        }
    }

    fn apply_addressing_update(
        &mut self,
        update: DeviceUpdate,
        discovery: &DiscoveryStore,
    ) -> EventVec {
        match update {
            DeviceUpdate::V4LeaseGranted { mac, ip, expires } => {
                self.handle_v4_lease_granted(mac, ip, expires)
            }
            DeviceUpdate::V6LeaseGranted(update) => {
                self.handle_v6_lease_granted(*update, discovery)
            }
            DeviceUpdate::V6PrefixAssigned(update) => self.handle_v6_prefix_assigned(
                update.mac,
                update.duid,
                update.iaid,
                update.prefix,
                update.len,
                update.expires,
            ),
            DeviceUpdate::SlaacObserved {
                mac,
                addr,
                is_active,
            } => self.handle_slaac_observed(mac, addr, is_active),
            DeviceUpdate::LeaseReleased { mac, target } => self.handle_lease_released(mac, target),
            DeviceUpdate::IpDeleted { ip } => self.handle_ip_deleted(ip, discovery),
            DeviceUpdate::IpOffline { ip } => self.handle_ip_offline(ip),
            _ => unreachable!(),
        }
    }

    fn apply_discovery_update(
        &mut self,
        update: DeviceUpdate,
        discovery: &DiscoveryStore,
    ) -> EventVec {
        match update {
            DeviceUpdate::NdpSeen { mac, ip, is_active } => {
                self.handle_ndp_seen(mac, ip, is_active, discovery)
            }
            DeviceUpdate::ArpSeen { mac, ip, is_active } => {
                self.handle_arp_seen(mac, ip, is_active)
            }
            DeviceUpdate::NeighborBatch { entries } => {
                self.handle_neighbor_batch(entries, discovery)
            }
            DeviceUpdate::DeviceInterfaceSeen { mac, iface } => {
                self.handle_device_interface_seen(mac, iface)
            }
            _ => unreachable!(),
        }
    }

    fn apply_host_meta_update(
        &mut self,
        update: DeviceUpdate,
        discovery: &DiscoveryStore,
    ) -> EventVec {
        match update {
            DeviceUpdate::DhcpHostnameHint { mac, hostname } => {
                self.handle_hostname_hint_dhcp(mac, &hostname)
            }
            DeviceUpdate::MdnsHostnameHint { mac, hostname } => {
                self.handle_hostname_hint_mdns(mac, &hostname)
            }
            DeviceUpdate::DuidAssociated { mac, duid, iaid } => {
                self.handle_duid_associated(mac, duid, iaid, discovery)
            }
            DeviceUpdate::CliHostUpdated { mac, update } => {
                self.handle_cli_host_updated(mac, *update)
            }
            DeviceUpdate::IgnoreDnsLogSet { mac, ignore } => {
                self.handle_ignore_dns_log_set(mac, ignore)
            }
            DeviceUpdate::IgnoredLogDomainsSet { mac, domains } => {
                self.handle_ignored_log_domains_set(mac, domains)
            }
            DeviceUpdate::ClassHint { mac, class } => self.handle_class_hint(mac, class),
            DeviceUpdate::LinkedAddressesSet { mac, addresses } => {
                self.set_linked_addresses(mac, addresses)
            }
            _ => unreachable!(),
        }
    }

    fn apply_system_service_update(
        &mut self,
        update: DeviceUpdate,
        _discovery: &DiscoveryStore,
    ) -> EventVec {
        match update {
            DeviceUpdate::HostRemoved { mac } => self.handle_host_removed(mac),
            DeviceUpdate::HostDemoted { mac } => self.handle_host_demoted(mac),
            DeviceUpdate::InterfaceIpsChanged { ifindex, state } => {
                self.handle_interface_ips_changed(ifindex, &state)
            }
            DeviceUpdate::DelegatedGuaChanged { ifindex, gua } => {
                self.handle_delegated_gua_changed(ifindex, gua.map(|gua| *gua))
            }
            DeviceUpdate::TransientHostResolved(update) => {
                self.handle_transient_host_resolved(update.ip, update.hostname, update.origin)
            }
            _ => unreachable!(),
        }
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// The device catalog. Fields that writes change are tracked (see [`tracked`]): the writer's
/// spare copy catches up by copying what the last write changed, never the whole state.
#[derive(Debug, Clone, Default)]
pub struct State {
    pub devices: TrackedMap<MacAddr, Device>,
    pub indices: Indices,
    pub interfaces: Tracked<NetworkState>,

    pub indexing_enabled: bool,

    pub transient_hosts: TrackedMap<IpAddr, TransientHost>,
    pub static_registry: Tracked<Arc<StaticRegistry>>,
    /// Names `dev:<name>` port forwards, pinholes and DNS rewrites target (lowercase).
    pub name_references: Tracked<HashSet<String>>,
    /// Referenced names bound to the MAC that held them at their first mention (lowercase name
    /// → MAC); kept in redb. See `names.rs`.
    pub name_bindings: TrackedMap<String, MacAddr>,
    /// The last bound name refused to each device, so a repeated claim is reported once.
    pub hostname_refusals: TrackedMap<MacAddr, String>,
    /// Addresses linked to a device (tailnet / VPN), canonical address → MAC; kept in redb.
    /// See `linked.rs`.
    pub linked_addresses: TrackedMap<IpAddr, MacAddr>,
    /// Reused device buffers of [`Self::mutate_device_with`] (the device before and after the
    /// edit): a device update allocates nothing once they are warm. Not state.
    scratch_old: Option<Device>,
    scratch_new: Option<Device>,
}

/// What one write changed in a [`State`]: handed from the write to the next catch-up.
#[derive(Debug, Default)]
pub struct StateChanges {
    devices: KeyChanges<MacAddr>,
    duid_index: KeyChanges<Duid>,
    name_index: KeyChanges<Arc<str>>,
    ip_index: KeyChanges<IpAddr>,
    transient_hosts: KeyChanges<IpAddr>,
    name_bindings: KeyChanges<String>,
    hostname_refusals: KeyChanges<MacAddr>,
    linked_addresses: KeyChanges<IpAddr>,
    interfaces: bool,
    static_registry: bool,
    name_references: bool,
}

impl State {
    /// Moves what was changed since the last call into `into` (its old content is dropped,
    /// its buffers are reused here).
    pub(crate) fn take_changes(&mut self, into: &mut StateChanges) {
        self.devices.take_changes(&mut into.devices);
        self.indices.duid_index.take_changes(&mut into.duid_index);
        self.indices.name_index.take_changes(&mut into.name_index);
        self.indices.ip_index.take_changes(&mut into.ip_index);
        self.transient_hosts.take_changes(&mut into.transient_hosts);
        self.name_bindings.take_changes(&mut into.name_bindings);
        self.hostname_refusals
            .take_changes(&mut into.hostname_refusals);
        self.linked_addresses
            .take_changes(&mut into.linked_addresses);
        into.interfaces = self.interfaces.take_written();
        into.static_registry = self.static_registry.take_written();
        into.name_references = self.name_references.take_written();
    }

    /// Makes this state equal to `from`, given `changes` = what changed in `from` since both
    /// were equal. Copies only those entries.
    pub(crate) fn catch_up(&mut self, from: &Self, changes: &StateChanges) {
        self.devices.catch_up(&from.devices, &changes.devices);
        self.indices
            .duid_index
            .catch_up(&from.indices.duid_index, &changes.duid_index);
        self.indices
            .name_index
            .catch_up(&from.indices.name_index, &changes.name_index);
        self.indices
            .ip_index
            .catch_up(&from.indices.ip_index, &changes.ip_index);
        self.transient_hosts
            .catch_up(&from.transient_hosts, &changes.transient_hosts);
        self.name_bindings
            .catch_up(&from.name_bindings, &changes.name_bindings);
        self.hostname_refusals
            .catch_up(&from.hostname_refusals, &changes.hostname_refusals);
        self.linked_addresses
            .catch_up(&from.linked_addresses, &changes.linked_addresses);
        self.interfaces
            .catch_up(&from.interfaces, changes.interfaces);
        self.static_registry
            .catch_up(&from.static_registry, changes.static_registry);
        self.name_references
            .catch_up(&from.name_references, changes.name_references);
        self.indexing_enabled = from.indexing_enabled;
    }
}

impl State {
    #[must_use]
    pub fn new() -> Self {
        Self {
            indexing_enabled: true,
            ..Default::default()
        }
    }

    #[must_use]
    pub fn active_ula_prefix(&self) -> Option<Ipv6Addr> {
        self.interfaces
            .interface_ips
            .values()
            .find_map(|i| i.ula)
            .or(self.interfaces.ra_ula_fallback)
    }

    #[must_use]
    pub fn active_gua_prefix(&self) -> Option<Ipv6Addr> {
        self.interfaces
            .interface_ips
            .values()
            .find_map(|i| i.gua)
            .or(self.interfaces.ra_gua_fallback)
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn index_device(&mut self, mac: MacAddr, dev: &Device) {
        if self.indexing_enabled || dev.is_static() {
            let ula_prefix = self.active_ula_prefix();
            let gua_prefix = self.active_gua_prefix();
            let devices = &self.devices;
            let indices = &mut self.indices;
            indices.index_device(mac, dev, |m| devices.get(m).is_some_and(Device::is_static));

            for state in &dev.v6 {
                if let IPv6State::Static(Ipv6AddrOrSuffix::Suffix(suf), _) = state {
                    for prefix in [ula_prefix, gua_prefix].into_iter().flatten() {
                        let full_ip = suf.resolve(prefix);
                        indices.ip_index.insert(IpAddr::V6(full_ip), mac);
                    }
                }
            }
        }
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn unindex_device(&mut self, dev: &Device) {
        let ula_prefix = self.active_ula_prefix();
        let gua_prefix = self.active_gua_prefix();
        let indices = &mut self.indices;
        indices.unindex_device(dev);

        for state in &dev.v6 {
            if let IPv6State::Static(Ipv6AddrOrSuffix::Suffix(suf), _) = state {
                for prefix in [ula_prefix, gua_prefix].into_iter().flatten() {
                    let full_ip = suf.resolve(prefix);
                    indices.ip_index.remove(&IpAddr::V6(full_ip));
                }
            }
        }
    }

    // --- Getters ---

    #[must_use]
    pub fn get_device(&self, mac: &MacAddr) -> Option<&Device> {
        self.devices.get(mac)
    }

    #[must_use]
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn get_by_hostname(&self, hostname: &str) -> Option<&Device> {
        let bytes = hostname.as_bytes();
        let mac = if bytes.iter().any(u8::is_ascii_uppercase) {
            if bytes.len() <= 256 {
                let mut buf = [0u8; 256];
                for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
                    *dst = src.to_ascii_lowercase();
                }
                // SAFETY: `hostname` is valid UTF-8 and `to_ascii_lowercase` keeps it valid UTF-8.
                let lower = str::from_utf8(&buf[..bytes.len()]).ok()?;
                self.indices.name_index.get(lower)?
            } else {
                self.indices
                    .name_index
                    .get(hostname.to_ascii_lowercase().as_str())?
            }
        } else {
            self.indices.name_index.get(hostname)?
        };
        self.devices.get(mac)
    }

    #[must_use]
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn get_by_ip(&self, ip: &IpAddr) -> Option<&Device> {
        let mac = self.get_mac_by_ip(*ip)?;
        self.devices.get(&mac)
    }

    #[must_use]
    pub fn get_by_duid(&self, duid: &Duid) -> Option<&Device> {
        let mac = self.indices.duid_index.get(duid)?;
        self.devices.get(mac)
    }

    #[must_use]
    pub fn get_mac_by_duid(&self, duid: &Duid) -> Option<MacAddr> {
        self.indices.duid_index.get(duid).copied()
    }

    /// The name a device is shown by: its host name, else the name its DNS fallback recorded.
    #[must_use]
    pub fn device_name(&self, mac: MacAddr) -> Option<String> {
        let d = self.devices.get(&mac)?;
        let name = d.display_hostname();
        if name != "?" && !name.is_empty() {
            return Some(name.to_string());
        }
        (!d.dns_fallback.is_empty()).then(|| d.dns_fallback.clone())
    }

    /// The device of a DNS client (`mac` when the query carried it) and the name it is shown by.
    /// A client without a named device (a tailnet peer, a VPN client) is named from its
    /// transient host (reverse resolver PTR, mDNS).
    #[must_use]
    pub fn client_identity(
        &self,
        ip: IpAddr,
        mac: Option<MacAddr>,
    ) -> (Option<MacAddr>, Option<String>) {
        let mac = mac.or_else(|| self.client_device(ip));
        let name = mac.and_then(|m| self.device_name(m)).or_else(|| {
            self.transient_hosts
                .get(&ip.to_canonical())
                .map(|t| t.hostname.name.clone())
        });
        (mac, name)
    }

    #[must_use]
    pub fn get_mac_by_ip(&self, ip: IpAddr) -> Option<MacAddr> {
        let canonical = ip.to_canonical();
        if let Some(mac) = self.indices.ip_index.get(&canonical).copied() {
            return Some(mac);
        }

        match canonical {
            IpAddr::V4(v4) => {
                if let Some(mac) = self.static_registry.v4.get(&v4) {
                    return Some(*mac);
                }
            }
            IpAddr::V6(v6) => {
                // 1. Check static entries (v6_suffix)
                for (suf, mac) in &self.static_registry.v6 {
                    if suf.matches(v6) {
                        return Some(*mac);
                    }
                }

                // 3. Check devices' v6 states
                for dev in self.devices.values() {
                    for state in &dev.v6 {
                        match state {
                            IPv6State::Static(suf, _) => {
                                if suf.matches(v6) {
                                    return Some(dev.mac);
                                }
                            }
                            IPv6State::Slaac(addr, _)
                            | IPv6State::LinkLocal(addr, _)
                            | IPv6State::Discovery(addr, _) => {
                                if *addr == v6 {
                                    return Some(dev.mac);
                                }
                            }
                            IPv6State::Dynamic(lease) => {
                                if lease.ip == v6 {
                                    return Some(dev.mac);
                                }
                            }
                        }
                    }
                }
            }
        }

        None
    }

    pub fn rebuild_static_registry(&mut self) {
        let mut registry = StaticRegistry::default();
        let mut static_devs: Vec<_> = self.devices.values().filter(|d| d.is_static()).collect();
        static_devs.sort_by_key(|d| d.mac);

        for dev in static_devs {
            if let IPv4State::Static(v4) = dev.v4 {
                registry.v4.entry(v4).or_insert(dev.mac);
            }
            for state in &dev.v6 {
                if let IPv6State::Static(suf, _) = state {
                    registry.v6.entry(*suf).or_insert(dev.mac);
                }
            }
        }
        *self.static_registry = Arc::new(registry);
    }

    #[must_use]
    pub fn get_static_registry(&self) -> Arc<StaticRegistry> {
        Arc::clone(&self.static_registry)
    }

    #[must_use]
    pub fn is_prefix_delegated(&self, prefix: Ipv6Addr, _len: u8) -> bool {
        self.devices
            .values()
            .any(|dev| dev.v6_prefixes.iter().any(|p| p.prefix == prefix))
    }

    #[must_use]
    pub fn is_managed_slaac_prefix(&self, ip: &Ipv6Addr) -> bool {
        for state in self.interfaces.interface_ips.values() {
            if let Some(gua) = &state.gua
                && ip_matches_prefix(ip, gua)
            {
                return true;
            }
            if let Some(ula) = &state.ula
                && ip_matches_prefix(ip, ula)
            {
                return true;
            }
        }
        if let Some(gua) = &self.interfaces.ra_gua_fallback
            && ip_matches_prefix(ip, gua)
        {
            return true;
        }
        if let Some(ula) = &self.interfaces.ra_ula_fallback
            && ip_matches_prefix(ip, ula)
        {
            return true;
        }
        false
    }

    #[must_use]
    pub fn get_interface_gua_at(&self, ifindex: u32) -> Option<(Ipv6Addr, u32, u32)> {
        let state = self.interfaces.interface_now(ifindex)?;
        state
            .gua
            .map(|ip| (ip, state.gua_preferred, state.gua_valid))
    }

    #[must_use]
    pub fn get_interface_gua_prefix_at(&self, ifindex: u32) -> Option<(Ipv6Prefix, u32, u32)> {
        let state = self.interfaces.interface_now(ifindex)?;
        state
            .gua
            .map(Ipv6Prefix::from_addr)
            .map(|prefix| (prefix, state.gua_preferred, state.gua_valid))
    }

    #[must_use]
    pub fn get_interface_ips(&self, ifindex: u32) -> InterfaceState {
        self.interfaces.interface_now(ifindex).unwrap_or_default()
    }

    #[must_use]
    pub fn get_duid_by_mac(&self, mac: MacAddr) -> Option<&Duid> {
        self.devices.get(&mac).and_then(|d| d.duid.as_ref())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_static_device(
        &mut self,
        mac: MacAddr,
        hostname: String,
        duid: Option<Duid>,
        v4_static: Option<Ipv4Addr>,
        v6_suffix: Option<Ipv6AddrOrSuffix>,
        boot_file: Option<String>,
        origin: Origin,
    ) {
        self.handle_cli_host_updated(
            mac,
            CliHostUpdate {
                hostname: hostname.into(),
                duid: duid.into(),
                v4_static: v4_static.into(),
                v6_suffix: v6_suffix.into(),
                boot_file: boot_file.into(),
                class: FieldUpdate::NoChange,
                origin,
            },
        );
    }

    pub fn insert_device(&mut self, mac: MacAddr, dev: Device) {
        self.unindex_device(&dev);
        self.index_device(mac, &dev);
        self.devices.insert(mac, dev);
    }

    pub fn set_indexing_enabled(&mut self, enabled: bool) {
        self.indexing_enabled = enabled;
        if enabled {
            self.rebuild_indices();
        }
    }

    pub fn rebuild_indices(&mut self) {
        let ula_prefix = self.active_ula_prefix();
        let gua_prefix = self.active_gua_prefix();
        let indexing_enabled = self.indexing_enabled;
        let indices = &mut self.indices;
        indices.clear();
        let devices = &self.devices;
        for (mac, dev) in devices {
            if (indexing_enabled || dev.is_static()) && dev.is_worthy() {
                indices.index_device(*mac, dev, |m| devices.get(m).is_some_and(Device::is_static));
                for state in &dev.v6 {
                    if let IPv6State::Static(Ipv6AddrOrSuffix::Suffix(suf), _) = state {
                        for prefix in [ula_prefix, gua_prefix].into_iter().flatten() {
                            let full_ip = suf.resolve(prefix);
                            indices.ip_index.insert(IpAddr::V6(full_ip), *mac);
                        }
                    }
                }
            }
        }
    }

    pub fn devices(&self) -> impl Iterator<Item = &Device> + '_ {
        self.devices.values()
    }

    /// Internal helper to mutate a device and map its change into a `DeviceEvent`.
    fn mutate_device_with<C>(
        &mut self,
        mac: MacAddr,
        f: impl FnOnce(&mut Device) -> Option<C>,
        make_event: impl FnOnce(MacAddr, C, Option<String>, bool) -> Option<DeviceEvent>,
    ) -> EventVec {
        // Two reused buffers: `old` keeps the device as it was, `dev` is edited, and the map
        // entry is swapped with `dev` only when something changed.
        let mut old = self.scratch_old.take().unwrap_or_else(|| Device::new(mac));
        let mut dev = self.scratch_new.take().unwrap_or_else(|| Device::new(mac));
        let existed = if let Some(current) = self.devices.get(&mac) {
            old.clone_from(current);
            dev.clone_from(current);
            true
        } else {
            dev = Device::new(mac);
            false
        };

        let was_worthy = existed && old.is_worthy();
        let was_status = dev.status;

        let change = f(&mut dev);
        let now = SystemTime::now();
        dev.status = dev.evaluate_status(now, None);
        dev.note_observation();
        if !existed {
            // Just noticed: its prune clock starts now, not at the epoch.
            dev.last_observed = dev.last_observed.max(now);
        }

        // Fast-path: no event from `f`, and device is completely unmodified
        if change.is_none() && existed && old == dev {
            self.scratch_old = Some(old);
            self.scratch_new = Some(dev);
            return EventVec::new();
        }

        let is_worthy = dev.is_worthy();
        let status_changed = is_worthy && was_status != dev.status;
        let mut events = EventVec::new();

        if let Some(change) = change
            && (is_worthy || was_worthy)
        {
            let hostname = Some(dev.hostname.name.clone());
            if !was_worthy && is_worthy {
                events.push(LanforgeEvent::Device(DeviceEvent::Discovered {
                    mac,
                    hostname: hostname.clone(),
                }));
            }
            if let Some(evt) = make_event(mac, change, hostname, status_changed) {
                events.push(LanforgeEvent::Device(evt));
            }
        }

        // The buffer left over for the next update.
        let mut spare = None;
        if is_worthy {
            let now_status = dev.status;
            if was_status != now_status {
                let hostname = dev.hostname.name.clone();
                events.push(LanforgeEvent::Device(DeviceEvent::NetworkUpdate {
                    mac,
                    change: Box::new(NetworkChange::StatusChanged {
                        online: now_status == DeviceStatus::Online,
                        status: now_status,
                        hostname: Some(hostname.clone()),
                    }),
                    hostname: Some(hostname),
                }));
            }

            // Surgical reindexing: only if worthy status changed or addressing/identity changed
            if !was_worthy || needs_reindex(&old, &dev) {
                if was_worthy {
                    self.unindex_device(&old);
                }
                self.index_device(mac, &dev);
            }

            if let Some(slot) = self.devices.get_mut(&mac) {
                mem::swap(slot, &mut dev);
                spare = Some(dev);
            } else {
                if dev.is_only_observed() {
                    events.extend(self.make_room_for_observed());
                }
                self.devices.insert(mac, dev);
            }
        } else if was_worthy {
            self.unindex_device(&old);
            spare = self.devices.remove(&mac);
            events.push(LanforgeEvent::Device(DeviceEvent::Purged { mac }));
        } else {
            // Neither before nor after worth keeping: the stored entry stays as it was.
            spare = Some(dev);
        }
        self.scratch_old = Some(old);
        self.scratch_new = spare;

        events
    }

    /// Centralized device mutation helper for network changes.
    pub(crate) fn mutate_device(
        &mut self,
        mac: MacAddr,
        f: impl FnOnce(&mut Device) -> Option<NetworkChange>,
    ) -> EventVec {
        self.mutate_device_with(mac, f, |mac, change, hostname, status_changed| {
            if status_changed
                && matches!(
                    change,
                    NetworkChange::ArpActivity { .. } | NetworkChange::NdpActivity { .. }
                )
            {
                return None;
            }

            if change.is_persistent() {
                Some(DeviceEvent::NetworkUpdate {
                    mac,
                    change: Box::new(change),
                    hostname,
                })
            } else {
                Some(DeviceEvent::NetworkActivity {
                    mac,
                    change: Box::new(change),
                    hostname,
                })
            }
        })
    }

    /// Centralized device mutation helper for administrative changes.
    pub(crate) fn mutate_device_admin(
        &mut self,
        mac: MacAddr,
        f: impl FnOnce(&mut Device) -> Option<AdminChange>,
    ) -> EventVec {
        self.mutate_device_with(mac, f, |mac, change, hostname, _status_changed| {
            Some(DeviceEvent::AdminUpdate {
                mac,
                change: Box::new(change),
                hostname,
            })
        })
    }

    pub fn promote_device_to_index(&mut self, mac: MacAddr) {
        if let Some(dev) = self.devices.get(&mac).cloned() {
            let prev_enabled = self.indexing_enabled;
            self.indexing_enabled = true;
            self.index_device(mac, &dev);
            self.indexing_enabled = prev_enabled;
        }
    }

    /// How long a transient (non-device) hostname observation is kept.
    const TRANSIENT_MAX_AGE: Duration = Duration::from_hours(4);

    fn transient_is_stale(host: &TransientHost, now: SystemTime) -> bool {
        now.duration_since(host.last_seen)
            .is_ok_and(|age| age >= Self::TRANSIENT_MAX_AGE)
    }

    /// Before a new observed-only device is added: once [`Device::MAX_OBSERVED`] are kept,
    /// removes the one unobserved longest (a device with linked addresses is never removed).
    fn make_room_for_observed(&mut self) -> Option<LanforgeEvent> {
        if self.devices.len() < Device::MAX_OBSERVED {
            return None;
        }
        let mut count = 0;
        let mut oldest: Option<(MacAddr, SystemTime)> = None;
        for (mac, dev) in &self.devices {
            if dev.is_only_observed() && !self.has_linked_addresses(*mac) {
                count += 1;
                if oldest.is_none_or(|(_, at)| dev.last_observed < at) {
                    oldest = Some((*mac, dev.last_observed));
                }
            }
        }
        if count < Device::MAX_OBSERVED {
            return None;
        }
        let (mac, _) = oldest?;
        let victim = self.devices.remove(&mac)?;
        self.unindex_device(&victim);
        Some(LanforgeEvent::Device(DeviceEvent::Purged { mac }))
    }

    /// How long `dev` may stay unseen before it is pruned; a device with linked addresses is
    /// kept like one with admin settings.
    fn prune_retention(&self, mac: MacAddr, dev: &Device) -> Option<Duration> {
        if self.has_linked_addresses(mac) {
            None
        } else {
            dev.prune_retention()
        }
    }

    /// Whether `dev` has stayed unobserved past its retention at `now`. The clock is the
    /// device's `last_observed`, kept in the database, so a daemon restart does not reset it.
    fn prune_expired(&self, mac: MacAddr, dev: &Device, now: SystemTime) -> bool {
        self.prune_retention(mac, dev)
            .is_some_and(|retention| dev.unseen_for(now) >= retention)
    }

    /// Whether [`Self::prune_zombies`] would remove anything at `now`.
    #[must_use]
    pub fn prune_due(&self, now: SystemTime) -> bool {
        self.devices
            .iter()
            .any(|(mac, dev)| self.prune_expired(*mac, dev, now))
            || self
                .transient_hosts
                .values()
                .any(|host| Self::transient_is_stale(host, now))
    }

    /// Removes the devices unobserved past their retention, stale discovery caches and old
    /// transient hosts. Returns one `DeviceEvent::Purged` per removed device.
    pub fn prune_zombies(&mut self, discovery: &DiscoveryStore, now: SystemTime) -> EventVec {
        let removed: Vec<MacAddr> = self
            .devices
            .iter()
            .filter(|(mac, dev)| self.prune_expired(**mac, dev, now))
            .map(|(mac, _)| *mac)
            .collect();
        for mac in &removed {
            self.devices.remove(mac);
        }

        discovery.prune_stale(Duration::from_hours(2));

        self.transient_hosts
            .retain(|_, host| !Self::transient_is_stale(host, now));

        if removed.is_empty() {
            return EventVec::new();
        }
        self.rebuild_indices();
        removed
            .into_iter()
            .map(|mac| LanforgeEvent::Device(DeviceEvent::Purged { mac }))
            .collect()
    }

    pub fn reset(&mut self, discovery: &DiscoveryStore) {
        self.devices.clear();
        self.rebuild_static_registry();
        self.indices.clear();
        discovery.clear();
        self.interfaces.clear();
        self.transient_hosts.clear();
    }
}

#[inline]
fn needs_reindex(old: &Device, new: &Device) -> bool {
    old.hostname.name != new.hostname.name
        || old.dns_fallback != new.dns_fallback
        || old.duid != new.duid
        || old.v4.ip() != new.v4.ip()
        || old.v6.len() != new.v6.len()
        || old.v6.iter().zip(&new.v6).any(|(a, b)| match (a, b) {
            (IPv6State::Static(s1, _), IPv6State::Static(s2, _)) => s1 != s2,
            (IPv6State::Static(..), _) | (_, IPv6State::Static(..)) => true,
            _ => a.ip() != b.ip(),
        })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticRegistry {
    pub v4: HashMap<Ipv4Addr, MacAddr>,
    pub v6: HashMap<Ipv6AddrOrSuffix, MacAddr>,
}

impl StaticRegistry {
    pub fn v4_ips(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.v4.keys().copied()
    }

    pub fn v6_reservations(&self) -> impl Iterator<Item = Ipv6AddrOrSuffix> + '_ {
        self.v6.keys().copied()
    }
}
