use crate::network::TrafficHistorySample;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub enum StorageEvent {
    DbLogClean,
    DbPrune,
    DbReset,
    DbResetCompleted,
    TableDirty,
    DbWrite {
        devices: usize,
    },
    SaveTrafficHistory(Vec<TrafficHistorySample>),
    /// The names bound to devices changed (`LanforgeContext::name_bindings`): save them.
    NameBindingsChanged,
    /// The addresses linked to devices changed (`LanforgeContext::linked_addresses`): save them.
    LinkedAddressesChanged,
    /// The `DHCPv6-PD` client's identity or lease changed (`LanforgeContext::delegation`): save it.
    DelegationChanged,
}
