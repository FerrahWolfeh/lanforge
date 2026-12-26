//! `PrefixStore` implementation for `RedbDatabase`.

use crate::RedbDatabase;
use lanforge_db_core::{
    DbError, PrefixStore,
    config_keys::{DELEGATION, LAST_GUA_PREFIX},
};
use lanforge_types::network::Ipv6Prefix;
use lanforge_types::network::ipv6_pd::DelegationRecord;

impl PrefixStore for RedbDatabase {
    fn load_last_gua_prefix(&self) -> Result<Option<Ipv6Prefix>, DbError> {
        self.get(LAST_GUA_PREFIX)
    }

    fn save_last_gua_prefix(&self, prefix: Option<Ipv6Prefix>) -> Result<(), DbError> {
        if let Some(p) = prefix {
            self.put(LAST_GUA_PREFIX, &p)
        } else {
            self.write(|tx| tx.remove(LAST_GUA_PREFIX))
        }
    }

    fn load_delegation(&self) -> Result<DelegationRecord, DbError> {
        Ok(self.get(DELEGATION)?.unwrap_or_default())
    }

    fn save_delegation(&self, record: &DelegationRecord) -> Result<(), DbError> {
        self.put(DELEGATION, record)
    }
}
