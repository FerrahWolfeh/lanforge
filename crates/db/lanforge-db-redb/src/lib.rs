#![forbid(unsafe_code)]
//! `lanforge-db-redb` — Embedded pure-Rust database backend for Lanforge using `redb`.

pub mod device;
pub mod log;
pub mod log_filter;
pub mod name_bindings;
pub mod prefix;
mod query_log;
pub mod tables;
pub mod user;

use lanforge_crypto::token_digest;
use lanforge_db_core::DbError;
use lanforge_db_core::config_keys::IN_USE;
use lanforge_types::auth::ApiTokenEntry;
use parking_lot::RwLock;
pub use redb;
use redb::{Database, ReadableDatabase, ReadableTable, WriteTransaction};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use std::fs;
use std::mem;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64};
use tables::{
    TABLE_ADBLOCK_RULES, TABLE_ADBLOCK_URLS, TABLE_API_TOKENS, TABLE_CONFIG, TABLE_DEVICES,
    TABLE_DNS_ALLOWLIST, TABLE_DNS_QUERIES, TABLE_DNS_QUERY_BLOCKS, TABLE_DNS_QUERY_UPSTREAMS,
    TABLE_DNS_REWRITES, TABLE_DNS_STATS_HOURLY, TABLE_DNS_TELEMETRY, TABLE_DNS_UPSTREAMS,
    TABLE_LOG_EVENTS, TABLE_META, TABLE_RUNTIME_DEVICES, TABLE_STATIC_HOSTS, TABLE_USERS,
};

pub use self::DbWriteTx as WriteTx;
pub use log::BlockedQueryEntry;

const VALUE_CODEC_VERSION: u8 = 1;

pub(crate) fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, DbError> {
    let mut bytes = Vec::with_capacity(128);
    encode_into(value, &mut bytes)?;
    Ok(bytes)
}

pub(crate) fn encode_into<T: Serialize + ?Sized>(
    value: &T,
    bytes: &mut Vec<u8>,
) -> Result<(), DbError> {
    let scratch = mem::take(bytes);
    let mut scratch = scratch;
    scratch.clear();
    scratch.push(VALUE_CODEC_VERSION);
    *bytes = postcard::to_extend(value, scratch)?;
    Ok(())
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DbError> {
    decode_ref(bytes)
}

/// [`decode`] for types that borrow from `bytes` (`&str` keys): no copy of the text.
pub(crate) fn decode_ref<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, DbError> {
    let Some((&version, payload)) = bytes.split_first() else {
        return Err(DbError::Validation("empty encoded database value".into()));
    };
    if version != VALUE_CODEC_VERSION {
        return Err(DbError::Validation(format!(
            "unsupported database value version {version}"
        )));
    }
    Ok(postcard::from_bytes(payload)?)
}

/// A group of mutations committed as one redb transaction.
pub struct DbWriteTx<'a> {
    txn: &'a redb::WriteTransaction,
}

impl DbWriteTx<'_> {
    /// Stores one typed configuration value under its stable database key.
    pub fn set_config<T: Serialize + ?Sized>(
        &mut self,
        key: &str,
        value: &T,
    ) -> Result<(), DbError> {
        let bytes = encode(value)?;
        self.txn
            .open_table(TABLE_CONFIG)?
            .insert(key, bytes.as_slice())?;
        Ok(())
    }

    /// Stores one typed configuration value under a typed `ConfigKey`.
    pub fn set<T: Serialize + ?Sized>(
        &mut self,
        key: lanforge_db_core::ConfigKey<T>,
        value: &T,
    ) -> Result<(), DbError> {
        self.set_config(key.name(), value)
    }

    /// Removes one configuration value within this transaction.
    pub fn remove_config(&mut self, key: &str) -> Result<(), DbError> {
        if let Ok(mut table) = self.txn.open_table(TABLE_CONFIG) {
            table.remove(key)?;
        }
        Ok(())
    }

    /// Removes one configuration value for a typed `ConfigKey` within this transaction.
    pub fn remove<T>(&mut self, key: lanforge_db_core::ConfigKey<T>) -> Result<(), DbError> {
        self.remove_config(key.name())
    }
}

#[derive(Clone)]
pub struct RedbDatabase {
    pub(crate) db: Arc<Database>,
    pub(crate) volatile: bool,
    pub(crate) path: Option<PathBuf>,
    pub(crate) log_seq: Arc<AtomicU64>,
    pub(crate) last_prune: Arc<AtomicI64>,
    /// [`TABLE_DNS_QUERY_UPSTREAMS`] in index order; query rows store the index.
    pub(crate) query_upstreams: Arc<RwLock<Vec<Arc<str>>>>,
    /// Rows in [`TABLE_DNS_QUERY_BLOCKS`], kept beside the blocks so paging and the cap need
    /// not read every block.
    pub(crate) query_rows: Arc<AtomicU64>,
}

impl fmt::Debug for RedbDatabase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbDatabase")
            .field("path", &self.path)
            .finish()
    }
}

impl RedbDatabase {
    /// Current database schema version.
    pub const CURRENT_SCHEMA_VERSION: u32 = 4;
    /// Read cache of the runtime database (redb's default is 1 GiB). Its file is on tmpfs, so
    /// cached pages were a second copy of RAM: at the 100k-query log cap the process held
    /// ~40 MB of cache beside the ~33 MB file. With the box's real log read by the `WebUI`, 4 MiB
    /// left 14.2 MB anonymous and 1 MiB 7.5 MB: the full-log scans are bound by decoding, not
    /// I/O (67 vs 71 ms), and the analytics page by the hourly buckets (5.9 vs 4.4 ms).
    pub const RUNTIME_CACHE_BYTES: usize = 1 << 20;
    /// Independent schema version for volatile runtime tables.
    pub const RUNTIME_SCHEMA_VERSION: u32 = 1;

    /// Opens or creates the `redb` database at the specified file path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DbError> {
        Self::open_file(path.as_ref(), false)
    }

    /// Opens the runtime database: its contents are recreated, not migrated, on a schema change.
    pub fn open_volatile(path: impl AsRef<Path>) -> Result<Self, DbError> {
        Self::open_file(path.as_ref(), true)
    }

    fn open_file(p: &Path, volatile: bool) -> Result<Self, DbError> {
        if let Some(parent) = p.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut builder = Database::builder();
        if volatile {
            builder.set_cache_size(Self::RUNTIME_CACHE_BYTES);
        }
        let db = builder
            .create(p)
            .map_err(|e| DbError::Backend(e.to_string()))?;
        tracing::debug!("Redb database opened at {}", p.display());
        let mut this = Self {
            db: Arc::new(db),
            volatile,
            path: Some(p.to_path_buf()),
            log_seq: Arc::new(AtomicU64::new(0)),
            last_prune: Arc::new(AtomicI64::new(0)),
            query_upstreams: Arc::default(),
            query_rows: Arc::default(),
        };
        this.ensure_schema_and_migrate()?;
        if this.load_query_log()? {
            // The packed log frees most of the file, which redb only gives back by compacting;
            // on tmpfs the freed pages would stay RAM. Nothing else holds the database yet.
            if let Some(db) = Arc::get_mut(&mut this.db) {
                match db.compact() {
                    Ok(_) => tracing::info!(path = %p.display(), "Compacted the runtime database"),
                    Err(e) => tracing::warn!("Could not compact the runtime database: {e}"),
                }
            }
        }
        Ok(this)
    }

    /// Opens an isolated in-memory temporary database (ideal for tests and recovery).
    pub fn open_temp() -> Result<Self, DbError> {
        Self::open_temp_file(false)
    }

    fn open_temp_file(volatile: bool) -> Result<Self, DbError> {
        let temp = tempfile::NamedTempFile::new()?;
        let path = temp.path().to_path_buf();
        let db = Database::create(&path).map_err(|e| DbError::Backend(e.to_string()))?;
        let this = Self {
            db: Arc::new(db),
            volatile,
            path: None, // Marked None so is_in_memory() returns true
            log_seq: Arc::new(AtomicU64::new(0)),
            last_prune: Arc::new(AtomicI64::new(0)),
            query_upstreams: Arc::default(),
            query_rows: Arc::default(),
        };
        this.ensure_schema_and_migrate()?;
        this.load_query_log()?;
        Ok(this)
    }

    /// Opens an in-memory database without file persistence.
    #[must_use]
    pub fn open_in_memory() -> Self {
        Self::open_temp_file(true).expect("failed to open in-memory redb database")
    }

    /// Returns the database file path, if any.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns true if running without file persistence or in temp mode.
    #[must_use]
    pub fn is_in_memory(&self) -> bool {
        self.path.is_none()
    }

    /// Opens a table in a read-only transaction and passes it to the closure.
    /// If the table does not exist, returns `Ok(None)` without error.
    pub(crate) fn read_table<K: redb::Key + 'static, V: redb::Value + 'static, R>(
        &self,
        table_def: redb::TableDefinition<K, V>,
        f: impl FnOnce(&redb::ReadOnlyTable<K, V>) -> Result<R, DbError>,
    ) -> Result<Option<R>, DbError> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(table_def) {
            Ok(table) => f(&table).map(Some),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            Err(e) => Err(DbError::from(e)),
        }
    }

    /// Convenience wrapper around `read_table` that returns `R::default()` if the table does not exist.
    pub(crate) fn read_table_or_default<
        K: redb::Key + 'static,
        V: redb::Value + 'static,
        R: Default,
    >(
        &self,
        table_def: redb::TableDefinition<K, V>,
        f: impl FnOnce(&redb::ReadOnlyTable<K, V>) -> Result<R, DbError>,
    ) -> Result<R, DbError> {
        Ok(self.read_table(table_def, f)?.unwrap_or_default())
    }

    /// Every commit is durable, the runtime database's too: it lives on tmpfs, where a flush
    /// costs nothing, and a `Durability::None` commit only reached the file on a clean close
    /// (a crash or watchdog kill lost it). Its writes are already batched by the db worker.
    pub fn begin_write(&self) -> Result<WriteTransaction, DbError> {
        Ok(self.db.begin_write()?)
    }

    /// Runs related configuration writes in one atomic redb transaction.
    pub fn write<R>(
        &self,
        operation: impl FnOnce(&mut DbWriteTx<'_>) -> Result<R, DbError>,
    ) -> Result<R, DbError> {
        let txn = self.begin_write()?;
        let result = operation(&mut DbWriteTx { txn: &txn })?;
        txn.commit()?;
        Ok(result)
    }

    /// Retrieves a typed configuration value by its `ConfigKey`.
    pub fn get<T: DeserializeOwned>(
        &self,
        key: lanforge_db_core::ConfigKey<T>,
    ) -> Result<Option<T>, DbError> {
        self.read_table(TABLE_CONFIG, |table| match table.get(key.name())? {
            Some(val) => Ok(Some(decode(val.value())?)),
            None => Ok(None),
        })
        .map(|opt| opt.flatten())
    }

    /// Stores a typed configuration value by its `ConfigKey`.
    pub fn put<T: Serialize>(
        &self,
        key: lanforge_db_core::ConfigKey<T>,
        val: &T,
    ) -> Result<(), DbError> {
        self.write(|tx| tx.set(key, val))
    }

    /// Stores a typed configuration value only if it does not already exist.
    pub fn put_if_absent<T: Serialize + DeserializeOwned>(
        &self,
        key: lanforge_db_core::ConfigKey<T>,
        val: &T,
    ) -> Result<bool, DbError> {
        if self.get(key)?.is_none() {
            self.put(key, val)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Generates the next sequential ID for a given sequence name within an active write transaction.
    pub(crate) fn next_id_in_txn(
        write_txn: &redb::WriteTransaction,
        sequence: &str,
    ) -> Result<i64, DbError> {
        let mut table = write_txn
            .open_table(TABLE_META)
            .map_err(|e| DbError::Backend(e.to_string()))?;

        let current = match table
            .get(sequence)
            .map_err(|e| DbError::Backend(e.to_string()))?
        {
            Some(val) => {
                let bytes = val.value();
                if bytes.len() == 8 {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(bytes);
                    i64::from_be_bytes(arr)
                } else {
                    0
                }
            }
            None => 0,
        };

        let next = current + 1;
        table
            .insert(sequence, next.to_be_bytes().as_slice())
            .map_err(|e| DbError::Backend(e.to_string()))?;
        Ok(next)
    }

    /// Generates the next sequential ID for a given sequence name atomically.
    pub fn next_id(&self, sequence: &str) -> Result<i64, DbError> {
        let write_txn = self
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let next = Self::next_id_in_txn(&write_txn, sequence)?;
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        Ok(next)
    }

    /// Checks whether the system has completed the onboarding provisioning.
    pub fn is_provisioned(&self) -> Result<bool, DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_META) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };

        match table
            .get("provisioned")
            .map_err(|e| DbError::Backend(e.to_string()))?
        {
            Some(val) => Ok(val.value() == [1u8]),
            None => Ok(false),
        }
    }

    /// Sets the onboarding provisioning state flag.
    pub fn set_provisioned(&self, provisioned: bool) -> Result<(), DbError> {
        let write_txn = self
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_META)
                .map_err(|e| DbError::Backend(e.to_string()))?;

            let val = if provisioned { [1u8] } else { [0u8] };
            table
                .insert("provisioned", val.as_slice())
                .map_err(|e| DbError::Backend(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        Ok(())
    }

    /// Returns the current schema version stored in the database metadata table.
    /// If unversioned, returns 0.
    pub fn schema_version(&self) -> Result<u32, DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_META) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };

        match table
            .get("schema_version")
            .map_err(|e| DbError::Backend(e.to_string()))?
        {
            Some(val) => {
                let bytes = val.value();
                if bytes.len() == 4 {
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(bytes);
                    Ok(u32::from_be_bytes(arr))
                } else {
                    Ok(0)
                }
            }
            None => Ok(0),
        }
    }

    /// Sets the schema version stored in the metadata table.
    pub fn set_schema_version(&self, version: u32) -> Result<(), DbError> {
        let write_txn = self
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_META)
                .map_err(|e| DbError::Backend(e.to_string()))?;
            table
                .insert("schema_version", version.to_be_bytes().as_slice())
                .map_err(|e| DbError::Backend(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        Ok(())
    }

    /// Names of the config keys an older binary left (configuration now lives in the config
    /// files; the keys still in use are state, [`lanforge_db_core::config_keys::IN_USE`]).
    pub fn legacy_config_keys(&self) -> Result<Vec<String>, DbError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let table = match read_txn.open_table(TABLE_CONFIG) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(DbError::Backend(e.to_string())),
        };
        let mut names = Vec::new();
        for item in table.iter().map_err(|e| DbError::Backend(e.to_string()))? {
            let (key, _) = item.map_err(|e| DbError::Backend(e.to_string()))?;
            let key = key.value();
            if !IN_USE.contains(&key) {
                names.push(key.to_string());
            }
        }
        Ok(names)
    }

    /// Checks if the database contains existing data from a legacy pre-versioned database.
    fn is_legacy_unversioned_database(&self) -> bool {
        let Ok(read_txn) = self.db.begin_read() else {
            return false;
        };
        read_txn
            .list_tables()
            .is_ok_and(|mut tables| tables.next().is_some())
    }

    /// Ensures the database schema is at the current version. Older persistent contents are
    /// discarded because this release intentionally does not support JSON compatibility.
    pub fn ensure_schema_and_migrate(&self) -> Result<(), DbError> {
        self.ensure_schema_and_migrate_to(Self::CURRENT_SCHEMA_VERSION)
    }

    /// Ensures the database schema reaches `target_version`, clearing contents on version change.
    pub fn ensure_schema_and_migrate_to(&self, target_version: u32) -> Result<(), DbError> {
        self.ensure_schema_to(target_version)?;
        if !self.volatile {
            self.migrate_api_tokens_to_digests()?;
        }
        Ok(())
    }

    fn ensure_schema_to(&self, target_version: u32) -> Result<(), DbError> {
        let current = self.schema_version()?;
        if self.volatile {
            if current != Self::RUNTIME_SCHEMA_VERSION {
                tracing::info!(
                    current,
                    target = Self::RUNTIME_SCHEMA_VERSION,
                    "Recreating volatile runtime database tables for schema change"
                );
                self.clear_all_tables()?;
                self.set_schema_version(Self::RUNTIME_SCHEMA_VERSION)?;
            }
            return Ok(());
        }
        let effective_version = if current == 0 {
            if self.is_legacy_unversioned_database() {
                1
            } else {
                self.set_schema_version(target_version)?;
                return Ok(());
            }
        } else {
            current
        };

        if effective_version > target_version {
            return Err(DbError::Validation(format!(
                "Database schema version {effective_version} is newer than supported version {target_version}. Please update Lanforge to the latest version."
            )));
        }

        if effective_version == 3 && target_version == 4 {
            tracing::info!(
                "Migrating database schema v3 to v4 (old DNS/adblock list tables dropped)"
            );
            self.migrate_v3_to_v4()?;
            self.set_schema_version(target_version)?;
        } else if effective_version < target_version {
            tracing::warn!(
                old_version = effective_version,
                new_version = target_version,
                "Recreating incompatible database contents; old persisted data will be discarded"
            );
            self.clear_all_tables()?;
            self.set_schema_version(target_version)?;
        } else if current == 0 {
            self.set_schema_version(target_version)?;
        }

        Ok(())
    }

    /// API tokens used to be stored raw (the key was the token). Rewrites every row whose key is
    /// not already a SHA-256 hex digest to be keyed by the digest, so existing logins keep
    /// working. Idempotent: it runs on every open and finds nothing to do after the first.
    fn migrate_api_tokens_to_digests(&self) -> Result<(), DbError> {
        fn is_digest(key: &str) -> bool {
            key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        let write_txn = self.begin_write()?;
        let mut migrated = 0usize;
        {
            let mut table = match write_txn.open_table(TABLE_API_TOKENS) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
                Err(e) => return Err(DbError::Backend(e.to_string())),
            };
            let mut legacy = Vec::new();
            for item in table.iter().map_err(|e| DbError::Backend(e.to_string()))? {
                let (k, v) = item.map_err(|e| DbError::Backend(e.to_string()))?;
                if !is_digest(k.value()) {
                    legacy.push((k.value().to_string(), v.value().to_vec()));
                }
            }
            for (raw, bytes) in legacy {
                let mut entry: ApiTokenEntry = decode(&bytes)
                    .map_err(|e| DbError::Backend(format!("Deserialization error: {e}")))?;
                let digest = token_digest(&raw);
                entry.token.clone_from(&digest);
                let bytes = encode(&entry)
                    .map_err(|e| DbError::Backend(format!("Serialization error: {e}")))?;
                table
                    .remove(raw.as_str())
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                table
                    .insert(digest.as_str(), bytes.as_slice())
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                migrated += 1;
            }
        }
        if migrated > 0 {
            tracing::info!(migrated, "API tokens re-keyed by SHA-256 digest");
            write_txn.commit()?;
        }
        Ok(())
    }

    /// The v3 DNS/adblock list tables held configuration that lives in the config files now:
    /// nothing reads them any more.
    fn migrate_v3_to_v4(&self) -> Result<(), DbError> {
        let write_txn = self.begin_write()?;
        let _ = write_txn.delete_table(TABLE_DNS_REWRITES);
        let _ = write_txn.delete_table(TABLE_DNS_ALLOWLIST);
        let _ = write_txn.delete_table(TABLE_DNS_UPSTREAMS);
        let _ = write_txn.delete_table(TABLE_ADBLOCK_URLS);
        let _ = write_txn.delete_table(TABLE_ADBLOCK_RULES);
        write_txn.commit()?;
        Ok(())
    }

    fn clear_all_tables(&self) -> Result<(), DbError> {
        let write_txn = self
            .begin_write()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        macro_rules! remove_table {
            ($table:expr) => {{
                let _ = write_txn.delete_table($table);
            }};
        }
        remove_table!(TABLE_DEVICES);
        remove_table!(TABLE_STATIC_HOSTS);
        remove_table!(TABLE_RUNTIME_DEVICES);
        remove_table!(TABLE_CONFIG);
        remove_table!(TABLE_USERS);
        remove_table!(TABLE_API_TOKENS);
        remove_table!(TABLE_DNS_REWRITES);
        remove_table!(TABLE_DNS_ALLOWLIST);
        remove_table!(TABLE_DNS_UPSTREAMS);
        remove_table!(TABLE_ADBLOCK_URLS);
        remove_table!(TABLE_ADBLOCK_RULES);
        remove_table!(TABLE_LOG_EVENTS);
        remove_table!(TABLE_DNS_QUERIES);
        remove_table!(TABLE_DNS_QUERY_BLOCKS);
        remove_table!(TABLE_DNS_QUERY_UPSTREAMS);
        remove_table!(TABLE_DNS_TELEMETRY);
        remove_table!(TABLE_DNS_STATS_HOURLY);
        remove_table!(TABLE_META);
        write_txn
            .commit()
            .map_err(|e| DbError::Backend(e.to_string()))?;
        self.reset_query_log();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanforge_db_core::{DeviceStore, UserStore};
    use lanforge_types::device::{Device, IPv4State};
    use lanforge_types::identifiers::MacAddr;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    #[tokio::test]
    async fn test_redb_user_crud() {
        use lanforge_types::auth::UserRole;
        let db = RedbDatabase::open_temp().unwrap();

        assert_eq!(db.count_users().unwrap(), 0);
        let user = db
            .create_user("admin", "hash123", UserRole::Admin, 1000)
            .unwrap();
        assert_eq!(user.username, "admin");
        assert_eq!(user.role, UserRole::Admin);
        assert_eq!(db.count_users().unwrap(), 1);

        let fetched = db.get_user_by_username("admin").unwrap().unwrap();
        assert_eq!(fetched.password_hash, "hash123");

        db.update_user_password("admin", "newhash", 1005).unwrap();
        let updated = db.get_user_by_username("admin").unwrap().unwrap();
        assert_eq!(updated.password_hash, "newhash");

        db.delete_user("admin").unwrap();
        assert_eq!(db.count_users().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_redb_device_crud() {
        let db = RedbDatabase::open_temp().unwrap();

        let mac = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let mut dev = Device::new(mac);
        dev.identity_mut().hostname = "test-host".to_string().into();

        db.upsert_device(&dev).unwrap();

        let devices = db.load_all_devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].hostname, "test-host".into());

        let found_mac = db.find_mac_by_hostname("test-host").unwrap();
        assert_eq!(found_mac, Some(mac));

        db.remove_device(mac).unwrap();
        assert_eq!(db.load_all_devices().unwrap().len(), 0);
    }

    /// A stored device keeps when it was last observed (in its record's `last_seen` slot, which
    /// held only the epoch before) and comes back offline, its liveness reset. Without it the
    /// prune clock and "last seen" restarted with every boot.
    #[test]
    fn stored_device_keeps_its_last_observation() {
        let db = RedbDatabase::open_temp().unwrap();
        let seen = SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_000_000);
        let mac = MacAddr([0x02, 0, 0, 0, 0, 0x11]);
        let mut dev = Device::new(mac);
        dev.identity_mut().hostname = "tv-cozinha".to_string().into();
        dev.last_observed = seen;
        dev.last_seen = seen;

        db.upsert_device(&dev).unwrap();
        let back = &db.load_all_devices().unwrap()[0];
        assert_eq!(back.last_observed, seen);
        assert_eq!(
            back.last_seen,
            SystemTime::UNIX_EPOCH,
            "liveness is not restored"
        );

        // A base update (identity only) keeps the stored leases and the later observation.
        let later = seen + Duration::from_secs(3600);
        dev.last_observed = later;
        dev.identity_mut().hostname = "tv".to_string().into();
        db.upsert_base_device_only(&dev).unwrap();
        db.batch_sync_devices(&[], &[Arc::new(dev.clone())], &[])
            .unwrap();
        let back = &db.load_all_devices().unwrap()[0];
        assert_eq!(back.hostname, "tv".into());
        assert_eq!(back.last_observed, later);

        // An older observation in memory never moves the stored one back.
        dev.last_observed = seen;
        db.upsert_base_device_only(&dev).unwrap();
        assert_eq!(db.load_all_devices().unwrap()[0].last_observed, later);
    }

    /// The runtime table (devices without a stored record, e.g. nameless ones) keeps the last
    /// observation too; liveness comes back from the addresses' own timestamps.
    #[test]
    fn runtime_device_keeps_its_last_observation() {
        let db = RedbDatabase::open_temp().unwrap();
        let seen = SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_000_000);
        let mac = MacAddr([0x02, 0, 0, 0, 0, 0x12]);
        let mut gone = Device::new(mac);
        gone.last_observed = seen; // its address went offline: liveness at the epoch
        let mut here = Device::new(MacAddr([0x02, 0, 0, 0, 0, 0x13]));
        let ip = Ipv4Addr::new(192, 168, 1, 13);
        here.v4 = IPv4State::Discovery(ip, seen);
        here.last_seen = seen;
        here.last_observed = seen;

        db.sync_runtime_devices(&[Arc::new(gone), Arc::new(here)], &[])
            .unwrap();
        let back = db.load_runtime_devices().unwrap();
        let gone = back.iter().find(|d| d.mac == mac).unwrap();
        assert_eq!(gone.last_observed, seen);
        assert_eq!(gone.last_seen, SystemTime::UNIX_EPOCH, "still offline");
        let here = back.iter().find(|d| d.mac != mac).unwrap();
        assert_eq!((here.last_observed, here.last_seen), (seen, seen));
    }

    #[tokio::test]
    async fn test_redb_provisioning_flag() {
        let db = RedbDatabase::open_temp().unwrap();
        assert!(!db.is_provisioned().unwrap());

        db.set_provisioned(true).unwrap();
        assert!(db.is_provisioned().unwrap());

        db.set_provisioned(false).unwrap();
        assert!(!db.is_provisioned().unwrap());
    }

    #[tokio::test]
    async fn test_redb_tokens() {
        use lanforge_db_core::ApiTokenStore;
        use lanforge_types::auth::{ApiScope, ApiScopes};

        let db = RedbDatabase::open_temp().unwrap();

        // API Token
        let mut scopes = ApiScopes::new();
        scopes.push(ApiScope::Admin);
        let token_id = db
            .store_api_token("secret-token", "test-token", &scopes, None, 1000)
            .unwrap();
        assert!(token_id > 0);

        let validated = db
            .validate_api_token("secret-token", 1001)
            .unwrap()
            .unwrap();
        assert_eq!(validated.0, "test-token");

        db.delete_api_token("secret-token").unwrap();
        assert!(
            db.validate_api_token("secret-token", 1002)
                .unwrap()
                .is_none()
        );
    }

    /// Every byte the token table holds (keys and values).
    fn api_token_table_bytes(db: &RedbDatabase) -> Vec<u8> {
        use redb::{ReadableDatabase, ReadableTable};
        let read_txn = db.db.begin_read().unwrap();
        let table = read_txn.open_table(TABLE_API_TOKENS).unwrap();
        let mut all = Vec::new();
        for item in table.iter().unwrap() {
            let (k, v) = item.unwrap();
            all.extend_from_slice(k.value().as_bytes());
            all.extend_from_slice(v.value());
        }
        all
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// The raw token is never stored: not as the key, not inside the row. Validation and
    /// deletion still take the raw token.
    #[test]
    fn api_token_is_stored_as_a_digest() {
        use lanforge_db_core::ApiTokenStore;
        use lanforge_types::auth::{ApiScope, ApiScopes};

        let db = RedbDatabase::open_temp().unwrap();
        let mut scopes = ApiScopes::new();
        scopes.push(ApiScope::Admin);
        let raw = "lf_ak_raw_secret_value";
        db.store_api_token(raw, "k", &scopes, None, 1000).unwrap();

        let stored = api_token_table_bytes(&db);
        assert!(!stored.is_empty());
        assert!(!contains(&stored, raw.as_bytes()), "raw token is stored");
        assert!(contains(
            &stored,
            lanforge_crypto::token_digest(raw).as_bytes()
        ));
        let listed = db.load_api_tokens().unwrap();
        assert_eq!(listed[0].token, lanforge_crypto::token_digest(raw));

        assert!(db.validate_api_token(raw, 1001).unwrap().is_some());
        assert!(
            db.validate_api_token(&lanforge_crypto::token_digest(raw), 1001)
                .unwrap()
                .is_none(),
            "the digest must not authenticate"
        );
        db.delete_api_token(raw).unwrap();
        assert!(db.load_api_tokens().unwrap().is_empty());
    }

    /// A restore replaces every user and token (the backup is the truth), the restored raw token
    /// authenticates, and new ids continue after the restored ones.
    #[test]
    fn replace_auth_replaces_users_and_tokens_and_moves_the_id_sequences() {
        use lanforge_db_core::ApiTokenStore;
        use lanforge_types::auth::{ApiScope, ApiScopes, UserEntry, UserRole};

        let source = RedbDatabase::open_temp().unwrap();
        source.create_user("old", "h", UserRole::Admin, 1).unwrap();
        let scopes = ApiScopes::from_slice(&[ApiScope::Monitoring]);
        source
            .store_api_token("lf_ak_new", "kept", &scopes, Some(99), 5)
            .unwrap();
        let users = vec![UserEntry {
            id: 7,
            username: "restored".into(),
            password_hash: "hash".into(),
            role: UserRole::Operator,
            created_at: 1,
            updated_at: 2,
            last_login: Some(3),
        }];
        let tokens = source.load_api_tokens().unwrap();

        let db = RedbDatabase::open_temp().unwrap();
        db.create_user("stale", "h", UserRole::Admin, 1).unwrap();
        db.store_api_token("lf_ak_stale", "stale", &scopes, None, 1)
            .unwrap();
        db.replace_auth(&users, &tokens).unwrap();

        assert_eq!(db.list_users().unwrap(), users);
        assert!(db.get_user_by_username("stale").unwrap().is_none());
        assert_eq!(db.load_api_tokens().unwrap(), tokens);
        assert!(db.validate_api_token("lf_ak_new", 6).unwrap().is_some());
        assert!(db.validate_api_token("lf_ak_stale", 6).unwrap().is_none());
        assert_eq!(
            db.create_user("next", "h", UserRole::Viewer, 9).unwrap().id,
            8
        );
        let id = db
            .store_api_token("lf_ak_next", "n", &scopes, None, 9)
            .unwrap();
        assert!(id > tokens[0].id);

        db.replace_auth(&[], &[]).unwrap();
        assert_eq!(db.count_users().unwrap(), 0, "an empty backup empties them");
        assert!(db.load_api_tokens().unwrap().is_empty());
    }

    /// A database written when tokens were keyed by the raw token is re-keyed on open, and the
    /// raw token still authenticates.
    #[test]
    fn legacy_raw_api_token_rows_are_migrated_on_open() {
        use lanforge_db_core::ApiTokenStore;
        use lanforge_types::auth::{ApiScope, ApiScopes, ApiTokenEntry};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.redb");
        let raw = "lf_ak_legacy_secret_value";
        {
            let db = RedbDatabase::open(&path).unwrap();
            let mut scopes = ApiScopes::new();
            scopes.push(ApiScope::Admin);
            let entry = ApiTokenEntry {
                id: 7,
                token: raw.to_string(),
                name: "legacy".to_string(),
                created_at: 1,
                last_used: None,
                scopes,
                expires_at: None,
            };
            let bytes = encode(&entry).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(TABLE_API_TOKENS).unwrap();
                table.insert(raw, bytes.as_slice()).unwrap();
            }
            txn.commit().unwrap();
            assert!(contains(&api_token_table_bytes(&db), raw.as_bytes()));
        }

        for _ in 0..2 {
            // The second open proves the migration is idempotent.
            let db = RedbDatabase::open(&path).unwrap();
            assert!(!contains(&api_token_table_bytes(&db), raw.as_bytes()));
            let (name, _) = db.validate_api_token(raw, 1000).unwrap().unwrap();
            assert_eq!(name, "legacy");
            let rows = db.load_api_tokens().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].id, 7);
            assert_eq!(rows[0].token, lanforge_crypto::token_digest(raw));
        }
    }

    /// Rows written before `repeats` existed (postcard is positional: they lack the last field)
    /// are migrated at open, as one query each, and read in every reader of the query log.
    #[test]
    fn query_rows_from_before_repeats_still_read() {
        use lanforge_db_core::LogStore;
        use lanforge_types::network::dns::{DnsRecordType, TransportProtocol};
        use lanforge_types::network::{QueryLogEntry, QueryResult};
        use std::time::{SystemTime, UNIX_EPOCH};

        let db = RedbDatabase::open_in_memory();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let entry = QueryLogEntry {
            timestamp: now,
            src_ip: "192.168.1.60".parse().unwrap(),
            domain: Arc::from("old.example"),
            upstream_us: 0,
            qtype: DnsRecordType::A,
            result: QueryResult::Forwarded,
            cached: false,
            src_mac: Some("aa:bb:cc:dd:ee:01".parse().unwrap()),
            answer: None,
            protocol: TransportProtocol::Udp,
            filter: None,
            coalesce_id: None,
            repeats: 1,
            upstream: None,
        };
        let mut old_row = encode(&entry).unwrap();
        assert_eq!(
            old_row.pop(),
            Some(0),
            "upstream = None is the trailing byte"
        );
        assert_eq!(
            old_row.pop(),
            Some(1),
            "repeats = 1 is the varint before it"
        );
        let txn = db.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE_DNS_QUERIES).unwrap();
            table.insert((now, 0), old_row.as_slice()).unwrap();
        }
        txn.commit().unwrap();
        db.load_query_log().unwrap();

        let (rows, total) = db
            .get_dns_query_history(10, None, None, None, None, None)
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].domain.as_ref(), "old.example");
        assert_eq!(rows[0].repeats, 1);
        assert_eq!(
            // A MAC client is counted from the table itself (an IP one from the hourly stats).
            db.get_dns_top_domains_for_client("aa:bb:cc:dd:ee:01", 5)
                .unwrap(),
            vec![("old.example".to_string(), 1)]
        );
        let detailed = db.get_dns_query_rate_detailed(now - 60, now, 30).unwrap();
        assert_eq!(detailed.iter().map(|b| b.total).sum::<u64>(), 1);
    }

    /// Rows written before `upstream` existed (they lack the last field) are migrated with
    /// their `repeats`; full rows that have one keep it.
    #[test]
    fn query_rows_from_before_upstream_still_read() {
        use lanforge_db_core::LogStore;
        use lanforge_types::network::dns::{DnsRecordType, TransportProtocol};
        use lanforge_types::network::{QueryLogEntry, QueryResult};
        use std::time::{SystemTime, UNIX_EPOCH};

        let db = RedbDatabase::open_in_memory();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let entry = |domain: &str, upstream: Option<&str>| QueryLogEntry {
            timestamp: now,
            src_ip: "192.168.1.60".parse().unwrap(),
            domain: Arc::from(domain),
            upstream_us: 900,
            qtype: DnsRecordType::A,
            result: QueryResult::Forwarded,
            cached: false,
            src_mac: None,
            answer: None,
            protocol: TransportProtocol::Udp,
            filter: None,
            coalesce_id: None,
            repeats: 3,
            upstream: upstream.map(Arc::from),
        };
        let mut old_row = encode(&entry("old.example", None)).unwrap();
        assert_eq!(
            old_row.pop(),
            Some(0),
            "upstream = None is the trailing byte"
        );
        let new_row = encode(&entry("new.example", Some("tls://dns.google"))).unwrap();
        let txn = db.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE_DNS_QUERIES).unwrap();
            table.insert((now, 0), old_row.as_slice()).unwrap();
            table.insert((now, 1), new_row.as_slice()).unwrap();
        }
        txn.commit().unwrap();
        db.load_query_log().unwrap();

        let (mut rows, total) = db
            .get_dns_query_history(10, None, None, None, None, None)
            .unwrap();
        assert_eq!(total, 2);
        rows.sort_by(|a, b| b.domain.cmp(&a.domain));
        assert_eq!(rows[0].domain.as_ref(), "old.example");
        assert_eq!((rows[0].repeats, rows[0].upstream.as_deref()), (3, None));
        assert_eq!(rows[1].domain.as_ref(), "new.example");
        assert_eq!(
            (rows[1].repeats, rows[1].upstream.as_deref()),
            (3, Some("tls://dns.google"))
        );
    }

    /// The query log reads back exactly what was logged across reopens: one-row-per-query rows
    /// (full and compact, the latter pointing into the upstream table) are packed into blocks
    /// at open and the old table dropped; an answer that only looks like an address
    /// (non-canonical) stays text; upstream indexes and block keys stay unique after a reopen.
    #[test]
    fn query_log_round_trips_through_migration_and_reopen() {
        use crate::query_log::encode_compact_row;
        use lanforge_db_core::LogStore;
        use lanforge_types::network::dns::{
            DnsRecordType, FilterAction, FilterMatch, FilterOrigin, TransportProtocol,
        };
        use lanforge_types::network::{QueryLogEntry, QueryResult};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime.redb");
        // Recent enough that the 7-day prune keeps every row.
        let base = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 3600;
        let entry = |seq: u64, answer: Option<&str>, upstream: Option<&str>| QueryLogEntry {
            timestamp: base + seq,
            src_ip: if seq.is_multiple_of(2) {
                "192.168.1.60".parse().unwrap()
            } else {
                "2001:db8::60".parse().unwrap()
            },
            domain: Arc::from(format!("host{seq}.example").as_str()),
            upstream_us: 900,
            qtype: DnsRecordType::AAAA,
            result: QueryResult::Forwarded,
            cached: seq == 3,
            src_mac: Some(MacAddr([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])),
            answer: answer.map(str::to_owned),
            protocol: TransportProtocol::Udp,
            filter: (seq == 4).then(|| {
                Box::new(FilterMatch {
                    action: FilterAction::Block,
                    origin: FilterOrigin::List { source_id: -7 },
                    rule: Some("||ads.example^".into()),
                    important: true,
                })
            }),
            coalesce_id: (seq == 5).then_some(42),
            repeats: 3,
            upstream: upstream.map(Arc::from),
        };
        let legacy = [
            entry(0, Some("198.51.100.9"), Some("udp://9.9.9.9:53")),
            entry(1, Some("192.0.2.1"), Some("udp://1.1.1.1:53")),
        ];
        let logged = [
            entry(2, Some("2001:db8::1"), Some("tls://dns.google")),
            entry(3, Some("2001:DB8::1"), Some("udp://1.1.1.1:53")),
            entry(4, Some("BLOCKED"), None),
            entry(
                5,
                Some("SERVFAIL: timed out"),
                Some("udp://[2606:4700:4700::1111]:53"),
            ),
            entry(6, None, None),
        ];
        {
            let db = RedbDatabase::open_volatile(&path).unwrap();
            let txn = db.db.begin_write().unwrap();
            txn.open_table(TABLE_DNS_QUERY_UPSTREAMS)
                .unwrap()
                .insert(0, "udp://1.1.1.1:53")
                .unwrap();
            let mut rows = txn.open_table(TABLE_DNS_QUERIES).unwrap();
            rows.insert((base, 0), encode(&legacy[0]).unwrap().as_slice())
                .unwrap();
            rows.insert(
                (base + 1, 1),
                encode_compact_row(&legacy[1], Some(0)).as_slice(),
            )
            .unwrap();
            drop(rows);
            txn.commit().unwrap();
        }
        {
            let db = RedbDatabase::open_volatile(&path).unwrap();
            let txn = db.db.begin_read().unwrap();
            assert!(matches!(
                txn.open_table(TABLE_DNS_QUERIES),
                Err(redb::TableError::TableDoesNotExist(_))
            ));
            let (first, rest) = logged.split_at(2);
            db.record_dns_queries_batch(&first.iter().cloned().map(Arc::new).collect::<Vec<_>>())
                .unwrap();
            db.record_dns_queries_batch(&rest.iter().cloned().map(Arc::new).collect::<Vec<_>>())
                .unwrap();
        }

        let db = RedbDatabase::open_volatile(&path).unwrap();
        // A name first seen after the reopen takes the next index, not one already in use.
        let late = entry(7, None, Some("https://dns.quad9.net/dns-query"));
        db.record_dns_queries_batch(&[Arc::new(late.clone())])
            .unwrap();
        let (mut rows, total) = db
            .get_dns_query_history(10, None, None, None, None, None)
            .unwrap();
        assert_eq!(total, 8);
        rows.reverse();
        let expected: Vec<String> = legacy
            .iter()
            .chain(&logged)
            .chain([&late])
            .map(|e| format!("{e:?}"))
            .collect();
        let read: Vec<String> = rows.iter().map(|e| format!("{e:?}")).collect();
        assert_eq!(read, expected);
    }

    #[tokio::test]
    async fn test_redb_log_store() {
        use lanforge_core::bus::{LanforgeEvent, SystemEvent, TimedEvent};
        use lanforge_db_core::LogStore;
        use lanforge_types::network::dns::{DnsRecordType, TransportProtocol};
        use lanforge_types::network::{QueryLogEntry, QueryResult};
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        let db = RedbDatabase::open_in_memory();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // Anchor to the start of the current 15-minute bucket to avoid flaky boundary crossing
        let bucket_base = (now_secs / 900) * 900 + 100;
        let since_secs = bucket_base.saturating_sub(600);

        // 1. Record system logs
        let event1 = TimedEvent::new(LanforgeEvent::System(SystemEvent::SystemReady));
        let event2 = TimedEvent::new(LanforgeEvent::System(SystemEvent::Shutdown));
        db.record_log(&event1).unwrap();
        db.record_log(&event2).unwrap();

        let history = db.get_history(10).unwrap();
        assert_eq!(history.len(), 2);

        // 2. Record DNS queries within the same bucket
        let query1 = QueryLogEntry {
            timestamp: bucket_base + 10,
            src_ip: "192.168.1.50".parse().unwrap(),
            domain: Arc::from("example.com"),
            upstream_us: 1200,
            qtype: DnsRecordType::A,
            result: QueryResult::Forwarded,
            cached: false,
            src_mac: None,
            answer: Some("93.184.216.34".to_string()),
            protocol: TransportProtocol::Udp,
            filter: None,
            coalesce_id: None,
            // A folded line: it stands for three identical queries.
            repeats: 3,
            upstream: None,
        };
        let query2 = QueryLogEntry {
            timestamp: bucket_base + 20,
            src_ip: "192.168.1.50".parse().unwrap(),
            domain: Arc::from("bad-ads.net"),
            upstream_us: 0,
            qtype: DnsRecordType::A,
            result: QueryResult::Blocked,
            cached: false,
            src_mac: None,
            answer: None,
            protocol: TransportProtocol::Udp,
            filter: None,
            coalesce_id: None,
            repeats: 1,
            upstream: None,
        };
        db.record_dns_queries_batch(&[Arc::new(query1), Arc::new(query2)])
            .unwrap();

        let (queries, total) = db
            .get_dns_query_history(10, None, None, None, None, None)
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(queries.len(), 2);
        assert_eq!(queries[0].domain.as_ref(), "bad-ads.net"); // Latest first

        // Test filtering by domain
        let (queries_domain, total_domain) = db
            .get_dns_query_history(10, None, None, Some("bad-ads".to_string()), None, None)
            .unwrap();
        assert_eq!(total_domain, 1);
        assert_eq!(queries_domain.len(), 1);
        assert_eq!(queries_domain[0].domain.as_ref(), "bad-ads.net");

        // Test filtering by outcome/result
        let (queries_blocked, total_blocked) = db
            .get_dns_query_history(10, None, None, None, None, Some(QueryResult::Blocked))
            .unwrap();
        assert_eq!(total_blocked, 1);
        assert_eq!(queries_blocked[0].result, QueryResult::Blocked);

        let top_domains = db.get_dns_top_domains(5).unwrap();
        assert_eq!(top_domains.len(), 1);
        assert_eq!(top_domains[0].0, "example.com");

        let top_blocked = db.get_dns_top_blocked_domains(5).unwrap();
        assert_eq!(top_blocked.len(), 1);
        assert_eq!(top_blocked[0].0, "bad-ads.net");

        let top_clients = db.get_dns_top_clients(5).unwrap();
        assert_eq!(top_clients.len(), 1);
        // Counts are queries, not lines: the folded line weighs 3.
        assert_eq!(top_clients[0], ("192.168.1.50".to_string(), 4, 1));
        // The one-read analytics page agrees with the single lists; client lists come back whole.
        let analytics = db.get_dns_analytics(1, None).unwrap();
        assert_eq!(analytics.top_domains, db.get_dns_top_domains(1).unwrap());
        assert_eq!(analytics.top_blocked_domains.len(), 1);
        assert_eq!(analytics.top_clients, top_clients);
        assert_eq!(
            analytics.top_blocked_clients,
            db.get_dns_top_blocked_clients(usize::MAX).unwrap()
        );
        assert_eq!(
            db.get_dns_top_domains_for_client("192.168.1.50", 5)
                .unwrap(),
            vec![("example.com".to_string(), 3)]
        );

        // The lines are stamped up to 120 s past the bucket start, possibly after now.
        let detailed_rates = db
            .get_dns_query_rate_detailed(since_secs, bucket_base + 900, 900)
            .unwrap();
        assert_eq!(detailed_rates.len(), 1);
        assert_eq!(detailed_rates[0].total, 4);
        assert_eq!(detailed_rates[0].forwarded, 3);
        assert_eq!(detailed_rates[0].blocked, 1);
        // Read from the head of the hourly record (`total` first, then `blocked`).
        assert_eq!(
            db.get_dns_blocked_query_rate(since_secs, bucket_base + 900)
                .unwrap(),
            vec![((bucket_base / 3600) * 3600, 1)]
        );

        // Test Lifetime Stats
        let initial_lifetime = db.load_dns_lifetime_stats().unwrap();
        assert_eq!(initial_lifetime.total_requests, 0);

        use lanforge_types::network::TrafficHistorySample;
        use lanforge_types::network::dns::DnsLifetimeStats;
        use lanforge_types::network::traffic::InterfaceThroughputPoint;

        let test_stats = DnsLifetimeStats {
            total_requests: 1250,
            blocked_queries: 180,
            resolved_total: 1070,
            cache_hits: 450,
            cache_misses: 800,
            ..Default::default()
        };
        db.save_dns_lifetime_stats(&test_stats).unwrap();
        let loaded = db.load_dns_lifetime_stats().unwrap();
        assert_eq!(loaded, test_stats);
        assert_eq!(loaded.cache_hits, 450);
        assert_eq!(loaded.cache_misses, 800);

        // Test Traffic History Persistence
        let initial_traffic = db.load_traffic_history().unwrap();
        assert!(initial_traffic.is_empty());

        let test_traffic = vec![TrafficHistorySample {
            timestamp: 1_700_000_000,
            interfaces: vec![InterfaceThroughputPoint {
                interface: "ppp0".to_string(),
                rx_rate_bps: 10_000_000,
                tx_rate_bps: 2_000_000,
            }],
        }];
        db.save_traffic_history(&test_traffic).unwrap();
        let loaded_traffic = db.load_traffic_history().unwrap();
        assert_eq!(loaded_traffic, test_traffic);

        // 3. Clear logs
        db.clear_logs().unwrap();
        let history_after_clear = db.get_history(10).unwrap();
        assert_eq!(history_after_clear.len(), 0);
        let (queries_after_clear, total_after_clear) = db
            .get_dns_query_history(10, None, None, None, None, None)
            .unwrap();
        assert_eq!(total_after_clear, 0);
        assert_eq!(queries_after_clear.len(), 0);
    }

    #[tokio::test]
    async fn test_schema_versioning_fresh_and_update() {
        let db = RedbDatabase::open_temp().unwrap();
        assert_eq!(
            db.schema_version().unwrap(),
            RedbDatabase::CURRENT_SCHEMA_VERSION
        );

        db.set_schema_version(42).unwrap();
        assert_eq!(db.schema_version().unwrap(), 42);
    }

    #[tokio::test]
    async fn test_future_schema_version_rejected() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("test_future.redb");

        // Create db and artificially bump schema version to future
        {
            let db = RedbDatabase::open(&db_path).unwrap();
            db.set_schema_version(RedbDatabase::CURRENT_SCHEMA_VERSION + 10)
                .unwrap();
        }

        // Re-opening with current binary must fail with validation error
        let err = RedbDatabase::open(&db_path).unwrap_err();
        match err {
            DbError::Validation(msg) => {
                assert!(msg.contains("is newer than supported version"));
            }
            other => panic!("expected DbError::Validation, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_v2_database_contents_are_discarded_on_v3_upgrade() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("test_v2_v3.redb");
        {
            let db = RedbDatabase::open(&db_path).unwrap();
            db.set_schema_version(2).unwrap();
            let bytes = serde_json::to_vec(&serde_json::json!({"enabled": true})).unwrap();
            let txn = db.db.begin_write().unwrap();
            txn.open_table(TABLE_CONFIG)
                .unwrap()
                .insert("adblock_config", bytes.as_slice())
                .unwrap();
            txn.commit().unwrap();
        }

        let db = RedbDatabase::open(&db_path).unwrap();
        assert_eq!(
            db.schema_version().unwrap(),
            RedbDatabase::CURRENT_SCHEMA_VERSION
        );
        assert!(
            db.db
                .begin_read()
                .unwrap()
                .open_table(TABLE_CONFIG)
                .is_err()
        );
        assert!(!temp_dir.path().join("test_v2_v3.redb.v2.bak").exists());
    }

    /// Config keys an older binary left are reported by name (boot warns about them); the
    /// last GUA prefix and the saved log filter are state, not among them.
    #[test]
    fn legacy_config_keys_are_listed_except_the_state_keys() {
        use lanforge_db_core::{ConfigKey, LogFilterStore, NameBindingStore, PrefixStore};
        use lanforge_types::identifiers::MacAddr;
        use lanforge_types::network::Ipv6Prefix;

        let db = RedbDatabase::open_temp().unwrap();
        assert!(db.legacy_config_keys().unwrap().is_empty());
        db.save_last_gua_prefix(Some(Ipv6Prefix::from_addr("2001:db8::".parse().unwrap())))
            .unwrap();
        db.save_log_filter(Some(&"debug".parse().unwrap())).unwrap();
        db.save_name_bindings(
            &[("nas".to_string(), MacAddr([2, 0, 0, 0, 5, 1]))]
                .into_iter()
                .collect(),
        )
        .unwrap();
        assert!(db.legacy_config_keys().unwrap().is_empty());
        db.put(ConfigKey::<u32>::new("dhcp_options"), &1).unwrap();
        assert_eq!(db.legacy_config_keys().unwrap(), vec!["dhcp_options"]);
    }

    #[test]
    fn the_linked_addresses_are_saved_and_cleared() {
        use lanforge_db_core::LinkedAddressStore;
        use lanforge_db_core::config_keys::IN_USE;
        use lanforge_types::identifiers::MacAddr;
        use std::collections::BTreeMap;
        use std::net::IpAddr;

        let db = RedbDatabase::open_temp().unwrap();
        assert!(db.load_linked_addresses().unwrap().is_empty());
        let links: BTreeMap<IpAddr, MacAddr> = [
            ("100.64.0.6".parse().unwrap(), MacAddr([2, 0, 0, 0, 0, 1])),
            (
                "fd7a:115c:a1e0::1537:ab07".parse().unwrap(),
                MacAddr([2, 0, 0, 0, 0, 1]),
            ),
        ]
        .into_iter()
        .collect();
        db.save_linked_addresses(&links).unwrap();
        assert_eq!(db.load_linked_addresses().unwrap(), links);
        // The key is in use: the start-up sweep of stale config keys keeps it.
        assert!(IN_USE.contains(&"linked_addresses"));
        db.save_linked_addresses(&BTreeMap::new()).unwrap();
        assert!(db.load_linked_addresses().unwrap().is_empty());
    }

    #[test]
    fn the_name_bindings_are_saved_replaced_and_cleared() {
        use lanforge_db_core::NameBindingStore;
        use lanforge_types::identifiers::MacAddr;
        use std::collections::BTreeMap;

        let db = RedbDatabase::open_temp().unwrap();
        assert!(db.load_name_bindings().unwrap().is_empty());
        let one: BTreeMap<String, MacAddr> =
            [("servidor".to_string(), MacAddr([2, 0, 0, 0, 0, 1]))]
                .into_iter()
                .collect();
        db.save_name_bindings(&one).unwrap();
        assert_eq!(db.load_name_bindings().unwrap(), one);
        let two: BTreeMap<String, MacAddr> = [
            ("pixie".to_string(), MacAddr([2, 0, 0, 0, 0, 3])),
            ("servidor".to_string(), MacAddr([2, 0, 0, 0, 0, 4])),
        ]
        .into_iter()
        .collect();
        db.save_name_bindings(&two).unwrap();
        assert_eq!(db.load_name_bindings().unwrap(), two);
        db.save_name_bindings(&BTreeMap::new()).unwrap();
        assert!(db.load_name_bindings().unwrap().is_empty());
    }

    #[test]
    fn the_log_filter_is_saved_replaced_and_removed() {
        use lanforge_db_core::LogFilterStore;
        use lanforge_types::logging::LogFilter;

        let db = RedbDatabase::open_temp().unwrap();
        assert_eq!(db.load_log_filter().unwrap(), None);
        let debug: LogFilter = "debug,lanforge_dns=trace".parse().unwrap();
        db.save_log_filter(Some(&debug)).unwrap();
        assert_eq!(db.load_log_filter().unwrap(), Some(debug));
        let all: LogFilter = "debug-all".parse().unwrap();
        db.save_log_filter(Some(&all)).unwrap();
        assert_eq!(db.load_log_filter().unwrap(), Some(all));
        db.save_log_filter(None).unwrap();
        assert_eq!(db.load_log_filter().unwrap(), None);
    }

    #[tokio::test]
    async fn test_v3_to_v4_migration_drops_the_list_tables() {
        use lanforge_db_core::ConfigStore;
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("test_v3_v4.redb");

        {
            let db = RedbDatabase::open(&db_path).unwrap();
            let write_txn = db.begin_write().unwrap();
            write_txn
                .open_table(TABLE_DNS_REWRITES)
                .unwrap()
                .insert(1i64, [0u8].as_slice())
                .unwrap();
            write_txn.commit().unwrap();
            db.set_meta("kept", &[1]).unwrap();
            db.set_schema_version(3).unwrap();
        }

        let db = RedbDatabase::open(&db_path).unwrap();
        assert_eq!(db.schema_version().unwrap(), 4);
        let read = db.db.begin_read().unwrap();
        assert!(read.open_table(TABLE_DNS_REWRITES).is_err());
        assert_eq!(db.get_meta("kept").unwrap(), Some(vec![1]));
    }
}
