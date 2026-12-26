//! Configuration for the Lanforge database engine.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Configuration for the database persistence layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    /// Persistent state database file path (e.g., "/var/lib/lanforge/state.redb").
    #[serde(alias = "config_path", alias = "path", alias = "url")]
    pub state_path: String,

    /// Volatile runtime database file path (e.g., "/run/lanforge/runtime.redb" or "/tmp/lanforge/runtime.redb").
    #[serde(alias = "runtime_db_path", alias = "log_path", alias = "log_url")]
    pub runtime_path: String,

    /// How often to flush in-memory state to the persistent database (seconds).
    pub flush_interval: u64,

    /// Maximum number of concurrent connections (kept for compatibility).
    pub max_connections: u32,

    /// Minimum number of idle connections (kept for compatibility).
    pub min_connections: u32,
}

impl DatabaseConfig {
    /// Default persistent state database path.
    pub const DEFAULT_STATE_PATH: &str = "/var/lib/lanforge/state.redb";

    /// Legacy persistent database path used before 1.0.
    pub const LEGACY_CONFIG_PATH: &str = "/var/lib/lanforge/config.redb";

    /// Returns true if a memory-only state database was asked for by name. A blank path or
    /// a leftover SQL-era URL is a broken persistent config, not a request: it must fail to
    /// open (recovery mode) instead of booting as a fresh install with setup open.
    #[must_use]
    pub fn is_in_memory(&self) -> bool {
        let u = self.state_path.trim().to_lowercase();
        u == "memory"
            || u == "none"
            || u == "mock"
            || u.starts_with("mock:")
            || u.contains(":memory:")
    }

    /// Returns true if an in-memory mode was requested or specified for the runtime database.
    #[must_use]
    pub fn is_runtime_in_memory(&self) -> bool {
        let u = self.runtime_path.trim().to_lowercase();
        u.is_empty()
            || u == "memory"
            || u == "none"
            || u == "mock"
            || u.starts_with("mock:")
            || u.starts_with("sqlite:")
            || u.contains(":memory:")
    }

    /// Resolves the persistent state redb file path.
    #[must_use]
    pub fn config_db_path(&self) -> PathBuf {
        let trimmed = self.state_path.trim();
        let path_str = trimmed
            .strip_prefix("redb://")
            .or_else(|| trimmed.strip_prefix("file://"))
            .unwrap_or(trimmed);
        PathBuf::from(path_str)
    }

    /// Resolves the runtime redb file path.
    #[must_use]
    pub fn runtime_db_path(&self) -> PathBuf {
        let trimmed = self.runtime_path.trim();
        let path_str = trimmed
            .strip_prefix("redb://")
            .or_else(|| trimmed.strip_prefix("file://"))
            .unwrap_or(trimmed);
        PathBuf::from(path_str)
    }

    /// Backwards compatibility accessor for `config_db_path`.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.config_db_path()
    }

    /// Backwards compatibility accessor for `state_path`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.state_path
    }

    /// Backwards compatibility accessor for `runtime_path`.
    #[must_use]
    pub fn log_path(&self) -> &str {
        &self.runtime_path
    }

    /// Backwards compatibility accessor for `state_path`.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.state_path
    }

    /// Backwards compatibility accessor for `runtime_path`.
    #[must_use]
    pub fn log_url(&self) -> &str {
        &self.runtime_path
    }
}

/// The packaged locations. No environment variable is read here: the daemon takes its
/// overrides from `--state-db-path` / `--runtime-db-path` (`LANFORGE_STATE_DB_PATH` /
/// `LANFORGE_RUNTIME_DB_PATH`), and a generic name such as `DATABASE_URL` belongs to other apps.
impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            state_path: Self::DEFAULT_STATE_PATH.to_string(),
            runtime_path: "/run/lanforge/runtime.redb".to_string(),
            flush_interval: 60,
            max_connections: 10,
            min_connections: 2,
        }
    }
}
