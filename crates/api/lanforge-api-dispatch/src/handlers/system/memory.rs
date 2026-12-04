//! `GET /memory`: where the daemon's memory goes.

use std::fs;
use std::os::unix::fs::MetadataExt;

use lanforge_api::api::{HeapUsage, MemoryResponse, Response, RuntimeDbUsage};
use lanforge_db_core::Stores;
#[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
use lanforge_transport::sys::malloc_info;

use crate::ClientContext;

/// The value of `key` in `/proc/self/status` text (`VmRSS:   22380 kB`), in its unit (kB, or a
/// plain count).
fn proc_status_value(status: &str, key: &str) -> u64 {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

impl ClientContext {
    pub async fn handle_memory(&self) -> Response {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let kib = |key| proc_status_value(&status, key) * 1024;
        Response::Memory(Box::new(MemoryResponse {
            rss_bytes: kib("VmRSS"),
            anon_bytes: kib("RssAnon"),
            file_bytes: kib("RssFile"),
            threads: u32::try_from(proc_status_value(&status, "Threads")).unwrap_or(u32::MAX),
            heap: heap_usage(),
            runtimes: self.ctx.runtime().tokio_runtime_tasks(),
            runtime_db: self.runtime_db_usage().await,
        }))
    }

    async fn runtime_db_usage(&self) -> Option<RuntimeDbUsage> {
        let path = self.ctx.get_status()?.log_db_path;
        let meta = fs::metadata(&path).ok()?;
        let usage = self
            .ctx
            .storage_handle()?
            .call(|s: &Stores| s.log().storage_usage())
            .await
            .map_err(|e| tracing::debug!("Runtime database usage unavailable: {e}"))
            .ok()?;
        Some(RuntimeDbUsage {
            path,
            resident_bytes: meta.blocks() * 512,
            file_bytes: meta.len(),
            query_log_rows: usage.query_log_rows,
            tables: usage.tables,
        })
    }
}

#[cfg(all(target_env = "gnu", not(feature = "jemalloc")))]
fn heap_usage() -> Option<HeapUsage> {
    let info = malloc_info();
    let bytes = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    Some(HeapUsage {
        in_use_bytes: bytes(info.in_use),
        free_bytes: bytes(info.free),
        mmap_bytes: bytes(info.mmapped),
    })
}

#[cfg(any(not(target_env = "gnu"), feature = "jemalloc"))]
const fn heap_usage() -> Option<HeapUsage> {
    None
}
