//! The WebUI's API types (`web/src/lib/api/generated.ts`) come from the Rust DTOs: this test
//! renders them and fails when the committed file differs, after writing the fresh one so the diff
//! is ready to review and commit.

use std::any::TypeId;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use ts_rs::{Config, TS, TypeVisitor};

/// Collects the declaration of every type reachable from the roots, keyed by TS name so the output
/// is sorted and stable.
struct Collector<'a> {
    cfg: &'a Config,
    seen: HashSet<TypeId>,
    decls: BTreeMap<String, String>,
}

impl TypeVisitor for Collector<'_> {
    fn visit<T: TS + 'static + ?Sized>(&mut self) {
        // Only types with a declaration of their own (derived ones) have an output path; primitives
        // and wrappers (`Vec`, `Option`, ...) are inlined where used.
        if T::output_path().is_none() || !self.seen.insert(TypeId::of::<T::WithoutGenerics>()) {
            return;
        }
        let name = T::ident(self.cfg);
        let decl = T::WithoutGenerics::decl(self.cfg);
        let docs = T::docs().unwrap_or_default();
        if let Some(prev) = self
            .decls
            .insert(name.clone(), format!("{docs}export {decl}\n"))
        {
            panic!("two Rust types export as `{name}`; rename one with #[ts(rename)]:\n{prev}");
        }
        T::visit_dependencies(self);
        T::visit_generics(self);
    }
}

macro_rules! roots {
    ($collector:expr; $($ty:ty),* $(,)?) => {
        $( $collector.visit::<$ty>(); )*
    };
}

fn render() -> String {
    // Counters, sizes and timestamps stay far below 2^53; 64-bit ids go out as strings
    // (`id_as_string`), which their fields declare with `#[ts(type = "string")]`.
    let cfg = Config::new().with_large_int("number");
    let mut c = Collector {
        cfg: &cfg,
        seen: HashSet::new(),
        decls: BTreeMap::new(),
    };

    {
        use lanforge_api::api::*;
        use lanforge_types::logging::LogLevelStatus;
        use lanforge_types::network::{
            TrafficConfig,
            dns::adblock::{RewriteRule, rules_file::RulesImport},
            firewall::{
                FirewallCommitRequest, FirewallCommitResponse, FirewallConfig, FirewallStatus,
                FirewallValidationReport,
            },
            ipv6_pd::Ipv6PdStatus,
            pppoe::PppoeConfig,
            ra::RaServerConfig,
            traffic::TrafficTelemetryResponse,
        };
        use lanforge_types::system::{
            PppoeStatusResponse, RaStatusResponse, SetupPayload, TrafficStatusResponse,
        };

        // Response payloads (the `Response` variants the HTTP routes unwrap).
        roots!(c;
            StatusResponse, DevicesResponse, HostsResponse, SimpleSuccess, WhoisResponse,
            DnsStatsResponse, DnsAnalyticsResponse, DnsUpstreamsResponse, DnsUpstreamModeResponse,
            DnsQueryResponse, DnsQueryLogResponse, DnsAdblockStatusResponse, DhcpPoolsResponse,
            DnsCacheResponse, LeasesResponse, DnsRewritesResponse, DnsAllowlistResponse,
            DnsAdblockUrlsResponse, DnsAdblockRulesResponse, DnsAdblockSourcesResponse,
            AdblockCheckResponse, AuthTokenResponse, AuthTokensResponse, DnsCacheStatsExtResponse,
            ServiceBannersResponse, SystemConfigExport, BackupBundle, SystemConfigImportResponse,
            DnsReverseResolversResponse, TransientHostsResponse, PppoeStatusResponse, PppoeConfig,
            RaStatusResponse, RaServerConfig, Ipv6PdStatus, UserResponse, UserListResponse, DhcpOptionsResponse,
            DhcpPoolsConfigResponse, SetupStatusResponse, SetupResponse, DhcpReconcileResponse,
            FirewallStatus, FirewallConfig, FirewallValidationReport, FirewallCommitResponse,
            TrafficStatusResponse, TrafficConfig, TrafficTelemetryResponse, RulesImport,
            DnsAdblockGroupsResponse, ServiceStopImpactResponse, LogLevelStatus, DeviceDnsResponse,
            DnsDomainResponse, DeviceRulesResponse, MemoryResponse,
            // Envelopes and their metadata.
            HttpErrorResponse, LogMeta, CacheMeta,
            // Request bodies defined next to the DTOs.
            FirewallCommitRequest, SetLogLevelRequest, AdblockGroupChange, HostConfigEntry,
            RewriteRule, SetupPayload,
            // The event log and its SSE stream.
            HttpEvent<'static>,
        );
    }

    {
        use crate::routes::{
            auth::*, db::DbStats, devices::LinkedAddressesRequest, dhcp::*, dns::adblock::*,
            dns::rewrites::*, dns::upstreams::*, firewall::*, hosts::*,
            system::ServiceControlPayload, users::*,
        };
        // Request bodies the routes define themselves.
        roots!(c;
            AdblockBypassChangeRequest, AdblockBypassRequest, AdblockConfigSetRequest,
            AdblockDeviceChangeRequest, AdblockDeviceRequest,
            AdblockGroupCreateRequest, AdblockGroupRequest, AdblockRuleAddRequest,
            AdblockRulesImportRequest, AdblockRuleStatusRequest, AdblockRuleTextRequest,
            AdblockRuleTextStatusRequest, AdblockSetRequest, AdblockUrlDeleteRequest,
            AdblockUrlRequest, ChangePasswordRequest, CreateUserRequest, ElevateRequest,
            HostSetPayload, LeaseActionRequest, LoginRequest, ResetPasswordRequest,
            RewriteContentRequest, RewriteRequest, TxPayload, UpdateDhcpPoolsConfigRequest,
            UpstreamModeRequest, UpstreamSetDefaultRequest, ValidateRequest,
            LinkedAddressesRequest, ServiceControlPayload, GenerateTokenRequest,
            // Responses the routes build themselves.
            LoginResponseData, AuthStatusData, ValidateResponse, SessionUser, ElevateResponse,
            PasswordChangedResponse, DbStats,
        );
    }

    let mut out = String::from(
        "// Generated from the Rust DTOs by `cargo test -p lanforge-http ts_bindings`. Do not edit.\n\n",
    );
    for decl in c.decls.into_values() {
        out.push_str(&decl);
        out.push('\n');
    }
    out
}

#[test]
fn generated_ts_matches_the_rust_dtos() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../web/src/lib/api/generated.ts");
    let fresh = render();
    let committed = fs::read_to_string(&path).unwrap_or_default();
    if committed != fresh {
        fs::write(&path, &fresh).expect("write generated.ts");
        panic!(
            "web/src/lib/api/generated.ts was stale and has been rewritten: review the diff, run \
             `pnpm check` in web/, and commit it"
        );
    }
}
