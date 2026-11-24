use crate::ClientContext;
use lanforge_api::api::{DnsQueryLogEntry, DnsQueryLogResponse, DnsQueryResponse, Response};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::QueryResult;
use lanforge_types::network::dns::{DnsRecordEntry, DnsRecordType, DnsRequest, DnsResponse};
use std::{collections::HashMap, net::IpAddr, time::Instant};
use tracing::debug;

enum DiagnosticError {
    Rejected(String),
    /// The DNS service is not running.
    Unavailable(String),
    Internal(String),
}

impl ClientContext {
    pub async fn handle_dns_query(
        &self,
        name: String,
        record_type: Option<DnsRecordType>,
    ) -> Response {
        let qtype = record_type.unwrap_or(DnsRecordType::A);

        let start = Instant::now();
        match self.resolve_diagnostic(&name, qtype).await {
            Ok((records, auth, result)) => Response::DnsQuery(Box::new(DnsQueryResponse {
                records,
                latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                authoritative: auth,
                result,
            })),
            Err(DiagnosticError::Rejected(e)) => Response::Rejected {
                error: format!("DNS resolution failed: {e}"),
            },
            Err(DiagnosticError::Unavailable(e)) => Response::Unavailable { error: e },
            Err(DiagnosticError::Internal(e)) => Response::Error {
                error: format!("DNS resolution failed: {e}"),
            },
        }
    }

    async fn resolve_diagnostic(
        &self,
        name: &str,
        qtype: DnsRecordType,
    ) -> Result<(Vec<DnsRecordEntry>, bool, String), DiagnosticError> {
        let Some(handle) = self.ctx.dns_handle() else {
            return Err(DiagnosticError::Unavailable(
                "DNS service not available".into(),
            ));
        };

        match handle
            .send_request(DnsRequest::Query {
                name: name.to_string(),
                qtype,
            })
            .await
        {
            Ok(DnsResponse::Query(Ok(res))) => Ok(res),
            Ok(DnsResponse::Query(Err(e)))
                if e == "Failed to parse query question" || e == "Failed to parse query header" =>
            {
                Err(DiagnosticError::Rejected(e))
            }
            Ok(DnsResponse::Query(Err(e))) | Err(e) => Err(DiagnosticError::Internal(e)),
            _ => Err(DiagnosticError::Internal(
                "Invalid response from DNS service".into(),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_dns_query_log(
        &self,
        n: Option<usize>,
        client: Option<String>,
        domain: Option<String>,
        qtype: Option<DnsRecordType>,
        result: Option<QueryResult>,
        _follow: bool,
        offset: Option<usize>,
    ) -> Response {
        let limit = n.unwrap_or(100);
        let Some(storage) = self.ctx.storage_handle() else {
            return Response::Unavailable {
                error: "Storage service handle is not available".to_string(),
            };
        };

        // The worker batches the query log; write that batch first so the log is current.
        if let Err(e) = storage.flush_dns_log().await {
            debug!("DNS log flush before read failed: {e}");
        }
        match storage
            .call(move |s: &lanforge_db_core::Stores| {
                s.log()
                    .get_dns_query_history(limit, offset, client, domain, qtype, result)
            })
            .await
        {
            Ok((queries, total)) => {
                let entries = self.ctx.with_state(|state| {
                    let mut ip_cache: HashMap<IpAddr, (Option<MacAddr>, Option<String>)> =
                        HashMap::new();
                    queries
                        .into_iter()
                        .map(|q| {
                            let (mac, src_hostname) = match q.src_mac {
                                Some(mac) => state.client_identity(q.src_ip, Some(mac)),
                                None => ip_cache
                                    .entry(q.src_ip)
                                    .or_insert_with(|| state.client_identity(q.src_ip, None))
                                    .clone(),
                            };
                            DnsQueryLogEntry {
                                timestamp: q.timestamp,
                                src_ip: q.src_ip,
                                src_mac: mac,
                                src_hostname,
                                domain: q.domain,
                                qtype: q.qtype,
                                result: q.result,
                                upstream_us: q.upstream_us,
                                cached: q.cached,
                                answer: q.answer,
                                filter: q.filter,
                                coalesce_id: q.coalesce_id,
                                repeats: q.repeats,
                                upstream: q.upstream,
                            }
                        })
                        .collect()
                });
                Response::DnsQueryLog(DnsQueryLogResponse { entries, total })
            }
            Err(e) => Response::Error {
                error: e.to_string(),
            },
        }
    }
}
