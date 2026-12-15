use crate::error::DnsError;
use crate::pipeline::DnsPipelineRequest;
use crate::server::DnsContext;
use lanforge_dns_wire::{WireHeader, WireOptScanner, WireQuestion, WireResponseWriter};
use lanforge_transport::UdpTransport;
use lanforge_types::network::dns::TransportProtocol;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::sleep;
use tracing::{error, trace};

/// Upstream queries one worker keeps in flight; beyond it a miss is answered SERVFAIL (the
/// client retries) instead of piling up tasks on a slow or dead upstream.
const MAX_UPSTREAM_QUERIES: usize = 256;

/// Spawns one UDP receive loop on `transport`.
///
/// Cache misses run in a `JoinSet` owned by this task: they hold the socket, so aborting the
/// worker must take them along or a restart cannot rebind the port (AGENTS.md async hygiene).
pub fn spawn_udp_worker(ctx: Arc<DnsContext>, transport: UdpTransport) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 1500]; // Standard MTU-ish buffer on stack
        let mut resp_buf = Vec::with_capacity(512); // Reused response buffer for inline fast-path
        let mut upstream_queries = JoinSet::new();
        loop {
            let received = tokio::select! {
                received = transport.recv(&mut buf) => received,
                // Reap finished upstream queries so the set stays bounded.
                Some(_) = upstream_queries.join_next(), if !upstream_queries.is_empty() => continue,
            };
            match received {
                Ok((len, src)) => {
                    let len = len.min(buf.len());
                    let packet_data = &buf[..len];

                    let header = match WireHeader::parse(packet_data) {
                        Some(h) => h,
                        None => continue,
                    };
                    // A response is never answered (two servers would bounce it forever); a
                    // query without exactly one question is malformed.
                    if !header.is_query() {
                        continue;
                    }
                    if header.qdcount() != 1 {
                        WireResponseWriter::write_header_formerr(packet_data, &mut resp_buf);
                        let _ = transport.send(&resp_buf, &src).await;
                        continue;
                    }
                    let question = match WireQuestion::parse(packet_data) {
                        Some(q) => q,
                        None => continue,
                    };
                    let edns = WireOptScanner::scan(packet_data, &header, &question);

                    resp_buf.clear();
                    let mut req = DnsPipelineRequest::new(
                        packet_data,
                        &header,
                        &question,
                        src.ip(),
                        TransportProtocol::Udp,
                    );

                    match ctx.pipeline.run_sync(&ctx, &mut req, &mut resp_buf) {
                        Ok(true) => {
                            // Handled synchronously in-place!
                            // (Local LAN, Rewrite, Adblock, or Cache hit)
                            // ZERO tokio::spawn, ZERO to_vec(), ZERO Arc<str> allocation!
                            WireResponseWriter::fit_udp(&mut resp_buf, edns);
                            let _ = transport.send(&resp_buf, &src).await;
                        }
                        Ok(false) => {
                            // Genuine cache miss! Upstream async network I/O needed.
                            // Copy packet bytes into SmallVec<[u8; 128]> (stack buffer for <= 128B DNS queries;
                            // safe heap spill if oversized EDNS0).
                            if upstream_queries.len() >= MAX_UPSTREAM_QUERIES {
                                resp_buf.clear();
                                WireResponseWriter::write_error_response(
                                    packet_data,
                                    &question,
                                    2, // SERVFAIL
                                    edns,
                                    true,
                                    &mut resp_buf,
                                );
                                let _ = transport.send(&resp_buf, &src).await;
                                continue;
                            }
                            let task_ctx = Arc::clone(&ctx);
                            let task_transport = transport.clone();
                            let data = smallvec::SmallVec::<[u8; 128]>::from_slice(packet_data);

                            upstream_queries.spawn(async move {
                                if let Err(e) = handle_udp_upstream_query(
                                    task_ctx,
                                    task_transport,
                                    data,
                                    src,
                                    edns,
                                )
                                .await
                                {
                                    trace!("UDP upstream query handling failed: {:?}", e);
                                }
                            });
                        }
                        Err(e) => {
                            trace!("Pipeline sync error (sending SERVFAIL): {:?}", e);
                            resp_buf.clear();
                            WireResponseWriter::write_error_response(
                                packet_data,
                                &question,
                                2, // SERVFAIL
                                edns,
                                !ctx.recursive.is_empty(),
                                &mut resp_buf,
                            );
                            let _ = transport.send(&resp_buf, &src).await;
                        }
                    }
                }
                Err(e) => {
                    error!("UDP worker receive error: {}", e);
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    })
}

#[cfg_attr(feature = "hotpath", hotpath::measure)]
async fn handle_udp_upstream_query(
    ctx: Arc<DnsContext>,
    transport: UdpTransport,
    data: smallvec::SmallVec<[u8; 128]>,
    src: SocketAddr,
    edns: Option<WireOptScanner>,
) -> Result<(), DnsError> {
    let header = WireHeader::parse(&data).ok_or(DnsError::WireParseError)?;
    let question = WireQuestion::parse(&data).ok_or(DnsError::WireParseError)?;
    let mut resp_buf = Vec::with_capacity(512);

    let req = DnsPipelineRequest::new(&data, &header, &question, src.ip(), TransportProtocol::Udp);

    match ctx.pipeline.run_upstream(&ctx, &req, &mut resp_buf).await {
        Ok(true) => {
            WireResponseWriter::fit_udp(&mut resp_buf, edns);
            transport.send(&resp_buf, &src).await?;
        }
        Ok(false) => {
            // Upstream produced no answer (e.g. unconfigured upstream) -> SERVFAIL
            resp_buf.clear();
            WireResponseWriter::write_error_response(
                &data,
                &question,
                2, // SERVFAIL
                edns,
                !ctx.recursive.is_empty(),
                &mut resp_buf,
            );
            transport.send(&resp_buf, &src).await?;
        }
        Err(e) => {
            trace!("Pipeline upstream error (sending SERVFAIL): {:?}", e);
            resp_buf.clear();
            WireResponseWriter::write_error_response(
                &data,
                &question,
                2, // SERVFAIL
                edns,
                !ctx.recursive.is_empty(),
                &mut resp_buf,
            );
            transport.send(&resp_buf, &src).await?;
        }
    }

    Ok(())
}
