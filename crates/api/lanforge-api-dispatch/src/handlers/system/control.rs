use std::time::{Duration, Instant, SystemTime};
use tokio::task::spawn_blocking;
use tokio::time::sleep;

use crate::ClientContext;
use crate::handlers::duration_since_epoch_u64;
use lanforge_api::api::{
    Response, ServiceStopImpactResponse, SimpleSuccess, StopImpactEntry, StopOutcome,
};
use lanforge_api::config_file::SectionSet;
use lanforge_core::bus::{FirewallEvent, LanforgeEvent, NetworkEvent, SystemEvent};
use lanforge_core::context::ConfigPatch;
use lanforge_core::service::LossPolicy;
use lanforge_types::{
    network::{
        TrafficConfig,
        firewall::{FirewallCommitRequest, FirewallCommitResponse, FirewallConfig, RulesetFormat},
        ipv6_pd::{Ipv6PdConfig, Ipv6PdStatus},
        pppoe::PppoeConfig,
        ra::RaServerConfig,
    },
    system::{ServiceAction, ServiceId, StateDetail},
};

impl ClientContext {
    pub async fn handle_service_control(&self, id: String, action: ServiceAction) -> Response {
        let service_id = match id.parse::<ServiceId>() {
            Ok(sid) => sid,
            Err(e) => {
                return Response::Rejected {
                    error: format!("Invalid service id '{id}': {e}"),
                };
            }
        };
        // The control socket is the recovery path (D-11): stopped, nothing local can start it
        // again short of a daemon restart. A restart brings it back, so that stays allowed.
        if service_id == ServiceId::Uds && action == ServiceAction::Stop {
            return Response::Rejected {
                error: format!(
                    "Refusing to stop '{service_id}': the control socket is the recovery path"
                ),
            };
        }
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::ServiceControl {
                id: service_id,
                action,
            }));
        Response::Success(SimpleSuccess {
            message: format!("Service control action {action:?} sent for service {service_id}"),
        })
    }

    /// Dry-run of an admin stop (D-20): the serving services that `Require` `id` and the loss
    /// policy each applies. The stop itself stays allowed; the CLI and the web UI confirm with this list.
    pub async fn handle_service_stop_impact(&self, id: String) -> Response {
        let service_id = match id.parse::<ServiceId>() {
            Ok(sid) => sid,
            Err(e) => {
                return Response::Rejected {
                    error: format!("Invalid service id '{id}': {e}"),
                };
            }
        };
        let mut affected: Vec<StopImpactEntry> = self
            .ctx
            .stop_dependents(service_id)
            .into_iter()
            .map(|(dep, name, policy)| StopImpactEntry {
                id: dep,
                name: name.to_string(),
                outcome: match policy {
                    LossPolicy::Continue => StopOutcome::KeepsRunning,
                    LossPolicy::Degrade => StopOutcome::Degraded,
                    LossPolicy::Pause => StopOutcome::Paused,
                },
            })
            .collect();
        affected.sort_by_key(|e| e.id.as_str());
        Response::ServiceStopImpact(ServiceStopImpactResponse {
            id: service_id,
            affected,
            warning: self.ctx.stop_warning(service_id).map(str::to_string),
        })
    }

    pub async fn handle_shutdown(&self) -> Response {
        self.ctx.terminate();
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::Shutdown));
        Response::Success(SimpleSuccess {
            message: "Daemon shutdown initiated".to_string(),
        })
    }

    pub async fn handle_pppoe_reconnect(&self) -> Response {
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::ServiceControl {
                id: ServiceId::Pppoe,
                action: ServiceAction::Restart,
            }));
        Response::Success(SimpleSuccess {
            message: "PPPoE reconnection triggered".to_string(),
        })
    }

    pub async fn handle_pppoe_disconnect(&self) -> Response {
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::System(SystemEvent::ServiceControl {
                id: ServiceId::Pppoe,
                action: ServiceAction::Stop,
            }));
        Response::Success(SimpleSuccess {
            message: "PPPoE disconnection triggered".to_string(),
        })
    }

    pub async fn handle_pppoe_config(&self) -> Response {
        match self.ctx.get_pppoe_config() {
            Some(cfg) => Response::PppoeConfig(Box::new(cfg)),
            None => Response::NotFound {
                error: "PPPoE configuration not found".to_string(),
            },
        }
    }

    pub async fn handle_update_pppoe_config(&self, cfg: PppoeConfig) -> Response {
        tracing::info!(
            wan_iface = %cfg.wan_iface,
            username = %cfg.username,
            enabled = cfg.enabled,
            "PPPoE configuration updated via API"
        );

        let issues = cfg.checked().1;
        if !issues.is_empty() {
            return Response::Rejected {
                error: format!("PPPoE configuration not saved: {}", issues.join("; ")),
            };
        }
        let persisted = match self.change_pppoe(cfg) {
            Ok(p) => p,
            Err(e) => return e.response_in("PPPoE configuration not saved"),
        };

        Response::Success(SimpleSuccess {
            message: persisted.message("PPPoE configuration"),
        })
    }

    pub async fn handle_ra_config(&self) -> Response {
        let cfg = self.ctx.get_ra_server_config();
        Response::RaConfig(Box::new(cfg))
    }

    pub async fn handle_update_ra_config(&self, cfg: RaServerConfig) -> Response {
        match self.change_ra(|ra| *ra = cfg) {
            Ok(persisted) => Response::Success(SimpleSuccess {
                message: persisted.message("Router Advertisement configuration"),
            }),
            Err(e) => e.response_in("Router Advertisement configuration not saved"),
        }
    }

    pub async fn handle_ipv6_pd(&self) -> Response {
        let config = self.ctx.get_ipv6_pd_config();
        let problem = match self.ctx.get_service_detail(ServiceId::Ipv6Pd) {
            _ if !config.enabled => None,
            Some(StateDetail::Degraded(reason)) => Some(reason.to_string()),
            detail => detail.map(|d| d.to_string()),
        };
        Response::Ipv6Pd(Box::new(Ipv6PdStatus {
            config,
            state: self.ctx.get_service_state(ServiceId::Ipv6Pd),
            problem,
            delegated: self
                .ctx
                .delegation()
                .lease
                .and_then(|l| l.delegated(duration_since_epoch_u64(SystemTime::now()))),
            lan_gua: self
                .ctx
                .target_ifindex()
                .and_then(|i| self.ctx.get_interface_state(i).gua),
        }))
    }

    pub async fn handle_update_ipv6_pd(&self, cfg: Ipv6PdConfig) -> Response {
        match self.change_ipv6_pd(cfg) {
            Ok(persisted) => Response::Success(SimpleSuccess {
                message: persisted.message("IPv6 prefix client configuration"),
            }),
            Err(e) => e.response_in("IPv6 prefix client configuration not saved"),
        }
    }

    pub async fn handle_ra_trigger(&self) -> Response {
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::Network(NetworkEvent::RaTriggerRequested));

        Response::Success(SimpleSuccess {
            message: "Immediate Router Advertisement burst triggered".to_string(),
        })
    }

    pub async fn handle_traffic_config(&self) -> Response {
        let cfg = self.ctx.get_traffic_config().unwrap_or_default();
        Response::TrafficConfig(Box::new(cfg))
    }

    pub async fn handle_update_traffic_config(&self, cfg: TrafficConfig) -> Response {
        let persisted = match self
            .persist_config_sections(SectionSet::TRAFFIC, |file| file.traffic = cfg.clone())
        {
            Ok(p) => p,
            Err(e) => return e.response_in("Traffic configuration not saved"),
        };
        self.ctx.apply_config(ConfigPatch::new().with_traffic(cfg));

        Response::Success(SimpleSuccess {
            message: persisted.message("Traffic and SQM configuration"),
        })
    }

    /// `[firewall]` as written. Nothing is filled in (an empty `external` zone stays empty):
    /// what the client sends back is saved to the file, and the ruleset binds the active WAN
    /// to `external` by itself.
    pub async fn handle_firewall_config(&self) -> Response {
        let cfg = self.ctx.get_firewall_config().unwrap_or_default();
        Response::FirewallConfig(Box::new(cfg))
    }

    pub async fn handle_update_firewall_config(&self, cfg: FirewallConfig) -> Response {
        // The same pre-flight checks as propose/commit: this route used to apply unchecked.
        let report = self.ctx.check_firewall_candidate(&cfg);
        if !report.valid {
            return Response::Rejected {
                error: format!(
                    "Firewall configuration not saved: {}",
                    report.errors.join("; ")
                ),
            };
        }
        let persisted = match self.persist_firewall(&cfg) {
            Ok(p) => p,
            Err(e) => return e.response_in("Firewall configuration not saved"),
        };
        self.ctx.apply_config(ConfigPatch::new().with_firewall(cfg));

        Response::Success(SimpleSuccess {
            message: persisted.message("Firewall configuration"),
        })
    }

    pub async fn handle_firewall_reload(&self) -> Response {
        let _ = self
            .ctx
            .bus()
            .publish(LanforgeEvent::Firewall(FirewallEvent::RulesetChanged));

        Response::Success(SimpleSuccess {
            message: "Firewall reload requested".to_string(),
        })
    }

    /// The running firewall's table, listed from the kernel: what is really loaded, including
    /// what a reload left behind. A missing table (firewall disabled or removed) is `NotFound`.
    pub async fn handle_firewall_ruleset(&self, format: RulesetFormat) -> Response {
        let Some(lister) = self.ctx.ruleset_lister() else {
            return Response::Unavailable {
                error: "Firewall service has not started".into(),
            };
        };
        let table = self.ctx.running_firewall_config().table_name;
        let listed = {
            let table = table.clone();
            spawn_blocking(move || lister(&table, format)).await
        };
        match listed {
            Ok(Ok(ruleset)) => Response::FirewallRuleset(ruleset),
            Ok(Err(e)) if e.contains("No such file or directory") => Response::NotFound {
                error: format!("No nftables table inet {table} in the kernel"),
            },
            Ok(Err(e)) => Response::Unavailable {
                error: format!("Cannot list table inet {table}: {e}"),
            },
            Err(e) => Response::Unavailable {
                error: format!("Cannot list table inet {table}: {e}"),
            },
        }
    }

    pub async fn handle_firewall_propose(&self, candidate: FirewallConfig) -> Response {
        let report = self.ctx.stage_firewall_transaction(candidate);
        Response::FirewallValidation(Box::new(report))
    }

    pub async fn handle_firewall_commit(&self, req: FirewallCommitRequest) -> Response {
        let Some(staged) = self.ctx.get_staged_firewall_transaction() else {
            return Response::NotFound {
                error: "No active staged firewall transaction found or transaction expired"
                    .to_string(),
            };
        };

        if staged.tx_id != req.tx_id {
            return Response::Rejected {
                error: format!(
                    "Transaction ID mismatch: expected '{}', got '{}'",
                    staged.tx_id, req.tx_id
                ),
            };
        }

        let candidate = staged.candidate_config.clone();
        let previous = staged.previous_config.clone().unwrap_or_default();

        if let Some(rollback_secs) = req.auto_rollback_secs {
            // On trial: applied in memory only. The file keeps the previous config until the
            // admin confirms, so a restart during the trial window also rolls back.
            self.ctx
                .apply_config(ConfigPatch::new().with_firewall(candidate));
            let _ = self
                .ctx
                .bus()
                .publish(LanforgeEvent::Firewall(FirewallEvent::RulesetChanged));

            let deadline = Instant::now() + Duration::from_secs(u64::from(rollback_secs));
            self.ctx
                .set_firewall_transaction_rollback(&req.tx_id, deadline);

            // Spawn background auto-rollback worker
            let ctx = self.ctx.clone();
            let tx_id = req.tx_id.clone();
            tokio::spawn(async move {
                sleep(Duration::from_secs(u64::from(rollback_secs))).await;
                // If transaction is still active with this tx_id, rollback!
                if let Some(current_staged) = ctx.get_staged_firewall_transaction()
                    && current_staged.tx_id == tx_id
                {
                    tracing::warn!(
                        tx_id = %tx_id,
                        "Firewall transaction auto-rollback triggered after timeout without confirmation"
                    );
                    ctx.apply_config(ConfigPatch::new().with_firewall(previous));
                    let _ = ctx
                        .bus()
                        .publish(LanforgeEvent::Firewall(FirewallEvent::RulesetChanged));
                    let _ = ctx.clear_staged_firewall_transaction(Some(&tx_id));
                }
            });

            Response::FirewallCommit(Box::new(FirewallCommitResponse {
                success: true,
                message: format!(
                    "Candidate firewall rules applied with {rollback_secs}s auto-rollback window"
                ),
                auto_rollback_active: true,
                rollback_deadline_secs: Some(rollback_secs),
            }))
        } else {
            // Permanent commit without rollback
            let persisted = match self.persist_firewall(&candidate) {
                Ok(p) => p,
                Err(e) => return e.response_in("Firewall configuration not saved"),
            };
            self.ctx
                .apply_config(ConfigPatch::new().with_firewall(candidate));
            let _ = self.ctx.clear_staged_firewall_transaction(Some(&req.tx_id));

            Response::FirewallCommit(Box::new(FirewallCommitResponse {
                success: true,
                message: persisted.message("Firewall configuration"),
                auto_rollback_active: false,
                rollback_deadline_secs: None,
            }))
        }
    }

    pub async fn handle_firewall_confirm(&self, tx_id: String) -> Response {
        let Some(staged) = self
            .ctx
            .get_staged_firewall_transaction()
            .filter(|s| s.tx_id == tx_id)
        else {
            return Response::NotFound {
                error: format!("No active transaction found with ID '{tx_id}' to confirm"),
            };
        };
        // Saved before the transaction ends: if the file cannot take it, the trial stays
        // under its auto-rollback.
        if let Err(e) = self.persist_firewall(&staged.candidate_config) {
            return e.response_in(&format!(
                "Firewall transaction '{tx_id}' not confirmed, configuration not saved"
            ));
        }
        let Some(staged) = self.ctx.clear_staged_firewall_transaction(Some(&tx_id)) else {
            return Response::NotFound {
                error: format!("Firewall transaction '{tx_id}' expired before it was confirmed"),
            };
        };

        self.ctx
            .apply_config(ConfigPatch::new().with_firewall(staged.candidate_config));

        Response::Success(SimpleSuccess {
            message: format!("Firewall transaction '{tx_id}' confirmed permanently"),
        })
    }

    pub async fn handle_firewall_abort(&self, tx_id: String) -> Response {
        let Some(staged) = self.ctx.clear_staged_firewall_transaction(Some(&tx_id)) else {
            return Response::NotFound {
                error: format!("No active transaction found with ID '{tx_id}' to abort"),
            };
        };

        // If it had a previous config and was active with auto_rollback, revert immediately
        if staged.auto_rollback_deadline.is_some()
            && let Some(prev) = staged.previous_config
        {
            self.ctx
                .apply_config(ConfigPatch::new().with_firewall(prev));
            let _ = self
                .ctx
                .bus()
                .publish(LanforgeEvent::Firewall(FirewallEvent::RulesetChanged));
        }

        Response::Success(SimpleSuccess {
            message: format!("Firewall transaction '{tx_id}' aborted and discarded"),
        })
    }
}
