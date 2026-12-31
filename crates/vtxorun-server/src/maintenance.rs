use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

use crate::manager::{ConsolidationPolicy, SessionManager};
use crate::observability::ServerMetrics;

/// Default interval between background maintenance sweeps (60 seconds).
pub const DEFAULT_MAINTENANCE_INTERVAL_SECS: u64 = 60;
/// Default maximum number of sessions maintained concurrently per tick.
pub const DEFAULT_MAINTENANCE_CONCURRENCY: usize = 4;

/// Configuration for the background maintenance & vTXO consolidation loop.
#[derive(Debug, Clone)]
pub struct MaintenanceConfig {
    /// Interval between ticks. `Duration::ZERO` disables the background worker.
    pub interval: Duration,
    /// Maximum concurrent session wallets maintained per tick.
    pub max_concurrency: usize,
    /// Automatic vTXO consolidation thresholds.
    pub consolidation: ConsolidationPolicy,
    /// Emit structured JSON summary lines on stderr when activity or errors occur.
    pub json_logging: bool,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(DEFAULT_MAINTENANCE_INTERVAL_SECS),
            max_concurrency: DEFAULT_MAINTENANCE_CONCURRENCY,
            consolidation: ConsolidationPolicy::default(),
            json_logging: true,
        }
    }
}

impl MaintenanceConfig {
    /// Loads maintenance worker and consolidation settings from `VTXORUN_*` environment variables:
    /// - `VTXORUN_MAINTENANCE_INTERVAL_SECS` (default `60`; `0` disables background loop)
    /// - `VTXORUN_MAINTENANCE_CONCURRENCY` (default `4`)
    /// - `VTXORUN_CONSOLIDATE_VTXO_THRESHOLD` (default `8`)
    /// - `VTXORUN_CONSOLIDATE_MAX_EXIT_DEPTH` (default `12`)
    /// - `VTXORUN_LOG_FORMAT` (`off`/`none` disables stderr JSON logs)
    pub fn from_env() -> Result<Self, String> {
        let interval_secs = parse_env_u64("VTXORUN_MAINTENANCE_INTERVAL_SECS")?
            .unwrap_or(DEFAULT_MAINTENANCE_INTERVAL_SECS);
        let max_concurrency = parse_env_usize("VTXORUN_MAINTENANCE_CONCURRENCY")?
            .unwrap_or(DEFAULT_MAINTENANCE_CONCURRENCY)
            .max(1);
        let min_vtxo_count = parse_env_usize("VTXORUN_CONSOLIDATE_VTXO_THRESHOLD")?
            .unwrap_or(ConsolidationPolicy::default().min_vtxo_count);
        let max_exit_depth = parse_env_u16("VTXORUN_CONSOLIDATE_MAX_EXIT_DEPTH")?
            .unwrap_or(ConsolidationPolicy::default().max_exit_depth);
        let json_logging = !matches!(
            std::env::var("VTXORUN_LOG_FORMAT")
                .as_deref()
                .map(str::trim),
            Ok("off") | Ok("OFF") | Ok("none") | Ok("NONE")
        );

        Ok(Self {
            interval: Duration::from_secs(interval_secs),
            max_concurrency,
            consolidation: ConsolidationPolicy {
                min_vtxo_count,
                max_exit_depth,
            },
            json_logging,
        })
    }

    pub fn is_enabled(&self) -> bool {
        !self.interval.is_zero()
    }
}

/// Spawns the background maintenance Tokio task that periodically syncs non-closed sessions,
/// reconciles pending HTLCs, triggers threshold-based vTXO consolidation, settles drained
/// closing sessions, and updates Prometheus metrics until `shutdown` resolves.
pub fn spawn_maintenance_worker<F>(
    manager: Arc<SessionManager>,
    config: MaintenanceConfig,
    metrics: Arc<ServerMetrics>,
    shutdown: F,
) -> tokio::task::JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        if !config.is_enabled() {
            return;
        }
        let mut ticker = tokio::time::interval(config.interval);
        // Skip missed ticks rather than bursting if a tick takes longer than the interval.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so startup isn't delayed, then wait one full interval.
        ticker.tick().await;

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                _ = ticker.tick() => {
                    match manager
                        .run_maintenance_tick(config.consolidation, config.max_concurrency)
                        .await
                    {
                        Ok(report) => {
                            metrics.record_maintenance_tick(
                                report.sessions_synced,
                                report.sessions_skipped_busy,
                                report.consolidations_triggered,
                                report.recoveries_settled,
                                report.errors,
                            );
                            if config.json_logging
                                && (report.sessions_activated > 0
                                    || report.consolidations_triggered > 0
                                    || report.recoveries_settled > 0
                                    || report.errors > 0)
                            {
                                let ts = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let level = if report.errors > 0 { "warn" } else { "info" };
                                eprintln!(
                                    "{}",
                                    json!({
                                        "ts": ts,
                                        "level": level,
                                        "event": "maintenance_tick",
                                        "sessions_scanned": report.sessions_scanned,
                                        "sessions_synced": report.sessions_synced,
                                        "sessions_skipped_busy": report.sessions_skipped_busy,
                                        "sessions_activated": report.sessions_activated,
                                        "consolidations_triggered": report.consolidations_triggered,
                                        "recoveries_settled": report.recoveries_settled,
                                        "errors": report.errors,
                                    })
                                );
                            }
                        }
                        Err(err) => {
                            metrics.record_maintenance_tick(0, 0, 0, 0, 1);
                            if config.json_logging {
                                let ts = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "ts": ts,
                                        "level": "error",
                                        "event": "maintenance_tick_failed",
                                        "error": err.to_string(),
                                    })
                                );
                            }
                        }
                    }
                }
            }
        }
    })
}

fn parse_env_u64(name: &str) -> Result<Option<u64>, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|e| format!("invalid {name}='{raw}': {e}")),
        _ => Ok(None),
    }
}

fn parse_env_usize(name: &str) -> Result<Option<usize>, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(|e| format!("invalid {name}='{raw}': {e}")),
        _ => Ok(None),
    }
}

fn parse_env_u16(name: &str) -> Result<Option<u16>, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u16>()
            .map(Some)
            .map_err(|e| format!("invalid {name}='{raw}': {e}")),
        _ => Ok(None),
    }
}
