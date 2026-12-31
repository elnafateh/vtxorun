use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use vtxorun_core::OnchainCpfpInfo;
use vtxorun_store::StoreMetricsSnapshot;

/// Thread-safe runtime HTTP & security metrics exported at `GET /metrics`
/// in Prometheus text exposition format (`0.0.4`).
#[derive(Debug, Default)]
pub struct ServerMetrics {
    http_requests: Mutex<BTreeMap<(String, String, &'static str), u64>>,
    http_duration_us_sum: Mutex<BTreeMap<String, u64>>,
    http_duration_count: Mutex<BTreeMap<String, u64>>,
    auth_failures: Mutex<BTreeMap<&'static str, u64>>,
    rate_limited: Mutex<BTreeMap<&'static str, u64>>,
    http_timeouts: AtomicU64,
    maintenance_ticks: AtomicU64,
    maintenance_sessions_synced: AtomicU64,
    maintenance_sessions_skipped_busy: AtomicU64,
    maintenance_consolidations: AtomicU64,
    maintenance_recoveries_settled: AtomicU64,
    maintenance_errors: AtomicU64,
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_http_request(&self, method: &str, route: &str, status: u16, elapsed: Duration) {
        let status_class = match status {
            200..=299 => "2xx",
            300..=399 => "3xx",
            400..=499 => "4xx",
            500..=599 => "5xx",
            _ => "other",
        };
        {
            let mut map = self.http_requests.lock().unwrap_or_else(|e| e.into_inner());
            *map.entry((method.to_string(), route.to_string(), status_class))
                .or_insert(0) += 1;
        }
        let micros = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        {
            let mut sum = self
                .http_duration_us_sum
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *sum.entry(route.to_string()).or_insert(0) += micros;
        }
        {
            let mut cnt = self
                .http_duration_count
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cnt.entry(route.to_string()).or_insert(0) += 1;
        }
    }

    pub fn record_auth_failure(&self, reason: &'static str) {
        let mut map = self.auth_failures.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(reason).or_insert(0) += 1;
    }

    pub fn record_rate_limited(&self, bucket: &'static str) {
        let mut map = self.rate_limited.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(bucket).or_insert(0) += 1;
    }

    pub fn record_timeout(&self) {
        self.http_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_maintenance_tick(
        &self,
        sessions_synced: usize,
        sessions_skipped_busy: usize,
        consolidations_triggered: usize,
        recoveries_settled: usize,
        errors: usize,
    ) {
        self.maintenance_ticks.fetch_add(1, Ordering::Relaxed);
        self.maintenance_sessions_synced
            .fetch_add(sessions_synced as u64, Ordering::Relaxed);
        self.maintenance_sessions_skipped_busy
            .fetch_add(sessions_skipped_busy as u64, Ordering::Relaxed);
        self.maintenance_consolidations
            .fetch_add(consolidations_triggered as u64, Ordering::Relaxed);
        self.maintenance_recoveries_settled
            .fetch_add(recoveries_settled as u64, Ordering::Relaxed);
        self.maintenance_errors
            .fetch_add(errors as u64, Ordering::Relaxed);
    }

    /// Renders metrics in standard Prometheus `0.0.4` text format.
    pub fn render_prometheus(
        &self,
        store: &StoreMetricsSnapshot,
        cpfp: Option<&OnchainCpfpInfo>,
    ) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP vtxorun_http_requests_total Total HTTP requests handled.\n");
        out.push_str("# TYPE vtxorun_http_requests_total counter\n");
        {
            let map = self.http_requests.lock().unwrap_or_else(|e| e.into_inner());
            for ((method, route, status_class), count) in map.iter() {
                let _ = writeln!(
                    out,
                    "vtxorun_http_requests_total{{method=\"{}\",route=\"{}\",status_class=\"{}\"}} {}",
                    escape_label(method),
                    escape_label(route),
                    status_class,
                    count
                );
            }
        }

        out.push_str(
            "# HELP vtxorun_http_request_duration_seconds_sum Cumulative HTTP request duration in seconds.\n",
        );
        out.push_str("# TYPE vtxorun_http_request_duration_seconds_sum counter\n");
        {
            let sum = self
                .http_duration_us_sum
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (route, micros) in sum.iter() {
                let secs = (*micros as f64) / 1_000_000.0;
                let _ = writeln!(
                    out,
                    "vtxorun_http_request_duration_seconds_sum{{route=\"{}\"}} {:.6}",
                    escape_label(route),
                    secs
                );
            }
        }

        out.push_str(
            "# HELP vtxorun_http_request_duration_seconds_count Count of timed HTTP requests.\n",
        );
        out.push_str("# TYPE vtxorun_http_request_duration_seconds_count counter\n");
        {
            let cnt = self
                .http_duration_count
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (route, count) in cnt.iter() {
                let _ = writeln!(
                    out,
                    "vtxorun_http_request_duration_seconds_count{{route=\"{}\"}} {}",
                    escape_label(route),
                    count
                );
            }
        }

        out.push_str("# HELP vtxorun_http_auth_failures_total Rejected authentication attempts.\n");
        out.push_str("# TYPE vtxorun_http_auth_failures_total counter\n");
        {
            let map = self.auth_failures.lock().unwrap_or_else(|e| e.into_inner());
            for (reason, count) in map.iter() {
                let _ = writeln!(
                    out,
                    "vtxorun_http_auth_failures_total{{reason=\"{reason}\"}} {count}"
                );
            }
        }

        out.push_str("# HELP vtxorun_http_rate_limited_total Requests rejected with HTTP 429.\n");
        out.push_str("# TYPE vtxorun_http_rate_limited_total counter\n");
        {
            let map = self.rate_limited.lock().unwrap_or_else(|e| e.into_inner());
            for (bucket, count) in map.iter() {
                let _ = writeln!(
                    out,
                    "vtxorun_http_rate_limited_total{{bucket=\"{bucket}\"}} {count}"
                );
            }
        }

        out.push_str("# HELP vtxorun_http_timeouts_total Requests terminated with HTTP 504.\n");
        out.push_str("# TYPE vtxorun_http_timeouts_total counter\n");
        let _ = writeln!(
            out,
            "vtxorun_http_timeouts_total {}",
            self.http_timeouts.load(Ordering::Relaxed)
        );

        out.push_str("# HELP vtxorun_sessions_total Current sessions grouped by status.\n");
        out.push_str("# TYPE vtxorun_sessions_total gauge\n");
        for (status, count) in &store.sessions_by_status {
            let _ = writeln!(
                out,
                "vtxorun_sessions_total{{status=\"{}\"}} {}",
                escape_label(status),
                count
            );
        }

        out.push_str("# HELP vtxorun_sessions_cap_sats_total Sum of session spending caps in sats.\n");
        out.push_str("# TYPE vtxorun_sessions_cap_sats_total gauge\n");
        let _ = writeln!(out, "vtxorun_sessions_cap_sats_total {}", store.total_cap_sats);

        out.push_str(
            "# HELP vtxorun_sessions_spent_sats_total Cumulative spent sats across all sessions.\n",
        );
        out.push_str("# TYPE vtxorun_sessions_spent_sats_total gauge\n");
        let _ = writeln!(
            out,
            "vtxorun_sessions_spent_sats_total {}",
            store.total_spent_sats
        );

        out.push_str(
            "# HELP vtxorun_sessions_reserved_sats_total Currently reserved in-flight sats.\n",
        );
        out.push_str("# TYPE vtxorun_sessions_reserved_sats_total gauge\n");
        let _ = writeln!(
            out,
            "vtxorun_sessions_reserved_sats_total {}",
            store.total_reserved_sats
        );

        out.push_str(
            "# HELP vtxorun_inflight_operations_total Currently open in-flight crash-journal rows.\n",
        );
        out.push_str("# TYPE vtxorun_inflight_operations_total gauge\n");
        let _ = writeln!(
            out,
            "vtxorun_inflight_operations_total {}",
            store.inflight_operations_count
        );

        out.push_str(
            "# HELP vtxorun_policy_decisions_total Persisted policy decisions by action and outcome.\n",
        );
        out.push_str("# TYPE vtxorun_policy_decisions_total counter\n");
        for (action, outcome, count) in &store.decisions_by_action_outcome {
            let _ = writeln!(
                out,
                "vtxorun_policy_decisions_total{{action=\"{}\",outcome=\"{}\"}} {}",
                escape_label(action),
                escape_label(outcome),
                count
            );
        }

        if let Some(info) = cpfp {
            out.push_str(
                "# HELP vtxorun_onchain_cpfp_balance_sats Shared on-chain CPFP wallet balance in sats.\n",
            );
            out.push_str("# TYPE vtxorun_onchain_cpfp_balance_sats gauge\n");
            let _ = writeln!(out, "vtxorun_onchain_cpfp_balance_sats {}", info.balance_sats);
        }

        out.push_str("# HELP vtxorun_maintenance_ticks_total Completed background maintenance ticks.\n");
        out.push_str("# TYPE vtxorun_maintenance_ticks_total counter\n");
        let _ = writeln!(
            out,
            "vtxorun_maintenance_ticks_total {}",
            self.maintenance_ticks.load(Ordering::Relaxed)
        );

        out.push_str("# HELP vtxorun_maintenance_sessions_synced_total Sessions synced by background maintenance.\n");
        out.push_str("# TYPE vtxorun_maintenance_sessions_synced_total counter\n");
        let _ = writeln!(
            out,
            "vtxorun_maintenance_sessions_synced_total {}",
            self.maintenance_sessions_synced.load(Ordering::Relaxed)
        );

        out.push_str("# HELP vtxorun_maintenance_sessions_skipped_busy_total Sessions skipped by maintenance because a live operation held the session lock.\n");
        out.push_str("# TYPE vtxorun_maintenance_sessions_skipped_busy_total counter\n");
        let _ = writeln!(
            out,
            "vtxorun_maintenance_sessions_skipped_busy_total {}",
            self.maintenance_sessions_skipped_busy.load(Ordering::Relaxed)
        );

        out.push_str("# HELP vtxorun_consolidations_triggered_total Automatic vTXO consolidation rounds triggered.\n");
        out.push_str("# TYPE vtxorun_consolidations_triggered_total counter\n");
        let _ = writeln!(
            out,
            "vtxorun_consolidations_triggered_total {}",
            self.maintenance_consolidations.load(Ordering::Relaxed)
        );

        out.push_str("# HELP vtxorun_maintenance_recoveries_settled_total Closing sessions settled to CLOSED by background maintenance.\n");
        out.push_str("# TYPE vtxorun_maintenance_recoveries_settled_total counter\n");
        let _ = writeln!(
            out,
            "vtxorun_maintenance_recoveries_settled_total {}",
            self.maintenance_recoveries_settled.load(Ordering::Relaxed)
        );

        out.push_str("# HELP vtxorun_maintenance_errors_total Background maintenance errors encountered.\n");
        out.push_str("# TYPE vtxorun_maintenance_errors_total counter\n");
        let _ = writeln!(
            out,
            "vtxorun_maintenance_errors_total {}",
            self.maintenance_errors.load(Ordering::Relaxed)
        );

        out
    }
}

/// Emits a structured single-line JSON audit log entry to stderr.
/// Never logs headers, tokens, signatures, preimages, or request/response bodies.
pub fn emit_http_json_log(method: &str, route: &str, status: u16, elapsed: Duration) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let level = if status >= 500 {
        "error"
    } else if status == 401 || status == 403 || status == 429 {
        "warn"
    } else {
        "info"
    };
    let line = json!({
        "ts": ts,
        "level": level,
        "event": "http_request",
        "method": method,
        "route": route,
        "status": status,
        "latency_ms": elapsed.as_millis() as u64,
    });
    eprintln!("{line}");
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
