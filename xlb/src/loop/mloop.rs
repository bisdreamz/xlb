use crate::r#loop::cleanup::{CleanupSummary, prune_orphaned_or_closed};
use crate::r#loop::metrics::Metrics;
use crate::r#loop::utils;
use crate::r#loop::utils::{DataplaneErrorCounts, HandshakeLatencySummary, LbFlowStats};
use crate::metrics;
use crate::provider::{BackendProvider, hosts_to_backends_with_routes};
use crate::status::StatusState;
use crate::steering::{SteeringPolicy, SteeringTrafficSnapshot};
use crate::system::ResourceSampler;
use anyhow::{Context, Result, anyhow};
use aya::maps::{Array, HashMap, MapData, PerCpuArray};
use log::{debug, trace, warn};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio::time::interval;
use xlb_common::consts;
use xlb_common::types::{Backend, Flow, FlowKeyV4};

pub struct MaintenanceLoopHandle {
    shutdown: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

/// eBPF maps owned and periodically reconciled by the maintenance loop.
pub struct MaintenanceMaps {
    pub backends: Array<MapData, Backend>,
    pub backend_state: Array<MapData, u32>,
    pub flows: HashMap<MapData, FlowKeyV4, Flow>,
    pub flow_pair_invariants: PerCpuArray<MapData, u64>,
    pub dataplane_errors: PerCpuArray<MapData, u64>,
    pub handshake_latency_hist: PerCpuArray<MapData, u64>,
}

impl MaintenanceLoopHandle {
    pub async fn wait_for_unexpected_exit(&mut self) -> Result<()> {
        let result = self
            .task
            .as_mut()
            .ok_or_else(|| anyhow!("Maintenance loop task has already been joined"))?
            .await;
        self.task.take();

        match result {
            Ok(()) => Err(anyhow!("Maintenance loop stopped unexpectedly")),
            Err(error) => Err(error).context("Maintenance loop task failed"),
        }
    }

    pub fn request_stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    pub async fn shutdown(mut self, timeout: Duration) -> Result<()> {
        self.request_stop();
        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(timeout, &mut task).await {
                Ok(result) => result.context("Maintenance loop task failed")?,
                Err(_) => {
                    task.abort();
                    match task.await {
                        Ok(()) => {}
                        Err(error) if error.is_cancelled() => {}
                        Err(error) => return Err(error).context("Maintenance loop task failed"),
                    }
                }
            }
        }
        Ok(())
    }
}

pub struct MaintenanceLoop {
    shutdown: OnceLock<Arc<AtomicBool>>,
    /// Provider of backends
    provider: Arc<dyn BackendProvider>,
    /// Double-buffered eBPF backend table (`2 * MAX_BACKENDS` entries)
    ebpf_backends: Array<MapData, Backend>,
    /// Atomic `(active_bank << 16) | count` published to XDP after writing the inactive bank
    ebpf_backend_state: Array<MapData, u32>,
    /// Currently active bank (`0` or `1`) in `ebpf_backends`
    active_bank: u32,
    /// Control-plane steering policy producing per-backend load scores
    steering: Box<dyn SteeringPolicy>,
    /// Live map of connection flows, see ['Flow']
    ebpf_flows: HashMap<MapData, FlowKeyV4, Flow>,
    /// Per-CPU count of flow-pair invariant repairs performed in eBPF.
    flow_pair_invariants: PerCpuArray<MapData, u64>,
    /// Per-CPU dataplane drop/error counters indexed by `consts::DATAPLANE_ERR_*`.
    dataplane_errors: PerCpuArray<MapData, u64>,
    /// Last cumulative dataplane error totals used to emit metric deltas.
    last_dataplane_errors: DataplaneErrorCounts,
    /// Per-CPU log2 microsecond histogram of passive backend TCP handshake latency.
    handshake_latency_hist: PerCpuArray<MapData, u64>,
    /// Last cumulative bucket counts for `handshake_latency_hist`.
    last_handshake_hist: [u64; consts::HANDSHAKE_HIST_BUCKETS as usize],
    /// Monotonic timestamp of the last complete `handshake_latency_hist` sample.
    last_handshake_hist_ns: u64,
    /// If a flow is active longer than this TTL it is considered
    /// to be an orpaned connection (closed w/o fin or rst)
    orphan_ttl: Duration,
    /// Duration we await post a TCP flow side's FIN
    /// event for time_wait to allow grace period for
    /// full closure
    tcp_time_wait_ttl: Duration,
    /// Timestamp (monotonic ns) of the last run,
    /// used as a filter for identifying recent events
    /// such as new conns or closures
    last_run_ns: u64,
    /// Last cumulative dataplane invariant count used to emit metric deltas.
    last_flow_pair_invariants: u64,
    /// Per-flow tracking for delta calculations:
    /// `flow_key -> (pair_tag, bytes, packets, observed_at_ns)`.
    /// Matching `pair_tag` prevents reused NAT ports / tuples from subtracting
    /// a dead connection's counters, and per-flow timestamps normalize deltas
    /// across partial scans.
    prev_flow_stats: std::collections::HashMap<FlowKeyV4, (u32, u64, u64, u64)>,
    /// Configured `FLOW_MAP` capacity used to bound raw iterator steps per scan.
    max_active_flows: u32,
    /// Samples the bounded resources used by this XLB instance.
    resource_sampler: ResourceSampler,
    /// Suppresses repeated warnings while flow-map iteration remains incomplete.
    flow_iteration_error_reported: bool,
    /// Latest operational snapshot exposed by the admin API.
    status: Arc<StatusState>,
}

impl MaintenanceLoop {
    pub fn new(
        provider: Arc<dyn BackendProvider>,
        maps: MaintenanceMaps,
        orphan_ttl: Duration,
        tcp_time_wait_ttl: Duration,
        attached_interfaces: Vec<String>,
        network_capacity_mbps: Option<u64>,
        max_active_flows: u32,
        steering: Box<dyn SteeringPolicy>,
        status: Arc<StatusState>,
    ) -> Self {
        let MaintenanceMaps {
            backends,
            backend_state,
            flows,
            flow_pair_invariants,
            dataplane_errors,
            handshake_latency_hist,
        } = maps;
        Self {
            shutdown: OnceLock::new(),
            provider,
            ebpf_backends: backends,
            ebpf_backend_state: backend_state,
            active_bank: 0,
            steering,
            ebpf_flows: flows,
            flow_pair_invariants,
            dataplane_errors,
            last_dataplane_errors: DataplaneErrorCounts::default(),
            handshake_latency_hist,
            last_handshake_hist: [0u64; consts::HANDSHAKE_HIST_BUCKETS as usize],
            last_handshake_hist_ns: 0,
            orphan_ttl,
            tcp_time_wait_ttl,
            last_run_ns: 0,
            last_flow_pair_invariants: 0,
            prev_flow_stats: std::collections::HashMap::new(),
            max_active_flows,
            resource_sampler: ResourceSampler::new(
                attached_interfaces,
                network_capacity_mbps,
                max_active_flows,
            ),
            flow_iteration_error_reported: false,
            status,
        }
    }

    fn shutdown_requested(&self) -> bool {
        self.shutdown
            .get()
            .expect("Failed to get shutdown flag")
            .load(Ordering::Relaxed)
    }

    async fn run(&mut self) {
        let new_hosts = self.provider.get_backends();
        let mut new_backends = hosts_to_backends_with_routes(&new_hosts).await;
        // Capture the flow-scan timestamp *after* route resolution so variable
        // route lookup latency does not distort PPS / bandwidth deltas.
        let now_ns = utils::monotonic_now_ns();

        if new_backends.len() > consts::MAX_BACKENDS as usize {
            warn!(
                "More backends than allowed ({}); ignoring {} excess backend(s)",
                consts::MAX_BACKENDS,
                new_backends.len() - consts::MAX_BACKENDS as usize
            );
            new_backends.truncate(consts::MAX_BACKENDS as usize);
        }

        if new_backends.is_empty() {
            log::warn!("No backends available - all new connections will be dropped");
        }

        let mut flow_iteration_errors = 0u64;
        let mut first_flow_iteration_error = None;
        let mut flow_iteration_truncated = false;
        // Bound raw iterator steps so heavy concurrent XDP deletion churn
        // (`BPF_MAP_GET_NEXT_KEY` restarts) can never stall the maintenance loop.
        let max_scan_steps = (self.max_active_flows as usize).saturating_mul(2).max(2_048);
        let mut scanned_steps = 0usize;
        let flows = self.ebpf_flows.iter().take_while(|_| {
            if scanned_steps >= max_scan_steps {
                flow_iteration_truncated = true;
                return false;
            }
            scanned_steps += 1;
            true
        }).filter_map(|entry| match entry {
            Ok(entry) => Some(entry),
            Err(error) => {
                flow_iteration_errors = flow_iteration_errors.saturating_add(1);
                if first_flow_iteration_error.is_none() {
                    first_flow_iteration_error = Some(error.to_string());
                }
                None
            }
        });
        let (mut stats, new_prev_flow_stats) = utils::aggregate_flow_stats(
            self.last_run_ns,
            flows,
            &self.prev_flow_stats,
            &self.orphan_ttl,
            now_ns,
        );

        stats.flow_map_complete = flow_iteration_errors == 0 && !flow_iteration_truncated;
        if flow_iteration_errors > 0 && !self.flow_iteration_error_reported {
            warn!(
                "Flow-map iteration was incomplete (errors={}, first={}); suppressing flow-map and combined resource utilization until recovery",
                flow_iteration_errors,
                first_flow_iteration_error.as_deref().unwrap_or("unknown")
            );
            self.flow_iteration_error_reported = true;
        } else if flow_iteration_errors == 0 && self.flow_iteration_error_reported {
            log::info!("Flow-map iteration recovered");
            self.flow_iteration_error_reported = false;
        }

        stats.available_backends = new_backends.len() as u32;
        stats.resource_utilization = self.resource_sampler.sample(
            stats.flow_map_entries,
            stats.max_nat_port_conns,
            stats.flow_map_complete,
        );

        // On a complete scan, replace the baseline so closed flows are pruned.
        // On a partial scan, merge observed entries while preserving unseen
        // flows so they do not inject lifetime packet totals as a fake PPS
        // spike on the next complete scan.
        if stats.flow_map_complete {
            self.prev_flow_stats = new_prev_flow_stats;
        } else {
            self.prev_flow_stats.extend(new_prev_flow_stats);
        }

        let traffic = SteeringTrafficSnapshot {
            flow_map_complete: stats.flow_map_complete,
            pps_by_backend: stats
                .backends
                .iter()
                .map(|(&ip, agg)| {
                    (
                        ip,
                        agg.to_server.packets_per_second + agg.to_client.packets_per_second,
                    )
                })
                .collect(),
        };
        let loads = self
            .steering
            .compute_loads(&new_backends, &traffic, Instant::now());
        for (backend, load) in new_backends.iter_mut().zip(loads) {
            backend.effective_load = load;
        }

        // Double-buffer backend publication: write the entire inactive bank,
        // then atomically flip `(bank, count)` in `BACKEND_STATE`. XDP reads
        // only the active bank, eliminating torn `Backend` reads and scale-down
        // zeroed-slot races.
        let next_bank = 1 - self.active_bank;
        let bank_offset = next_bank * consts::MAX_BACKENDS;
        for (i, backend) in new_backends.iter().enumerate() {
            self.ebpf_backends
                .set(bank_offset + i as u32, backend, 0)
                .expect("Failed to set backend entry");
        }

        let new_count = new_backends.len() as u32;
        let packed = consts::pack_backend_state(next_bank, new_count);
        self.ebpf_backend_state
            .set(0, packed, 0)
            .expect("Failed to set backend state");
        self.active_bank = next_bank;
        trace!("Updated {} backends (bank={})", new_backends.len(), next_bank);

        let cleanup = prune_orphaned_or_closed(
            &mut self.ebpf_flows,
            now_ns,
            self.last_run_ns,
            &self.orphan_ttl,
            &self.tcp_time_wait_ttl,
        );

        metrics::record_connections_orphaned(cleanup.orphans);
        let dataplane_invariants = match self.flow_pair_invariants.get(&0, 0) {
            Ok(values) => {
                let total = values
                    .iter()
                    .fold(0u64, |sum, count| sum.saturating_add(*count));
                let delta = total.saturating_sub(self.last_flow_pair_invariants);
                self.last_flow_pair_invariants = total;
                delta
            }
            Err(err) => {
                warn!("Failed to read dataplane flow-pair invariant counter: {err}");
                0
            }
        };
        let invariant_violations = cleanup
            .invariant_violations
            .saturating_add(dataplane_invariants);
        if invariant_violations > 0 {
            warn!(
                "Detected {} flow-pair invariant violation observation(s) this interval",
                invariant_violations
            );
            metrics::record_flow_pair_invariant_violations(invariant_violations);
        }

        let sampled_errors = read_dataplane_errors(&self.dataplane_errors);
        let (err_totals, err_delta) =
            merge_dataplane_errors(self.last_dataplane_errors, sampled_errors);
        self.last_dataplane_errors = err_totals;
        stats.dataplane_error_totals = err_totals;
        metrics::record_dataplane_errors(err_delta);
        if err_delta.map_insert_failed > 0 || err_delta.no_ephemeral_ports > 0 {
            warn!(
                "Dataplane flow-installation errors this interval: map_insert_failed={} no_ephemeral_ports={} no_backends={} other={}",
                err_delta.map_insert_failed,
                err_delta.no_ephemeral_ports,
                err_delta.no_backends,
                err_delta.other
            );
        }

        let sampled_hist = read_handshake_histogram(&self.handshake_latency_hist);
        let hist_elapsed_ns = if self.last_handshake_hist_ns > 0 {
            now_ns.saturating_sub(self.last_handshake_hist_ns)
        } else {
            now_ns.saturating_sub(self.last_run_ns)
        };
        let hist_elapsed_secs = if hist_elapsed_ns > 0 {
            hist_elapsed_ns as f64 / 1_000_000_000.0
        } else {
            1.0
        };
        let (next_hist, hist_complete, hist_summary) =
            merge_handshake_histogram(&self.last_handshake_hist, &sampled_hist, hist_elapsed_secs);
        self.last_handshake_hist = next_hist;
        if hist_complete {
            self.last_handshake_hist_ns = now_ns;
        }
        stats.handshake_latency = hist_summary;

        apply_orphan_cleanup_stats(&mut stats, &cleanup);

        // Readiness describes the backend set actually committed to the BPF
        // map, never the candidate set observed before reconciliation.
        self.status.publish(
            &stats,
            &new_hosts,
            &new_backends,
            self.provider.is_healthy(),
        );
        log_pretty_stats(&stats);
        metrics::log_metrics(&stats, &new_hosts);

        self.last_run_ns = now_ns;
    }

    pub fn start(mut self, tick: Duration) -> MaintenanceLoopHandle {
        // build new index of ip -> Backend entry with updated
        // stats sourced from the flowmap. Then diff against
        // the prior snapshot to calculate stats deltas. Finally,
        // update the ebpf backends map with the new values
        let shutdown = Arc::new(AtomicBool::new(false));
        self.shutdown
            .set(shutdown.clone())
            .expect("Failed to set shutdown flag, already started?");

        let mut ticker = interval(Duration::from_secs(tick.as_secs()));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let task = tokio::spawn(async move {
            loop {
                ticker.tick().await;
                if self.shutdown_requested() {
                    break;
                }

                self.run().await;

                if self.shutdown_requested() {
                    break;
                }
            }
        });

        MaintenanceLoopHandle {
            shutdown,
            task: Some(task),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SampledDataplaneErrors {
    map_insert_failed: Option<u64>,
    no_ephemeral_ports: Option<u64>,
    no_backends: Option<u64>,
    other: Option<u64>,
}

fn read_dataplane_errors(map: &PerCpuArray<MapData, u64>) -> SampledDataplaneErrors {
    let sum_bucket = |bucket: u32| -> Option<u64> {
        match map.get(&bucket, 0) {
            Ok(values) => Some(
                values
                    .iter()
                    .fold(0u64, |sum, count| sum.saturating_add(*count)),
            ),
            Err(err) => {
                warn!("Failed to read dataplane error bucket {bucket}: {err}");
                None
            }
        }
    };

    SampledDataplaneErrors {
        map_insert_failed: sum_bucket(consts::DATAPLANE_ERR_MAP_INSERT_FAILED),
        no_ephemeral_ports: sum_bucket(consts::DATAPLANE_ERR_NO_EPHEMERAL_PORTS),
        no_backends: sum_bucket(consts::DATAPLANE_ERR_NO_BACKENDS),
        other: sum_bucket(consts::DATAPLANE_ERR_OTHER),
    }
}

/// Advance cumulative totals and emit per-interval deltas, retaining the prior
/// baseline (delta 0) for any bucket whose BPF read transiently failed.
fn merge_dataplane_errors(
    prev: DataplaneErrorCounts,
    sampled: SampledDataplaneErrors,
) -> (DataplaneErrorCounts, DataplaneErrorCounts) {
    let step = |prev_val: u64, next: Option<u64>| match next {
        Some(val) => (val, val.saturating_sub(prev_val)),
        None => (prev_val, 0),
    };
    let (map_insert_failed, d_map) = step(prev.map_insert_failed, sampled.map_insert_failed);
    let (no_ephemeral_ports, d_ports) = step(prev.no_ephemeral_ports, sampled.no_ephemeral_ports);
    let (no_backends, d_backends) = step(prev.no_backends, sampled.no_backends);
    let (other, d_other) = step(prev.other, sampled.other);
    (
        DataplaneErrorCounts {
            map_insert_failed,
            no_ephemeral_ports,
            no_backends,
            other,
        },
        DataplaneErrorCounts {
            map_insert_failed: d_map,
            no_ephemeral_ports: d_ports,
            no_backends: d_backends,
            other: d_other,
        },
    )
}

fn read_handshake_histogram(
    map: &PerCpuArray<MapData, u64>,
) -> [Option<u64>; consts::HANDSHAKE_HIST_BUCKETS as usize] {
    let mut out = [None; consts::HANDSHAKE_HIST_BUCKETS as usize];
    for (bucket, slot) in out.iter_mut().enumerate() {
        match map.get(&(bucket as u32), 0) {
            Ok(values) => {
                *slot = Some(
                    values
                        .iter()
                        .fold(0u64, |sum, count| sum.saturating_add(*count)),
                );
            }
            Err(err) => {
                warn!("Failed to read handshake histogram bucket {bucket}: {err}");
            }
        }
    }
    out
}

/// Convert a log2 microsecond bucket index into its midpoint in milliseconds.
/// Bucket `0` is `[0, 2µs)`, bucket `k >= 1` is `[2^k µs, 2^(k+1) µs)`.
fn handshake_bucket_midpoint_ms(bucket: usize) -> f64 {
    if bucket == 0 {
        return 0.001; // 1 µs
    }
    let low_us = (1u64 << bucket) as f64;
    let high_us = (1u64 << (bucket + 1)) as f64;
    ((low_us + high_us) * 0.5) / 1_000.0
}

fn histogram_quantile_ms(
    deltas: &[u64; consts::HANDSHAKE_HIST_BUCKETS as usize],
    total: u64,
    q: f64,
) -> Option<f64> {
    if total == 0 {
        return None;
    }
    let target = ((total as f64) * q).ceil().max(1.0) as u64;
    let mut running = 0u64;
    for (bucket, &count) in deltas.iter().enumerate() {
        running = running.saturating_add(count);
        if running >= target {
            return Some(handshake_bucket_midpoint_ms(bucket));
        }
    }
    Some(handshake_bucket_midpoint_ms(deltas.len() - 1))
}

fn merge_handshake_histogram(
    prev: &[u64; consts::HANDSHAKE_HIST_BUCKETS as usize],
    sampled: &[Option<u64>; consts::HANDSHAKE_HIST_BUCKETS as usize],
    elapsed_secs: f64,
) -> (
    [u64; consts::HANDSHAKE_HIST_BUCKETS as usize],
    bool,
    HandshakeLatencySummary,
) {
    // Require a complete read of all buckets before advancing the baseline or
    // computing quantiles, so a transient bucket error cannot skew either this
    // tick or the recovery tick.
    if sampled.iter().any(Option::is_none) {
        let total_samples = prev.iter().fold(0u64, |sum, c| sum.saturating_add(*c));
        return (
            *prev,
            false,
            HandshakeLatencySummary {
                p50_ms: None,
                p95_ms: None,
                p99_ms: None,
                samples: 0,
                samples_per_second: 0.0,
                samples_total: total_samples,
            },
        );
    }

    let mut next = *prev;
    let mut deltas = [0u64; consts::HANDSHAKE_HIST_BUCKETS as usize];
    let mut interval_samples = 0u64;
    let mut total_samples = 0u64;

    for i in 0..consts::HANDSHAKE_HIST_BUCKETS as usize {
        let val = sampled[i].unwrap_or(prev[i]);
        let delta = val.saturating_sub(prev[i]);
        next[i] = val;
        deltas[i] = delta;
        interval_samples = interval_samples.saturating_add(delta);
        total_samples = total_samples.saturating_add(next[i]);
    }

    let denom = if elapsed_secs.is_finite() && elapsed_secs > 0.0 {
        elapsed_secs
    } else {
        1.0
    };
    let summary = HandshakeLatencySummary {
        p50_ms: histogram_quantile_ms(&deltas, interval_samples, 0.50),
        p95_ms: histogram_quantile_ms(&deltas, interval_samples, 0.95),
        p99_ms: histogram_quantile_ms(&deltas, interval_samples, 0.99),
        samples: interval_samples,
        samples_per_second: interval_samples as f64 / denom,
        samples_total: total_samples,
    };
    (next, true, summary)
}

fn apply_orphan_cleanup_stats(stats: &mut LbFlowStats, cleanup: &CleanupSummary) {
    stats.totals.to_client.orphaned_conns = 0;
    for backend in stats.backends.values_mut() {
        backend.to_server.orphaned_conns = 0;
        backend.to_client.orphaned_conns = 0;
    }

    stats.totals.to_server.orphaned_conns = u32::try_from(cleanup.orphans).unwrap_or(u32::MAX);
    for (backend_ip, orphans) in &cleanup.orphans_by_backend {
        stats
            .backends
            .entry(*backend_ip)
            .or_default()
            .to_server
            .orphaned_conns = u32::try_from(*orphans).unwrap_or(u32::MAX);
    }
}

fn format_pretty_metrics(metrics: &Metrics) -> String {
    let total_closed = metrics.closed_fin_by_client
        + metrics.closed_fin_by_server
        + metrics.closed_rsts_by_client
        + metrics.closed_rsts_by_server;
    let total_fin = metrics.closed_fin_by_client + metrics.closed_fin_by_server;
    let total_rst_by_side = metrics.closed_rsts_by_client + metrics.closed_rsts_by_server;

    format!(
        "pps={:.0} mbps={:.2} active={} new={} closed={} (fin={} rst={} orphans={})",
        metrics.packets_per_second,
        metrics.bandwidth_mbps,
        metrics.active_conns,
        metrics.new_conns,
        total_closed,
        total_fin,
        total_rst_by_side,
        metrics.orphaned_conns
    )
}

fn log_pretty_stats(stats: &LbFlowStats) {
    debug!("Load Balancer Stats:");
    debug!(
        "\tInbound  (ToServer): {}",
        format_pretty_metrics(&stats.totals.to_server)
    );
    debug!(
        "\tOutbound (ToClient): {}",
        format_pretty_metrics(&stats.totals.to_client)
    );
    debug!(
        "\tActive Clients: {} | Available Backends: {}",
        stats.totals.client_set.len(),
        stats.available_backends
    );

    if let Some(overall) = stats.resource_utilization.overall_percent {
        debug!(
            "\tResource Utilization: overall={:.1}% cpu={:.1}% (host={:.1}% process={:.1}%) network={:.1}% flow_map={:.1}% ({} entries)",
            overall,
            stats.resource_utilization.cpu_percent.unwrap_or_default(),
            stats
                .resource_utilization
                .host_cpu_percent
                .unwrap_or_default(),
            stats
                .resource_utilization
                .process_cpu_percent
                .unwrap_or_default(),
            stats
                .resource_utilization
                .network_percent
                .unwrap_or_default(),
            stats
                .resource_utilization
                .flow_map_percent
                .unwrap_or_default(),
            stats.flow_map_entries
        );
    } else {
        debug!(
            "\tResource Utilization incomplete: host_cpu={:?}% process_cpu={:?}% network={:?}% flow_map={:?}% (complete={})",
            stats.resource_utilization.host_cpu_percent,
            stats.resource_utilization.process_cpu_percent,
            stats.resource_utilization.network_percent,
            stats.resource_utilization.flow_map_percent,
            stats.flow_map_complete
        );
    }

    if !stats.backends.is_empty() {
        debug!("\tPer-Backend:");

        for (backend_ip, backend_stats) in stats.backends.iter() {
            let ip_str = utils::format_ip(*backend_ip);
            debug!("\t\t{} clients={}", ip_str, backend_stats.client_set.len());
            debug!(
                "\t\t\tRX (Inbound):  {}",
                format_pretty_metrics(&backend_stats.to_server)
            );
            debug!(
                "\t\t\tTX (Outbound): {}",
                format_pretty_metrics(&backend_stats.to_client)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn maintenance_exit_before_shutdown_is_fatal() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(async {});
        let mut handle = MaintenanceLoopHandle {
            shutdown,
            task: Some(task),
        };

        let error = handle
            .wait_for_unexpected_exit()
            .await
            .expect_err("an unrequested maintenance exit must stop XLB");
        assert!(error.to_string().contains("stopped unexpectedly"));
        handle
            .shutdown(Duration::from_secs(1))
            .await
            .expect("join maintenance task");
    }

    #[test]
    fn cleanup_results_replace_directional_orphan_estimates() {
        let backend_ip = u128::from(0x0a00_0001_u32);
        let mut stats = LbFlowStats::default();
        stats.totals.to_server.orphaned_conns = 7;
        stats.totals.to_client.orphaned_conns = 5;
        stats
            .backends
            .entry(backend_ip)
            .or_default()
            .to_client
            .orphaned_conns = 3;
        let mut cleanup = CleanupSummary::default();
        cleanup.orphans = 2;
        cleanup.orphans_by_backend.insert(backend_ip, 2);

        apply_orphan_cleanup_stats(&mut stats, &cleanup);

        assert_eq!(stats.totals.to_server.orphaned_conns, 2);
        assert_eq!(stats.totals.to_client.orphaned_conns, 0);
        assert_eq!(stats.backends[&backend_ip].to_server.orphaned_conns, 2);
        assert_eq!(stats.backends[&backend_ip].to_client.orphaned_conns, 0);
    }

    #[test]
    fn merge_dataplane_errors_retains_baseline_on_transient_read_failure() {
        let prev = DataplaneErrorCounts {
            map_insert_failed: 10,
            no_ephemeral_ports: 25,
            no_backends: 3,
            other: 1,
        };
        let sampled = SampledDataplaneErrors {
            map_insert_failed: None,
            no_ephemeral_ports: Some(30),
            no_backends: None,
            other: Some(1),
        };
        let (totals, delta) = merge_dataplane_errors(prev, sampled);
        assert_eq!(totals.map_insert_failed, 10);
        assert_eq!(delta.map_insert_failed, 0);
        assert_eq!(totals.no_ephemeral_ports, 30);
        assert_eq!(delta.no_ephemeral_ports, 5);
        assert_eq!(totals.no_backends, 3);
        assert_eq!(delta.no_backends, 0);
        assert_eq!(totals.other, 1);
        assert_eq!(delta.other, 0);
    }

    #[test]
    fn merge_handshake_histogram_computes_quantiles_and_suppresses_partial_reads() {
        let prev = [0u64; consts::HANDSHAKE_HIST_BUCKETS as usize];
        let mut partial = [Some(0u64); consts::HANDSHAKE_HIST_BUCKETS as usize];
        partial[9] = Some(50);
        partial[12] = None; // transient read error suppresses quantiles and holds baseline
        let (held, partial_ok, partial_summary) = merge_handshake_histogram(&prev, &partial, 1.0);
        assert!(!partial_ok);
        assert_eq!(held, prev);
        assert_eq!(partial_summary.p50_ms, None);
        assert_eq!(partial_summary.samples, 0);

        let mut complete = [Some(0u64); consts::HANDSHAKE_HIST_BUCKETS as usize];
        complete[9] = Some(50); // [512us, 1024us) -> midpoint 0.768ms
        complete[10] = Some(45); // [1024us, 2048us) -> midpoint 1.536ms
        complete[11] = Some(5); // [2048us, 4096us) -> midpoint 3.072ms

        let (next, ok, summary) = merge_handshake_histogram(&held, &complete, 2.0);
        assert!(ok);
        assert_eq!(summary.samples, 100);
        assert_eq!(summary.samples_per_second, 50.0);
        assert_eq!(summary.samples_total, 100);
        assert_eq!(summary.p50_ms, Some(0.768));
        assert_eq!(summary.p95_ms, Some(1.536));
        assert_eq!(summary.p99_ms, Some(3.072));
        assert_eq!(next[9], 50);
    }
}
