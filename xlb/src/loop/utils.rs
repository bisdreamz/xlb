use crate::r#loop::metrics::Metrics;
use crate::system::ResourceUtilization;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use xlb_common::consts;
use xlb_common::types::FlowDirection::ToClient;
use xlb_common::types::{Flow, FlowDirection, FlowKeyV4};

/// Convert a log2 microsecond bucket index into its midpoint in milliseconds.
/// Bucket `0` is `[0, 2µs)`, bucket `k >= 1` is `[2^k µs, 2^(k+1) µs)`.
pub fn handshake_bucket_midpoint_ms(bucket: usize) -> f64 {
    if bucket == 0 {
        return 0.001;
    }
    let low_us = (1u64 << bucket) as f64;
    let high_us = (1u64 << (bucket + 1)) as f64;
    ((low_us + high_us) * 0.5) / 1_000.0
}

pub fn histogram_quantile_ms(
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

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HandshakeLatencySummary {
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub samples: u64,
    pub samples_per_second: f64,
    pub samples_total: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataplaneErrorCounts {
    pub map_insert_failed: u64,
    pub no_ephemeral_ports: u64,
    pub no_backends: u64,
    pub other: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AggregateFlowStats {
    pub(crate) client_set: HashSet<u128>,
    pub to_server: Metrics,
    pub to_client: Metrics,
    /// Worst-case occupied NAT ephemeral ports across mapped destination ports on this backend
    /// (includes `TIME_WAIT` entries since they still hold an ephemeral port).
    pub max_nat_port_conns: u32,
    /// Per-backend passive TCP handshake latency summary (from newly observed `ToClient` flows).
    pub handshake_latency: HandshakeLatencySummary,
}

#[derive(Debug, Clone, Default)]
pub struct LbFlowStats {
    pub totals: AggregateFlowStats,
    pub backends: HashMap<u128, AggregateFlowStats>,
    /// Number of available backends from provider
    pub available_backends: u32,
    /// Number of directional entries currently occupying the flow map.
    pub flow_map_entries: u64,
    /// Worst-case occupied NAT ephemeral ports on any single `(backend, port)` pair.
    pub max_nat_port_conns: u32,
    /// False when Aya could not produce a complete flow-map iteration.
    pub flow_map_complete: bool,
    /// CPU, network, flow-map, NAT-port, and combined resource pressure.
    pub resource_utilization: ResourceUtilization,
    /// Cumulative dataplane error totals sampled from `DATAPLANE_ERRORS`.
    pub dataplane_error_totals: DataplaneErrorCounts,
    /// Passive backend TCP handshake latency percentiles (`SYN` -> `SYN-ACK`).
    pub handshake_latency: HandshakeLatencySummary,
    /// Elapsed time represented by interval counters and byte deltas.
    pub sample_duration_seconds: f64,
}

impl AggregateFlowStats {
    fn add_client(&mut self, client_ip: u128) {
        self.client_set.insert(client_ip);
    }

    #[allow(dead_code)]
    fn clients_count(&self) -> u32 {
        self.client_set.len() as u32
    }
}

#[derive(Clone, Copy)]
struct FlowObservation {
    is_new: bool,
    is_rst: bool,
    is_fin: bool,
    is_orphaned: bool,
    is_active: bool,
}

fn add_flow_stats(flow: &Flow, metrics: &mut Metrics, observation: FlowObservation) {
    if observation.is_new {
        metrics.new_conns += 1;
    }

    if observation.is_fin && flow.fin_is_src {
        match flow.direction {
            ToClient => metrics.closed_fin_by_server += 1,
            FlowDirection::ToServer => metrics.closed_fin_by_client += 1,
        }

        metrics.closed_total_conns += 1;
    } else if observation.is_rst && flow.rst_is_src {
        match flow.direction {
            ToClient => metrics.closed_rsts_by_server += 1,
            FlowDirection::ToServer => metrics.closed_rsts_by_client += 1,
        }
        metrics.closed_total_conns += 1;
    } else if observation.is_orphaned {
        metrics.orphaned_conns += 1;
    }

    if observation.is_active {
        metrics.active_conns += 1;
    }
}

pub fn aggregate_flow_stats(
    event_ns: u64,
    flows: impl Iterator<Item = (FlowKeyV4, Flow)>,
    prev_flow_stats: &HashMap<FlowKeyV4, (u32, u64, u64, u64)>,
    orphan_ttl: &Duration,
    now_ns: u64,
) -> (LbFlowStats, HashMap<FlowKeyV4, (u32, u64, u64, u64)>) {
    let mut backends_map: HashMap<u128, AggregateFlowStats> = HashMap::new();
    let mut nat_ports_by_backend_port: HashMap<(u128, u32, u16), u32> = HashMap::new();
    let mut handshake_hists_by_backend: HashMap<
        u128,
        [u64; consts::HANDSHAKE_HIST_BUCKETS as usize],
    > = HashMap::new();
    let mut totals = AggregateFlowStats::default();
    let mut new_prev_flow_stats = HashMap::new();
    let mut flow_map_entries = 0u64;

    let delta_ns = now_ns.saturating_sub(event_ns);
    let delta_secs = if delta_ns > 0 {
        delta_ns as f64 / 1_000_000_000.0
    } else {
        1.0
    };

    for (key, flow) in flows {
        // Linux `BPF_MAP_GET_NEXT_KEY` can restart from the first key if the
        // preceding key is concurrently deleted. Deduplicate keys within a scan
        // so restarted iterations never double-count flows, PPS, or NAT ports.
        if new_prev_flow_stats.contains_key(&key) {
            continue;
        }
        flow_map_entries = flow_map_entries.saturating_add(1);
        let default_prev_ns = if flow.created_at_ns > 0 {
            event_ns.min(flow.created_at_ns)
        } else {
            event_ns
        };
        // Only reuse cached counters when `pair_tag` matches; a reused NAT port
        // or 4-tuple from a newly established connection must not subtract the
        // previous connection's lifetime totals.
        let (prev_bytes, prev_packets, prev_ns) = match prev_flow_stats.get(&key).copied() {
            Some((prev_tag, bytes, packets, ns)) if prev_tag == flow.pair_tag => {
                (bytes, packets, ns)
            }
            _ => (0, 0, default_prev_ns),
        };
        let delta_bytes = flow.bytes_transfer.saturating_sub(prev_bytes);
        let delta_packets = flow.packets_transfer.saturating_sub(prev_packets);
        let flow_delta_ns = now_ns.saturating_sub(prev_ns);
        let flow_delta_secs = if flow_delta_ns > 0 {
            flow_delta_ns as f64 / 1_000_000_000.0
        } else {
            delta_secs
        };

        new_prev_flow_stats.insert(
            key,
            (
                flow.pair_tag,
                flow.bytes_transfer,
                flow.packets_transfer,
                now_ns,
            ),
        );

        let backend = backends_map.entry(flow.backend_ip).or_default();

        // Count RST and FIN transitions in the interval where they occur.
        // Cleanup may retain terminal mappings through TCP TIME_WAIT.
        let is_orphaned = is_orphan(flow.last_seen_ns, now_ns, orphan_ttl);
        let observation = FlowObservation {
            is_new: flow.created_at_ns > event_ns,
            is_rst: flow.rst_ns >= event_ns && flow.rst_ns <= now_ns,
            is_fin: flow.fin_both_ns >= event_ns && flow.fin_both_ns <= now_ns,
            is_orphaned,
            is_active: is_active(&flow) && !is_orphaned,
        };

        if flow.direction == ToClient {
            // Every `ToClient` entry in `FLOW_MAP` (including TIME_WAIT) holds one
            // NAT ephemeral port on `(backend_ip, xlb_src_ip, backend_port)` where
            // `key.dst_ip()` is `xlb_src_ip` and `key.src_port()` is `backend_port`.
            let port_count = nat_ports_by_backend_port
                .entry((flow.backend_ip, key.dst_ip(), key.src_port()))
                .or_insert(0);
            *port_count = port_count.saturating_add(1);

            if observation.is_new && flow.handshake_bucket > 0 {
                let bucket = (flow.handshake_bucket - 1) as usize;
                if bucket < consts::HANDSHAKE_HIST_BUCKETS as usize {
                    let hist = handshake_hists_by_backend
                        .entry(flow.backend_ip)
                        .or_insert([0u64; consts::HANDSHAKE_HIST_BUCKETS as usize]);
                    hist[bucket] = hist[bucket].saturating_add(1);
                }
            }

            add_flow_stats(&flow, &mut totals.to_client, observation);
            add_flow_stats(&flow, &mut backend.to_client, observation);

            let bps = delta_bytes as f64 / flow_delta_secs;
            let mbps = (bps * 8.0) / 1_000_000.0;
            let pps = delta_packets as f64 / flow_delta_secs;
            totals.to_client.bandwidth_mbps += mbps;
            *totals.to_client.bytes_per_second.get_or_insert(0.0) += bps;
            totals.to_client.packets_per_second += pps;
            totals.to_client.bytes_transferred += delta_bytes;
            backend.to_client.bandwidth_mbps += mbps;
            *backend.to_client.bytes_per_second.get_or_insert(0.0) += bps;
            backend.to_client.packets_per_second += pps;
            backend.to_client.bytes_transferred += delta_bytes;

            continue;
        }

        add_flow_stats(&flow, &mut totals.to_server, observation);
        add_flow_stats(&flow, &mut backend.to_server, observation);

        let bps = delta_bytes as f64 / flow_delta_secs;
        let mbps = (bps * 8.0) / 1_000_000.0;
        let pps = delta_packets as f64 / flow_delta_secs;
        totals.to_server.bandwidth_mbps += mbps;
        *totals.to_server.bytes_per_second.get_or_insert(0.0) += bps;
        totals.to_server.packets_per_second += pps;
        totals.to_server.bytes_transferred += delta_bytes;
        backend.to_server.bandwidth_mbps += mbps;
        *backend.to_server.bytes_per_second.get_or_insert(0.0) += bps;
        backend.to_server.packets_per_second += pps;
        backend.to_server.bytes_transferred += delta_bytes;

        if observation.is_active {
            totals.add_client(flow.client_ip);
            backend.add_client(flow.client_ip);
        }
    }

    totals.to_server.active_clients = totals.client_set.len() as u32;
    totals.to_client.active_clients = totals.client_set.len() as u32;

    for backend in backends_map.values_mut() {
        backend.to_server.active_clients = backend.client_set.len() as u32;
        backend.to_client.active_clients = backend.client_set.len() as u32;
    }

    for (backend_ip, hist) in handshake_hists_by_backend {
        let samples: u64 = hist.iter().copied().sum();
        if let Some(backend) = backends_map.get_mut(&backend_ip) {
            backend.handshake_latency = HandshakeLatencySummary {
                p50_ms: histogram_quantile_ms(&hist, samples, 0.50),
                p95_ms: histogram_quantile_ms(&hist, samples, 0.95),
                p99_ms: histogram_quantile_ms(&hist, samples, 0.99),
                samples,
                samples_per_second: samples as f64 / delta_secs,
                samples_total: samples,
            };
        }
    }

    let mut max_nat_port_conns = 0u32;
    for ((backend_ip, _xlb_src_ip, _port), count) in nat_ports_by_backend_port {
        if let Some(backend) = backends_map.get_mut(&backend_ip) {
            backend.max_nat_port_conns = backend.max_nat_port_conns.max(count);
        }
        max_nat_port_conns = max_nat_port_conns.max(count);
    }

    (
        LbFlowStats {
            totals,
            backends: backends_map,
            available_backends: 0,
            flow_map_entries,
            max_nat_port_conns,
            flow_map_complete: true,
            resource_utilization: ResourceUtilization::default(),
            dataplane_error_totals: DataplaneErrorCounts::default(),
            handshake_latency: HandshakeLatencySummary::default(),
            sample_duration_seconds: delta_secs,
        },
        new_prev_flow_stats,
    )
}

pub fn is_orphan(last_seen_ns: u64, now_ns: u64, orphan_ttl: &Duration) -> bool {
    Duration::from_nanos(now_ns.saturating_sub(last_seen_ns)).ge(orphan_ttl)
}

pub fn is_active(flow: &Flow) -> bool {
    flow.fin_both_ns == 0 && flow.rst_ns == 0
}

/// Returns true if RST happened at least 1 loop cycle ago (ready to count and delete)
pub fn rst_ready_for_cleanup(rst_ns: u64, last_run_ns: u64) -> bool {
    rst_ns > 0 && rst_ns < last_run_ns
}

/// Returns true if the fin both timestamp was at least time_wait duration ago
/// and both sides of the flow are marked closed
pub fn fin_ready_for_cleanup(fin_both_ns: u64, now_ns: u64, time_wait_ttl: &Duration) -> bool {
    fin_both_ns > 0 && Duration::from_nanos(now_ns.saturating_sub(fin_both_ns)).ge(time_wait_ttl)
}

/// Gets the current monotonic timestamp in nanoseconds,
/// matching the eBPF bpf_ktime_get_ns() behavior
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64 * 1_000_000_000) + (ts.tv_nsec as u64)
}

/// Formats a u128 IP address (IPv4 or IPv6) as a string
pub fn format_ip(ip: u128) -> String {
    use std::net::{Ipv4Addr, Ipv6Addr};

    if ip <= u32::MAX as u128 {
        Ipv4Addr::from(ip as u32).to_string()
    } else {
        Ipv6Addr::from(ip).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(counter_flow_key: FlowKeyV4) -> Flow {
        Flow {
            client_ip: 0xc000_0201,
            backend_ip: 0xc633_6402,
            src_ip: 0,
            dst_ip: 0,
            bytes_transfer: 100,
            packets_transfer: 1,
            created_at_ns: 0,
            last_seen_ns: 1,
            fin_both_ns: 0,
            rst_ns: 0,
            counter_flow_key,
            direction: FlowDirection::ToServer,
            src_port: 50_000,
            dst_port: 80,
            src_iface_idx: 0,
            dst_mac: [0; 6],
            src_mac: [0; 6],
            fin: false,
            fin_is_src: false,
            rst_is_src: false,
            pair_invalid: false,
            pair_ready: true,
            handshake_bucket: 0,
            pair_tag: 1,
        }
    }

    #[test]
    fn aggregation_reports_directional_flow_map_occupancy() {
        let to_server = FlowKeyV4::tcp(
            0xc000_0201,
            0xcb00_710a,
            50_000,
            80,
            FlowDirection::ToServer,
        );
        let to_client = FlowKeyV4::tcp(
            0xc633_6402,
            0x0a00_0001,
            8080,
            30_000,
            FlowDirection::ToClient,
        );
        let flows = [(to_server, flow(to_client)), (to_client, flow(to_server))];

        let (stats, _) = aggregate_flow_stats(
            0,
            flows.into_iter(),
            &HashMap::new(),
            &Duration::from_secs(300),
            1,
        );

        assert_eq!(stats.flow_map_entries, 2);
        assert!(stats.flow_map_complete);
    }
}
