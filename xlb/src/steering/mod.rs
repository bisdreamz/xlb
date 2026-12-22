use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use xlb_common::config::ebpf::Strategy;
use xlb_common::types::Backend;

/// Snapshot of observed per-backend packet activity for one maintenance tick.
#[derive(Debug, Default)]
pub struct SteeringTrafficSnapshot {
    pub flow_map_complete: bool,
    /// Total observed PPS (`to_server + to_client`) keyed by packed backend IP.
    pub pps_by_backend: HashMap<u128, f64>,
}

/// Fixed-point multiplier for converting floating-point effective PPS into `u64`.
const LOAD_SCALE: f64 = 100.0;

/// Configuration for EWMA PPS steering with slow-start ramping.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct PpsSteeringConfig {
    /// EWMA smoothing factor in `(0.0, 1.0]`. Higher values react faster to bursts.
    #[serde(default = "default_ewma_alpha")]
    pub ewma_alpha: f64,
    /// Duration over which a newly observed backend ramps from `min_ramp_factor` to `1.0`.
    #[serde(default = "default_ramp_duration_secs")]
    pub ramp_duration_secs: u64,
    /// Initial ramp factor in `(0.0, 1.0]` for a newly observed backend.
    /// Lower values give new backends a higher initial effective load so they ramp gradually.
    #[serde(default = "default_min_ramp_factor")]
    pub min_ramp_factor: f64,
    /// Minimum PPS floor used when computing effective load so idle noise does not whip weights.
    #[serde(default = "default_pps_floor")]
    pub pps_floor: f64,
}

const fn default_ewma_alpha() -> f64 {
    0.25
}

const fn default_ramp_duration_secs() -> u64 {
    60
}

const fn default_min_ramp_factor() -> f64 {
    0.15
}

const fn default_pps_floor() -> f64 {
    100.0
}

impl Default for PpsSteeringConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: default_ewma_alpha(),
            ramp_duration_secs: default_ramp_duration_secs(),
            min_ramp_factor: default_min_ramp_factor(),
            pps_floor: default_pps_floor(),
        }
    }
}

/// Control-plane policy that computes per-backend load scores published to eBPF.
///
/// Lower scores indicate less loaded backends preferred by adaptive selectors.
pub trait SteeringPolicy: Send + Sync {
    fn compute_loads(
        &mut self,
        backends: &[Backend],
        traffic: &SteeringTrafficSnapshot,
        now: Instant,
    ) -> Vec<u64>;
}

/// Construct the control-plane steering policy matching the configured dataplane strategy.
pub fn build_policy(strategy: Strategy, config: PpsSteeringConfig) -> Box<dyn SteeringPolicy> {
    match strategy {
        Strategy::RoundRobin => Box::new(EqualSteeringPolicy),
        Strategy::P2cPps => Box::new(PpsSteeringPolicy::new(config)),
    }
}

/// Constant-zero load policy used for round-robin mode.
#[derive(Debug, Default)]
pub struct EqualSteeringPolicy;

impl SteeringPolicy for EqualSteeringPolicy {
    fn compute_loads(
        &mut self,
        backends: &[Backend],
        _traffic: &SteeringTrafficSnapshot,
        _now: Instant,
    ) -> Vec<u64> {
        vec![0; backends.len()]
    }
}

#[derive(Debug, Clone, Copy)]
struct BackendLoadState {
    first_seen: Instant,
    ewma_pps: f64,
}

/// EWMA total-PPS steering policy with slow-start ramping for new backends.
#[derive(Debug)]
pub struct PpsSteeringPolicy {
    config: PpsSteeringConfig,
    state: HashMap<u128, BackendLoadState>,
}

impl PpsSteeringPolicy {
    pub fn new(config: PpsSteeringConfig) -> Self {
        Self {
            config,
            state: HashMap::new(),
        }
    }

    fn ramp_factor(&self, first_seen: Instant, now: Instant) -> f64 {
        if self.config.ramp_duration_secs == 0 {
            return 1.0;
        }
        let age = now.saturating_duration_since(first_seen).as_secs_f64();
        let progress = age / Duration::from_secs(self.config.ramp_duration_secs).as_secs_f64();
        progress.clamp(self.config.min_ramp_factor, 1.0)
    }

    fn fleet_mean_ewma(&self) -> f64 {
        if self.state.is_empty() {
            return self.config.pps_floor;
        }
        let sum: f64 = self.state.values().map(|s| s.ewma_pps).sum();
        (sum / self.state.len() as f64).max(self.config.pps_floor)
    }
}

impl SteeringPolicy for PpsSteeringPolicy {
    fn compute_loads(
        &mut self,
        backends: &[Backend],
        traffic: &SteeringTrafficSnapshot,
        now: Instant,
    ) -> Vec<u64> {
        if backends.is_empty() {
            self.state.clear();
            return Vec::new();
        }

        // Prune backends that left the routable pool so returning pods get a fresh slow-start ramp.
        let active_ips: HashSet<u128> = backends.iter().map(|b| b.ip).collect();
        self.state.retain(|ip, _| active_ips.contains(ip));

        // Seed newly discovered backends to the current fleet mean EWMA (not 0),
        // so cold pods do not appear artificially idle on their first tick.
        let seed_pps = self.fleet_mean_ewma();
        let alpha = self.config.ewma_alpha;
        let floor = self.config.pps_floor;

        let mut loads = Vec::with_capacity(backends.len());
        for backend in backends {
            let entry = self
                .state
                .entry(backend.ip)
                .or_insert_with(|| BackendLoadState {
                    first_seen: now,
                    ewma_pps: seed_pps,
                });

            // Only update EWMA from complete flow-map scans; hold prior values on partial scans.
            if traffic.flow_map_complete {
                let observed_pps = traffic
                    .pps_by_backend
                    .get(&backend.ip)
                    .copied()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .unwrap_or(0.0);

                // Keep newly seeded backends from immediately collapsing to 0 before traffic arrives.
                let is_fresh = now.saturating_duration_since(entry.first_seen) == Duration::ZERO;
                if !is_fresh || observed_pps > 0.0 {
                    entry.ewma_pps = alpha * observed_pps + (1.0 - alpha) * entry.ewma_pps;
                }
            }

            let first_seen = entry.first_seen;
            let ewma_pps = entry.ewma_pps;
            let ramp = self.ramp_factor(first_seen, now);
            let effective = (ewma_pps.max(floor) / ramp) * LOAD_SCALE;
            let score = if effective.is_finite() && effective >= 0.0 {
                effective.min(u64::MAX as f64).round() as u64
            } else {
                u64::MAX
            };
            loads.push(score);
        }

        loads
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend(ip: u128) -> Backend {
        Backend {
            ip,
            ..Default::default()
        }
    }

    fn stats_with_pps(complete: bool, entries: &[(u128, f64)]) -> SteeringTrafficSnapshot {
        SteeringTrafficSnapshot {
            flow_map_complete: complete,
            pps_by_backend: entries.iter().copied().collect(),
        }
    }

    #[test]
    fn equal_cold_start_assigns_identical_scores() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig::default());
        let t0 = Instant::now();
        let backends = [backend(1), backend(2), backend(3)];
        let loads = policy.compute_loads(&backends, &stats_with_pps(true, &[]), t0);
        assert_eq!(loads.len(), 3);
        assert_eq!(loads[0], loads[1]);
        assert_eq!(loads[1], loads[2]);
    }

    #[test]
    fn hotter_backend_gets_higher_effective_load() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ramp_duration_secs: 0,
            ..Default::default()
        });
        let t0 = Instant::now();
        let backends = [backend(1), backend(2)];
        let stats = stats_with_pps(true, &[(1, 10_000.0), (2, 2_000.0)]);

        // Warm several ticks
        let mut loads = Vec::new();
        for sec in 0..10 {
            loads = policy.compute_loads(&backends, &stats, t0 + Duration::from_secs(sec));
        }
        assert!(
            loads[0] > loads[1] * 3,
            "expected backend 1 ({}) >> backend 2 ({})",
            loads[0],
            loads[1]
        );
    }

    #[test]
    fn new_backend_ramps_gradually_instead_of_getting_slammed() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ewma_alpha: 0.25,
            ramp_duration_secs: 60,
            min_ramp_factor: 0.2,
            pps_floor: 100.0,
        });
        let t0 = Instant::now();
        let warm = [backend(1), backend(2)];
        let warm_stats = stats_with_pps(true, &[(1, 5_000.0), (2, 5_000.0)]);

        // Run past ramp duration so backends 1 and 2 are fully warmed.
        for sec in 0..=70 {
            policy.compute_loads(&warm, &warm_stats, t0 + Duration::from_secs(sec));
        }

        // Introduce backend 3 at t+71s with 0 PPS.
        let with_new = [backend(1), backend(2), backend(3)];
        let loads_join = policy.compute_loads(&with_new, &warm_stats, t0 + Duration::from_secs(71));
        assert!(
            loads_join[2] > loads_join[0],
            "brand new backend ({}) should have higher effective load than warm backend ({}) to prevent slamming",
            loads_join[2],
            loads_join[0]
        );

        // After full ramp duration, if backend 3 still has lower PPS, it becomes preferred.
        let loads_ramped = policy.compute_loads(
            &with_new,
            &stats_with_pps(true, &[(1, 5_000.0), (2, 5_000.0), (3, 1_000.0)]),
            t0 + Duration::from_secs(140),
        );
        assert!(
            loads_ramped[2] < loads_ramped[0],
            "fully ramped low-PPS backend ({}) should be preferred over hotter backend ({})",
            loads_ramped[2],
            loads_ramped[0]
        );
    }

    #[test]
    fn incomplete_flow_map_freezes_ewma_updates() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ramp_duration_secs: 0,
            ..Default::default()
        });
        let t0 = Instant::now();
        let backends = [backend(1), backend(2)];
        let before = policy.compute_loads(
            &backends,
            &stats_with_pps(true, &[(1, 4_000.0), (2, 4_000.0)]),
            t0,
        );
        // Partial scan reports bogus 0 PPS for backend 1 and 100k for backend 2
        let during_incomplete = policy.compute_loads(
            &backends,
            &stats_with_pps(false, &[(1, 0.0), (2, 100_000.0)]),
            t0 + Duration::from_secs(1),
        );
        assert_eq!(before, during_incomplete);
    }

    #[test]
    fn removed_and_returning_backend_gets_fresh_ramp() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ramp_duration_secs: 60,
            min_ramp_factor: 0.2,
            ..Default::default()
        });
        let t0 = Instant::now();
        let two = [backend(1), backend(2)];
        let stats = stats_with_pps(true, &[(1, 4_000.0), (2, 4_000.0)]);
        for sec in 0..=70 {
            policy.compute_loads(&two, &stats, t0 + Duration::from_secs(sec));
        }

        // Backend 2 drops out
        policy.compute_loads(&[backend(1)], &stats, t0 + Duration::from_secs(71));
        // Backend 2 returns -> should be treated as newly seen and ramped
        let returned = policy.compute_loads(&two, &stats, t0 + Duration::from_secs(72));
        assert!(returned[1] > returned[0]);
    }
}
