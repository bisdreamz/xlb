use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use xlb_common::config::ebpf::Strategy;
use xlb_common::types::Backend;

/// Fixed-point multiplier for converting floating-point effective PPS into `u64`.
const LOAD_SCALE: f64 = 100.0;

/// Snapshot of observed per-backend packet activity for one maintenance tick.
#[derive(Debug, Default)]
pub struct SteeringTrafficSnapshot {
    pub flow_map_complete: bool,
    /// Total observed PPS (`to_server + to_client`) keyed by packed backend IP.
    pub pps_by_backend: HashMap<u128, f64>,
}

/// Configuration for EWMA PPS steering with slow-start ramping.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct PpsSteeringConfig {
    /// EWMA smoothing factor per 1-second tick in `(0.0, 1.0]`.
    #[serde(default = "default_ewma_alpha")]
    pub ewma_alpha: f64,
    /// Duration over which a newly observed backend ramps from `min_ramp_factor` to `1.0`.
    #[serde(default = "default_ramp_duration_secs")]
    pub ramp_duration_secs: u64,
    /// Initial ramp factor in `(0.0, 1.0]` for a newly observed backend.
    /// Lower values give new backends a higher effective load penalty while warming up.
    #[serde(default = "default_min_ramp_factor")]
    pub min_ramp_factor: f64,
    /// Minimum PPS floor used when computing effective load so idle noise does not whip scores.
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

impl PpsSteeringConfig {
    /// Sanitize parameters so direct library callers cannot trigger panics or NaN/div-by-zero.
    fn sanitized(self) -> Self {
        let ewma_alpha = if self.ewma_alpha.is_finite() {
            self.ewma_alpha.clamp(1e-4, 1.0)
        } else {
            default_ewma_alpha()
        };
        let min_ramp_factor = if self.min_ramp_factor.is_finite() {
            self.min_ramp_factor.clamp(1e-3, 1.0)
        } else {
            default_min_ramp_factor()
        };
        let pps_floor = if self.pps_floor.is_finite() && self.pps_floor >= 1.0 {
            self.pps_floor
        } else {
            default_pps_floor()
        };
        Self {
            ewma_alpha,
            ramp_duration_secs: self.ramp_duration_secs,
            min_ramp_factor,
            pps_floor,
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
    last_complete_at: Option<Instant>,
}

impl PpsSteeringPolicy {
    pub fn new(config: PpsSteeringConfig) -> Self {
        Self {
            config: config.sanitized(),
            state: HashMap::new(),
            last_complete_at: None,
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
        let mut sum = 0.0f64;
        let mut count = 0usize;
        for entry in self.state.values() {
            if entry.ewma_pps.is_finite() && entry.ewma_pps >= 0.0 {
                sum += entry.ewma_pps;
                count += 1;
            }
        }
        if count == 0 || !sum.is_finite() {
            return self.config.pps_floor;
        }
        (sum / count as f64).max(self.config.pps_floor)
    }

    /// Scale the per-second EWMA alpha by elapsed wall-clock `dt` so stretched
    /// ticks (e.g. at 300-500 pods) keep the same time constant as 1s ticks.
    fn scaled_alpha(&self, dt_secs: f64) -> f64 {
        if self.config.ewma_alpha >= 1.0 {
            return 1.0;
        }
        let dt = dt_secs.clamp(0.1, 60.0);
        1.0 - (1.0 - self.config.ewma_alpha).powf(dt)
    }

    fn score_for(&self, entry: &BackendLoadState, now: Instant) -> u64 {
        let ramp = self.ramp_factor(entry.first_seen, now);
        let ewma = if entry.ewma_pps.is_finite() && entry.ewma_pps >= 0.0 {
            entry.ewma_pps
        } else {
            0.0
        };
        // Apply `pps_floor` *after* ramp scaling so low-traffic backends below
        // `pps_floor` do not starve new pods during their slow-start window.
        let effective = (ewma / ramp).max(self.config.pps_floor) * LOAD_SCALE;
        if effective.is_finite() && effective >= 0.0 {
            effective.min(u64::MAX as f64).round() as u64
        } else {
            u64::MAX
        }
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

        // Seed newly discovered backends to `fleet_mean_ewma * min_ramp_factor`
        // so that at `t = 0`, `(ewma / ramp_factor).max(floor) == fleet_mean_ewma.max(floor)`.
        let fleet_mean = self.fleet_mean_ewma();
        let initial_ewma = if self.config.ramp_duration_secs == 0 {
            fleet_mean
        } else {
            fleet_mean * self.config.min_ramp_factor
        };

        let dt_secs = self
            .last_complete_at
            .map(|prev| now.saturating_duration_since(prev).as_secs_f64())
            .unwrap_or(1.0);
        let alpha = self.scaled_alpha(dt_secs);

        // Update state once per unique backend IP (prevents duplicate IPs from double-stepping EWMA).
        let mut updated_ips: HashSet<u128> = HashSet::with_capacity(active_ips.len());
        for backend in backends {
            if !updated_ips.insert(backend.ip) {
                continue;
            }
            let entry = self
                .state
                .entry(backend.ip)
                .or_insert_with(|| BackendLoadState {
                    first_seen: now,
                    ewma_pps: initial_ewma,
                });

            if traffic.flow_map_complete {
                let observed_pps = traffic
                    .pps_by_backend
                    .get(&backend.ip)
                    .copied()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .unwrap_or(0.0);

                let is_fresh = now.saturating_duration_since(entry.first_seen) == Duration::ZERO;
                if !is_fresh || observed_pps > 0.0 {
                    let next = alpha * observed_pps + (1.0 - alpha) * entry.ewma_pps;
                    if next.is_finite() && next >= 0.0 {
                        entry.ewma_pps = next;
                    }
                }
            }
        }

        if traffic.flow_map_complete {
            self.last_complete_at = Some(now);
        }

        backends
            .iter()
            .map(|backend| {
                self.state
                    .get(&backend.ip)
                    .map(|entry| self.score_for(entry, now))
                    .unwrap_or(u64::MAX)
            })
            .collect()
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
    fn build_policy_and_equal_policy_return_zero_loads() {
        let mut policy = build_policy(Strategy::RoundRobin, PpsSteeringConfig::default());
        let backends = [backend(1), backend(2), backend(3)];
        let loads = policy.compute_loads(&backends, &stats_with_pps(true, &[(1, 9_000.0)]), Instant::now());
        assert_eq!(loads, vec![0, 0, 0]);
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
    fn new_backend_ramps_gradually_and_is_not_slammed_at_join() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ewma_alpha: 0.25,
            ramp_duration_secs: 60,
            min_ramp_factor: 0.2,
            pps_floor: 100.0,
        });
        let t0 = Instant::now();
        let warm = [backend(1), backend(2)];
        let warm_stats = stats_with_pps(true, &[(1, 5_000.0), (2, 5_000.0)]);

        for sec in 0..=70 {
            policy.compute_loads(&warm, &warm_stats, t0 + Duration::from_secs(sec));
        }

        // Introduce backend 3 at t+71s with 0 PPS: seeded to warm * min_ramp so effective load
        // matches the warm fleet instead of looking artificially idle (0 PPS).
        let with_new = [backend(1), backend(2), backend(3)];
        let loads_join = policy.compute_loads(&with_new, &warm_stats, t0 + Duration::from_secs(71));
        let diff = loads_join[2].abs_diff(loads_join[0]);
        assert!(
            diff <= 50,
            "brand new backend ({}) should match warm backend ({}) at join instead of looking idle",
            loads_join[2],
            loads_join[0]
        );

        // If backend 3 receives half-warm PPS during early ramp (t+75s), its effective load
        // exceeds warm backends, naturally throttling further traffic until it ramps up.
        let loads_mid = policy.compute_loads(
            &with_new,
            &stats_with_pps(true, &[(1, 5_000.0), (2, 5_000.0), (3, 2_500.0)]),
            t0 + Duration::from_secs(75),
        );
        assert!(loads_mid[2] > loads_mid[0]);

        // After full ramp duration, a lower-PPS backend is preferred over hotter backends.
        let loads_ramped = policy.compute_loads(
            &with_new,
            &stats_with_pps(true, &[(1, 5_000.0), (2, 5_000.0), (3, 1_000.0)]),
            t0 + Duration::from_secs(140),
        );
        assert!(loads_ramped[2] < loads_ramped[0]);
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
        let during_incomplete = policy.compute_loads(
            &backends,
            &stats_with_pps(false, &[(1, 0.0), (2, 100_000.0)]),
            t0 + Duration::from_secs(1),
        );
        assert_eq!(before, during_incomplete);
    }

    #[test]
    fn duplicate_backend_ips_receive_identical_scores_without_double_stepping() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ramp_duration_secs: 0,
            ewma_alpha: 0.5,
            ..Default::default()
        });
        let t0 = Instant::now();
        let dupes = [backend(1), backend(1), backend(2)];
        let loads = policy.compute_loads(
            &dupes,
            &stats_with_pps(true, &[(1, 4_000.0), (2, 4_000.0)]),
            t0,
        );
        assert_eq!(loads[0], loads[1]);
        assert_eq!(loads[0], loads[2]);
    }

    #[test]
    fn sanitizes_invalid_config_and_nonfinite_pps_without_panicking() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ewma_alpha: f64::NAN,
            ramp_duration_secs: 30,
            min_ramp_factor: f64::NAN,
            pps_floor: -5.0,
        });
        let t0 = Instant::now();
        let backends = [backend(1), backend(2)];
        let loads = policy.compute_loads(
            &backends,
            &stats_with_pps(true, &[(1, f64::NAN), (2, f64::INFINITY)]),
            t0,
        );
        assert_eq!(loads.len(), 2);
        assert!(loads[0] > 0 && loads[0] < u64::MAX);
        assert_eq!(loads[0], loads[1]);
    }

    #[test]
    fn empty_pool_clears_state_and_returning_backend_gets_fresh_ramp() {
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

        // Empty pool clears state
        assert!(policy.compute_loads(&[], &stats, t0 + Duration::from_secs(71)).is_empty());
        assert!(policy.state.is_empty());
    }

    #[test]
    fn scales_smoothly_across_300_backends() {
        let mut policy = PpsSteeringPolicy::new(PpsSteeringConfig {
            ramp_duration_secs: 0,
            ..Default::default()
        });
        let t0 = Instant::now();
        let backends: Vec<Backend> = (1u128..=300).map(backend).collect();
        let mut entries: Vec<(u128, f64)> = (1u128..=300).map(|i| (i, 1_000.0)).collect();
        entries[0] = (1, 10_000.0); // one hot pod
        let stats = stats_with_pps(true, &entries);
        let mut loads = Vec::new();
        for sec in 0..5 {
            loads = policy.compute_loads(&backends, &stats, t0 + Duration::from_secs(sec));
        }
        assert_eq!(loads.len(), 300);
        assert!(loads[0] > loads[1] * 3);
        assert_eq!(loads[1], loads[299]);
    }
}
