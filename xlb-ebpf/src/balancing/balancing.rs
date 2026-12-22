use crate::balancing::{p2c, roundrobin};
use aya_ebpf::macros::map;
use aya_ebpf::maps::Array;
use xlb_common::config::ebpf::Strategy;
use xlb_common::types::Backend;

/// Number of active routable entries currently populated in `BACKENDS[0..count]`.
#[map(name = "BACKEND_COUNT")]
static BACKEND_COUNT: Array<u32> = Array::with_max_entries(1, 0);

#[inline(never)]
pub fn select_backend(
    strategy: &Strategy,
    backends: &'static Array<Backend>,
) -> Option<&'static Backend> {
    let count = BACKEND_COUNT.get(0).copied().unwrap_or(0);
    match strategy {
        Strategy::RoundRobin => roundrobin::select_backend(backends, count),
        Strategy::P2cPps => p2c::select_backend(backends, count),
    }
}
