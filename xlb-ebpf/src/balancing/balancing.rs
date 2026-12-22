use crate::balancing::{p2c, roundrobin};
use aya_ebpf::macros::map;
use aya_ebpf::maps::Array;
use xlb_common::config::ebpf::Strategy;
use xlb_common::consts;
use xlb_common::types::Backend;

/// Packed `(active_bank << 16) | count` published atomically by userspace after
/// writing the inactive bank of `BACKENDS`.
#[map(name = "BACKEND_STATE")]
static BACKEND_STATE: Array<u32> = Array::with_max_entries(1, 0);

#[inline(never)]
pub fn select_backend(
    strategy: &Strategy,
    backends: &'static Array<Backend>,
) -> Option<&'static Backend> {
    let state = BACKEND_STATE.get(0).copied().unwrap_or(0);
    let (bank, raw_count) = consts::unpack_backend_state(state);
    let count = if raw_count > consts::MAX_BACKENDS {
        consts::MAX_BACKENDS
    } else {
        raw_count
    };
    let bank_offset = bank * consts::MAX_BACKENDS;

    match strategy {
        Strategy::RoundRobin => roundrobin::select_backend(backends, bank_offset, count),
        Strategy::P2cPps => p2c::select_backend(backends, bank_offset, count),
    }
}
