use aya_ebpf::helpers::bpf_get_prandom_u32;
use aya_ebpf::maps::Array;
use xlb_common::consts;
use xlb_common::types::Backend;

/// Pick two distinct backend indices in `0..count` from two random u32 values.
#[inline(always)]
pub(crate) fn pick_two_distinct(count: u32, rand1: u32, rand2: u32) -> (u32, u32) {
    let idx_a = rand1 % count;
    let offset = 1 + (rand2 % (count - 1));
    let mut idx_b = idx_a + offset;
    if idx_b >= count {
        idx_b -= count;
    }
    (idx_a, idx_b)
}

/// Choose between two candidate backends based on their effective load.
/// Lower load wins; ties keep `idx_a` (which is already uniformly random).
#[inline(always)]
pub(crate) fn choose_lower_load(idx_a: u32, load_a: u64, idx_b: u32, load_b: u64) -> u32 {
    if load_b < load_a { idx_b } else { idx_a }
}

pub fn select_backend(
    backends: &'static Array<Backend>,
    backend_count: u32,
) -> Option<&'static Backend> {
    let count = if backend_count > consts::MAX_BACKENDS {
        consts::MAX_BACKENDS
    } else {
        backend_count
    };

    if count == 0 {
        return None;
    }

    if count == 1 {
        return backends.get(0).filter(|entry| entry.ip != 0);
    }

    let rand1 = unsafe { bpf_get_prandom_u32() };
    let rand2 = unsafe { bpf_get_prandom_u32() };
    let (idx_a, idx_b) = pick_two_distinct(count, rand1, rand2);

    let cand_a = backends.get(idx_a).filter(|entry| entry.ip != 0);
    let cand_b = backends.get(idx_b).filter(|entry| entry.ip != 0);

    match (cand_a, cand_b) {
        (Some(a), Some(b)) => {
            if choose_lower_load(idx_a, a.effective_load, idx_b, b.effective_load) == idx_b {
                Some(b)
            } else {
                Some(a)
            }
        }
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{choose_lower_load, pick_two_distinct};

    #[test]
    fn pick_two_distinct_always_returns_in_bounds_distinct_indices() {
        for count in [2u32, 3, 4, 17, 300, 1024] {
            for r1 in [0u32, 1, 7, count - 1, count, u32::MAX] {
                for r2 in [0u32, 1, count - 2, count - 1, u32::MAX] {
                    let (a, b) = pick_two_distinct(count, r1, r2);
                    assert!(a < count, "a={a} out of bounds for count={count}");
                    assert!(b < count, "b={b} out of bounds for count={count}");
                    assert_ne!(a, b, "a==b=={a} for count={count}, r1={r1}, r2={r2}");
                }
            }
        }
    }

    #[test]
    fn choose_lower_load_prefers_strictly_smaller_load_and_keeps_first_on_tie() {
        assert_eq!(choose_lower_load(0, 100, 1, 200), 0);
        assert_eq!(choose_lower_load(0, 200, 1, 100), 1);
        assert_eq!(choose_lower_load(3, 150, 7, 150), 3);
    }
}
