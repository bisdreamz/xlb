use aya_ebpf::helpers::bpf_get_smp_processor_id;
use aya_ebpf::macros::map;
use aya_ebpf::maps::{Array, PerCpuArray};
use xlb_common::types::Backend;

#[map(name = "RR_COUNTER")]
static RR_COUNTER: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);

/// Compute the round-robin index for a given CPU cursor and processor ID.
/// Mixing `cpu_id` avoids cold-start lockstep where every CPU starts on slot 0.
#[inline(always)]
pub(crate) fn rr_index(cursor: u32, cpu_id: u32, count: u32) -> u32 {
    debug_assert!(count > 0);
    cursor.wrapping_add(cpu_id) % count
}

pub fn select_backend(
    backends: &'static Array<Backend>,
    bank_offset: u32,
    count: u32,
) -> Option<&'static Backend> {
    if count == 0 {
        return None;
    }

    let cursor = match RR_COUNTER.get_ptr_mut(0) {
        Some(ptr) => unsafe {
            let current = *ptr;
            *ptr = current.wrapping_add(1);
            current
        },
        None => 0,
    };

    let cpu_id = unsafe { bpf_get_smp_processor_id() };
    let idx = rr_index(cursor, cpu_id, count);
    if let Some(entry) = backends.get(bank_offset + idx) {
        if entry.ip != 0 {
            return Some(entry);
        }
    }

    backends.get(bank_offset).filter(|entry| entry.ip != 0)
}

#[cfg(test)]
mod tests {
    use super::rr_index;

    #[test]
    fn rr_index_spreads_cold_start_across_cpus_and_wraps_cleanly() {
        assert_eq!(rr_index(0, 0, 4), 0);
        assert_eq!(rr_index(0, 1, 4), 1);
        assert_eq!(rr_index(0, 2, 4), 2);
        assert_eq!(rr_index(0, 3, 4), 3);
        assert_eq!(rr_index(u32::MAX, 1, 4), 0);
        assert_eq!(rr_index(123, 5, 1), 0);
    }
}
