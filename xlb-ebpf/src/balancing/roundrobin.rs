use aya_ebpf::macros::map;
use aya_ebpf::maps::{Array, PerCpuArray};
use xlb_common::consts;
use xlb_common::types::Backend;

#[map(name = "RR_COUNTER")]
static RR_COUNTER: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);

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

    let cursor = match RR_COUNTER.get_ptr_mut(0) {
        Some(ptr) => unsafe {
            let current = *ptr;
            *ptr = current.wrapping_add(1);
            current
        },
        None => 0,
    };

    let idx = cursor % count;
    if let Some(entry) = backends.get(idx) {
        if entry.ip != 0 {
            return Some(entry);
        }
    }

    // Defensive fallback if the backend count raced with a shrink.
    backends.get(0).filter(|entry| entry.ip != 0)
}
