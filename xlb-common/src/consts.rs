/// Max number of supported backends at any given time
pub const MAX_BACKENDS: u32 = 4096;
/// Double-buffered backend table size (two banks of `MAX_BACKENDS` for tear-free swaps)
pub const BACKEND_TABLE_ENTRIES: u32 = MAX_BACKENDS * 2;
pub const MAX_ACTIVE_FLOWS: u32 = 1_000_000;

/// Pack `(bank, count)` into a single `u32` published atomically to XDP.
#[inline(always)]
pub const fn pack_backend_state(bank: u32, count: u32) -> u32 {
    ((bank & 1) << 16) | (count & 0xFFFF)
}

/// Unpack `(bank, count)` from the atomic `BACKEND_STATE` word.
#[inline(always)]
pub const fn unpack_backend_state(state: u32) -> (u32, u32) {
    ((state >> 16) & 1, state & 0xFFFF)
}

pub const LOCALHOST_IP_U32: u32 = 0x7f000001;
