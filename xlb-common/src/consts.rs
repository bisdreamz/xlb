/// Max number of supported backends at any given time
pub const MAX_BACKENDS: u32 = 4096;
/// Double-buffered backend table size (two banks of `MAX_BACKENDS` for tear-free swaps)
pub const BACKEND_TABLE_ENTRIES: u32 = MAX_BACKENDS * 2;
pub const MAX_ACTIVE_FLOWS: u32 = 1_000_000;

/// NAT ephemeral source port range allocated per `(xlb_src_ip, backend_ip, backend_port)`.
pub const EPHEMERAL_PORT_START: u16 = 5000;
pub const EPHEMERAL_PORT_COUNT: u32 = 50_000;

/// Indices into the per-CPU `DATAPLANE_ERRORS` BPF map.
pub const DATAPLANE_ERR_MAP_INSERT_FAILED: u32 = 0;
pub const DATAPLANE_ERR_NO_EPHEMERAL_PORTS: u32 = 1;
pub const DATAPLANE_ERR_NO_BACKENDS: u32 = 2;
pub const DATAPLANE_ERR_OTHER: u32 = 3;
pub const DATAPLANE_ERROR_BUCKETS: u32 = 4;

/// Number of log2 microsecond buckets in the per-CPU `HANDSHAKE_LATENCY_HIST` BPF map.
/// Bucket `0` is `< 2µs`; bucket `k` covers `[2^k µs, 2^(k+1) µs)` up to bucket `23` (`>= 8.39s`).
pub const HANDSHAKE_HIST_BUCKETS: u32 = 24;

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
