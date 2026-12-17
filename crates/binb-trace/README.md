# binb-trace

Timeless debugger ring buffer — ported from elfbrowser
(`crates/core/src/trace.rs`).

Records per-instruction PC, GPRs, flags, and [`binb_mem::MemAccess`] entries so
a host (TUI, tests, web) can move backwards and forwards through recent
execution. When the buffer is full, eviction is **O(1)** (overwrite the oldest
slot).

## Quick start

```rust
use binb_trace::{MemAccess, TraceRecorder};

let mut tr = TraceRecorder::new(1024);
tr.enabled = true;
tr.record(0x401000, &[0u64; 32], 0x246, vec![], false);
tr.record(
    0x401004,
    &[0u64; 32],
    0x246,
    vec![MemAccess {
        addr: 0x7fff_0000,
        size: 8,
        is_write: true,
        data: Some(0x42),
    }],
    false,
);
assert_eq!(tr.len(), 2);
assert_eq!(tr.search_by_data_addr(0x7fff_0000, 8, 8), vec![1]);
```

```sh
cargo test -p binb-trace
cargo run -p binb-trace --example record_and_seek
```

## Python

```sh
(cd crates/binb-trace && maturin develop --release)
python crates/binb-trace/python/examples/record_rips.py
```

```python
import binb_trace
r = binb_trace.TraceRecorder(1024)
r.enabled = True
r.record(0x401000, [0] * 32, 0x246)
assert len(r) == 1
```

## Seeking

The recorder alone stores post-instruction CPU snapshots and memory accesses.
Restoring **memory** to an earlier point requires a host-side snapshot taken
when recording was enabled, then replaying `local_index + 1` steps (see
`binb-tui` `Machine::seek_trace_index`).

## API highlights

| Method | Purpose |
| --- | --- |
| `record` | Append one instruction (no-op unless `enabled`) |
| `get` / `get_global` | Lookup by local or global index |
| `search_by_rip` / `search_by_data_addr` | Find hits |
| `next_by_*` / `prev_by_*` | Navigate relative to a cursor |
| `rip_timeline_ranged` / `mem_activity_timeline_ranged` | UI timeline samples |
| `export_bytes` / `import_bytes` | Serialize the ring |
| `paint_access_window` | Dense R/W marks for a guest byte range (UI hex tint) |
| `access_counts` | Read/write counts for one entry |

Default capacity is 200 000 entries (same as elfbrowser).
