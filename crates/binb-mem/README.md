# binb-mem

Guest virtual memory for the BinB emulator. The implementation is taken from
elfbrowser (`crates/core/src/memory.rs`): a sparse address space of 4 KiB pages
in a `HashMap`, each with its own R/W/X permissions.

Behaviour matches elfbrowser:

- loads need `R`; stores reject only `---` pages and **upgrade** R/RX pages to
  RW/RWX so guest and linker paths that touch read-only regions still run;
- instruction fetch uses `R` (some ELFs mark code as read-only without `X`);
- access recording, write watchpoints, byte search and page export/import are
  available for tracers and the UI;
- pages that have been fetched and are later written to, unmapped or
  re-protected are reported as *dirty code*, so BinB's instruction cache stays
  coherent for self-modifying code.

Compiles for `wasm32-unknown-unknown`.

## Mapping, reading and writing

```rust
use binb_mem::{Memory, Perms, FaultKind};

let mut mem = Memory::new();
mem.map(0x40_0000, 0x2000, Perms::RX);
mem.map(0x60_0000, 0x1000, Perms::RW);

mem.write_u32(0x60_0000, 0xdead_beef)?;
assert_eq!(mem.read_u32(0x60_0000)?, 0xdead_beef);
assert_eq!(mem.read_u8(0x60_0003)?, 0xde);

// A store to RX code upgrades the page to RWX and succeeds (elfbrowser).
mem.write_u8(0x40_0000, 0x90)?;
assert_eq!(mem.perms(0x40_0000), Some(Perms::RWX));

// Unmapped memory still faults.
let f = mem.read_u64(0x1234).unwrap_err();
assert_eq!(f.kind, FaultKind::NotMapped);
println!("{f}");

// `poke`/`peek` ignore permissions: that's how a loader writes code.
mem.map(0x50_0000, 0x1000, Perms::R);
mem.poke(0x50_0000, &[0xb8, 0x2a, 0, 0, 0])?;
let mut buf = [0u8; 5];
mem.peek(0x50_0000, &mut buf)?;
assert_eq!(buf, [0xb8, 0x2a, 0, 0, 0]);
# Ok::<(), binb_mem::Fault>(())
```

## Recording, search and snapshots

```rust
use binb_mem::{Memory, Perms};

let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RW);
mem.set_recording(true);
mem.write_u32(0x1010, 0xAABB_CCDD)?;
let log = mem.drain_access_log();
assert_eq!(log.len(), 1);
assert!(log[0].is_write && log[0].data == Some(0xAABB_CCDD));

mem.write(0x1080, b"needle")?;
assert_eq!(mem.search_bytes(b"needle", 4), vec![0x1080]);

let pages = mem.export_pages();
let mut other = Memory::new();
other.import_pages(pages);
assert_eq!(other.read_u32(0x1010)?, 0xAABB_CCDD);
# Ok::<(), binb_mem::Fault>(())
```

## Permissions from ELF and mmap

```rust
use binb_mem::{Memory, Perms};

// PT_LOAD p_flags (PF_R = 4, PF_W = 2, PF_X = 1) and mmap/mprotect PROT_* bits.
assert_eq!(Perms::from_elf_flags(4 | 1), Perms::RX);
assert_eq!(Perms::from_prot(1 | 2), Perms::RW);

let mut mem = Memory::new();
mem.map(0x10_0000, 0x3000, Perms::RW);
assert!(mem.protect(0x10_1000, 0x1000, Perms::R));   // like mprotect
assert_eq!(mem.perms(0x10_1abc), Some(Perms::R));

// Adjacent pages with equal permissions are merged: (start, length, perms).
let map: Vec<String> = mem
    .regions()
    .into_iter()
    .map(|(start, len, p)| format!("{start:#x}-{:#x} {p}", start + len))
    .collect();
assert_eq!(map, ["0x100000-0x101000 rw-", "0x101000-0x102000 r--", "0x102000-0x103000 rw-"]);
```

## Self-modifying code: dirty code pages

`fetch` reads instruction bytes (with `R`, like elfbrowser) and marks the page
as code. A later store, `unmap`, or `protect` that removes execute queues the
page number once until it is fetched again. The interpreter drains this queue
before decoding.

```rust
use binb_mem::{Memory, Perms, PAGE_SHIFT};

let mut mem = Memory::new();
mem.map(0x7000, 0x1000, Perms::RWX);
mem.poke(0x7000, &[0x90; 16])?;

let mut insn = [0u8; 15];
let n = mem.fetch(0x7000, &mut insn)?;
assert_eq!(n, 15);
assert!(!mem.has_dirty_code());

mem.write_u8(0x7004, 0xcc)?;
mem.write_u8(0x7005, 0xcc)?;
assert_eq!(mem.take_dirty_code(), vec![0x7000 >> PAGE_SHIFT]);
assert!(!mem.has_dirty_code());

// Fetching stops at the first unreadable byte.
mem.map(0x8000, 0x1000, Perms::NONE);
assert_eq!(mem.fetch(0x7ffa, &mut insn)?, 6);
# Ok::<(), binb_mem::Fault>(())
```

## Python: `binb_mem`

The crate ships its own Python extension, built from the `python` feature
with [maturin](https://www.maturin.rs). It is one abi3 wheel for CPython 3.9
and newer:

```sh
pip install maturin
maturin develop --release          # from this crate directory
python -m unittest discover -s python/tests
```

```python
import binb_mem

mem = binb_mem.Memory()
mem.map(0x400000, 0x2000, "r-x")
mem.map(0x600000, 0x1000, "rw-")
mem.write_int(0x600000, 0xDEADBEEF, 4)
assert mem.read(0x600000, 4) == bytes.fromhex("efbeadde")

# Stores to RX code succeed and upgrade the page (elfbrowser semantics).
mem.write(0x400000, b"\x90")
assert mem.perms(0x400000) == "rwx"

try:
    mem.read(0x1234, 8)
except binb_mem.MemoryFault as e:
    print(hex(e.addr), e.access, e.kind)             # 0x1234 read not-mapped
```

[`python/examples/process_layout.py`](python/examples/process_layout.py) lays
out an ELF-like process image and prints it in `/proc/<pid>/maps` style.
[`python/examples/memory_diff.py`](python/examples/memory_diff.py) compares two
snapshots.

The Rust example [`examples/maps.rs`](examples/maps.rs)
(`cargo run -p binb-mem --example maps`) maps PT_LOAD segments the way an ELF
loader does.

### Using `binb_mem.Memory` from another extension

Other Rust extensions, such as [`binb_x86`](../binb-x86), work directly on
`binb_mem.Memory` objects. They enable this crate's `capi` feature and import
the `binb_mem._binb_mem._C_API` capsule (see `binb_mem::capi`). The capsule
lends the Rust `Memory` for the duration of a callback, under the object's
borrow flag. Its ABI tag (crate version, rustc version, target) and the layout
of `Memory` are checked first, so mismatched builds fail with a clear error
instead of corrupting memory.

## Testing

Unit tests cover the BinB surface. [`tests/elfbrowser.rs`](tests/elfbrowser.rs)
ports the elfbrowser memory tests (mmap/mprotect, RO-write upgrade, search,
export/import).

## API overview

| Group | Items |
| --- | --- |
| Mapping | `map`/`mmap`, `unmap`/`munmap`, `protect`/`mprotect`, `commit`, `perms`, `is_mapped`, `is_range_mapped`, `regions`/`memory_regions`, `page_count` |
| Guest access | `read`, `write`, `read_u8..read_u128`, `write_u8..write_u128`, `read_sized`, `write_sized`, `read_cstr`, `read_vec`, `check_read`, `check_write` |
| Instruction fetch | `fetch`, `fetch_bytes` |
| Debugger / loader | `peek`, `poke`, `write_bytes_unchecked`, `export_pages`, `import_pages` |
| Trace / UI | `set_recording`, `drain_access_log`, `search_bytes`, `readable_scan_ranges`, `write_watchpoint`, `current_rip` |
| Code coherency | `has_dirty_code`, `take_dirty_code` |
| Helpers | `Perms`, `Fault`, `MemoryError`, `MemAccess`, `PAGE_SIZE`, `page_align_down`, `page_align_up` |
| Features | `capi`: the C ABI shared with other Python extensions; `python`: the `binb_mem` module |
