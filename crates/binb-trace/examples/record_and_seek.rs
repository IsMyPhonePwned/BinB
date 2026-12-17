//! Record a synthetic instruction stream and navigate it like a timeless debugger.
//!
//! ```sh
//! cargo run -p binb-trace --example record_and_seek
//! ```

use binb_trace::{MemAccess, TraceRecorder};

fn main() {
    let mut tr = TraceRecorder::new(64);
    tr.enabled = true;

    // Fake a tiny "program": fill 4 stack slots, then read them back.
    let buf = 0x7fff_ff00u64;
    for i in 0..4u64 {
        let mut gpr = [0u64; 32];
        gpr[0] = i * 11 + 1;
        gpr[7] = buf; // "rsp"
        tr.record(
            0x1000 + i * 4,
            &gpr,
            0x202,
            vec![MemAccess {
                addr: buf + i * 8,
                size: 8,
                is_write: true,
                data: Some(gpr[0]),
            }],
            false,
        );
    }
    for i in 0..4u64 {
        let mut gpr = [0u64; 32];
        gpr[0] = i * 11 + 1;
        tr.record(
            0x1020 + i * 4,
            &gpr,
            0x202,
            vec![MemAccess {
                addr: buf + i * 8,
                size: 8,
                is_write: false,
                data: Some(gpr[0]),
            }],
            false,
        );
    }

    println!("recorded {} instructions (base={})", tr.len(), tr.base_index);

    let writes = tr.search_by_data_addr(buf, 32, 32);
    println!("accesses overlapping buf[0..32]: {writes:?}");

    if let Some(idx) = tr.next_by_data_addr(buf + 16, 8, 0) {
        let e = tr.get(idx).unwrap();
        println!(
            "first touch of buf[2] @ local {idx}: rip={:#x} write={}",
            e.rip,
            e.mem_accesses[0].is_write
        );
    }

    let activity = tr.mem_activity_timeline_ranged(0, tr.len(), 16);
    print!("mem activity (0=none 1=R 2=W 3=RW): ");
    for (_, act) in &activity {
        print!("{act}");
    }
    println!();

    // "Seek" to the middle entry and print its state.
    let mid = tr.len() / 2;
    let e = tr.get(mid).unwrap();
    println!(
        "seek local {mid}: rip={:#x} rax={:#x} accesses={}",
        e.rip,
        e.gpr[0],
        e.mem_accesses.len()
    );
}
