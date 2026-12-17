//! Strong timeless-debugger tests: ring stress, paint window, navigation, serde.

use binb_trace::{AccessMark, MemAccess, TraceRecorder};

fn acc(addr: u64, size: u8, write: bool) -> MemAccess {
    MemAccess {
        addr,
        size,
        is_write: write,
        data: Some(if write { 0xAA } else { 0xBB }),
    }
}

#[test]
fn ring_stress_preserves_newest_and_global_index() {
    let mut tr = TraceRecorder::new(64);
    tr.enabled = true;
    for i in 0..500u64 {
        let mut gpr = [0u64; 32];
        gpr[0] = i;
        tr.record(0x1000 + i, &gpr, i, vec![], i % 17 == 0);
    }
    assert_eq!(tr.len(), 64);
    assert_eq!(tr.total_recorded, 500);
    assert_eq!(tr.base_index, 500 - 64);
    assert_eq!(tr.get(0).unwrap().rip, 0x1000 + (500 - 64));
    assert_eq!(tr.get(63).unwrap().gpr[0], 499);
    assert_eq!(tr.get_global(tr.base_index).unwrap().rip, tr.get(0).unwrap().rip);
    assert!(tr.local_index(0).is_none());
    assert_eq!(tr.local_index(tr.base_index + 10), Some(10));
}

#[test]
fn paint_access_window_current_and_prior() {
    let mut tr = TraceRecorder::new(16);
    tr.enabled = true;
    tr.record(0x10, &[0u64; 32], 0, vec![acc(0x1000, 8, true)], false);
    tr.record(0x14, &[0u64; 32], 0, vec![acc(0x1004, 4, true)], false);
    tr.record(
        0x18,
        &[0u64; 32],
        0,
        vec![acc(0x1000, 4, false), acc(0x1008, 2, true)],
        false,
    );

    let mut marks = [0u8; 16];
    tr.paint_access_window(0x1000, 16, 2, &mut marks);

    // 0x1000..1004: prior write + current read
    assert_eq!(
        marks[0],
        AccessMark::PRIOR_WRITE | AccessMark::READ,
        "byte0={:#x}",
        marks[0]
    );
    assert_eq!(marks[1], AccessMark::PRIOR_WRITE | AccessMark::READ);
    assert_eq!(marks[2], AccessMark::PRIOR_WRITE | AccessMark::READ);
    assert_eq!(marks[3], AccessMark::PRIOR_WRITE | AccessMark::READ);
    // 0x1004..1008: prior write only (from entry 1)
    assert_eq!(marks[4], AccessMark::PRIOR_WRITE);
    assert_eq!(marks[7], AccessMark::PRIOR_WRITE);
    // 0x1008..100a: current write
    assert_eq!(marks[8], AccessMark::WRITE);
    assert_eq!(marks[9], AccessMark::WRITE);
    assert_eq!(marks[10], 0);
}

#[test]
fn paint_access_window_empty_and_oob() {
    let mut tr = TraceRecorder::new(4);
    tr.enabled = true;
    tr.record(0x1, &[0u64; 32], 0, vec![acc(0x50, 2, true)], false);
    let mut marks = [0xFFu8; 8];
    tr.paint_access_window(0x100, 8, 0, &mut marks);
    assert!(marks.iter().all(|&m| m == 0));

    let empty = TraceRecorder::new(4);
    let mut marks = [1u8; 4];
    empty.paint_access_window(0, 4, 0, &mut marks);
    assert!(marks.iter().all(|&m| m == 0));
}

#[test]
fn paint_skips_prior_reads() {
    let mut tr = TraceRecorder::new(8);
    tr.enabled = true;
    tr.record(0x1, &[0u64; 32], 0, vec![acc(0x2000, 4, false)], false);
    tr.record(0x2, &[0u64; 32], 0, vec![], false);
    let mut marks = [0u8; 4];
    tr.paint_access_window(0x2000, 4, 1, &mut marks);
    assert!(
        marks.iter().all(|&m| m == 0),
        "prior reads must not tint: {marks:?}"
    );
}

#[test]
fn register_write_navigation() {
    let mut tr = TraceRecorder::new(32);
    tr.enabled = true;
    let mut gpr = [0u64; 32];
    for i in 0..10 {
        if i == 3 {
            gpr[0] = 0x42;
        }
        if i == 7 {
            gpr[0] = 0x99;
        }
        tr.record(0x4000 + i, &gpr, 0, vec![], false);
    }
    // At index 9, rax=0x99; previous write of that value is index 7.
    assert_eq!(tr.prev_by_register_write(0, 9), Some(7));
    assert_eq!(tr.next_by_register_write(0, 3), Some(7));
    assert_eq!(tr.next_by_register_write(0, 7), None);
}

#[test]
fn region_history_and_access_counts() {
    let mut tr = TraceRecorder::new(16);
    tr.enabled = true;
    tr.record(0x10, &[0u64; 32], 0, vec![acc(0x8000, 8, true)], false);
    tr.record(0x14, &[0u64; 32], 0, vec![acc(0x8004, 4, false)], false);
    let hist = tr.region_access_history(0x8000, 8, 10);
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0].0, 0);
    assert!(hist[0].2.is_write);
    assert_eq!(hist[1].0, 1);
    assert!(!hist[1].2.is_write);
    assert_eq!(tr.access_counts(0), (0, 1));
    assert_eq!(tr.access_counts(1), (1, 0));
    assert_eq!(tr.access_counts(99), (0, 0));
}

#[test]
fn export_import_after_ring_wrap() {
    let mut tr = TraceRecorder::new(5);
    tr.enabled = true;
    for i in 0..12u64 {
        let mut gpr = [0u64; 32];
        gpr[7] = i * 3;
        tr.record(
            0x5000 + i,
            &gpr,
            0x202,
            vec![acc(0x9000 + i, 1, i % 2 == 0)],
            false,
        );
    }
    assert_eq!(tr.len(), 5);
    assert_eq!(tr.base_index, 7);
    let bytes = tr.export_bytes();
    let restored = TraceRecorder::import_bytes(&bytes).expect("import");
    assert_eq!(restored.len(), 5);
    assert_eq!(restored.base_index, 7);
    assert_eq!(restored.total_recorded, 12);
    assert_eq!(restored.get(0).unwrap().rip, tr.get(0).unwrap().rip);
    assert_eq!(restored.get(4).unwrap().gpr[7], tr.get(4).unwrap().gpr[7]);
    assert_eq!(
        restored.get(2).unwrap().mem_accesses.len(),
        tr.get(2).unwrap().mem_accesses.len()
    );
}

#[test]
fn disabled_and_clear_are_idempotent() {
    let mut tr = TraceRecorder::new(8);
    tr.record(0x1, &[0u64; 32], 0, vec![], false);
    assert!(tr.is_empty());
    tr.enabled = true;
    tr.record(0x1, &[0u64; 32], 0, vec![], false);
    tr.clear();
    tr.clear();
    assert!(tr.is_empty());
    assert_eq!(tr.total_recorded, 0);
    assert_eq!(tr.base_index, 0);
}

#[test]
fn timeline_samples_cover_span() {
    let mut tr = TraceRecorder::new(100);
    tr.enabled = true;
    for i in 0..50u64 {
        tr.record(0x1000 + i * 4, &[0u64; 32], 0, vec![], i % 10 == 0);
    }
    let samples = tr.rip_timeline_ranged(0, 50, 10);
    assert_eq!(samples.len(), 10);
    assert_eq!(samples[0].0, 0);
    assert!(samples[0].2); // syscall flag on i=0
    let dense = tr.rip_timeline();
    assert_eq!(dense.len(), 50);
    assert_eq!(dense[49], 0x1000 + 49 * 4);
}
