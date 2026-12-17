//! Tests for trace recording (ported from elfbrowser `crates/core/tests/trace.rs`).

use binb_trace::{MemAccess, TraceRecorder};

#[test]
fn trace_recorder_new() {
    let tr = TraceRecorder::new(100);
    assert_eq!(tr.len(), 0);
    assert!(tr.is_empty());
    assert_eq!(tr.max_entries, 100);
    assert_eq!(tr.base_index, 0);
    assert_eq!(tr.total_recorded, 0);
}

#[test]
fn trace_record_and_get() {
    let mut tr = TraceRecorder::new(10);
    tr.enabled = true;

    tr.record(0x401000, &[0u64; 32], 0, vec![], false);
    tr.record(0x401004, &[0u64; 32], 0, vec![], false);

    assert_eq!(tr.len(), 2);
    assert!(!tr.is_empty());
    assert_eq!(tr.get(0).unwrap().rip, 0x401000);
    assert_eq!(tr.get(1).unwrap().rip, 0x401004);
    assert_eq!(tr.global_index(0), 0);
    assert_eq!(tr.global_index(1), 1);
    assert_eq!(tr.local_index(0), Some(0));
    assert_eq!(tr.local_index(1), Some(1));
    assert_eq!(tr.local_index(2), None);
}

#[test]
fn trace_ring_buffer_eviction() {
    let mut tr = TraceRecorder::new(3);
    tr.enabled = true;

    tr.record(0x1000, &[0u64; 32], 0, vec![], false);
    tr.record(0x1004, &[0u64; 32], 0, vec![], false);
    tr.record(0x1008, &[0u64; 32], 0, vec![], false);
    assert_eq!(tr.len(), 3);
    assert_eq!(tr.base_index, 0);

    tr.record(0x100c, &[0u64; 32], 0, vec![], false);
    assert_eq!(tr.len(), 3);
    assert_eq!(tr.base_index, 1);
    assert_eq!(tr.get(0).unwrap().rip, 0x1004);
    assert_eq!(tr.get_global(1).map(|e| e.rip), tr.get(0).map(|e| e.rip));
    assert_eq!(tr.local_index(0), None);
    assert_eq!(tr.local_index(1), Some(0));
}

#[test]
fn trace_search_by_rip() {
    let mut tr = TraceRecorder::new(20);
    tr.enabled = true;
    for i in 0..5 {
        let rip = if i == 1 || i == 3 { 0x401000 } else { 0x402000 };
        tr.record(rip, &[0u64; 32], 0, vec![], false);
    }

    let hits = tr.search_by_rip(0x401000, 10);
    assert_eq!(hits, vec![1, 3]);

    let hits_capped = tr.search_by_rip(0x401000, 1);
    assert_eq!(hits_capped.len(), 1);
    assert_eq!(hits_capped[0], 1);
}

#[test]
fn trace_search_by_data_addr() {
    let mut tr = TraceRecorder::new(20);
    tr.enabled = true;
    tr.record(0x1000, &[0u64; 32], 0, vec![], false);
    tr.record(
        0x1004,
        &[0u64; 32],
        0,
        vec![MemAccess {
            addr: 0x2000,
            size: 4,
            is_write: true,
            data: Some(0xdeadbeef),
        }],
        false,
    );
    tr.record(0x1008, &[0u64; 32], 0, vec![], false);
    tr.record(
        0x100c,
        &[0u64; 32],
        0,
        vec![MemAccess {
            addr: 0x2002,
            size: 2,
            is_write: false,
            data: None,
        }],
        false,
    );

    let hits = tr.search_by_data_addr(0x2000, 4, 10);
    assert_eq!(hits.len(), 2);
    assert!(hits.contains(&1));
    assert!(hits.contains(&3));
}

#[test]
fn trace_next_prev_by_rip() {
    let mut tr = TraceRecorder::new(20);
    tr.enabled = true;
    for i in 0..5 {
        tr.record(
            if i == 2 { 0x999 } else { 0x111 },
            &[0u64; 32],
            0,
            vec![],
            false,
        );
    }

    assert_eq!(tr.next_by_rip(0x999, 0), Some(2));
    assert_eq!(tr.next_by_rip(0x999, 3), None);
    assert_eq!(tr.prev_by_rip(0x999, 4), Some(2));
    assert_eq!(tr.prev_by_rip(0x999, 1), None);
}

#[test]
fn trace_next_prev_by_data_addr() {
    let mut tr = TraceRecorder::new(20);
    tr.enabled = true;
    for i in 0..5 {
        let acc = if i == 1 || i == 3 {
            vec![MemAccess {
                addr: 0x5000,
                size: 8,
                is_write: false,
                data: None,
            }]
        } else {
            vec![]
        };
        tr.record(0x1000 + i, &[0u64; 32], 0, acc, false);
    }

    assert_eq!(tr.next_by_data_addr(0x5000, 8, 0), Some(1));
    assert_eq!(tr.next_by_data_addr(0x5000, 8, 2), Some(3));
    assert_eq!(tr.next_by_data_addr(0x5000, 8, 4), None);
    assert_eq!(tr.prev_by_data_addr(0x5000, 8, 4), Some(3));
    assert_eq!(tr.prev_by_data_addr(0x5000, 8, 2), Some(1));
    assert_eq!(tr.prev_by_data_addr(0x5000, 8, 0), None);
}

#[test]
fn trace_rip_timeline_ranged() {
    let mut tr = TraceRecorder::new(20);
    tr.enabled = true;
    for i in 0..10 {
        tr.record(0x1000 + i * 4, &[0u64; 32], 0, vec![], false);
    }

    let samples = tr.rip_timeline_ranged(0, 10, 100);
    assert_eq!(samples.len(), 10);
    assert_eq!(samples[0], (0, 0x1000, false));
    assert_eq!(samples[9], (9, 0x1024, false));

    let sampled = tr.rip_timeline_ranged(0, 10, 3);
    assert_eq!(sampled.len(), 3);
}

#[test]
fn trace_mem_activity_timeline_ranged() {
    let mut tr = TraceRecorder::new(20);
    tr.enabled = true;
    tr.record(0x1000, &[0u64; 32], 0, vec![], false);
    tr.record(
        0x1004,
        &[0u64; 32],
        0,
        vec![MemAccess {
            addr: 0x2000,
            size: 4,
            is_write: false,
            data: None,
        }],
        false,
    );
    tr.record(
        0x1008,
        &[0u64; 32],
        0,
        vec![MemAccess {
            addr: 0x2004,
            size: 4,
            is_write: true,
            data: None,
        }],
        false,
    );
    tr.record(
        0x100c,
        &[0u64; 32],
        0,
        vec![
            MemAccess {
                addr: 0x2010,
                size: 1,
                is_write: false,
                data: None,
            },
            MemAccess {
                addr: 0x2020,
                size: 1,
                is_write: true,
                data: None,
            },
        ],
        false,
    );

    let act = tr.mem_activity_timeline_ranged(0, 4, 10);
    assert_eq!(act.len(), 4);
    assert_eq!(act[0].1, 0);
    assert_eq!(act[1].1, 1);
    assert_eq!(act[2].1, 2);
    assert_eq!(act[3].1, 3);
}

#[test]
fn trace_rip_hits_in_range() {
    let mut tr = TraceRecorder::new(20);
    tr.enabled = true;
    for i in 0..8 {
        tr.record(
            if i % 2 == 0 { 0x777 } else { 0x888 },
            &[0u64; 32],
            0,
            vec![],
            false,
        );
    }

    let hits = tr.rip_hits_in_range(0x777, 0, 8, 10);
    assert_eq!(hits, vec![0, 2, 4, 6]);
    let hits_capped = tr.rip_hits_in_range(0x777, 0, 8, 2);
    assert_eq!(hits_capped.len(), 2);
}

#[test]
fn trace_clear() {
    let mut tr = TraceRecorder::new(10);
    tr.enabled = true;
    tr.record(0x1000, &[0u64; 32], 0, vec![], false);
    tr.clear();
    assert_eq!(tr.len(), 0);
    assert_eq!(tr.base_index, 0);
    assert_eq!(tr.total_recorded, 0);
}

#[test]
fn trace_disabled_does_not_record() {
    let mut tr = TraceRecorder::new(10);
    tr.enabled = false;
    tr.record(0x1000, &[0u64; 32], 0, vec![], false);
    assert_eq!(tr.len(), 0);
}

#[test]
fn trace_eviction_total_recorded_and_base() {
    let mut tr = TraceRecorder::new(3);
    tr.enabled = true;
    for i in 0..5 {
        tr.record(0x1000 + i, &[0u64; 32], 0, vec![], false);
    }
    assert_eq!(tr.len(), 3);
    assert_eq!(tr.total_recorded, 5);
    assert_eq!(tr.base_index, 2);
    assert_eq!(tr.get_global(2).unwrap().rip, 0x1002);
    assert_eq!(tr.get(0).unwrap().rip, 0x1002);
}

#[test]
fn export_import_roundtrip() {
    let mut tr = TraceRecorder::new(8);
    tr.enabled = true;
    let mut gpr = [0u64; 32];
    gpr[0] = 0x111;
    gpr[1] = 0x222;
    tr.record(
        0x400100,
        &gpr,
        0x246,
        vec![MemAccess {
            addr: 0x7fff_0000,
            size: 8,
            is_write: true,
            data: Some(0x42),
        }],
        true,
    );
    tr.record(0x400104, &[0u64; 32], 0, vec![], false);

    let bytes = tr.export_bytes();
    let restored = TraceRecorder::import_bytes(&bytes).expect("import");
    assert_eq!(restored.len(), 2);
    assert_eq!(restored.get(0).unwrap().rip, 0x400100);
    assert_eq!(restored.get(0).unwrap().gpr[0], 0x111);
    assert_eq!(restored.get(0).unwrap().rflags, 0x246);
    assert!(restored.get(0).unwrap().is_syscall);
    assert_eq!(restored.get(0).unwrap().mem_accesses[0].addr, 0x7fff_0000);
    assert_eq!(restored.get(1).unwrap().rip, 0x400104);
}
