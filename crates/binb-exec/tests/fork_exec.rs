//! Strong fork / thread / wait / execve coverage via [`binb_exec::Machine`].

use binb_exec::{ExitReason, LoadOptions, Machine};
use binb_linux::{SyscallAction, VirtualFs};

const ARENA: u64 = 0x4a00_0000;

fn testdata(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn run_static(name: &str, budget: u64) -> (Machine, String) {
    let elf = testdata(name);
    let mut m = Machine::from_elf_static(&elf, &[name.as_bytes()]).unwrap();
    m.max_instructions = budget;
    let reason = m.run().unwrap();
    assert_eq!(
        reason,
        ExitReason::Exit(0),
        "{name}: stdout={:?}",
        String::from_utf8_lossy(&m.stdout())
    );
    let out = String::from_utf8_lossy(&m.stdout()).into_owned();
    (m, out)
}

fn peek_tag(m: &Machine, addr: u64, n: usize) -> String {
    let mut buf = vec![0u8; n];
    m.peek(addr, &mut buf).unwrap_or_else(|e| panic!("peek {addr:#x}: {e}"));
    String::from_utf8_lossy(&buf).into_owned()
}

fn run_observing(name: &str, budget: u64) -> (Machine, String, usize, usize) {
    let elf = testdata(name);
    let mut m = Machine::from_elf_static(&elf, &[name.as_bytes()]).unwrap();
    m.max_instructions = budget;
    let mut max_procs = m.process_count();
    let mut max_threads = m.thread_count();
    loop {
        match m.step().unwrap() {
            ExitReason::Running => {
                max_procs = max_procs.max(m.process_count());
                max_threads = max_threads.max(m.thread_count());
            }
            ExitReason::Exit(0) => break,
            other => panic!("{name}: unexpected stop {other:?}"),
        }
    }
    let out = String::from_utf8_lossy(&m.stdout()).into_owned();
    (m, out, max_procs, max_threads)
}

#[test]
fn fork_action_adds_isolated_child_memory() {
    let elf = testdata("hello-x64");
    let mut m = Machine::from_elf_static(&elf, &[b"./hello-x64"]).unwrap();
    assert_eq!(m.process_count(), 1);

    // Stamp a marker into the parent's image before fork.
    let marker_addr = {
        let info = m.info();
        info.main_ranges
            .first()
            .map(|(s, _)| *s)
            .expect("PT_LOAD")
    };
    m.memory_mut().write_u8(marker_addr, 0xA5).unwrap();

    let child_pid = m.linux().next_child_pid;
    m.apply_syscall_action_for_test(SyscallAction::Fork { child_pid })
        .unwrap();
    assert_eq!(m.process_count(), 2);
    assert_eq!(m.linux().pid, 1000); // parent still current

    // Parent mutates after fork.
    m.memory_mut().write_u8(marker_addr, 0x11).unwrap();
    let mut parent_b = [0u8; 1];
    m.peek(marker_addr, &mut parent_b).unwrap();
    assert_eq!(parent_b[0], 0x11);

    // Child still has the pre-fork stamp (deep-copied memory).
    let mut child_b = [0u8; 1];
    m.peek_process(1, marker_addr, &mut child_b).unwrap();
    assert_eq!(child_b[0], 0xA5);

    // Child's syscall return was set to 0 at fork.
    m.switch_process_for_test(1).unwrap();
    assert_eq!(m.linux().pid, child_pid);
    assert_eq!(m.syscall_return(), 0);
}

#[test]
fn wait_reaps_zombie_and_merges_stdout() {
    let elf = testdata("hello-x64");
    let mut m = Machine::from_elf_static(&elf, &[b"./hello-x64"]).unwrap();
    let child_pid = m.linux().next_child_pid;
    m.apply_syscall_action_for_test(SyscallAction::Fork { child_pid })
        .unwrap();

    // Child writes then exits.
    m.switch_process_for_test(1).unwrap();
    m.linux_mut().stdout.extend_from_slice(b"from-child\n");
    m.apply_syscall_action_for_test(SyscallAction::Exit(7))
        .unwrap();
    // After child exit, scheduler should return to parent (only runnable).
    assert_eq!(m.linux().pid, 1000);
    assert_eq!(m.process_count(), 2); // zombie still parked until wait

    // Stack is always mapped; stash wait status there.
    let status_addr = m.info().stack_top - 0x100;
    m.memory_mut().write_u32(status_addr, 0xDEAD_BEEF).unwrap();

    m.apply_syscall_action_for_test(SyscallAction::Wait {
        pid: -1,
        options: 0,
        status_ptr: status_addr,
    })
    .unwrap();

    assert_eq!(m.process_count(), 1);
    assert_eq!(m.syscall_return(), child_pid as u64);
    let mut status = [0u8; 4];
    m.peek(status_addr, &mut status).unwrap();
    let st = u32::from_le_bytes(status);
    assert_eq!(st, (7u32 & 0xff) << 8, "status={st:#x}");
    let out = String::from_utf8_lossy(&m.stdout()).into_owned();
    assert!(out.contains("from-child"), "{out}");
}

#[test]
fn spawn_thread_action_grows_thread_table() {
    let elf = testdata("hello-x64");
    let mut m = Machine::from_elf_static(&elf, &[b"./hello-x64"]).unwrap();
    assert_eq!(m.thread_count(), 1);

    // Mimic what sys_clone_mvp does: push thread then ask Machine to spawn CPU.
    let child_tid = m.linux_mut().threads.alloc_tid();
    let mut child = binb_linux::Thread::new(child_tid, m.linux().pid);
    child.state = binb_linux::ThreadState::Runnable;
    m.linux_mut().threads.threads.push(child);

    m.apply_syscall_action_for_test(SyscallAction::SpawnThread {
        child_tid,
        child_stack: 0x7fff_0000,
        child_tls: Some(0x1234_0000),
        parent_tid_addr: None,
        child_tid_addr: None,
    })
    .unwrap();

    assert_eq!(m.thread_count(), 2);
    assert_eq!(m.process_count(), 1);
}

#[test]
fn execve_reloads_elf_from_vfs() {
    let elf = testdata("hello-x64");
    let mut vfs = VirtualFs::new();
    vfs.add_file("/hello", elf.clone());
    let opts = LoadOptions {
        args: vec![b"/hello".to_vec()],
        env: Vec::new(),
        vfs,
        max_instructions: 50_000_000,
        trace_syscalls: false,
    };
    let mut m = Machine::from_elf(&elf, opts).unwrap();
    m.execve_path("/hello", &[b"/hello".to_vec()], &[])
        .expect("execve");
    assert_eq!(m.thread_count(), 1);
    let reason = m.run().unwrap();
    assert_eq!(reason, ExitReason::Exit(0));
    assert!(String::from_utf8_lossy(&m.stdout()).contains("Hello"));
}

#[test]
fn fork_hello_both_arches() {
    for name in ["fork_hello-x64", "fork_hello-arm64"] {
        let (m, out) = run_static(name, 50_000_000);
        assert!(out.contains("child"), "{name}: {out}");
        assert!(out.contains("parent"), "{name}: {out}");
        assert_eq!(m.process_count(), 1, "{name}: child should be reaped");
        assert_eq!(m.thread_count(), 1, "{name}");
    }
}

#[test]
fn thread_hello_observes_multi_thread() {
    for name in ["thread_hello-x64", "thread_hello-arm64"] {
        let (m, out, max_procs, max_threads) = run_observing(name, 80_000_000);
        assert!(out.contains("main"), "{name}: {out}");
        assert!(out.contains("thread"), "{name}: {out}");
        assert!(out.contains("joined"), "{name}: {out}");
        assert_eq!(max_procs, 1, "{name}: pthread should not fork");
        assert!(
            max_threads >= 2,
            "{name}: expected ≥2 threads during run, max={max_threads}"
        );
        // After join, musl may keep the thread as a zombie until exited — at least one remains.
        assert!(m.thread_count() >= 1, "{name}");
    }
}

#[test]
fn fork_mem_both_arches_parent_arena_intact() {
    for name in ["fork_mem-x64", "fork_mem-arm64"] {
        let (m, out, max_procs, _) = run_observing(name, 50_000_000);
        assert!(out.contains("BEFORE-FORK"), "{name}: {out}");
        assert!(out.contains("PARENT-MEM"), "{name}: {out}");
        assert!(out.contains("CHILD-MEM"), "{name}: {out}");
        assert!(out.contains("fork-mem-ok"), "{name}: {out}");
        assert!(
            max_procs >= 2,
            "{name}: expected a live child during run, max_procs={max_procs}"
        );
        assert_eq!(m.process_count(), 1, "{name}: wait should reap");

        let tag = peek_tag(&m, ARENA, 16);
        assert!(
            tag.starts_with("PARENT-MEM"),
            "{name}: parent arena tag={tag:?}"
        );
        // Parent fill byte 'P' beyond the 16-byte header.
        let mut b = [0u8; 1];
        m.peek(ARENA + 16, &mut b).unwrap();
        assert_eq!(b[0], b'P', "{name}: expected parent fill");
    }
}

#[test]
fn thread_mem_both_arches_shared_stripes() {
    for name in ["thread_mem-x64", "thread_mem-arm64"] {
        let (m, out, max_procs, max_threads) = run_observing(name, 80_000_000);
        assert!(out.contains("THR0!!!!"), "{name}: {out}");
        assert!(out.contains("THR1!!!!"), "{name}: {out}");
        assert!(out.contains("THR2!!!!"), "{name}: {out}");
        assert!(out.contains("sum=e9b4702d"), "{name}: {out}");
        assert!(out.contains("thread-mem-ok"), "{name}: {out}");
        assert_eq!(max_procs, 1, "{name}");
        assert!(
            max_threads >= 3,
            "{name}: expected ≥3 threads (main+workers), max={max_threads}"
        );

        assert_eq!(peek_tag(&m, ARENA, 8), "THR0!!!!");
        assert_eq!(peek_tag(&m, ARENA + 64, 8), "THR1!!!!");
        assert_eq!(peek_tag(&m, ARENA + 128, 8), "THR2!!!!");
        assert_eq!(peek_tag(&m, ARENA + 4096 - 16, 16), "THREAD-ARENA-END");
    }
}

#[test]
fn fork_thread_mem_both_arches() {
    for name in ["fork_thread_mem-x64", "fork_thread_mem-arm64"] {
        let (m, out, max_procs, max_threads) = run_observing(name, 120_000_000);
        assert!(out.contains("child-threads-done"), "{name}: {out}");
        assert!(out.contains("parent-after-wait"), "{name}: {out}");
        assert!(out.contains("fork-thread-mem-ok"), "{name}: {out}");
        assert!(max_procs >= 2, "{name}: max_procs={max_procs}");
        assert!(
            max_threads >= 2,
            "{name}: child should spawn threads, max_threads={max_threads}"
        );
        assert_eq!(m.process_count(), 1);
        let tag = peek_tag(&m, ARENA, 8);
        assert_eq!(tag, "PARENT!!", "{name}: tag={tag:?}");
    }
}
