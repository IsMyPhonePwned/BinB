//! Dynamic glibc ELF against the **bundled** elfbrowser-style minimal sysroot.
//!
//! Fixture: `testdata/hello_dynamic-x64`
//! Sysroot: `testdata/sysroots/glibc-x64-min` (ld.so + libc from elfbrowser
//! `sysroot-x64-local`). Always runs — no external `BINB_SYSROOT` required.
//!
//! Override with `BINB_SYSROOT` to exercise a fuller host/elfbrowser tree.

use std::path::{Path, PathBuf};

use binb_exec::{ExitReason, Machine};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

fn bundled_glibc_sysroot() -> PathBuf {
    let root = testdata("sysroots/glibc-x64-min");
    assert!(
        root.join("lib64/ld-linux-x86-64.so.2").is_file(),
        "missing bundled glibc sysroot at {}",
        root.display()
    );
    assert!(
        root.join("lib/x86_64-linux-gnu/libc.so.6").is_file(),
        "missing libc.so.6 in {}",
        root.display()
    );
    root
}

fn resolve_sysroot() -> PathBuf {
    if let Ok(p) = std::env::var("BINB_SYSROOT") {
        let pb = PathBuf::from(p);
        if pb.join("lib64/ld-linux-x86-64.so.2").is_file()
            || pb.join("lib/x86_64-linux-gnu/ld-linux-x86-64.so.2").is_file()
        {
            return pb;
        }
        panic!(
            "BINB_SYSROOT={} set but no ld-linux-x86-64.so.2 found",
            pb.display()
        );
    }
    bundled_glibc_sysroot()
}

#[test]
fn glibc_x64_min_sysroot_layout() {
    let root = bundled_glibc_sysroot();
    let ld = std::fs::read(root.join("lib64/ld-linux-x86-64.so.2")).expect("ld.so");
    let libc = std::fs::read(root.join("lib/x86_64-linux-gnu/libc.so.6")).expect("libc");
    assert!(ld.starts_with(b"\x7fELF"), "ld.so should be an ELF");
    assert!(libc.starts_with(b"\x7fELF"), "libc should be an ELF");
    // ELF class = 2 (64-bit), machine = 0x3e (EM_X86_64)
    assert_eq!(ld[4], 2);
    assert_eq!(u16::from_le_bytes([ld[18], ld[19]]), 0x3e);
}

#[test]
fn hello_dynamic_x64_with_bundled_glibc_sysroot() {
    let sysroot = resolve_sysroot();
    let elf = std::fs::read(testdata("hello_dynamic-x64")).expect("fixture");

    let mut m = Machine::from_elf_with_sysroot(
        &elf,
        &[b"./hello_dynamic-x64"],
        sysroot.to_str().unwrap(),
    )
    .unwrap_or_else(|e| panic!("load with {}: {e}", sysroot.display()));

    assert_eq!(
        m.info().interp_path.as_deref(),
        Some("/lib64/ld-linux-x86-64.so.2")
    );
    assert_ne!(m.info().interp_base, 0);
    assert_eq!(m.info().entry, m.info().interp_entry);

    let reason = m.run().unwrap_or_else(|e| {
        panic!(
            "run failed at pc={:#x} after {} insn: {e}\nstdout={:?}\nstderr={:?}",
            m.guest().pc(),
            m.guest().icount(),
            String::from_utf8_lossy(&m.stdout()),
            String::from_utf8_lossy(&m.stderr()),
        )
    });
    assert_eq!(reason, ExitReason::Exit(0));
    let out = String::from_utf8_lossy(&m.stdout()).into_owned();
    assert!(
        out.contains("Hello"),
        "unexpected stdout from dynamic glibc hello: {out:?}"
    );
    // Guest ld.so + libc should retire a non-trivial number of instructions.
    assert!(
        m.guest().icount() > 10_000,
        "expected dynamic linker work, icount={}",
        m.guest().icount()
    );
}
