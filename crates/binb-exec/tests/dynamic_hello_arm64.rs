//! ARM64 dynamic ELF smoke (Alpine musl) — bundled fixture + minimal sysroot.
//!
//! Optional glibc path: set `BINB_SYSROOT_ARM64` to a Debian/Ubuntu aarch64 root
//! and place a glibc-linked `hello_dynamic-arm64-glibc` fixture if you want that
//! variant; the default in-tree check uses musl.

use std::path::{Path, PathBuf};

use binb_exec::{ExitReason, Machine};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

#[test]
fn hello_dynamic_arm64_musl_with_bundled_sysroot() {
    let fixture = testdata("hello_dynamic-arm64");
    let sysroot = testdata("sysroots/musl-arm64-min");
    assert!(fixture.is_file(), "missing {}", fixture.display());
    assert!(
        sysroot.join("lib/ld-musl-aarch64.so.1").is_file(),
        "missing bundled ARM64 musl sysroot at {}",
        sysroot.display()
    );

    let elf = std::fs::read(&fixture).unwrap();
    let mut m = Machine::from_elf_with_sysroot(
        &elf,
        &[b"./hello_dynamic-arm64"],
        sysroot.to_str().unwrap(),
    )
    .unwrap_or_else(|e| panic!("load with {}: {e}", sysroot.display()));

    assert_eq!(
        m.info().interp_path.as_deref(),
        Some("/lib/ld-musl-aarch64.so.1")
    );
    let reason = m.run().unwrap_or_else(|e| {
        panic!(
            "run failed at pc={:#x}: {e}\nstdout={:?}\nstderr={:?}",
            m.guest().pc(),
            String::from_utf8_lossy(&m.stdout()),
            String::from_utf8_lossy(&m.stderr()),
        )
    });
    assert_eq!(reason, ExitReason::Exit(0));
    assert!(
        String::from_utf8_lossy(&m.stdout()).contains("Hello from C"),
        "stdout={:?}",
        String::from_utf8_lossy(&m.stdout())
    );
}
