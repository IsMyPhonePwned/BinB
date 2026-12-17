//! Alpine/musl dynamic x86-64 smoke — uses in-tree fixture + minimal sysroot.

use std::path::Path;

use binb_exec::{ExitReason, Machine};

fn testdata(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

#[test]
fn hello_dynamic_musl_x64_with_bundled_sysroot() {
    let elf = std::fs::read(testdata("hello_dynamic-musl-x64")).expect("fixture");
    let sysroot = testdata("sysroots/musl-x64-min");
    assert!(
        sysroot.join("lib/ld-musl-x86_64.so.1").is_file(),
        "missing bundled musl sysroot at {}",
        sysroot.display()
    );

    let mut m = Machine::from_elf_with_sysroot(
        &elf,
        &[b"./hello_dynamic-musl-x64"],
        sysroot.to_str().unwrap(),
    )
    .unwrap_or_else(|e| panic!("load: {e}"));

    assert_eq!(
        m.info().interp_path.as_deref(),
        Some("/lib/ld-musl-x86_64.so.1")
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
