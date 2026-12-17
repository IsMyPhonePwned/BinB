//! Run bundled static musl ELF fixtures to completion.

use binb_exec::{ExitReason, Machine};

fn testdata(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn hello_x64_static_prints_and_exits() {
    let elf = testdata("hello-x64");
    let mut m = Machine::from_elf_static(&elf, &[b"./hello-x64"]).expect("load");
    assert!(m.info().interp_path.is_none());
    let reason = m.run().expect("run");
    assert_eq!(reason, ExitReason::Exit(0));
    let out = String::from_utf8_lossy(&m.stdout()).into_owned();
    assert!(
        out.contains("Hello from C"),
        "unexpected stdout: {out:?}"
    );
}

#[test]
fn hello_arm64_static_prints_and_exits() {
    let elf = testdata("hello-arm64");
    let mut m = Machine::from_elf_static(&elf, &[b"./hello-arm64"]).expect("load");
    assert!(m.info().interp_path.is_none());
    let reason = m.run().expect("run");
    assert_eq!(reason, ExitReason::Exit(0));
    let out = String::from_utf8_lossy(&m.stdout()).into_owned();
    assert!(
        out.contains("Hello from C"),
        "unexpected stdout: {out:?}"
    );
}

#[test]
fn hello_x86_static_prints_and_exits() {
    let elf = testdata("hello-x86");
    let mut m = Machine::from_elf_static(&elf, &[b"./hello-x86"]).expect("load");
    assert!(m.info().interp_path.is_none());
    let reason = m.run().expect("run");
    assert_eq!(reason, ExitReason::Exit(0));
    let out = String::from_utf8_lossy(&m.stdout()).into_owned();
    assert!(
        out.contains("Hello from C"),
        "unexpected stdout: {out:?}"
    );
}

#[test]
fn dynamic_without_sysroot_fails_at_load() {
    let elf = testdata("hello_dynamic-x64");
    let msg = match Machine::from_elf_static(&elf, &[b"./hello_dynamic-x64"]) {
        Ok(_) => panic!("expected load failure without interpreter"),
        Err(e) => e.to_string(),
    };
    assert!(
        msg.contains("interpreter not found") || msg.contains("ld-linux"),
        "unexpected error: {msg}"
    );
}
