//! Unit-level load / step checks (fixtures from testdata/).

use binb_elf::ElfArch;
use binb_exec::{ExitReason, Guest, LoadOptions, Machine};

fn testdata(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn from_elf_static_sets_pc_and_sp() {
    let elf = testdata("hello-x64");
    let m = Machine::from_elf_static(&elf, &[b"./hello-x64"]).unwrap();
    assert_eq!(m.info().arch, ElfArch::X86_64);
    assert!(m.info().interp_path.is_none());
    assert_eq!(m.guest().pc(), m.info().entry);
    assert!(m.guest().sp() < m.info().stack_top);
    assert!(matches!(m.guest(), Guest::X86(_)));
    assert!(!m.regions().is_empty());
    assert!(m.regions().iter().any(|r| r.label == "main"));
}

#[test]
fn step_advances_icount_on_static_x64() {
    let elf = testdata("hello-x64");
    let mut m = Machine::from_elf_static(&elf, &[b"./hello"]).unwrap();
    let before = m.guest().icount();
    let pc0 = m.guest().pc();
    assert_eq!(m.step().unwrap(), ExitReason::Running);
    assert!(m.guest().icount() > before);
    assert_ne!(m.guest().pc(), pc0);
}

#[test]
fn load_options_sysroot_builder() {
    let opts = LoadOptions::default()
        .args([b"a".as_slice(), b"b".as_slice()])
        .env([b"K=V".as_slice()])
        .with_sysroot("/nonexistent-sysroot-for-builder-test");
    assert_eq!(opts.args.len(), 2);
    assert_eq!(opts.env, vec![b"K=V".to_vec()]);
    assert!(opts.vfs.has_sysroot());
}

#[test]
fn arm64_static_guest_variant() {
    let elf = testdata("hello-arm64");
    let m = Machine::from_elf_static(&elf, &[b"./hello-arm64"]).unwrap();
    assert_eq!(m.info().arch, ElfArch::Arm64);
    assert!(matches!(m.guest(), Guest::Arm64(_)));
    assert_eq!(m.guest().pc(), m.info().entry);
}
