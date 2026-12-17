//! Tests for ELF loading: static vs dynamic (PT_INTERP), interpreter resolution.

use binb_elf::{load_elf, setup_stack, EmptyFs, ElfError};
use binb_mem::Memory;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const EM_X86_64: u16 = 62;
const ET_EXEC: u16 = 2;

fn minimal_static_elf64() -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf.push(2);
    buf.push(1);
    buf.push(1);
    buf.push(0);
    buf.extend_from_slice(&[0; 8]);
    buf.extend_from_slice(&ET_EXEC.to_le_bytes());
    buf.extend_from_slice(&EM_X86_64.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&0x400000u64.to_le_bytes());
    buf.extend_from_slice(&64u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&64u16.to_le_bytes());
    buf.extend_from_slice(&56u16.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&[0u8; 6]);

    buf.extend_from_slice(&PT_LOAD.to_le_bytes());
    buf.extend_from_slice(&7u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0x400000u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0x1000u64.to_le_bytes());
    buf.extend_from_slice(&0x1000u64.to_le_bytes());
    buf.extend_from_slice(&0x1000u64.to_le_bytes());

    let need = 0x1000_usize.saturating_sub(buf.len());
    buf.extend(std::iter::repeat(0).take(need));
    buf
}

fn minimal_dynamic_elf64() -> Vec<u8> {
    let interp_path = b"/lib64/ld-linux-x86-64.so.2\0";
    let interp_off = 0x200_usize;
    let interp_len = interp_path.len();

    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf.push(2);
    buf.push(1);
    buf.push(1);
    buf.push(0);
    buf.extend_from_slice(&[0; 8]);
    buf.extend_from_slice(&ET_EXEC.to_le_bytes());
    buf.extend_from_slice(&EM_X86_64.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&0x400000u64.to_le_bytes());
    buf.extend_from_slice(&64u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&64u16.to_le_bytes());
    buf.extend_from_slice(&56u16.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&[0u8; 6]);

    buf.extend_from_slice(&PT_LOAD.to_le_bytes());
    buf.extend_from_slice(&7u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0x400000u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&(interp_off as u64 + interp_len as u64).to_le_bytes());
    buf.extend_from_slice(&(interp_off as u64 + interp_len as u64).to_le_bytes());
    buf.extend_from_slice(&0x1000u64.to_le_bytes());

    buf.extend_from_slice(&PT_INTERP.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&(interp_off as u64).to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&(interp_len as u64).to_le_bytes());
    buf.extend_from_slice(&(interp_len as u64).to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());

    let need = interp_off.saturating_sub(buf.len());
    buf.extend(std::iter::repeat(0).take(need));
    buf.extend_from_slice(interp_path);
    buf
}

#[test]
fn elf_static_load_succeeds_no_interp() {
    let elf = minimal_static_elf64();
    let mut memory = Memory::new();
    let info = load_elf(&mut memory, &elf, &EmptyFs).expect("load_elf");
    assert!(info.interp_path.is_none());
    assert_eq!(info.interp_base, 0);
    assert_eq!(info.entry, 0x400000);
}

#[test]
fn elf_dynamic_load_fails_without_interpreter() {
    let elf = minimal_dynamic_elf64();
    let mut memory = Memory::new();
    let err = load_elf(&mut memory, &elf, &EmptyFs).unwrap_err();
    match &err {
        ElfError::InterpNotFound(path) => {
            assert!(path.contains("ld-linux"), "got {path}");
        }
        _ => panic!("expected InterpNotFound, got {err:?}"),
    }
}

#[test]
fn elf_dynamic_loads_interpreter_from_vfs() {
    // Minimal ET_DYN interpreter with one PT_LOAD and entry = 0x1000.
    let mut interp = Vec::new();
    interp.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
    interp.push(2);
    interp.push(1);
    interp.push(1);
    interp.push(0);
    interp.extend_from_slice(&[0; 8]);
    interp.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
    interp.extend_from_slice(&EM_X86_64.to_le_bytes());
    interp.extend_from_slice(&1u32.to_le_bytes());
    interp.extend_from_slice(&0x1000u64.to_le_bytes()); // e_entry
    interp.extend_from_slice(&64u64.to_le_bytes());
    interp.extend_from_slice(&0u64.to_le_bytes());
    interp.extend_from_slice(&0u32.to_le_bytes());
    interp.extend_from_slice(&64u16.to_le_bytes());
    interp.extend_from_slice(&56u16.to_le_bytes());
    interp.extend_from_slice(&1u16.to_le_bytes());
    interp.extend_from_slice(&[0u8; 6]);
    interp.extend_from_slice(&PT_LOAD.to_le_bytes());
    interp.extend_from_slice(&5u32.to_le_bytes()); // R|X
    interp.extend_from_slice(&0u64.to_le_bytes());
    interp.extend_from_slice(&0u64.to_le_bytes());
    interp.extend_from_slice(&0u64.to_le_bytes());
    interp.extend_from_slice(&0x1000u64.to_le_bytes());
    interp.extend_from_slice(&0x1000u64.to_le_bytes());
    interp.extend_from_slice(&0x1000u64.to_le_bytes());
    let need = 0x1000_usize.saturating_sub(interp.len());
    interp.extend(std::iter::repeat(0).take(need));

    let elf = minimal_dynamic_elf64();
    let vfs = |path: &str| {
        if path == "/lib64/ld-linux-x86-64.so.2" {
            Some(interp.clone())
        } else {
            None
        }
    };
    let mut memory = Memory::new();
    let info = load_elf(&mut memory, &elf, &vfs).expect("load_elf with interp");
    assert_eq!(
        info.interp_path.as_deref(),
        Some("/lib64/ld-linux-x86-64.so.2")
    );
    assert_eq!(info.interp_base, 0x7F40_0000_0000);
    assert_eq!(info.entry, 0x7F40_0000_0000 + 0x1000);
    assert_eq!(info.original_entry, 0x400000);
}

#[test]
fn setup_stack_writes_argc() {
    let elf = minimal_static_elf64();
    let mut memory = Memory::new();
    let info = load_elf(&mut memory, &elf, &EmptyFs).unwrap();
    let sp = setup_stack(&mut memory, &info, &[b"./prog", b"a"], &[b"PATH=/"]).unwrap();
    let argc = memory.read_u64(sp).unwrap();
    assert_eq!(argc, 2);
}

