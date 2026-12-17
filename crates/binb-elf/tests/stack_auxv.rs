//! Auxv / argv layout checks for `setup_stack`.

use binb_elf::{load_elf, setup_stack, EmptyFs, ElfArch};
use binb_mem::Memory;

const PT_LOAD: u32 = 1;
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

fn read_cstr(mem: &Memory, addr: u64) -> String {
    let mut out = Vec::new();
    let mut a = addr;
    loop {
        let b = mem.read_u8(a).unwrap();
        if b == 0 {
            break;
        }
        out.push(b);
        a += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn stack_has_argv_envp_and_auxv_null() {
    let elf = minimal_static_elf64();
    let mut mem = Memory::new();
    let info = load_elf(&mut mem, &elf, &EmptyFs).unwrap();
    assert_eq!(info.arch, ElfArch::X86_64);

    let sp = setup_stack(&mut mem, &info, &[b"./prog", b"arg1"], &[b"HOME=/tmp"]).unwrap();
    assert_eq!(mem.read_u64(sp).unwrap(), 2); // argc

    let argv0 = mem.read_u64(sp + 8).unwrap();
    let argv1 = mem.read_u64(sp + 16).unwrap();
    let argv_null = mem.read_u64(sp + 24).unwrap();
    assert_eq!(read_cstr(&mem, argv0), "./prog");
    assert_eq!(read_cstr(&mem, argv1), "arg1");
    assert_eq!(argv_null, 0);

    let env0 = mem.read_u64(sp + 32).unwrap();
    let env_null = mem.read_u64(sp + 40).unwrap();
    assert_eq!(read_cstr(&mem, env0), "HOME=/tmp");
    assert_eq!(env_null, 0);

    // Walk auxv until AT_NULL.
    let mut p = sp + 48;
    let mut saw_entry = false;
    let mut saw_phdr = false;
    let mut saw_pagesz = false;
    loop {
        let tag = mem.read_u64(p).unwrap();
        let val = mem.read_u64(p + 8).unwrap();
        p += 16;
        if tag == 0 {
            assert_eq!(val, 0);
            break;
        }
        match tag {
            3 => {
                // AT_PHDR
                saw_phdr = true;
                assert_ne!(val, 0);
            }
            6 => {
                // AT_PAGESZ
                saw_pagesz = true;
                assert_eq!(val, 4096);
            }
            9 => {
                // AT_ENTRY
                saw_entry = true;
                assert_eq!(val, info.original_entry);
            }
            _ => {}
        }
        assert!(p < info.stack_top, "auxv walk ran off the stack");
    }
    assert!(saw_entry && saw_phdr && saw_pagesz);
}

#[test]
fn unsupported_machine_rejected() {
    let mut buf = minimal_static_elf64();
    // e_machine at offset 18
    buf[18] = 0x2a;
    buf[19] = 0; // EM_MIPS-ish / unsupported
    let err = load_elf(&mut Memory::new(), &buf, &EmptyFs).unwrap_err();
    assert!(err.to_string().contains("unsupported"), "{err}");
}
