//! Lay out a process image the way an ELF loader does and print it like
//! `/proc/<pid>/maps`. Behaviour matches elfbrowser's memory.
//!
//!     cargo run -p binb-mem --example maps

use binb_mem::{page_align_down, page_align_up, FaultKind, Memory, Perms, PAGE_SIZE};

struct Load {
    vaddr: u64,
    memsz: u64,
    flags: u32,
    data: &'static [u8],
    name: &'static str,
}

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const PROT_READ: u32 = 1;
const PROT_WRITE: u32 = 2;

fn main() {
    let segments = [
        Load { vaddr: 0x40_0000, memsz: 0x40, flags: PF_R, data: b"\x7fELF\x02\x01\x01", name: "[ehdr]" },
        Load { vaddr: 0x40_1000, memsz: 0x1234, flags: PF_R | PF_X, data: &[0x31, 0xC0, 0xC3], name: "[text]" },
        Load { vaddr: 0x40_3000, memsz: 0x800, flags: PF_R, data: b"hello\0", name: "[rodata]" },
        Load { vaddr: 0x40_4F00, memsz: 0x2200, flags: PF_R | PF_W, data: &[1, 2, 3, 4], name: "[data+bss]" },
    ];

    let mut mem = Memory::new();
    let mut names = Vec::new();
    for s in &segments {
        let start = page_align_down(s.vaddr);
        let end = page_align_up(s.vaddr + s.memsz);
        mem.map(start, end - start, Perms::from_elf_flags(s.flags));
        mem.poke(s.vaddr, s.data).unwrap();
        names.push((start, s.name));
    }
    let stack_top = 0x7FFF_F000;
    mem.map(stack_top - 0x21000, PAGE_SIZE, Perms::from_prot(0));
    mem.map(stack_top - 0x20000, 0x20000, Perms::from_prot(PROT_READ | PROT_WRITE));
    names.push((stack_top - 0x21000, "[guard]"));
    names.push((stack_top - 0x20000, "[stack]"));

    for (start, len, perms) in mem.regions() {
        let name = names.iter().find(|(s, _)| *s == start).map_or("", |(_, n)| n);
        println!("{start:08x}-{:08x} {perms}p 00000000 00:00 0    {name}", start + len);
    }

    // elfbrowser: a store to RX text upgrades the page and succeeds.
    mem.write(0x40_1000, &[0x90]).unwrap();
    assert_eq!(mem.perms(0x40_1000), Some(Perms::RWX));
    let mut insn = [0u8; 3];
    assert_eq!(mem.fetch(0x40_1000, &mut insn), Ok(3));
    println!("\nwrite+fetch 0x401000: {insn:02x?} (page now {})", mem.perms(0x40_1000).unwrap());

    assert_eq!(mem.read_u32(0x40_6000).unwrap(), 0);
    let end = page_align_up(0x40_4F00 + 0x2200);
    let f = mem.write(end - 2, &[0xAA; 4]).unwrap_err();
    assert_eq!((f.addr, f.kind), (end, FaultKind::NotMapped));
    println!("straddling store at {:#x}: {f}", end - 2);

    // Guard page is mapped as --- : writes and reads are rejected.
    let f = mem.read_u8(stack_top - 0x20001).unwrap_err();
    assert_eq!(f.kind, FaultKind::Protection);
    println!("stack overflow into the guard page: {f}");

    // Upgrading .text to RWX may split it from neighbouring RX pages.
    assert!(mem.regions().len() >= 6);
    assert_eq!(mem.read_cstr(0x40_3000, 64).unwrap(), b"hello");
}
