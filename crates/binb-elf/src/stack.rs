//! Initial Linux process stack: argc / argv / envp / auxv.

use binb_mem::{Memory, MemoryError, Perms};

use crate::load::{ElfArch, ElfInfo};

#[allow(dead_code)]
mod at {
    pub const AT_NULL: u64 = 0;
    pub const AT_PHDR: u64 = 3;
    pub const AT_PHENT: u64 = 4;
    pub const AT_PHNUM: u64 = 5;
    pub const AT_PAGESZ: u64 = 6;
    pub const AT_BASE: u64 = 7;
    pub const AT_FLAGS: u64 = 8;
    pub const AT_ENTRY: u64 = 9;
    pub const AT_UID: u64 = 11;
    pub const AT_EUID: u64 = 12;
    pub const AT_GID: u64 = 13;
    pub const AT_EGID: u64 = 14;
    pub const AT_PLATFORM: u64 = 15;
    pub const AT_HWCAP: u64 = 16;
    pub const AT_CLKTCK: u64 = 17;
    pub const AT_RANDOM: u64 = 25;
    pub const AT_HWCAP2: u64 = 26;
    pub const AT_EXECFN: u64 = 31;
    pub const AT_SYSINFO: u64 = 32;
    pub const AT_SYSINFO_EHDR: u64 = 33;
}

/// Map a tiny ELF-shaped vDSO page with `__kernel_rt_sigreturn` / time stubs.
fn map_vdso_stub(memory: &mut Memory, arch: ElfArch) -> Result<u64, MemoryError> {
    let vdso_addr: u64 = match arch {
        ElfArch::X86_64 => 0x0000_7FFF_F000_0000,
        ElfArch::Arm64 => 0x0000_FFFF_8000_0000,
        ElfArch::I386 => 0x0FFF_E000,
    };
    memory.mmap(vdso_addr, 4096, Perms::RX)?;

    // Minimal ELF64 header so AT_SYSINFO_EHDR looks like a real vDSO image.
    // e_ident + e_type=ET_DYN + e_machine + e_entry pointing at stub code.
    let mut hdr = vec![0u8; 64];
    hdr[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    hdr[4] = 2; // ELFCLASS64
    hdr[5] = 1; // ELFDATA2LSB
    hdr[6] = 1; // EV_CURRENT
    hdr[16] = 3; // ET_DYN
    hdr[17] = 0;
    let machine: u16 = match arch {
        ElfArch::X86_64 => 62,
        ElfArch::Arm64 => 183,
        ElfArch::I386 => 3,
    };
    hdr[18..20].copy_from_slice(&machine.to_le_bytes());
    let entry = vdso_addr + 0x100;
    hdr[24..32].copy_from_slice(&entry.to_le_bytes());
    memory.write_bytes_unchecked(vdso_addr, &hdr);

    match arch {
        ElfArch::X86_64 => {
            // __kernel_rt_sigreturn: mov eax,15; syscall; ret
            memory.write_bytes_unchecked(
                entry,
                &[0xb8, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3],
            );
            // clock_gettime stub: mov eax,228; syscall; ret
            memory.write_bytes_unchecked(
                entry + 0x10,
                &[0xb8, 0xe4, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3],
            );
        }
        ElfArch::Arm64 => {
            // mov x8,#139; svc #0; ret  (rt_sigreturn)
            let mov: u32 = 0xD280_0000 | (139 << 5) | 8;
            let svc: u32 = 0xD400_0001;
            let ret: u32 = 0xD65F_03C0;
            let mut code = Vec::new();
            code.extend_from_slice(&mov.to_le_bytes());
            code.extend_from_slice(&svc.to_le_bytes());
            code.extend_from_slice(&ret.to_le_bytes());
            // clock_gettime: mov x8,#113; svc #0; ret
            let mov2: u32 = 0xD280_0000 | (113 << 5) | 8;
            code.extend_from_slice(&mov2.to_le_bytes());
            code.extend_from_slice(&svc.to_le_bytes());
            code.extend_from_slice(&ret.to_le_bytes());
            memory.write_bytes_unchecked(entry, &code);
        }
        ElfArch::I386 => {}
    }
    Ok(vdso_addr)
}

/// Set up the initial stack for a Linux process, including a full auxiliary
/// vector that the dynamic linker needs. Returns the final SP.
pub fn setup_stack(
    memory: &mut Memory,
    info: &ElfInfo,
    args: &[&[u8]],
    env: &[&[u8]],
) -> Result<u64, MemoryError> {
    let arch = info.arch;
    let ptr_size: u64 = arch.ptr_size();
    let mut sp = info.stack_top;

    let push_val = |memory: &mut Memory, sp: &mut u64, val: u64| -> Result<(), MemoryError> {
        *sp -= ptr_size;
        memory
            .write_val(*sp, val, ptr_size as usize)
            .map_err(MemoryError::from)
    };

    let push_string =
        |memory: &mut Memory, sp: &mut u64, s: &[u8]| -> Result<u64, MemoryError> {
            let len = s.len() as u64 + 1;
            *sp -= len;
            *sp &= !0xF;
            let addr = *sp;
            memory.write_bytes(addr, s)?;
            memory
                .write_u8(addr + s.len() as u64, 0)
                .map_err(MemoryError::from)?;
            Ok(addr)
        };

    log::debug!(
        "setup_stack: arch={:?}, argc={}, env={}, stack_top={:#x}",
        arch,
        args.len(),
        env.len(),
        info.stack_top
    );

    sp -= 16;
    sp &= !0xF;
    let random_addr = sp;
    let random_data: [u8; 16] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE,
        0xF0,
    ];
    memory.write_bytes(random_addr, &random_data)?;

    let platform_str: &[u8] = match arch {
        ElfArch::X86_64 => b"x86_64",
        ElfArch::I386 => b"i686",
        ElfArch::Arm64 => b"aarch64",
    };
    let platform_addr = push_string(memory, &mut sp, platform_str)?;

    let execfn_addr = if !args.is_empty() {
        push_string(memory, &mut sp, args[0])?
    } else {
        push_string(memory, &mut sp, b"program")?
    };

    let mut arg_addrs = Vec::new();
    for arg in args.iter().rev() {
        let addr = push_string(memory, &mut sp, arg)?;
        arg_addrs.push(addr);
    }
    arg_addrs.reverse();

    let mut env_addrs = Vec::new();
    for e in env.iter().rev() {
        let addr = push_string(memory, &mut sp, e)?;
        env_addrs.push(addr);
    }
    env_addrs.reverse();

    sp &= !0xF;

    let mut auxv: Vec<(u64, u64)> = Vec::new();
    auxv.push((at::AT_PHDR, info.phdr_addr));
    auxv.push((at::AT_PHENT, info.phdr_entry_size));
    auxv.push((at::AT_PHNUM, info.phdr_count));
    auxv.push((at::AT_PAGESZ, 4096));
    if info.interp_base != 0 {
        auxv.push((at::AT_BASE, info.interp_base));
    }
    auxv.push((at::AT_ENTRY, info.original_entry));
    auxv.push((at::AT_FLAGS, 0));
    auxv.push((at::AT_UID, 1000));
    auxv.push((at::AT_EUID, 1000));
    auxv.push((at::AT_GID, 1000));
    auxv.push((at::AT_EGID, 1000));
    auxv.push((at::AT_CLKTCK, 100));
    auxv.push((at::AT_RANDOM, random_addr));

    // Match BinB / elfbrowser CPUID so glibc ISA checks accept x86-64-v2.
    let (hwcap, hwcap2) = if arch == ElfArch::X86_64 {
        let edx = (1u32 << 0)
            | (1 << 8)
            | (1 << 15)
            | (1 << 23)
            | (1 << 24)
            | (1 << 25)
            | (1 << 26);
        let ecx = (1u32 << 0) | (1 << 9) | (1 << 13) | (1 << 19) | (1 << 20) | (1 << 23);
        let hwcap = (ecx as u64) << 32 | (edx as u64);
        let hwcap2 = 1u64 << 0;
        (hwcap, hwcap2)
    } else {
        (0, 0)
    };
    auxv.push((at::AT_HWCAP, hwcap));
    auxv.push((at::AT_HWCAP2, hwcap2));
    auxv.push((at::AT_PLATFORM, platform_addr));
    auxv.push((at::AT_EXECFN, execfn_addr));

    if arch == ElfArch::I386 {
        let vdso_addr: u64 = 0x0FFF_E000;
        memory.mmap(vdso_addr, 4096, Perms::RX)?;
        memory.write_bytes_unchecked(vdso_addr, &[0xCD, 0x80, 0xC3]);
        auxv.push((at::AT_SYSINFO, vdso_addr));
    }

    // Minimal vDSO stub pages for x86-64 / ARM64 (AT_SYSINFO_EHDR).
    // Enough for glibc to locate a restorer / time stubs that svc/syscall into the guest.
    if arch == ElfArch::X86_64 || arch == ElfArch::Arm64 {
        let vdso = map_vdso_stub(memory, arch)?;
        auxv.push((at::AT_SYSINFO_EHDR, vdso));
    }

    auxv.push((at::AT_NULL, 0));

    let total_items = 1 + arg_addrs.len() + 1 + env_addrs.len() + 1 + auxv.len() * 2;
    if total_items % 2 != 0 {
        sp -= ptr_size;
    }

    for &(atype, aval) in auxv.iter().rev() {
        push_val(memory, &mut sp, aval)?;
        push_val(memory, &mut sp, atype)?;
    }

    push_val(memory, &mut sp, 0)?;
    for addr in env_addrs.iter().rev() {
        push_val(memory, &mut sp, *addr)?;
    }

    push_val(memory, &mut sp, 0)?;
    for addr in arg_addrs.iter().rev() {
        push_val(memory, &mut sp, *addr)?;
    }

    push_val(memory, &mut sp, args.len() as u64)?;

    log::debug!(
        "setup_stack: final sp={:#x}, auxv entries={}, phdr_addr={:#x}",
        sp,
        auxv.len(),
        info.phdr_addr
    );

    Ok(sp)
}
