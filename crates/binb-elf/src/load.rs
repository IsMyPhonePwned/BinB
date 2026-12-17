//! ELF PT_LOAD + PT_INTERP loading into guest memory.

use binb_mem::{Memory, MemoryError, Perms};
use thiserror::Error;

/// Architecture of a loaded ELF image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElfArch {
    X86_64,
    I386,
    Arm64,
}

impl ElfArch {
    pub fn is_64(self) -> bool {
        !matches!(self, Self::I386)
    }

    pub fn ptr_size(self) -> u64 {
        if self.is_64() {
            8
        } else {
            4
        }
    }
}

#[derive(Debug, Error)]
pub enum ElfError {
    #[error("ELF parse error: {0}")]
    Parse(String),

    #[error("unsupported ELF architecture: e_machine={0}")]
    UnsupportedArch(u16),

    #[error("memory mapping error: {0}")]
    Memory(#[from] MemoryError),

    #[error("interpreter not found: {0}")]
    InterpNotFound(String),
}

/// Guest filesystem used only to resolve `PT_INTERP` at load time.
///
/// Shared libraries are **not** resolved here — the real dynamic linker opens
/// them later through syscalls against a full VFS (see `binb-linux`).
pub trait GuestFs {
    fn read_file(&self, path: &str) -> Option<Vec<u8>>;
}

/// Empty FS: static binaries only; dynamic load yields [`ElfError::InterpNotFound`].
pub struct EmptyFs;

impl GuestFs for EmptyFs {
    fn read_file(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

impl<F> GuestFs for F
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        self(path)
    }
}

/// Information extracted from an ELF binary after loading.
#[derive(Debug, Clone)]
pub struct ElfInfo {
    /// Address where execution starts (interpreter entry if dynamic).
    pub entry: u64,
    pub arch: ElfArch,
    pub stack_top: u64,
    pub brk_start: u64,
    /// Interpreter path from `PT_INTERP`, if any.
    pub interp_path: Option<String>,
    /// Guest address of the program headers (for `AT_PHDR`).
    pub phdr_addr: u64,
    pub phdr_entry_size: u64,
    pub phdr_count: u64,
    /// Interpreter base (`AT_BASE`) when an interp was loaded; else 0.
    pub interp_base: u64,
    pub interp_entry: u64,
    /// Main binary's `e_entry` (`AT_ENTRY`).
    pub original_entry: u64,
    /// `(start, end)` of each main `PT_LOAD`.
    pub main_ranges: Vec<(u64, u64)>,
    /// `(start, end)` of each interpreter `PT_LOAD`.
    pub interp_ranges: Vec<(u64, u64)>,
}

/// Load an ELF binary (and its dynamic linker if needed) into memory.
pub fn load_elf(
    memory: &mut Memory,
    bytes: &[u8],
    vfs: &impl GuestFs,
) -> Result<ElfInfo, ElfError> {
    let elf = goblin::elf::Elf::parse(bytes).map_err(|e| ElfError::Parse(e.to_string()))?;

    let arch = match elf.header.e_machine {
        goblin::elf::header::EM_386 if !elf.is_64 => ElfArch::I386,
        goblin::elf::header::EM_X86_64 if elf.is_64 => ElfArch::X86_64,
        goblin::elf::header::EM_AARCH64 if elf.is_64 => ElfArch::Arm64,
        other => return Err(ElfError::UnsupportedArch(other)),
    };

    let mut highest_addr: u64 = 0;
    let mut phdr_addr: u64 = 0;
    let mut load_ranges: Vec<(u64, u64)> = Vec::new();
    let mut main_ranges: Vec<(u64, u64)> = Vec::new();

    log::info!(
        "ELF: {} arch={:?} entry={:#x} phdrs={}",
        if elf.is_64 { "ELF64" } else { "ELF32" },
        arch,
        elf.entry,
        elf.program_headers.len()
    );

    for phdr in &elf.program_headers {
        if phdr.p_type == goblin::elf::program_header::PT_LOAD {
            let vaddr = phdr.p_vaddr;
            let memsz = phdr.p_memsz as usize;
            if memsz > 0 && arch == ElfArch::Arm64 {
                load_ranges.push((vaddr, vaddr + memsz as u64));
            }
            let filesz = phdr.p_filesz as usize;
            let offset = phdr.p_offset as usize;

            if memsz == 0 {
                continue;
            }
            main_ranges.push((vaddr, vaddr + memsz as u64));

            log::debug!(
                "  PT_LOAD: vaddr={:#x} memsz={:#x} filesz={:#x} flags={:#x}",
                vaddr,
                memsz,
                filesz,
                phdr.p_flags
            );

            memory.mmap(vaddr, memsz, Perms::RWX)?;

            if filesz > 0 && offset + filesz <= bytes.len() {
                memory.write_bytes_unchecked(vaddr, &bytes[offset..offset + filesz]);
            }

            let seg_end = vaddr + memsz as u64;
            if seg_end > highest_addr {
                highest_addr = seg_end;
            }

            let perms = Perms::from_elf_flags(phdr.p_flags);
            memory.mprotect(vaddr, memsz, perms)?;
        }

        if phdr.p_type == goblin::elf::program_header::PT_PHDR {
            phdr_addr = phdr.p_vaddr;
        }
    }

    if phdr_addr == 0 {
        for phdr in &elf.program_headers {
            if phdr.p_type == goblin::elf::program_header::PT_LOAD
                && elf.header.e_phoff >= phdr.p_offset
                && elf.header.e_phoff < phdr.p_offset + phdr.p_filesz
            {
                phdr_addr = phdr.p_vaddr + (elf.header.e_phoff - phdr.p_offset);
                break;
            }
        }
    }

    let interp_path = elf
        .program_headers
        .iter()
        .find(|ph| ph.p_type == goblin::elf::program_header::PT_INTERP)
        .and_then(|ph| {
            let start = ph.p_offset as usize;
            let end = start + ph.p_filesz as usize;
            if end <= bytes.len() {
                let raw = &bytes[start..end];
                let s = std::str::from_utf8(raw).ok()?;
                Some(s.trim_end_matches('\0').to_string())
            } else {
                None
            }
        });

    let (stack_top, stack_size) = if arch.is_64() {
        (0x0000_7FFF_FFF0_0000u64, 8 * 1024 * 1024)
    } else {
        (0xBFFF_0000u64, 8 * 1024 * 1024)
    };
    memory.mmap(stack_top - stack_size as u64, stack_size, Perms::RW)?;

    // ARM64: map low guard + gaps so stray reads between segments don't fault.
    // Only touch *unmapped* pages — page-granular mmap would otherwise wipe the
    // edges of adjacent PT_LOAD segments (MAP_FIXED replace semantics).
    if arch == ElfArch::Arm64 {
        const ARM64_LOW_GUARD_SIZE: u64 = 0x20000;
        map_unmapped_range(memory, 0, ARM64_LOW_GUARD_SIZE, Perms::RW)?;
        load_ranges.sort_by_key(|r| r.0);
        if let Some(&(min_vaddr, _)) = load_ranges.first() {
            if min_vaddr > ARM64_LOW_GUARD_SIZE {
                map_unmapped_range(memory, ARM64_LOW_GUARD_SIZE, min_vaddr, Perms::RW)?;
            }
        }
        for i in 1..load_ranges.len() {
            let (_, prev_end) = load_ranges[i - 1];
            let (next_start, _) = load_ranges[i];
            if next_start > prev_end {
                map_unmapped_range(memory, prev_end, next_start, Perms::RW)?;
            }
        }
    }

    let brk_start = (highest_addr + 0xFFF) & !0xFFF;

    let (interp_base, interp_entry, interp_ranges) = if let Some(ref path) = interp_path {
        log::info!("ELF: dynamic binary, interpreter: {path}");
        let (base, entry, ranges) = load_interpreter(memory, vfs, path, arch)?;
        log::info!("  interpreter loaded at base={base:#x}, entry={entry:#x}");
        (base, entry, ranges)
    } else {
        log::info!("ELF: statically linked");
        (0, 0, Vec::new())
    };

    let actual_entry = if interp_entry != 0 {
        interp_entry
    } else {
        elf.entry
    };

    Ok(ElfInfo {
        entry: actual_entry,
        arch,
        stack_top,
        brk_start,
        interp_path,
        phdr_addr,
        phdr_entry_size: elf.header.e_phentsize as u64,
        phdr_count: elf.header.e_phnum as u64,
        interp_base,
        interp_entry,
        original_entry: elf.entry,
        main_ranges,
        interp_ranges,
    })
}

/// Map every page in `[start, end)` that is not already mapped.
fn map_unmapped_range(
    memory: &mut Memory,
    start: u64,
    end: u64,
    perms: Perms,
) -> Result<(), ElfError> {
    if end <= start {
        return Ok(());
    }
    let page_size = binb_mem::PAGE_SIZE;
    let mut page = (start + page_size - 1) & !(page_size - 1);
    let last = end & !(page_size - 1);
    while page < last {
        if !memory.is_mapped(page) {
            memory.mmap(page, page_size as usize, perms)?;
        }
        page += page_size;
    }
    Ok(())
}

fn load_interpreter(
    memory: &mut Memory,
    vfs: &impl GuestFs,
    path: &str,
    arch: ElfArch,
) -> Result<(u64, u64, Vec<(u64, u64)>), ElfError> {
    let interp_bytes = vfs
        .read_file(path)
        .ok_or_else(|| ElfError::InterpNotFound(path.to_string()))?;

    let elf = goblin::elf::Elf::parse(&interp_bytes)
        .map_err(|e| ElfError::Parse(format!("interpreter: {e}")))?;

    let interp_base = match arch {
        ElfArch::X86_64 | ElfArch::Arm64 => 0x0000_7F40_0000_0000u64,
        ElfArch::I386 => 0xF700_0000u64,
    };

    let is_pie = elf.header.e_type == goblin::elf::header::ET_DYN;

    let mut interp_ranges = Vec::new();
    for phdr in &elf.program_headers {
        if phdr.p_type != goblin::elf::program_header::PT_LOAD {
            continue;
        }

        let base_offset = if is_pie { interp_base } else { 0 };
        let vaddr = phdr.p_vaddr + base_offset;
        let memsz = phdr.p_memsz as usize;
        let filesz = phdr.p_filesz as usize;
        let offset = phdr.p_offset as usize;

        if memsz == 0 {
            continue;
        }

        interp_ranges.push((vaddr, vaddr + memsz as u64));
        memory.mmap(vaddr, memsz, Perms::RWX)?;

        if filesz > 0 && offset + filesz <= interp_bytes.len() {
            memory.write_bytes_unchecked(vaddr, &interp_bytes[offset..offset + filesz]);
        }

        let perms = Perms::from_elf_flags(phdr.p_flags);
        memory.mprotect(vaddr, memsz, perms)?;
    }

    let entry = if is_pie {
        elf.entry + interp_base
    } else {
        elf.entry
    };

    Ok((interp_base, entry, interp_ranges))
}
