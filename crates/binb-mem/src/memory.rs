//! Guest virtual memory — taken from elfbrowser (`crates/core/src/memory.rs`).
//!
//! Sparse 4 KiB pages in a `HashMap`, keyed by page base. Used for every guest
//! load/store; ELF loading and syscalls create and change the mappings.
//!
//! BinB additions on top of the elfbrowser original:
//! - [`Fault`] / [`Access`] / [`FaultKind`] for the interpreter's page-fault path
//! - dirty-code tracking for the instruction cache
//! - thin aliases (`map`/`unmap`/`protect`/`read`/`write`/`peek`/`poke`/`fetch`)
//! - `from_prot`, `PAGE_SHIFT`, `page_align_*`

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use thiserror::Error;

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_SHIFT: u32 = 12;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

#[inline]
pub fn page_align_down(addr: u64) -> u64 {
    addr & PAGE_MASK
}

#[inline]
pub fn page_align_up(addr: u64) -> u64 {
    addr.wrapping_add(PAGE_SIZE - 1) & PAGE_MASK
}

// ── Trace access record (was `crate::trace::MemAccess` in elfbrowser) ───────

/// One recorded guest memory access (when recording is enabled).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemAccess {
    pub addr: u64,
    pub size: u8,
    pub is_write: bool,
    pub data: Option<u64>,
}

// ── Permissions ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Perms(pub u8);

impl fmt::Display for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = if self.contains(Perms::READ) { 'r' } else { '-' };
        let w = if self.contains(Perms::WRITE) { 'w' } else { '-' };
        let x = if self.contains(Perms::EXEC) { 'x' } else { '-' };
        write!(f, "{r}{w}{x}")
    }
}

impl Perms {
    pub const NONE: Perms = Perms(0);
    pub const READ: Perms = Perms(1);
    pub const WRITE: Perms = Perms(2);
    pub const EXEC: Perms = Perms(4);
    pub const RW: Perms = Perms(1 | 2);
    pub const RX: Perms = Perms(1 | 4);
    pub const RWX: Perms = Perms(1 | 2 | 4);

    /// BinB short aliases.
    pub const R: Perms = Self::READ;
    pub const W: Perms = Self::WRITE;
    pub const X: Perms = Self::EXEC;

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn from_bits(bits: u8) -> Perms {
        Perms(bits & 7)
    }

    #[inline]
    pub const fn contains(self, other: Perms) -> bool {
        self.0 & other.0 == other.0
    }

    #[inline]
    pub const fn union(self, other: Perms) -> Perms {
        Perms(self.0 | other.0)
    }

    /// From Linux `PROT_*` bits (READ=1, WRITE=2, EXEC=4).
    pub const fn from_prot(prot: u32) -> Perms {
        Perms((prot & 7) as u8)
    }

    /// Convert ELF `p_flags` (PF_R=4, PF_W=2, PF_X=1) to our Perms.
    pub const fn from_elf_flags(flags: u32) -> Perms {
        let mut p = 0u8;
        if flags & 4 != 0 {
            p |= 1;
        }
        if flags & 2 != 0 {
            p |= 2;
        }
        if flags & 1 != 0 {
            p |= 4;
        }
        Perms(p)
    }
}

// ── Errors (elfbrowser) ─────────────────────────────────────────────────────

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MemoryError {
    #[error("unmapped read at {addr:#x} (size {size})")]
    UnmappedRead { addr: u64, size: usize },

    #[error("unmapped write at {addr:#x} (size {size})")]
    UnmappedWrite { addr: u64, size: usize },

    #[error("permission denied at {addr:#x}: needed {needed}, had {had}")]
    PermissionDenied {
        addr: u64,
        needed: Perms,
        had: Perms,
    },

    #[error("region overlap at {addr:#x}")]
    Overlap { addr: u64 },
}

// ── Faults (BinB / interpreter) ─────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Fetch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    NotMapped,
    Protection,
    /// MTE tag check failed (logical address vs allocation tag).
    TagCheck,
}

/// A page fault: the first faulting byte address, the access type and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub addr: u64,
    pub access: Access,
    pub kind: FaultKind,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.access {
            Access::Read => "read",
            Access::Write => "write",
            Access::Fetch => "fetch",
        };
        let why = match self.kind {
            FaultKind::NotMapped => "unmapped",
            FaultKind::Protection => "protection",
            FaultKind::TagCheck => "tag-check",
        };
        write!(f, "{why} {what} fault at {:#x}", self.addr)
    }
}

impl std::error::Error for Fault {}

impl From<MemoryError> for Fault {
    fn from(e: MemoryError) -> Self {
        match e {
            MemoryError::UnmappedRead { addr, .. } => Fault {
                addr,
                access: Access::Read,
                kind: FaultKind::NotMapped,
            },
            MemoryError::UnmappedWrite { addr, .. } => Fault {
                addr,
                access: Access::Write,
                kind: FaultKind::NotMapped,
            },
            MemoryError::PermissionDenied { addr, needed, .. } => Fault {
                addr,
                access: if needed.contains(Perms::WRITE) {
                    Access::Write
                } else if needed.contains(Perms::EXEC) {
                    Access::Fetch
                } else {
                    Access::Read
                },
                kind: FaultKind::Protection,
            },
            MemoryError::Overlap { addr } => Fault {
                addr,
                access: Access::Write,
                kind: FaultKind::NotMapped,
            },
        }
    }
}

impl From<Fault> for MemoryError {
    fn from(f: Fault) -> Self {
        match f.kind {
            FaultKind::NotMapped => match f.access {
                Access::Read | Access::Fetch => MemoryError::UnmappedRead {
                    addr: f.addr,
                    size: 1,
                },
                Access::Write => MemoryError::UnmappedWrite {
                    addr: f.addr,
                    size: 1,
                },
            },
            FaultKind::Protection | FaultKind::TagCheck => MemoryError::PermissionDenied {
                addr: f.addr,
                needed: match f.access {
                    Access::Write => Perms::WRITE,
                    Access::Fetch => Perms::EXEC,
                    Access::Read => Perms::READ,
                },
                had: Perms::NONE,
            },
        }
    }
}

// ── Page ────────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct Page {
    data: Box<[u8; PAGE_SIZE as usize]>,
    perms: Perms,
    /// Instructions were fetched from this page since it was last mapped.
    code: bool,
}

impl Page {
    fn new(perms: Perms) -> Self {
        Self {
            data: Box::new([0u8; PAGE_SIZE as usize]),
            perms,
            code: false,
        }
    }
}

// ── Memory ──────────────────────────────────────────────────────────────────

/// Sparse, page-granularity virtual memory for the emulated process.
/// Keyed by page base (`addr & PAGE_MASK`).
pub struct Memory {
    pages: HashMap<u64, Page>,
    dirty_code: Vec<u64>,
    /// Memory accesses recorded during the current instruction (when recording).
    /// `Mutex` (not `RefCell`) so the type is `Sync` for the Python binding.
    access_log: Mutex<Vec<MemAccess>>,
    /// Whether memory-access recording is active.
    recording: AtomicBool,
    /// Guest data R/W ops since the last [`Self::take_access_ops`] (excludes fetch/peek).
    access_ops: AtomicU64,
    /// Debug watchpoint: log writes to this address range (start, end).
    pub write_watchpoint: Option<(u64, u64)>,
    pub current_rip: u64,
    /// MTE allocation tags keyed by 16-byte granule base (`addr & !0xF`).
    /// Value is a 4-bit tag in the low nibble.
    tags: HashMap<u64, u8>,
    /// When true, tagged loads/stores must match (used by arm64 when MTE enabled).
    pub mte_checks: bool,
}

impl Clone for Memory {
    fn clone(&self) -> Self {
        Self {
            pages: self.pages.clone(),
            dirty_code: self.dirty_code.clone(),
            access_log: Mutex::new(self.access_log.lock().unwrap().clone()),
            recording: AtomicBool::new(self.recording.load(Ordering::Relaxed)),
            access_ops: AtomicU64::new(self.access_ops.load(Ordering::Relaxed)),
            write_watchpoint: self.write_watchpoint,
            current_rip: self.current_rip,
            tags: self.tags.clone(),
            mte_checks: self.mte_checks,
        }
    }
}

impl Default for Memory {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Memory").field("pages", &self.pages.len()).finish()
    }
}

impl Memory {
    pub fn new() -> Self {
        Self {
            pages: HashMap::new(),
            dirty_code: Vec::new(),
            access_log: Mutex::new(Vec::new()),
            recording: AtomicBool::new(false),
            access_ops: AtomicU64::new(0),
            write_watchpoint: None,
            current_rip: 0,
            tags: HashMap::new(),
            mte_checks: false,
        }
    }

    /// Strip TBI/MTE top-byte and align to a 16-byte granule.
    #[inline]
    pub fn tag_granule(addr: u64) -> u64 {
        (addr & 0x00FF_FFFF_FFFF_FFFF) & !0xF
    }

    /// Set the 4-bit allocation tag for the 16-byte granule containing `addr`.
    pub fn set_tag(&mut self, addr: u64, tag: u8) {
        self.tags.insert(Self::tag_granule(addr), tag & 0xF);
    }

    pub fn get_tag(&self, addr: u64) -> Option<u8> {
        self.tags.get(&Self::tag_granule(addr)).copied()
    }

    /// Logical tag from bits [59:56] of a TBI/MTE pointer.
    #[inline]
    pub fn logical_tag(addr: u64) -> u8 {
        ((addr >> 56) & 0xF) as u8
    }

    /// Check MTE tag if `mte_checks` is on. Returns `FaultKind::TagCheck` on mismatch.
    pub fn check_tag(&self, addr: u64) -> Result<(), Fault> {
        if !self.mte_checks {
            return Ok(());
        }
        let logical = Self::logical_tag(addr);
        match self.get_tag(addr) {
            Some(alloc) if alloc == logical => Ok(()),
            Some(_) | None => Err(Fault {
                addr,
                access: Access::Read,
                kind: FaultKind::TagCheck,
            }),
        }
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    #[inline]
    pub fn has_dirty_code(&self) -> bool {
        !self.dirty_code.is_empty()
    }

    /// Page numbers (`address >> 12`) invalidated since the last call.
    pub fn take_dirty_code(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.dirty_code)
    }

    // ── Recording (elfbrowser) ──────────────────────────────────────────

    #[inline]
    pub fn set_recording(&self, enabled: bool) {
        self.recording.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.access_log.lock().unwrap().clear();
        }
    }

    pub fn drain_access_log(&self) -> Vec<MemAccess> {
        self.access_log.lock().unwrap().drain(..).collect()
    }

    /// Guest data R/W count since the previous take (instruction fetch / peek excluded).
    #[inline]
    pub fn take_access_ops(&self) -> u64 {
        self.access_ops.swap(0, Ordering::Relaxed)
    }

    #[inline]
    fn log_access_with_data(&self, addr: u64, size: u8, is_write: bool, data: u64) {
        // Weight writes a bit higher so stores stand out in activity sparklines.
        let weight = if is_write { 2 } else { 1 };
        self.access_ops.fetch_add(weight, Ordering::Relaxed);
        if self.recording.load(Ordering::Relaxed) {
            self.access_log.lock().unwrap().push(MemAccess {
                addr,
                size,
                is_write,
                data: Some(data),
            });
        }
    }

    // ── Mapping (elfbrowser names + BinB aliases) ───────────────────────

    /// Map `size` bytes starting at `addr` with given permissions.
    /// Existing pages are **replaced** with fresh zeroed pages (MAP_FIXED).
    pub fn mmap(&mut self, addr: u64, size: usize, perms: Perms) -> Result<(), MemoryError> {
        log::debug!("mmap addr={addr:#x} size={size:#x} perms={perms}");
        let start = addr & PAGE_MASK;
        let end = (addr + size as u64 + PAGE_SIZE - 1) & PAGE_MASK;
        let mut page_addr = start;
        while page_addr < end {
            if let Some(old) = self.pages.insert(page_addr, Page::new(perms)) {
                if old.code {
                    self.dirty_code.push(page_addr >> PAGE_SHIFT);
                }
            }
            page_addr += PAGE_SIZE;
        }
        Ok(())
    }

    /// Commit pages: create new zeroed pages or re-zero existing ones
    /// (Windows MEM_COMMIT semantics).
    pub fn commit(&mut self, addr: u64, size: usize, perms: Perms) -> Result<(), MemoryError> {
        log::debug!("commit addr={addr:#x} size={size:#x} perms={perms}");
        let start = addr & PAGE_MASK;
        let end = (addr + size as u64 + PAGE_SIZE - 1) & PAGE_MASK;
        let mut page_addr = start;
        while page_addr < end {
            if let Some(old) = self.pages.insert(page_addr, Page::new(perms)) {
                if old.code {
                    self.dirty_code.push(page_addr >> PAGE_SHIFT);
                }
            }
            page_addr += PAGE_SIZE;
        }
        Ok(())
    }

    pub fn munmap(&mut self, addr: u64, size: usize) {
        log::debug!("munmap addr={addr:#x} size={size:#x}");
        let start = addr & PAGE_MASK;
        let end = (addr + size as u64 + PAGE_SIZE - 1) & PAGE_MASK;
        let mut page_addr = start;
        while page_addr < end {
            if let Some(old) = self.pages.remove(&page_addr) {
                if old.code {
                    self.dirty_code.push(page_addr >> PAGE_SHIFT);
                }
            }
            page_addr += PAGE_SIZE;
        }
    }

    /// Change permissions on an already-mapped range. Unmapped pages are skipped.
    pub fn mprotect(&mut self, addr: u64, size: usize, perms: Perms) -> Result<(), MemoryError> {
        log::debug!("mprotect addr={addr:#x} size={size:#x} perms={perms}");
        let start = addr & PAGE_MASK;
        let end = (addr + size as u64 + PAGE_SIZE - 1) & PAGE_MASK;
        let mut page_addr = start;
        let mut dirtied = Vec::new();
        while page_addr < end {
            if let Some(page) = self.pages.get_mut(&page_addr) {
                if page.code && !perms.contains(Perms::EXEC) {
                    page.code = false;
                    dirtied.push(page_addr >> PAGE_SHIFT);
                }
                page.perms = perms;
            }
            page_addr += PAGE_SIZE;
        }
        self.dirty_code.extend(dirtied);
        Ok(())
    }

    /// BinB alias for [`Self::mmap`] (ignores the `Result`, which is always `Ok`).
    pub fn map(&mut self, addr: u64, len: u64, perms: Perms) {
        let _ = self.mmap(addr, len as usize, perms);
    }

    pub fn unmap(&mut self, addr: u64, len: u64) {
        self.munmap(addr, len as usize);
    }

    /// Returns `false` if any page in the range was unmapped (BinB semantics).
    pub fn protect(&mut self, addr: u64, len: u64, perms: Perms) -> bool {
        let start = addr & PAGE_MASK;
        let end = if len == 0 {
            start
        } else {
            (addr + len - 1) & PAGE_MASK
        };
        let mut all = true;
        let mut page_addr = start;
        while page_addr <= end {
            if !self.pages.contains_key(&page_addr) {
                all = false;
            }
            page_addr += PAGE_SIZE;
            if page_addr == 0 {
                break;
            }
        }
        let _ = self.mprotect(addr, len as usize, perms);
        all
    }

    pub fn page_perms(&self, addr: u64) -> Option<Perms> {
        self.pages.get(&(addr & PAGE_MASK)).map(|p| p.perms)
    }

    pub fn perms(&self, addr: u64) -> Option<Perms> {
        self.page_perms(addr)
    }

    pub fn is_mapped(&self, addr: u64) -> bool {
        self.pages.contains_key(&(addr & PAGE_MASK))
    }

    pub fn is_range_mapped(&self, addr: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let start = addr & PAGE_MASK;
        let end = (addr + len - 1) & PAGE_MASK;
        let mut page_addr = start;
        loop {
            if !self.pages.contains_key(&page_addr) {
                return false;
            }
            if page_addr == end {
                return true;
            }
            page_addr = page_addr.wrapping_add(PAGE_SIZE);
        }
    }

    /// Sorted list of contiguous regions as `(start, size, perms)`.
    pub fn memory_regions(&self) -> Vec<(u64, usize, Perms)> {
        let mut pages: Vec<u64> = self.pages.keys().copied().collect();
        pages.sort_unstable();
        let mut regions: Vec<(u64, usize, Perms)> = Vec::new();
        for &page_addr in &pages {
            let perms = self.pages[&page_addr].perms;
            if let Some(last) = regions.last_mut() {
                if last.0 + last.1 as u64 == page_addr && last.2 == perms {
                    last.1 += PAGE_SIZE as usize;
                    continue;
                }
            }
            regions.push((page_addr, PAGE_SIZE as usize, perms));
        }
        regions
    }

    /// BinB form: `(start, length, perms)` with `u64` length.
    pub fn regions(&self) -> Vec<(u64, u64, Perms)> {
        self.memory_regions().into_iter().map(|(s, l, p)| (s, l as u64, p)).collect()
    }

    /// Contiguous virtual ranges from merging adjacent pages that each have READ.
    pub fn readable_scan_ranges(&self) -> Vec<(u64, usize)> {
        let mut pages: Vec<u64> = self.pages.keys().copied().collect();
        pages.sort_unstable();
        let mut ranges: Vec<(u64, usize)> = Vec::new();
        for &page_addr in &pages {
            let page = match self.pages.get(&page_addr) {
                Some(p) => p,
                None => continue,
            };
            if !page.perms.contains(Perms::READ) {
                continue;
            }
            if let Some(last) = ranges.last_mut() {
                if last.0 + last.1 as u64 == page_addr {
                    last.1 += PAGE_SIZE as usize;
                    continue;
                }
            }
            ranges.push((page_addr, PAGE_SIZE as usize));
        }
        ranges
    }

    // ── Byte-level access (elfbrowser) ──────────────────────────────────

    fn read_byte_checked(&self, addr: u64, perm: Perms) -> Result<u8, MemoryError> {
        let page_addr = addr & PAGE_MASK;
        let offset = (addr & !PAGE_MASK) as usize;
        match self.pages.get(&page_addr) {
            Some(page) => {
                if !page.perms.contains(perm) {
                    return Err(MemoryError::PermissionDenied {
                        addr,
                        needed: perm,
                        had: page.perms,
                    });
                }
                Ok(page.data[offset])
            }
            None => Err(MemoryError::UnmappedRead { addr, size: 1 }),
        }
    }

    /// Guest write: NONE pages are rejected. R/RX pages are upgraded to RW/RWX
    /// so the write succeeds (elfbrowser guest/linker compatibility).
    fn write_byte_checked(&mut self, addr: u64, val: u8) -> Result<(), MemoryError> {
        if let Some((wp_start, wp_end)) = self.write_watchpoint {
            if addr >= wp_start && addr < wp_end {
                let old = self
                    .pages
                    .get(&(addr & PAGE_MASK))
                    .map(|p| p.data[(addr & !PAGE_MASK) as usize])
                    .unwrap_or(0);
                log::error!(
                    "WATCHPOINT: write at {addr:#x}: {old:#04x} -> {val:#04x} RIP={:#x}",
                    self.current_rip
                );
            }
        }
        let page_addr = addr & PAGE_MASK;
        let offset = (addr & !PAGE_MASK) as usize;
        let was_code = match self.pages.get_mut(&page_addr) {
            Some(page) => {
                if page.perms == Perms::NONE {
                    return Err(MemoryError::PermissionDenied {
                        addr,
                        needed: Perms::WRITE,
                        had: page.perms,
                    });
                }
                if !page.perms.contains(Perms::WRITE) {
                    page.perms = Perms(page.perms.0 | Perms::WRITE.0);
                }
                let was_code = page.code;
                page.data[offset] = val;
                if was_code {
                    page.code = false;
                }
                was_code
            }
            None => return Err(MemoryError::UnmappedWrite { addr, size: 1 }),
        };
        if was_code {
            self.dirty_code.push(page_addr >> PAGE_SHIFT);
        }
        Ok(())
    }

    // ── Typed reads / writes (elfbrowser) ───────────────────────────────

    pub fn read_u8(&self, addr: u64) -> Result<u8, Fault> {
        let val = self.read_byte_checked(addr, Perms::READ).map_err(Fault::from)?;
        self.log_access_with_data(addr, 1, false, val as u64);
        Ok(val)
    }

    pub fn read_u16(&self, addr: u64) -> Result<u16, Fault> {
        let lo = self.read_byte_checked(addr, Perms::READ).map_err(Fault::from)? as u16;
        let hi = self.read_byte_checked(addr + 1, Perms::READ).map_err(Fault::from)? as u16;
        let val = lo | (hi << 8);
        self.log_access_with_data(addr, 2, false, val as u64);
        Ok(val)
    }

    pub fn read_u32(&self, addr: u64) -> Result<u32, Fault> {
        let mut val = 0u32;
        for i in 0..4u64 {
            val |= (self.read_byte_checked(addr + i, Perms::READ).map_err(Fault::from)? as u32) << (i * 8);
        }
        self.log_access_with_data(addr, 4, false, val as u64);
        Ok(val)
    }

    pub fn read_u64(&self, addr: u64) -> Result<u64, Fault> {
        let mut val = 0u64;
        for i in 0..8u64 {
            val |= (self.read_byte_checked(addr + i, Perms::READ).map_err(Fault::from)? as u64) << (i * 8);
        }
        self.log_access_with_data(addr, 8, false, val);
        Ok(val)
    }

    pub fn read_u128(&self, addr: u64) -> Result<u128, Fault> {
        let lo = self.read_u64(addr)? as u128;
        let hi = self.read_u64(addr + 8)? as u128;
        Ok(lo | (hi << 64))
    }

    pub fn read_val(&self, addr: u64, size: usize) -> Result<u64, Fault> {
        match size {
            1 => self.read_u8(addr).map(|v| v as u64),
            2 => self.read_u16(addr).map(|v| v as u64),
            4 => self.read_u32(addr).map(|v| v as u64),
            8 => self.read_u64(addr),
            _ => Err(Fault {
                addr,
                access: Access::Read,
                kind: FaultKind::NotMapped,
            }),
        }
    }

    pub fn write_u8(&mut self, addr: u64, val: u8) -> Result<(), Fault> {
        self.log_access_with_data(addr, 1, true, val as u64);
        self.write_byte_checked(addr, val).map_err(Fault::from)
    }

    pub fn write_u16(&mut self, addr: u64, val: u16) -> Result<(), Fault> {
        self.log_access_with_data(addr, 2, true, val as u64);
        self.write_byte_checked(addr, val as u8).map_err(Fault::from)?;
        self.write_byte_checked(addr + 1, (val >> 8) as u8).map_err(Fault::from)
    }

    pub fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), Fault> {
        self.log_access_with_data(addr, 4, true, val as u64);
        for i in 0..4u64 {
            self.write_byte_checked(addr + i, (val >> (i * 8)) as u8).map_err(Fault::from)?;
        }
        Ok(())
    }

    pub fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), Fault> {
        self.log_access_with_data(addr, 8, true, val);
        for i in 0..8u64 {
            self.write_byte_checked(addr + i, (val >> (i * 8)) as u8).map_err(Fault::from)?;
        }
        Ok(())
    }

    pub fn write_u128(&mut self, addr: u64, val: u128) -> Result<(), Fault> {
        self.write_u64(addr, val as u64)?;
        self.write_u64(addr + 8, (val >> 64) as u64)
    }

    pub fn write_val(&mut self, addr: u64, val: u64, size: usize) -> Result<(), Fault> {
        match size {
            1 => self.write_u8(addr, val as u8),
            2 => self.write_u16(addr, val as u16),
            4 => self.write_u32(addr, val as u32),
            8 => self.write_u64(addr, val),
            _ => Err(Fault {
                addr,
                access: Access::Write,
                kind: FaultKind::NotMapped,
            }),
        }
    }

    pub fn read_sized(&self, addr: u64, size: usize) -> Result<u64, Fault> {
        self.read_val(addr, size)
    }

    pub fn write_sized(&mut self, addr: u64, v: u64, size: usize) -> Result<(), Fault> {
        self.write_val(addr, v, size)
    }

    // ── Bulk (elfbrowser) ───────────────────────────────────────────────

    pub fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
        let mut buf = Vec::with_capacity(len);
        for i in 0..len as u64 {
            buf.push(self.read_byte_checked(addr + i, Perms::READ)?);
        }
        Ok(buf)
    }

    pub fn read_bytes_bulk(&self, addr: u64, len: usize) -> (Vec<u8>, Vec<bool>) {
        let mut buf = vec![0u8; len];
        let mut valid = vec![false; len];
        let mut pos: usize = 0;
        while pos < len {
            let cur_addr = addr + pos as u64;
            let page_addr = cur_addr & PAGE_MASK;
            let page_off = (cur_addr & !PAGE_MASK) as usize;
            let avail = PAGE_SIZE as usize - page_off;
            let chunk = avail.min(len - pos);
            if let Some(page) = self.pages.get(&page_addr) {
                if page.perms.contains(Perms::READ) {
                    buf[pos..pos + chunk].copy_from_slice(&page.data[page_off..page_off + chunk]);
                    for v in &mut valid[pos..pos + chunk] {
                        *v = true;
                    }
                }
            }
            pos += chunk;
        }
        (buf, valid)
    }

    pub fn read_bytes_bulk_data(&self, addr: u64, len: usize) -> Vec<u8> {
        self.read_bytes_bulk(addr, len).0
    }

    pub fn search_bytes(&self, needle: &[u8], max_matches: usize) -> Vec<u64> {
        if needle.is_empty() {
            return Vec::new();
        }
        let regions = self.readable_scan_ranges();
        let mut results = Vec::new();
        for &(start, size) in &regions {
            let data = self.read_bytes_bulk_data(start, size);
            let nlen = needle.len();
            if data.len() < nlen {
                continue;
            }
            let mut skip = [nlen; 256];
            for (i, &b) in needle[..nlen - 1].iter().enumerate() {
                skip[b as usize] = nlen - 1 - i;
            }
            let mut i = 0;
            let end = data.len() - nlen;
            while i <= end {
                let mut j = nlen - 1;
                loop {
                    if data[i + j] != needle[j] {
                        break;
                    }
                    if j == 0 {
                        results.push(start + i as u64);
                        if results.len() >= max_matches {
                            return results;
                        }
                        break;
                    }
                    j -= 1;
                }
                i += skip[data[i + nlen - 1] as usize];
            }
        }
        results
    }

    /// Read instruction bytes — uses READ permission (elfbrowser; some ELFs
    /// mark code as R only). Also marks pages as code for dirty tracking.
    pub fn fetch_bytes(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
        let mut buf = Vec::with_capacity(len);
        for i in 0..len as u64 {
            let a = addr + i;
            match self.read_byte_checked(a, Perms::READ) {
                Ok(b) => {
                    let page_addr = a & PAGE_MASK;
                    if let Some(page) = self.pages.get_mut(&page_addr) {
                        page.code = true;
                    }
                    buf.push(b);
                }
                Err(_) => break,
            }
        }
        Ok(buf)
    }

    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        for (i, &b) in data.iter().enumerate() {
            self.write_byte_checked(addr + i as u64, b)?;
        }
        Ok(())
    }

    /// Write bytes without checking permissions (ELF loader).
    pub fn write_bytes_unchecked(&mut self, addr: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let a = addr + i as u64;
            let page_addr = a & PAGE_MASK;
            let offset = (a & !PAGE_MASK) as usize;
            let was_code = if let Some(page) = self.pages.get_mut(&page_addr) {
                let was_code = page.code;
                page.data[offset] = b;
                if was_code {
                    page.code = false;
                }
                was_code
            } else {
                false
            };
            if was_code {
                self.dirty_code.push(page_addr >> PAGE_SHIFT);
            }
        }
    }

    pub fn export_pages(&self) -> Vec<(u64, u8, Vec<u8>)> {
        let mut pages: Vec<(u64, u8, Vec<u8>)> = self
            .pages
            .iter()
            .map(|(&addr, page)| (addr, page.perms.0, page.data.to_vec()))
            .collect();
        pages.sort_by_key(|p| p.0);
        pages
    }

    pub fn import_pages(&mut self, pages: Vec<(u64, u8, Vec<u8>)>) {
        self.pages.clear();
        self.dirty_code.clear();
        for (addr, perms, data) in pages {
            let mut page = Page::new(Perms(perms));
            let len = data.len().min(PAGE_SIZE as usize);
            page.data[..len].copy_from_slice(&data[..len]);
            self.pages.insert(addr, page);
        }
    }

    // ── BinB buffer API used by the interpreter ─────────────────────────

    pub fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        if buf.is_empty() {
            return Ok(());
        }
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = self.read_u8(addr + i as u64)?;
        }
        Ok(())
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        if data.is_empty() {
            return Ok(());
        }
        self.write_bytes(addr, data).map_err(Fault::from)
    }

    pub fn check_write(&self, addr: u64, len: usize) -> Result<(), Fault> {
        if len == 0 {
            return Ok(());
        }
        for i in 0..len as u64 {
            let a = addr + i;
            match self.pages.get(&(a & PAGE_MASK)) {
                None => {
                    return Err(Fault {
                        addr: a,
                        access: Access::Write,
                        kind: FaultKind::NotMapped,
                    })
                }
                Some(p) if p.perms == Perms::NONE => {
                    return Err(Fault {
                        addr: a,
                        access: Access::Write,
                        kind: FaultKind::Protection,
                    })
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn check_read(&self, addr: u64, len: usize) -> Result<(), Fault> {
        if len == 0 {
            return Ok(());
        }
        for i in 0..len as u64 {
            self.read_byte_checked(addr + i, Perms::READ).map_err(Fault::from)?;
        }
        Ok(())
    }

    /// Fetch up to `buf.len()` bytes (READ, like elfbrowser). Marks pages as
    /// code. Stops at the first unreadable byte; faults only if none were read.
    pub fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<usize, Fault> {
        if buf.is_empty() {
            return Ok(0);
        }
        let got = self.fetch_bytes(addr, buf.len()).map_err(Fault::from)?;
        if got.is_empty() {
            return Err(match self.pages.get(&(addr & PAGE_MASK)) {
                None => Fault {
                    addr,
                    access: Access::Fetch,
                    kind: FaultKind::NotMapped,
                },
                Some(_) => Fault {
                    addr,
                    access: Access::Fetch,
                    kind: FaultKind::Protection,
                },
            });
        }
        let n = got.len();
        buf[..n].copy_from_slice(&got);
        Ok(n)
    }

    pub fn poke(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        if data.is_empty() {
            return Ok(());
        }
        if !self.is_range_mapped(addr, data.len() as u64) {
            let bad = (0..data.len() as u64)
                .map(|i| addr.wrapping_add(i))
                .find(|a| !self.is_mapped(*a))
                .unwrap_or(addr);
            return Err(Fault {
                addr: bad,
                access: Access::Write,
                kind: FaultKind::NotMapped,
            });
        }
        self.write_bytes_unchecked(addr, data);
        Ok(())
    }

    pub fn peek(&self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        if buf.is_empty() {
            return Ok(());
        }
        if !self.is_range_mapped(addr, buf.len() as u64) {
            return Err(Fault {
                addr,
                access: Access::Read,
                kind: FaultKind::NotMapped,
            });
        }
        for (i, slot) in buf.iter_mut().enumerate() {
            let a = addr + i as u64;
            let page = &self.pages[&(a & PAGE_MASK)];
            *slot = page.data[(a & !PAGE_MASK) as usize];
        }
        Ok(())
    }

    pub fn read_cstr(&self, addr: u64, max: usize) -> Result<Vec<u8>, Fault> {
        let mut out = Vec::new();
        let mut a = addr;
        while out.len() < max {
            let b = self.read_u8(a)?;
            if b == 0 {
                break;
            }
            out.push(b);
            a = a.wrapping_add(1);
        }
        Ok(out)
    }

    pub fn read_vec(&self, addr: u64, len: usize) -> Result<Vec<u8>, Fault> {
        let mut v = vec![0u8; len];
        self.read(addr, &mut v)?;
        Ok(v)
    }
}
