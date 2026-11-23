//! Tests ported from elfbrowser `crates/core/tests/memory.rs`.

use binb_mem::{Memory, MemoryError, Perms, PAGE_SIZE};

#[test]
fn perms_contains() {
    assert!(Perms::RWX.contains(Perms::READ));
    assert!(Perms::RWX.contains(Perms::WRITE));
    assert!(Perms::RWX.contains(Perms::EXEC));
    assert!(Perms::RW.contains(Perms::READ));
    assert!(!Perms::RX.contains(Perms::WRITE));
}

#[test]
fn page_size_nonzero() {
    const { assert!(PAGE_SIZE > 0) };
    assert!(PAGE_SIZE.is_power_of_two());
}

#[test]
fn memory_new_empty() {
    let mem = Memory::new();
    assert!(mem.memory_regions().is_empty());
    assert!(!mem.is_mapped(0));
}

#[test]
fn perms_from_elf_flags() {
    assert!(Perms::from_elf_flags(4).contains(Perms::READ));
    assert!(Perms::from_elf_flags(2).contains(Perms::WRITE));
    assert!(Perms::from_elf_flags(1).contains(Perms::EXEC));
    assert!(Perms::from_elf_flags(6).contains(Perms::READ));
    assert!(Perms::from_elf_flags(6).contains(Perms::WRITE));
    assert!(Perms::from_elf_flags(7).contains(Perms::RWX));
}

#[test]
fn mmap_and_read_write_u8() {
    let mut mem = Memory::new();
    let base = 0x1000;
    mem.mmap(base, PAGE_SIZE as usize, Perms::RW).unwrap();
    assert!(mem.is_mapped(base));
    assert!(mem.is_mapped(base + 100));

    mem.write_u8(base, 0xab).unwrap();
    assert_eq!(mem.read_u8(base).unwrap(), 0xab);
    mem.write_u8(base + 1, 0xcd).unwrap();
    assert_eq!(mem.read_u8(base + 1).unwrap(), 0xcd);
}

#[test]
fn read_write_u16_u32_u64() {
    let mut mem = Memory::new();
    mem.mmap(0x2000, PAGE_SIZE as usize, Perms::RW).unwrap();

    mem.write_u16(0x2000, 0x1234).unwrap();
    assert_eq!(mem.read_u16(0x2000).unwrap(), 0x1234);

    mem.write_u32(0x2010, 0xdead_beef).unwrap();
    assert_eq!(mem.read_u32(0x2010).unwrap(), 0xdead_beef);

    mem.write_u64(0x2020, 0x0123_4567_89ab_cdef).unwrap();
    assert_eq!(mem.read_u64(0x2020).unwrap(), 0x0123_4567_89ab_cdef);
}

#[test]
fn read_write_u128() {
    let mut mem = Memory::new();
    mem.mmap(0x3000, PAGE_SIZE as usize, Perms::RW).unwrap();
    let val = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdefu128;
    mem.write_u128(0x3000, val).unwrap();
    assert_eq!(mem.read_u128(0x3000).unwrap(), val);
}

#[test]
fn unmapped_read_errors() {
    let mem = Memory::new();
    let err = mem.read_byte_err(0x5000);
    assert!(matches!(err, MemoryError::UnmappedRead { addr: 0x5000, size: 1 }));
}

#[test]
fn unmapped_write_errors() {
    let mut mem = Memory::new();
    let err = mem.write_bytes(0x6000, &[0]).unwrap_err();
    assert!(matches!(err, MemoryError::UnmappedWrite { addr: 0x6000, size: 1 }));
}

#[test]
fn read_requires_read_perm() {
    let mut mem = Memory::new();
    mem.mmap(0x7000, PAGE_SIZE as usize, Perms::WRITE).unwrap();
    let err = mem.read_bytes(0x7000, 1).unwrap_err();
    assert!(matches!(err, MemoryError::PermissionDenied { .. }));
}

/// Write to READ-only page: upgrades to RW (elfbrowser), so write succeeds.
#[test]
fn write_to_readonly_upgrades() {
    let mut mem = Memory::new();
    mem.mmap(0x8000, PAGE_SIZE as usize, Perms::READ).unwrap();
    mem.write_u8(0x8000, 0x42).unwrap();
    assert_eq!(mem.read_u8(0x8000).unwrap(), 0x42);
    assert_eq!(mem.page_perms(0x8000), Some(Perms::RW));
}

#[test]
fn munmap_removes_mapping() {
    let mut mem = Memory::new();
    mem.mmap(0x9000, PAGE_SIZE as usize, Perms::RW).unwrap();
    mem.write_u8(0x9000, 1).unwrap();
    mem.munmap(0x9000, PAGE_SIZE as usize);
    assert!(!mem.is_mapped(0x9000));
    assert!(mem.read_bytes(0x9000, 1).is_err());
}

#[test]
fn mprotect_changes_perms() {
    let mut mem = Memory::new();
    mem.mmap(0xa000, PAGE_SIZE as usize, Perms::RW).unwrap();
    mem.mprotect(0xa000, PAGE_SIZE as usize, Perms::RX).unwrap();
    assert_eq!(mem.page_perms(0xa000), Some(Perms::RX));
}

#[test]
fn memory_regions_merge() {
    let mut mem = Memory::new();
    mem.mmap(0x1000, (2 * PAGE_SIZE) as usize, Perms::RW).unwrap();
    let regions = mem.memory_regions();
    assert_eq!(regions, vec![(0x1000, (2 * PAGE_SIZE) as usize, Perms::RW)]);
}

#[test]
fn write_bytes_unchecked_ignores_perms() {
    let mut mem = Memory::new();
    mem.mmap(0xb000, PAGE_SIZE as usize, Perms::READ).unwrap();
    mem.write_bytes_unchecked(0xb000, b"hi");
    // Still READ until a checked write upgrades; peek/read via unchecked path:
    assert_eq!(mem.read_bytes(0xb000, 2).unwrap(), b"hi");
}

#[test]
fn export_import_pages() {
    let mut mem = Memory::new();
    mem.mmap(0xc000, PAGE_SIZE as usize, Perms::RW).unwrap();
    mem.write_u32(0xc010, 0x1122_3344).unwrap();
    let pages = mem.export_pages();
    let mut other = Memory::new();
    other.import_pages(pages);
    assert_eq!(other.read_u32(0xc010).unwrap(), 0x1122_3344);
}

#[test]
fn search_bytes_finds_needle() {
    let mut mem = Memory::new();
    mem.mmap(0xd000, PAGE_SIZE as usize, Perms::RW).unwrap();
    mem.write(0xd100, b"elfbrowser").unwrap();
    assert_eq!(mem.search_bytes(b"browser", 4), vec![0xd103]);
}

// Helper: expose MemoryError for unmapped read without going through Fault.
trait ReadByteErr {
    fn read_byte_err(&self, addr: u64) -> MemoryError;
}
impl ReadByteErr for Memory {
    fn read_byte_err(&self, addr: u64) -> MemoryError {
        self.read_bytes(addr, 1).unwrap_err()
    }
}
