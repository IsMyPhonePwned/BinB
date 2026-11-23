#![doc = include_str!("../README.md")]

//! Guest memory for BinB. The implementation is elfbrowser's
//! `crates/core/src/memory.rs`, with a thin BinB surface for the interpreter
//! and Python bindings (see [`memory`]).

#[cfg(feature = "capi")]
pub mod capi;
mod memory;
#[cfg(feature = "python")]
mod python;

pub use memory::{
    page_align_down, page_align_up, Access, Fault, FaultKind, MemAccess, Memory, MemoryError, Perms,
    PAGE_MASK, PAGE_SHIFT, PAGE_SIZE,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perms_are_enforced_for_reads_and_none() {
        let mut m = Memory::new();
        m.map(0x1000, 0x1000, Perms::WRITE);
        assert!(matches!(m.read_u32(0x1000), Err(Fault { kind: FaultKind::Protection, .. })));
        m.map(0x2000, 0x1000, Perms::NONE);
        assert!(matches!(m.write_u8(0x2000, 1), Err(Fault { kind: FaultKind::Protection, .. })));
    }

    #[test]
    fn write_to_readonly_upgrades_like_elfbrowser() {
        let mut m = Memory::new();
        m.map(0x1000, 0x1000, Perms::R);
        m.write_u32(0x1000, 0xAABB_CCDD).unwrap();
        assert_eq!(m.read_u32(0x1000), Ok(0xAABB_CCDD));
        assert_eq!(m.perms(0x1000), Some(Perms::RW));
    }

    #[test]
    fn fetch_uses_read_permission() {
        let mut m = Memory::new();
        m.map(0x1000, 0x1000, Perms::R); // no X — elfbrowser still fetches
        let mut b = [0u8; 4];
        assert_eq!(m.fetch(0x1000, &mut b), Ok(4));
    }

    #[test]
    fn dirty_code_tracks_smc() {
        let mut m = Memory::new();
        m.map(0x1000, 0x1000, Perms::RWX);
        m.write_u8(0x1000, 0x90).unwrap();
        assert!(!m.has_dirty_code());
        let mut b = [0u8; 4];
        assert_eq!(m.fetch(0x1000, &mut b), Ok(4));
        m.write_u8(0x1001, 0x90).unwrap();
        assert_eq!(m.take_dirty_code(), vec![1]);
    }

    #[test]
    fn regions_merge() {
        let mut m = Memory::new();
        m.map(0x1000, 0x3000, Perms::RW);
        m.protect(0x2000, 0x1000, Perms::R);
        assert_eq!(
            m.regions(),
            vec![(0x1000, 0x1000, Perms::RW), (0x2000, 0x1000, Perms::R), (0x3000, 0x1000, Perms::RW)]
        );
    }

    #[test]
    fn access_log_and_search() {
        let mut m = Memory::new();
        m.map(0x1000, 0x1000, Perms::RW);
        m.set_recording(true);
        m.write_u32(0x1010, 0xDEAD_BEEF).unwrap();
        let log = m.drain_access_log();
        assert_eq!(log.len(), 1);
        assert!(log[0].is_write && log[0].data == Some(0xDEAD_BEEF));
        m.write(0x1080, b"needle").unwrap();
        assert_eq!(m.search_bytes(b"needle", 8), vec![0x1080]);
    }
}
