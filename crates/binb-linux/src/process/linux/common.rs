//! Shared helpers for syscalls (e.g. prot_to_perms for mmap/mprotect).

use binb_mem::Perms;

pub fn prot_to_perms(prot: u64) -> Perms {
    if prot == 0 {
        return Perms::NONE;
    }
    let mut p = 0u8;
    if prot & 1 != 0 {
        p |= 1;
    }
    if prot & 2 != 0 {
        p |= 2;
    }
    if prot & 4 != 0 {
        p |= 4;
    }
    Perms(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prot_to_perms_mapping() {
        assert_eq!(prot_to_perms(0), Perms::NONE);
        assert_eq!(prot_to_perms(1), Perms::READ);
        assert_eq!(prot_to_perms(3), Perms::RW);
        assert_eq!(prot_to_perms(7), Perms::RWX);
    }
}
