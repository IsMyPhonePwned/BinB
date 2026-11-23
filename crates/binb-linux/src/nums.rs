//! Linux syscall numbers for the ABIs BinB emulates.

/// x86-64 (`syscall`) numbers used by the stub.
pub mod x64 {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const OPEN: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const MMAP: u64 = 9;
    pub const MPROTECT: u64 = 10;
    pub const BRK: u64 = 12;
    pub const EXIT: u64 = 60;
    pub const EXIT_GROUP: u64 = 231;
}

/// i386 (`int 0x80`) numbers used by the stub.
pub mod i386 {
    pub const EXIT: u64 = 1;
    pub const READ: u64 = 3;
    pub const WRITE: u64 = 4;
    pub const OPEN: u64 = 5;
    pub const CLOSE: u64 = 6;
    pub const BRK: u64 = 45;
    pub const MMAP: u64 = 90;
    pub const MPROTECT: u64 = 125;
    pub const EXIT_GROUP: u64 = 252;
}

/// Encode a negative errno the way the guest ABI expects it in RAX/EAX.
#[inline]
pub fn errno_ret(bits64: bool, err: i32) -> u64 {
    let v = -(err as i64) as u64;
    if bits64 {
        v
    } else {
        v & 0xFFFF_FFFF
    }
}

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EBADF: i32 = 9;
pub const EFAULT: i32 = 14;
pub const EINVAL: i32 = 22;
pub const ENOSYS: i32 = 38;
