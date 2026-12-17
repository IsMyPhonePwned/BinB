//! Syscall: lseek(2)

use crate::process::SyscallHandler;

pub fn sys_lseek(handler: &mut SyscallHandler, fd: u64, offset: i64, whence: u32) -> u64 {
    if let Some(pos) = handler.fd_table.lseek(fd as u32, offset, whence) {
        pos
    } else {
        (-9i64) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::sys_lseek;
    use crate::process::linux::openat::sys_openat;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn lseek_set() {
        let (_cpu, _mem, mut handler) = setup_64();
        handler.vfs.add_file("/f", b"hello".to_vec());
        let fd = sys_openat(&mut handler, "/f", 0);
        assert_eq!(sys_lseek(&mut handler, fd, 2, 0), 2);
    }
}
