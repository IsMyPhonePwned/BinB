//! Syscall: access(2) / faccessat(2)

use crate::process::SyscallHandler;

pub fn sys_access(handler: &SyscallHandler, path: &str) -> u64 {
    if handler.vfs.exists(path) || handler.vfs.is_dir(path) {
        0
    } else {
        (-2i64) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::sys_access;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn access_ok() {
        let (_cpu, _mem, mut handler) = setup_64();
        handler.vfs.add_file("/x", vec![]);
        assert_eq!(sys_access(&handler, "/x"), 0);
    }
}
