//! Syscall: openat(2)

use crate::process::SyscallHandler;

/// Linux O_CREAT
const O_CREAT: u32 = 0x40;

pub fn sys_openat(handler: &mut SyscallHandler, path: &str, flags: u32) -> u64 {
    if let Some(data) = handler.vfs.read_file(path) {
        let fd = handler.fd_table.open(path.to_string(), data, flags);
        log::debug!("openat({}) = {}", path, fd);
        fd as u64
    } else if (flags & O_CREAT) != 0 {
        // Create a new file in the VFS so write-then-read examples work without pre-seeding.
        handler.vfs.add_file(path, vec![]);
        handler.vfs.mark_modified(path);
        let data = handler.vfs.read_file(path).expect("just added");
        let fd = handler.fd_table.open(path.to_string(), data, flags);
        log::debug!("openat({}, O_CREAT) = {} (created)", path, fd);
        fd as u64
    } else {
        log::debug!("openat({}) = ENOENT", path);
        (-2i64) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::sys_openat;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn openat_existing() {
        let (_cpu, _mem, mut handler) = setup_64();
        handler.vfs.add_file("/testfile", vec![]);
        let fd = sys_openat(&mut handler, "/testfile", 0);
        assert!(fd as i64 >= 0);
    }

    #[test]
    fn openat_creat() {
        let (_cpu, _mem, mut handler) = setup_64();
        let fd = sys_openat(&mut handler, "/new", 0o101); // O_CREAT|O_WRONLY|O_TRUNC-ish
        assert!(fd as i64 >= 0);
    }

    #[test]
    fn openat_missing_enoent() {
        let (_cpu, _mem, mut handler) = setup_64();
        assert_eq!(sys_openat(&mut handler, "/missing", 0) as i64, -2);
    }
}
