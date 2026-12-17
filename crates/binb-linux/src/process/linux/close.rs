//! Syscall: close(2)

use crate::process::SyscallHandler;

/// O_WRONLY=1, O_RDWR=2 — any write capability
const O_ACCMODE_WRITE: u32 = 3;

pub fn sys_close(handler: &mut SyscallHandler, fd: u64) -> u64 {
    match fd {
        0 | 1 | 2 => 0,
        _ => {
            if handler.close_socket(fd as u32) {
                return 0;
            }
            if let Some(entry) = handler.fd_table.take_entry(fd as u32) {
                if let Some(pid) = entry.pipe_id {
                    handler.fd_table.drop_pipe_if_unused(pid);
                }
                // Sync written data back to VFS so write-then-read sees the new content.
                if entry.pipe_id.is_none()
                    && (entry.fd_flags.open_flags & O_ACCMODE_WRITE) != 0
                    && entry.path.starts_with('/')
                {
                    handler.vfs.add_file(&entry.path, entry.data);
                    handler.vfs.mark_modified(&entry.path);
                }
                0
            } else {
                (-9i64) as u64
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sys_close;
    use crate::process::linux::openat::sys_openat;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn close_opened_fd() {
        let (_cpu, _mem, mut handler) = setup_64();
        handler.vfs.add_file("/f", vec![]);
        let fd = sys_openat(&mut handler, "/f", 0);
        assert_eq!(sys_close(&mut handler, fd), 0);
    }
}
