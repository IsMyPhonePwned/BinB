//! Syscall: fcntl(2)

use crate::process::SyscallHandler;

pub fn sys_fcntl(handler: &mut SyscallHandler, fd: u64, cmd: u64, arg: u64) -> u64 {
    const F_DUPFD: u64 = 0;
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const F_DUPFD_CLOEXEC: u64 = 1030;

    if fd <= 2 {
        return match cmd {
            F_GETFD => 0,
            F_SETFD | F_SETFL => 0,
            F_GETFL => match fd {
                0 => 0,
                _ => 1,
            },
            _ => 0,
        };
    }

    match cmd {
        F_DUPFD => {
            if let Some(new_fd) = handler.fd_table.dupfd(fd as u32, arg as u32, false) {
                new_fd as u64
            } else {
                (-9i64) as u64
            }
        }
        F_DUPFD_CLOEXEC => {
            if let Some(new_fd) = handler.fd_table.dupfd(fd as u32, arg as u32, true) {
                new_fd as u64
            } else {
                (-9i64) as u64
            }
        }
        F_GETFD => {
            if let Some(flags) = handler.fd_table.get_fd_flags(fd as u32) {
                flags as u64
            } else {
                (-9i64) as u64
            }
        }
        F_SETFD => {
            if handler.fd_table.set_fd_flags(fd as u32, arg as u32) {
                0
            } else {
                (-9i64) as u64
            }
        }
        F_GETFL => {
            if let Some(flags) = handler.fd_table.get_fl_flags(fd as u32) {
                flags as u64
            } else {
                (-9i64) as u64
            }
        }
        F_SETFL => {
            if handler.fd_table.set_fl_flags(fd as u32, arg as u32) {
                0
            } else {
                (-9i64) as u64
            }
        }
        _ => {
            log::debug!("fcntl: unhandled cmd={}", cmd);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sys_fcntl;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn fcntl_getfd() {
        let (_cpu, _mem, mut handler) = setup_64();
        assert_eq!(sys_fcntl(&mut handler, 0, 1, 0), 0); // F_GETFD
    }
}
