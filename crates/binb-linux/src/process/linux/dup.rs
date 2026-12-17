//! Syscall: dup(2)

use crate::process::SyscallHandler;

pub fn sys_dup(handler: &mut SyscallHandler, fd: u64) -> u64 {
    match fd {
        0 | 1 | 2 => {
            let (path, data) = match fd {
                0 => ("/dev/stdin", handler.stdin_data.clone()),
                1 => ("/dev/stdout", handler.stdout.clone()),
                _ => ("/dev/stderr", handler.stderr.clone()),
            };
            handler.fd_table.open(path.to_string(), data, 0) as u64
        }
        _ => {
            if let Some(new_fd) = handler.fd_table.dup(fd as u32) {
                new_fd as u64
            } else {
                (-9i64) as u64
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sys_dup;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn dup_stdin() {
        let (_cpu, _mem, mut handler) = setup_64();
        assert!(sys_dup(&mut handler, 0) as i64 >= 0);
    }
}
