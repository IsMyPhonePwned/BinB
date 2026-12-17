//! Syscall: dup3(2)

use crate::process::SyscallHandler;

pub fn sys_dup3(handler: &mut SyscallHandler, oldfd: u64, newfd: u64, flags: u32) -> u64 {
    if oldfd == newfd {
        return (-22i64) as u64;
    }
    if let Some(fd) = handler.fd_table.dup3(oldfd as u32, newfd as u32, flags) {
        fd as u64
    } else {
        (-9i64) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::sys_dup3;
    use crate::process::linux::dup::sys_dup;
    use crate::process::linux::dup2::sys_dup2;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn dup3_to_fd() {
        let (_cpu, _mem, mut handler) = setup_64();
        let fd = sys_dup(&mut handler, 0);
        sys_dup2(&mut handler, fd, 10);
        assert_eq!(sys_dup3(&mut handler, 10, 11, 0), 11);
    }
}
