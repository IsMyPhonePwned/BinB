//! Syscall: dup2(2)

use crate::process::SyscallHandler;

pub fn sys_dup2(handler: &mut SyscallHandler, oldfd: u64, newfd: u64) -> u64 {
    if oldfd <= 2 && !handler.fd_table.has(oldfd as u32) {
        let path = match oldfd {
            0 => "/dev/stdin",
            1 => "/dev/stdout",
            2 => "/dev/stderr",
            _ => unreachable!(),
        };
        handler.fd_table.add_stdio(oldfd as u32, path);
    }
    if let Some(fd) = handler.fd_table.dup2(oldfd as u32, newfd as u32) {
        fd as u64
    } else {
        (-9i64) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::sys_dup2;
    use crate::process::linux::dup::sys_dup;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn dup2_to_fd() {
        let (_cpu, _mem, mut handler) = setup_64();
        let fd = sys_dup(&mut handler, 0);
        assert_eq!(sys_dup2(&mut handler, fd, 10), 10);
    }
}
