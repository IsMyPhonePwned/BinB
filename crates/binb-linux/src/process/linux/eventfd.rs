//! Syscall: eventfd(2) / eventfd2(2)

use crate::process::SyscallHandler;

pub fn sys_eventfd(handler: &mut SyscallHandler) -> u64 {
    let fd = handler.fd_table.open("eventfd".to_string(), vec![0u8; 8], 0);
    fd as u64
}

#[cfg(test)]
mod tests {
    use super::sys_eventfd;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn eventfd_alloc() {
        let (_cpu, _mem, mut handler) = setup_64();
        assert!(sys_eventfd(&mut handler) as i64 >= 0);
    }
}
