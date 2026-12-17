//! Syscall: memfd_create(2)

use crate::process::SyscallHandler;

pub fn sys_memfd_create(handler: &mut SyscallHandler, flags: u32) -> u64 {
    let fd = handler.fd_table.open("memfd".to_string(), Vec::new(), flags);
    fd as u64
}

#[cfg(test)]
mod tests {
    use super::sys_memfd_create;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn memfd_create_ok() {
        let (_cpu, _mem, mut handler) = setup_64();
        assert!(sys_memfd_create(&mut handler, 0) as i64 >= 0);
    }
}
