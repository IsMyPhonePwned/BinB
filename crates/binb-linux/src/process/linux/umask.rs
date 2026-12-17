//! Syscall: umask(2)

use crate::process::SyscallHandler;

pub fn sys_umask(handler: &mut SyscallHandler, mask: u32) -> u32 {
    let old = handler.umask;
    handler.umask = mask & 0o777;
    old
}

#[cfg(test)]
mod tests {
    use super::sys_umask;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn umask_roundtrip() {
        let (_cpu, _mem, mut handler) = setup_64();
        assert_eq!(sys_umask(&mut handler, 0o022), 0o022);
    }
}
