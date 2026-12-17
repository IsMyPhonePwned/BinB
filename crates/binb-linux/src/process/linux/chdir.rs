//! Syscall: chdir(2)

use crate::process::SyscallHandler;

pub fn sys_chdir(handler: &mut SyscallHandler, path: &str) -> u64 {
    handler.cwd = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{}/{}", handler.cwd.trim_end_matches('/'), path)
    };
    0
}

#[cfg(test)]
mod tests {
    use super::sys_chdir;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn chdir_root() {
        let (_cpu, _mem, mut handler) = setup_64();
        assert_eq!(sys_chdir(&mut handler, "/"), 0);
    }
}
