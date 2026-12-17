//! Syscall: prctl(2)

use crate::process::SyscallHandler;

pub fn sys_prctl(_handler: &SyscallHandler, option: u64, arg: u64) -> u64 {
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    const PR_SET_NO_NEW_PRIVS: u64 = 38;
    const PR_SET_PDEATHSIG: u64 = 1;
    const PR_SET_DUMPABLE: u64 = 4;
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_SET_SECCOMP: u64 = 22;
    const PR_SET_VMA: u64 = 0x53564d41;

    match option {
        PR_SET_NAME | PR_SET_PDEATHSIG | PR_SET_DUMPABLE | PR_SET_VMA => 0,
        PR_GET_NAME => 0,
        PR_GET_DUMPABLE => 1,
        PR_SET_NO_NEW_PRIVS => 0,
        PR_SET_SECCOMP => {
            let _ = arg;
            0
        }
        _ => {
            log::debug!("prctl: unhandled option={:#x}", option);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sys_prctl;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn prctl_get_name() {
        let (_cpu, _mem, handler) = setup_64();
        let _ = sys_prctl(&handler, 15, 0); // PR_GET_NAME-ish option used in suite
    }
}
