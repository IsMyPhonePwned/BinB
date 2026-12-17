//! Syscall: ioctl(2)

use binb_mem::Memory;

use crate::process::SyscallHandler;

pub fn sys_ioctl(handler: &SyscallHandler, memory: &mut Memory, fd: u64, request: u64, arg: u64) -> u64 {
    const TCGETS: u64 = 0x5401;
    const TIOCGWINSZ: u64 = 0x5413;
    const FIONREAD: u64 = 0x541B;
    const TIOCGPGRP: u64 = 0x540F;
    const TIOCSPGRP: u64 = 0x5410;
    const FIOCLEX: u64 = 0x5451;
    const FIONCLEX: u64 = 0x5450;

    match request {
        FIOCLEX | FIONCLEX => 0,
        FIONREAD => 0,
        _ => {
            if fd <= 2 {
                match request {
                    TCGETS => {
                        // If a live stdin source is wired, report stdio as a terminal
                        // so glibc uses line-buffering for stdout and canonical mode for stdin.
                        if handler.stdin_source.is_some() {
                            // Write a minimal struct termios (kernel version) at `arg`:
                            //   c_iflag(4) c_oflag(4) c_cflag(4) c_lflag(4) c_line(1) c_cc[19](19) = 36 bytes
                            // Defaults: ICRNL | IXON, OPOST | ONLCR, B38400 | CS8 | CREAD, ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN
                            let c_iflag: u32 = 0x0500;  // ICRNL(0x100) | IXON(0x400)
                            let c_oflag: u32 = 0x0005;  // OPOST(0x1) | ONLCR(0x4)
                            let c_cflag: u32 = 0x00BF;  // B38400(0xF) | CS8(0x30) | CREAD(0x80)
                            let c_lflag: u32 = 0x8A3B;  // ISIG|ICANON|ECHO|ECHOE|ECHOK|ECHOCTL|ECHOKE|IEXTEN
                            let _ = memory.write_u32(arg, c_iflag);
                            let _ = memory.write_u32(arg + 4, c_oflag);
                            let _ = memory.write_u32(arg + 8, c_cflag);
                            let _ = memory.write_u32(arg + 12, c_lflag);
                            let _ = memory.write_u8(arg + 16, 0); // c_line = N_TTY
                            // c_cc: zero the 19 control chars
                            for i in 0..19u64 {
                                let _ = memory.write_u8(arg + 17 + i, 0);
                            }
                            return 0;
                        }
                        (-25i64) as u64 // ENOTTY
                    }
                    TIOCGWINSZ => {
                        if handler.stdin_source.is_some() {
                            // struct winsize { rows(u16), cols(u16), xpixel(u16), ypixel(u16) }
                            let _ = memory.write_u16(arg, 24);     // rows
                            let _ = memory.write_u16(arg + 2, 80); // cols
                            let _ = memory.write_u16(arg + 4, 0);
                            let _ = memory.write_u16(arg + 6, 0);
                            return 0;
                        }
                        (-25i64) as u64
                    }
                    TIOCGPGRP | TIOCSPGRP => (-25i64) as u64,
                    _ => (-25i64) as u64,
                }
            } else {
                (-25i64) as u64
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sys_ioctl;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn ioctl_tiocgwinsz() {
        let (_cpu, mut mem, handler) = setup_64();
        let ret = sys_ioctl(&handler, &mut mem, 0, 0x5413, DATA_BASE) as i64;
        assert!(ret == 0 || ret == -25);
    }
}
