//! Minimal AArch64 Linux shellcode: `exit(0)` via `svc #0`.
//!
//!     cargo run -p binb-arm64 --example run_shellcode

use binb_arm64::{step, Cpu, Event, Mode};
use binb_mem::{Memory, Perms};

const CODE: u64 = 0x4000_0000;
const STACK_TOP: u64 = 0x8000_0000;

fn main() {
    // mov x0, #0 ; mov x8, #93 ; svc #0
    let code: &[u8] = &[
        0x00, 0x00, 0x80, 0xd2, // mov x0, #0
        0xa8, 0x0b, 0x80, 0xd2, // mov x8, #93
        0x01, 0x00, 0x00, 0xd4, // svc #0
    ];

    let mut mem = Memory::new();
    mem.map(CODE, 0x1000, Perms::RX);
    mem.poke(CODE, code).unwrap();
    mem.map(STACK_TOP - 0x10000, 0x10000, Perms::RW);

    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = CODE;
    cpu.set_sp(STACK_TOP);

    loop {
        match step(&mut cpu, &mut mem).unwrap() {
            None => continue,
            Some(Event::Syscall) => {
                let nr = cpu.x[8];
                let a0 = cpu.x[0];
                println!("syscall nr={nr} a0={a0} after {} instructions", cpu.icount);
                assert_eq!(nr, 93);
                assert_eq!(a0, 0);
                break;
            }
        }
    }
}
