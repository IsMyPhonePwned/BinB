//! Exercise LDADD under the interpreter (llvm-mc-verified encoding).
//!
//!     cargo run -p binb-arm64 --example lse_atomics

use binb_arm64::{step, Cpu, Mode};
use binb_mem::{Memory, Perms};

fn main() {
    // movz x0, #5 ; ldadd x0, x1, [x2]   encoding: f8200041
    let mut code = vec![0xa0, 0x00, 0x80, 0xd2];
    code.extend_from_slice(&0xf820_0041u32.to_le_bytes());

    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.map(0x2000, 0x1000, Perms::RW);
    mem.poke(0x1000, &code).unwrap();
    mem.write_u64(0x2000, 10).unwrap();

    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = 0x1000;
    cpu.x[2] = 0x2000;
    step(&mut cpu, &mut mem).unwrap();
    step(&mut cpu, &mut mem).unwrap();

    println!("old={}, mem={}", cpu.x[1], mem.read_u64(0x2000).unwrap());
    assert_eq!(cpu.x[1], 10);
    assert_eq!(mem.read_u64(0x2000).unwrap(), 15);
}
