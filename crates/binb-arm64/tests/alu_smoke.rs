//! Integer / bitfield / conditional smoke tests (milestone a).

use binb_arm64::{step, Cpu, Mode};
use binb_mem::{Memory, Perms};

fn run(code: &[u8]) -> Cpu {
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.poke(0x1000, code).unwrap();
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = 0x1000;
    for _ in 0..32 {
        if cpu.pc >= 0x1000 + code.len() as u64 {
            break;
        }
        step(&mut cpu, &mut mem).unwrap();
    }
    cpu
}

#[test]
fn add_imm_and_movz() {
    // movz x0, #42 ; add x0, x0, #1
    let cpu = run(&[
        0x40, 0x05, 0x80, 0xd2, // movz x0, #42
        0x00, 0x04, 0x00, 0x91, // add x0, x0, #1
    ]);
    assert_eq!(cpu.x[0], 43);
}

#[test]
fn bitfield_ubfx() {
    // movz x0, #0x00ff ; ubfx x1, x0, #4, #4  → 0xf
    // UBFX Xd, Xn, #lsb, #width  is UBFM with immr=lsb, imms=lsb+width-1
    let cpu = run(&[
        0xe0, 0x1f, 0x80, 0xd2, // movz x0, #0xff
        0x01, 0x3c, 0x44, 0xd3, // ubfx x1, x0, #4, #4
    ]);
    assert_eq!(cpu.x[1], 0xf);
}

#[test]
fn csel() {
    // movz x0, #1 ; movz x1, #2 ; cmp x0, x1 ; csel x2, x0, x1, lt
    let cpu = run(&[
        0x20, 0x00, 0x80, 0xd2, // movz x0, #1
        0x41, 0x00, 0x80, 0xd2, // movz x1, #2
        0x1f, 0x00, 0x01, 0xeb, // cmp x0, x1  (subs xzr, x0, x1)
        0x02, 0xb0, 0x81, 0x9a, // csel x2, x0, x1, lt
    ]);
    assert_eq!(cpu.x[2], 1);
}
