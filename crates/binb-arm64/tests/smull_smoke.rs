use binb_arm64::{step, Cpu, Mode};
use binb_mem::{Memory, Perms};

#[test]
fn smull_w_basic() {
    let mut cpu = Cpu::new(Mode::AArch64);
    let mut mem = Memory::new();
    mem.mmap(0x1000, 0x1000, Perms::RX).unwrap();
    // SMULL X4, W4, W1  = 0x9b217c84
    mem.write_u32(0x1000, 0x9b217c84).unwrap();
    cpu.pc = 0x1000;
    cpu.x[4] = 0x357;
    cpu.x[1] = 0x18;
    step(&mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.x[4], 0x5028, "got {:#x}", cpu.x[4]);
}
