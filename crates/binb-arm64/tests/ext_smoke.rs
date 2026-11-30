//! Exclusive monitor, CRC, PAC, MTE, AArch32 smoke.

use binb_arm64::{step, Cpu, Mode};
use binb_mem::{Memory, Perms};

#[test]
fn exclusive_api() {
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.mark_exclusive(0x2000, 8);
    assert!(cpu.check_exclusive(0x2000, 8));
    assert!(!cpu.check_exclusive(0x2000, 8));
    cpu.mark_exclusive(0x2000, 8);
    cpu.clrex();
    assert!(!cpu.check_exclusive(0x2000, 8));
}

#[test]
fn exclusive_monitor_stxr_fail_then_ok() {
    // ldxr x1,[x2] = c85f7c41 ; stxr w0,x1,[x2] = c8007c41
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RWX);
    mem.map(0x2000, 0x1000, Perms::RW);
    mem.write_u32(0x1000, 0xc800_7c41).unwrap(); // bare STXR
    mem.write_u64(0x2000, 0).unwrap();
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = 0x1000;
    cpu.x[1] = 0xDEAD;
    cpu.x[2] = 0x2000;
    step(&mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.x[0] as u32, 1);
    assert_eq!(mem.read_u64(0x2000).unwrap(), 0);

    mem.write_u32(0x1000, 0xc85f_7c41).unwrap(); // LDXR
    mem.write_u32(0x1004, 0xc800_7c41).unwrap(); // STXR
    cpu.pc = 0x1000;
    cpu.x[0] = 0;
    step(&mut cpu, &mut mem).unwrap();
    cpu.x[1] = 0x2222;
    step(&mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.x[0] as u32, 0);
    assert_eq!(mem.read_u64(0x2000).unwrap(), 0x2222);
}

#[test]
fn crc32_insn() {
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.write_u32(0x1000, 0x1ac2_4820).unwrap();
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = 0x1000;
    cpu.x[1] = 0xFFFF_FFFF;
    cpu.x[2] = 0x3132_3334;
    step(&mut cpu, &mut mem).unwrap();
    assert_ne!(cpu.x[0] as u32, 0xFFFF_FFFF);
}

#[test]
fn pac_roundtrip() {
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.write_u32(0x1000, 0xdac1_23e0).unwrap();
    mem.write_u32(0x1004, 0xdac1_33e0).unwrap();
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.apia_key = [0x1111, 0x2222];
    cpu.pc = 0x1000;
    cpu.x[0] = 0x0000_0000_0040_1000;
    step(&mut cpu, &mut mem).unwrap();
    assert_ne!(cpu.x[0], 0x0000_0000_0040_1000);
    step(&mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.x[0] & !(1 << 55), 0x0000_0000_0040_1000);
}

#[test]
fn mte_tag_roundtrip() {
    let mut mem = Memory::new();
    mem.mte_checks = true;
    mem.map(0x2000, 0x1000, Perms::RW);
    mem.set_tag(0x2000, 0xA);
    let tagged = 0x2000 | (0xAu64 << 56);
    mem.check_tag(tagged).unwrap();
    assert!(mem.check_tag(0x2000 | (0xBu64 << 56)).is_err());
}

#[test]
fn aarch32_thumb_movs() {
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.write_u16(0x1000, 0x202A).unwrap();
    let mut cpu = Cpu::new(Mode::AArch32);
    cpu.thumb = true;
    cpu.pc = 0x1000;
    step(&mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.x[0], 42);
}
