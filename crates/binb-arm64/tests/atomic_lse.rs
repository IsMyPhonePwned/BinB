//! LSE atomics: LDADD, SWP, CAS (milestone a).
//!
//! Instruction words are the encodings from
//! `llvm-mc -arch=aarch64 -mattr=+lse -show-encoding`.

use binb_arm64::{step, Cpu, Mode};
use binb_mem::{Memory, Perms};

fn setup(code: &[u8], mem_init: &[(u64, u64)]) -> (Cpu, Memory) {
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.map(0x2000, 0x1000, Perms::RW);
    mem.poke(0x1000, code).unwrap();
    for &(addr, val) in mem_init {
        mem.write_u64(addr, val).unwrap();
    }
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = 0x1000;
    cpu.x[2] = 0x2000; // X2 = address
    (cpu, mem)
}

fn run_all(cpu: &mut Cpu, mem: &mut Memory, n: usize) {
    for _ in 0..n {
        step(cpu, mem).unwrap();
    }
}

#[test]
fn ldadd_x() {
    // movz x0, #5 ; ldadd x0, x1, [x2]   encoding: f8200041
    let mut code = vec![0xa0, 0x00, 0x80, 0xd2];
    code.extend_from_slice(&0xf820_0041u32.to_le_bytes());
    let (mut cpu, mut mem) = setup(&code, &[(0x2000, 10)]);
    run_all(&mut cpu, &mut mem, 2);
    assert_eq!(cpu.x[1], 10, "old value");
    assert_eq!(mem.read_u64(0x2000).unwrap(), 15, "new value");
}

#[test]
fn ldaddal_x() {
    // movz x0, #3 ; ldaddal x0, x1, [x2]   encoding: f8e00041
    let mut code = vec![0x60, 0x00, 0x80, 0xd2];
    code.extend_from_slice(&0xf8e0_0041u32.to_le_bytes());
    let (mut cpu, mut mem) = setup(&code, &[(0x2000, 4)]);
    run_all(&mut cpu, &mut mem, 2);
    assert_eq!(cpu.x[1], 4);
    assert_eq!(mem.read_u64(0x2000).unwrap(), 7);
}

#[test]
fn ldeor_and_ldset_x() {
    // movz x0, #0xf0 ; ldeor x0, x1, [x2] ; movz x0, #0x0f ; ldset x0, x3, [x2]
    // ldeor: f8202041  ldset: f8203041
    let mut code = Vec::new();
    code.extend_from_slice(&0xd2801e00u32.to_le_bytes()); // movz x0, #0xf0
    code.extend_from_slice(&0xf820_2041u32.to_le_bytes()); // ldeor x0, x1, [x2]
    code.extend_from_slice(&0xd28001e0u32.to_le_bytes()); // movz x0, #0x0f
    code.extend_from_slice(&0xf820_3043u32.to_le_bytes()); // ldset x0, x3, [x2]
    let (mut cpu, mut mem) = setup(&code, &[(0x2000, 0x00)]);
    // After ldeor: mem = 0^0xf0 = 0xf0, x1 = 0
    // After ldset: mem = 0xf0|0x0f = 0xff, x3 = 0xf0
    run_all(&mut cpu, &mut mem, 4);
    assert_eq!(cpu.x[1], 0);
    assert_eq!(cpu.x[3], 0xf0);
    assert_eq!(mem.read_u64(0x2000).unwrap(), 0xff);
}

#[test]
fn swp_x() {
    // movz x0, #7 ; swp x0, x1, [x2]   encoding: f8208041
    let mut code = vec![0xe0, 0x00, 0x80, 0xd2];
    code.extend_from_slice(&0xf820_8041u32.to_le_bytes());
    let (mut cpu, mut mem) = setup(&code, &[(0x2000, 99)]);
    run_all(&mut cpu, &mut mem, 2);
    assert_eq!(cpu.x[1], 99);
    assert_eq!(mem.read_u64(0x2000).unwrap(), 7);
}

#[test]
fn cas_x_success() {
    // movz x0, #10 ; movz x1, #20 ; cas x0, x1, [x2]   encoding: c8a07c41
    let mut code = Vec::new();
    code.extend_from_slice(&0xd2800140u32.to_le_bytes());
    code.extend_from_slice(&0xd2800281u32.to_le_bytes());
    code.extend_from_slice(&0xc8a0_7c41u32.to_le_bytes());
    let (mut cpu, mut mem) = setup(&code, &[(0x2000, 10)]);
    run_all(&mut cpu, &mut mem, 3);
    assert_eq!(cpu.x[0], 10, "Rs gets old");
    assert_eq!(mem.read_u64(0x2000).unwrap(), 20);
}

#[test]
fn cas_x_fail() {
    let mut code = Vec::new();
    code.extend_from_slice(&0xd2800140u32.to_le_bytes());
    code.extend_from_slice(&0xd2800281u32.to_le_bytes());
    code.extend_from_slice(&0xc8a0_7c41u32.to_le_bytes());
    let (mut cpu, mut mem) = setup(&code, &[(0x2000, 11)]);
    run_all(&mut cpu, &mut mem, 3);
    assert_eq!(cpu.x[0], 11, "Rs gets observed");
    assert_eq!(mem.read_u64(0x2000).unwrap(), 11, "unchanged");
}

#[test]
fn casal_x() {
    // movz x0, #1 ; movz x1, #2 ; casal x0, x1, [x2]   encoding: c8e0fc41
    let mut code = Vec::new();
    code.extend_from_slice(&0xd2800020u32.to_le_bytes());
    code.extend_from_slice(&0xd2800041u32.to_le_bytes());
    code.extend_from_slice(&0xc8e0_fc41u32.to_le_bytes());
    let (mut cpu, mut mem) = setup(&code, &[(0x2000, 1)]);
    run_all(&mut cpu, &mut mem, 3);
    assert_eq!(cpu.x[0], 1);
    assert_eq!(mem.read_u64(0x2000).unwrap(), 2);
}

#[test]
fn encodings_match_llvm_mc() {
    // Spot-check recognition of llvm-mc words (not Unimplemented).
    let cases: &[(u32, &str)] = &[
        (0xf820_0041, "ldadd"),
        (0xf8e0_0041, "ldaddal"),
        (0xf820_8041, "swp"),
        (0xf820_2041, "ldeor"),
        (0xf820_3041, "ldset"),
        (0xc8a0_7c41, "cas"),
        (0xc8e0_fc41, "casal"),
        (0x3820_1041, "ldclrb"), // ldclrb w0, w1, [x2]
    ];
    for &(word, name) in cases {
        let mut mem = Memory::new();
        mem.map(0x1000, 0x1000, Perms::RWX);
        mem.map(0x2000, 0x1000, Perms::RW);
        mem.write_u32(0x1000, word).unwrap();
        mem.write_u64(0x2000, 0).unwrap();
        let mut cpu = Cpu::new(Mode::AArch64);
        cpu.pc = 0x1000;
        cpu.x[2] = 0x2000;
        step(&mut cpu, &mut mem).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}
