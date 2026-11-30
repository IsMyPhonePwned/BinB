//! Scalar FP (softfloat) + NEON integer smoke (milestone b).

use binb_arm64::fp::{self, Op, F64};
use binb_arm64::{step, Cpu, Mode};
use binb_mem::{Memory, Perms};

#[test]
fn softfloat_fadd_fmul() {
    let mut fpsr = 0u32;
    let env = fp::Env::nearest();
    let a = 1.5f64.to_bits() as u128;
    let b = 2.0f64.to_bits() as u128;
    let sum = fp::arith::<F64>(Op::Add, a, b, env, &mut fpsr) as u64;
    assert_eq!(f64::from_bits(sum), 3.5);
    let prod = fp::arith::<F64>(Op::Mul, a, b, env, &mut fpsr) as u64;
    assert_eq!(f64::from_bits(prod), 3.0);
}

#[test]
fn softfloat_fmadd_fcmp() {
    let mut fpsr = 0u32;
    let env = fp::Env::nearest();
    let a = 2.0f64.to_bits() as u128;
    let b = 3.0f64.to_bits() as u128;
    let c = 1.0f64.to_bits() as u128;
    let r = fp::muladd::<F64>(a, b, c, false, false, env, &mut fpsr) as u64;
    assert_eq!(f64::from_bits(r), 7.0);

    let (n, z, cflag, v) = fp::compare::<F64>(a, b, false, &mut fpsr);
    assert!(n && !z && !cflag && !v); // 2 < 3
    let (n, z, cflag, v) = fp::compare::<F64>(b, a, false, &mut fpsr);
    assert!(!n && !z && cflag && !v); // 3 > 2
}

#[test]
fn neon_add_vector() {
    // movi v0.4s, #1 ; movi v1.4s, #2 ; add v2.4s, v0.4s, v1.4s
    // Encodings from elfbrowser-compatible paths:
    let code = [
        0x20, 0x04, 0x00, 0x4f, // movi v0.4s, #1
        0x41, 0x04, 0x00, 0x4f, // movi v1.4s, #2
        0x02, 0x84, 0x21, 0x4e, // add v2.4s, v0.4s, v1.4s
    ];
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.poke(0x1000, &code).unwrap();
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = 0x1000;
    for _ in 0..3 {
        step(&mut cpu, &mut mem).unwrap();
    }
    // Each 32-bit lane should be 3.
    let v = cpu.v[2];
    for i in 0..4 {
        let lane = ((v >> (i * 32)) & 0xFFFF_FFFF) as u32;
        assert_eq!(lane, 3, "lane {i}");
    }
}

#[test]
fn fmov_fadd_via_step() {
    // fmov d0, #1.0 is tricky (imm); use GPR path:
    // movz x0, #0 ; movk x0, #0x3ff0, lsl #48 ; fmov d0, x0 ; fmov d1, x0 ; fadd d2, d0, d1
    let code = [
        0x00, 0x00, 0x80, 0xd2, // movz x0, #0
        0x00, 0xfe, 0xe7, 0xf2, // movk x0, #0x3ff0, lsl #48  (1.0 double)
        0x00, 0x00, 0x67, 0x9e, // fmov d0, x0
        0x01, 0x00, 0x67, 0x9e, // fmov d1, x0
        0x02, 0x88, 0x61, 0x1e, // fadd d2, d0, d1
    ];
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.poke(0x1000, &code).unwrap();
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = 0x1000;
    for _ in 0..5 {
        step(&mut cpu, &mut mem).unwrap();
    }
    assert_eq!(f64::from_bits(cpu.v[2] as u64), 2.0);
}
