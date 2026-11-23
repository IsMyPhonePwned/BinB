//! End-to-end checks on hand-assembled snippets. Exhaustive verification is
//! done by the differential tests in `binb-difftest`.

use binb_mem::{Memory, Perms};
use binb_x86::{step, Cpu, Event, Exception, Mode};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x10000;
const STACK: u64 = 0x80000;

fn run(mode: Mode, code: &[u8], data: &[u8]) -> (Cpu, Memory, Result<Option<Event>, Exception>) {
    let mut mem = Memory::new();
    mem.map(CODE, 0x1000, Perms::RX);
    mem.map(DATA, 0x1000, Perms::RW);
    mem.map(STACK - 0x1000, 0x1000, Perms::RW);
    mem.poke(CODE, code).unwrap();
    mem.poke(DATA, data).unwrap();
    let mut cpu = Cpu::new(mode);
    cpu.rip = CODE;
    cpu.gpr[4] = STACK;
    for _ in 0..10_000 {
        match step(&mut cpu, &mut mem) {
            Ok(None) => {}
            other => return (cpu, mem, other),
        }
    }
    panic!("did not stop");
}

const HLT_GP: Result<Option<Event>, Exception> = Err(Exception::GeneralProtection(0));

#[test]
fn loop_sum() {
    #[rustfmt::skip]
    let code = [
        0x31, 0xC0,                   // xor eax, eax
        0xB9, 0x0A, 0, 0, 0,          // mov ecx, 10
        0x01, 0xC8,                   // add eax, ecx
        0xE2, 0xFC,                   // loop -4
        0xF4,                         // hlt
    ];
    let (cpu, _, r) = run(Mode::Bits64, &code, &[]);
    assert_eq!(r, HLT_GP);
    assert_eq!(cpu.gpr[0], 55);
    assert_eq!(cpu.rip, CODE + 11);
}

#[test]
fn pshufb_reverses_bytes() {
    #[rustfmt::skip]
    let code = [
        0x48, 0xB8, 0, 1, 2, 3, 4, 5, 6, 7,          // mov rax, 0x0706050403020100
        0x66, 0x48, 0x0F, 0x6E, 0xC0,                // movq xmm0, rax
        0x48, 0xB8, 7, 6, 5, 4, 3, 2, 1, 0,          // mov rax, 0x0001020304050607
        0x66, 0x48, 0x0F, 0x6E, 0xC8,                // movq xmm1, rax
        0x66, 0x0F, 0x38, 0x00, 0xC1,                // pshufb xmm0, xmm1
        0x66, 0x48, 0x0F, 0x7E, 0xC3,                // movq rbx, xmm0
        0xF4,
    ];
    let (cpu, _, r) = run(Mode::Bits64, &code, &[]);
    assert_eq!(r, HLT_GP);
    assert_eq!(cpu.gpr[3], 0x0001_0203_0405_0607);
}

#[test]
fn pcmpistri_finds_char() {
    #[rustfmt::skip]
    let code = [
        0xF3, 0x0F, 0x6F, 0x04, 0x25, 0x10, 0x00, 0x01, 0x00, // movdqu xmm0, [0x10010]
        0xF3, 0x0F, 0x6F, 0x0C, 0x25, 0x00, 0x00, 0x01, 0x00, // movdqu xmm1, [0x10000]
        0x66, 0x0F, 0x3A, 0x63, 0xC1, 0x00,                   // pcmpistri xmm0, xmm1, 0
        0xF4,
    ];
    let mut data = [0u8; 32];
    data[..6].copy_from_slice(b"hello\0");
    data[16] = b'l';
    let (cpu, _, r) = run(Mode::Bits64, &code, &data);
    assert_eq!(r, HLT_GP);
    assert_eq!(cpu.gpr[1], 2);
    assert!(cpu.flag(binb_x86::cpu::CF));
    assert!(cpu.flag(binb_x86::cpu::ZF));
}

#[test]
fn movdqa_misaligned_faults() {
    #[rustfmt::skip]
    let code = [
        0x66, 0x0F, 0x6F, 0x04, 0x25, 0x08, 0x00, 0x01, 0x00, // movdqa xmm0, [0x10008]
    ];
    let (cpu, _, r) = run(Mode::Bits64, &code, &[]);
    assert_eq!(r, HLT_GP);
    assert_eq!(cpu.rip, CODE);
}

#[test]
fn sse2_sqrt_and_truncate() {
    #[rustfmt::skip]
    let code = [
        0xB8, 0x90, 0, 0, 0,          // mov eax, 144
        0xF2, 0x0F, 0x2A, 0xC0,       // cvtsi2sd xmm0, eax
        0xF2, 0x0F, 0x51, 0xC0,       // sqrtsd xmm0, xmm0
        0xF2, 0x0F, 0x2C, 0xD8,       // cvttsd2si ebx, xmm0
        0xF4,
    ];
    let (cpu, _, r) = run(Mode::Bits64, &code, &[]);
    assert_eq!(r, HLT_GP);
    assert_eq!(cpu.gpr[3], 12);
    assert_eq!(cpu.mxcsr, 0x1F80);
}

#[test]
fn x87_fsin_and_f2xm1() {
    // fld1 ; fsin ; fstp qword [data]
    // fld1 ; f2xm1 ; fstp qword [data+8]
    #[rustfmt::skip]
    let code = [
        0xD9, 0xE8,                               // fld1
        0xD9, 0xFE,                               // fsin
        0xDD, 0x1C, 0x25, 0x20, 0x00, 0x01, 0x00, // fstp qword [0x10020]
        0xD9, 0xE8,                               // fld1
        0xD9, 0xF0,                               // f2xm1
        0xDD, 0x1C, 0x25, 0x28, 0x00, 0x01, 0x00, // fstp qword [0x10028]
        0xF4,
    ];
    let (cpu, mem, r) = run(Mode::Bits64, &code, &[0u8; 0x30]);
    assert_eq!(r, HLT_GP);
    let sin1 = f64::from_bits(mem.read_u64(0x10020).unwrap());
    let exp2m1 = f64::from_bits(mem.read_u64(0x10028).unwrap());
    assert!((sin1 - 1.0f64.sin()).abs() < 1e-15, "sin(1) = {sin1}");
    assert!((exp2m1 - 1.0).abs() < 1e-15, "2^1 - 1 = {exp2m1}");
    assert_eq!(cpu.x87.empty, 0xFF);
}

#[test]
fn sse_rcpss_matches_reciprocal() {
    // movss xmm0, [data] ; rcpss xmm0, xmm0 ; movss [data+4], xmm0
    #[rustfmt::skip]
    let code = [
        0xF3, 0x0F, 0x10, 0x04, 0x25, 0x20, 0x00, 0x01, 0x00, // movss xmm0, [0x10020]
        0xF3, 0x0F, 0x53, 0xC0,                               // rcpss xmm0, xmm0
        0xF3, 0x0F, 0x11, 0x04, 0x25, 0x24, 0x00, 0x01, 0x00, // movss [0x10024], xmm0
        0xF4,
    ];
    let mut data = [0u8; 0x30];
    data[0x20..0x24].copy_from_slice(&4.0f32.to_le_bytes());
    let (_, mem, r) = run(Mode::Bits64, &code, &data);
    assert_eq!(r, HLT_GP);
    let got = f32::from_bits(u32::from_le_bytes(mem.read_vec(0x10024, 4).unwrap().try_into().unwrap()));
    assert_eq!(got, 0.25);
}

#[test]
fn x87_sqrt2() {
    #[rustfmt::skip]
    let code = [
        0xDB, 0x04, 0x25, 0x20, 0x00, 0x01, 0x00, // fild dword [0x10020]
        0xD9, 0xFA,                               // fsqrt
        0xDD, 0x1C, 0x25, 0x28, 0x00, 0x01, 0x00, // fstp qword [0x10028]
        0xF4,
    ];
    let mut data = [0u8; 0x30];
    data[0x20] = 2;
    let (cpu, mem, r) = run(Mode::Bits64, &code, &data);
    assert_eq!(r, HLT_GP);
    assert_eq!(f64::from_bits(mem.read_u64(0x10028).unwrap()), 2f64.sqrt());
    assert_eq!(cpu.x87.empty, 0xFF);
}

#[test]
fn i386_int80() {
    #[rustfmt::skip]
    let code = [
        0x68, 0x34, 0x12, 0, 0,       // push 0x1234
        0x5B,                         // pop ebx
        0xB8, 1, 0, 0, 0,             // mov eax, 1
        0xCD, 0x80,                   // int 0x80
    ];
    let (cpu, _, r) = run(Mode::Bits32, &code, &[]);
    assert_eq!(r, Ok(Some(Event::Interrupt(0x80))));
    assert_eq!(cpu.gpr[3], 0x1234);
    assert_eq!(cpu.gpr[4], STACK);
    assert_eq!(cpu.rip, CODE + 13);
}

#[test]
fn self_modifying_code_is_seen() {
    let mut mem = Memory::new();
    mem.map(CODE, 0x1000, Perms::RWX);
    #[rustfmt::skip]
    let code = [
        0xC6, 0x05, 0x01, 0x00, 0x00, 0x00, 0x05, // mov byte [rip+1], 5   (patches the imm below)
        0xB0, 0x01,                               // mov al, 1
        0xF4,
    ];
    mem.poke(CODE, &code).unwrap();
    let mut cpu = Cpu::new(Mode::Bits64);
    cpu.rip = CODE;
    // Warm the decode cache with the unpatched instruction.
    let _ = binb_x86::decode_at(&mut cpu, &mut mem, CODE + 7);
    step(&mut cpu, &mut mem).unwrap();
    step(&mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.gpr[0] & 0xFF, 5);
}
