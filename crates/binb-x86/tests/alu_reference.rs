//! Integer instructions against an independent reference model.
//!
//! Every case runs one instruction on random register values (biased towards
//! flag edge cases) and random initial flags, then compares all sixteen GPRs
//! and every status flag with a straightforward 128-bit reference. Flags
//! the SDM leaves undefined are masked using iced's per-instruction tables;
//! flags an instruction does not touch must keep their random initial value.

mod common;

use binb_x86::iced_x86::{Instruction, Register};
use binb_x86::{Exception, Mode};
use common::*;

const CASES: usize = 2_000;

#[derive(Clone, Copy)]
struct R {
    idx: usize,
    hi: bool,
}

const A: R = R { idx: 0, hi: false };
const C: R = R { idx: 1, hi: false };
const D: R = R { idx: 2, hi: false };
const AH: R = R { idx: 0, hi: true };
const BH: R = R { idx: 3, hi: true };

fn register(r: R, bits: u32) -> Register {
    use Register::*;
    if r.hi {
        return [AH, CH, DH, BH][r.idx];
    }
    let table: [Register; 4] = match bits {
        8 => [AL, CL, DL, BL],
        16 => [AX, CX, DX, BX],
        32 => [EAX, ECX, EDX, EBX],
        _ => [RAX, RCX, RDX, RBX],
    };
    table[r.idx]
}

struct State {
    g: [u64; 16],
    f: u64,
    bits: u32,
    long: bool,
    /// Extra flags undefined for this particular case.
    undef: u64,
    /// Ignore iced's static undefined set (e.g. a shift by zero).
    exact: bool,
    /// Bits of each GPR that are compared.
    cmp: [u64; 16],
    fault: Option<Exception>,
}

impl State {
    fn get(&self, r: R) -> u64 {
        self.get_n(r, self.bits)
    }

    fn get_n(&self, r: R, bits: u32) -> u64 {
        if r.hi {
            self.g[r.idx] >> 8 & 0xFF
        } else {
            self.g[r.idx] & mask(bits)
        }
    }

    fn put(&mut self, r: R, v: u64) {
        self.put_n(r, self.bits, v)
    }

    fn put_n(&mut self, r: R, bits: u32, v: u64) {
        let g = &mut self.g[r.idx];
        if r.hi {
            *g = *g & !0xFF00 | (v & 0xFF) << 8;
        } else if bits == 32 {
            *g = v & 0xFFFF_FFFF;
        } else {
            *g = *g & !mask(bits) | v & mask(bits);
        }
    }

    /// Replace the status flags in `which` with those in `val`.
    fn set(&mut self, which: u64, val: u64) {
        self.f = self.f & !which | val & which;
    }

    fn msb(&self, v: u64) -> u64 {
        v >> (self.bits - 1) & 1
    }

    fn sx(&self, v: u64) -> i128 {
        let s = 64 - self.bits;
        ((v << s) as i64 >> s) as i128
    }

    /// 32-bit destinations in long mode may or may not be written (and so
    /// zero-extended) when an instruction leaves them unchanged.
    fn upper_dont_care(&mut self, r: R) {
        if self.long && self.bits == 32 {
            self.cmp[r.idx] = 0xFFFF_FFFF;
        }
    }
}

fn of_if(c: bool) -> u64 {
    if c {
        OF
    } else {
        0
    }
}

fn cf_if(c: bool) -> u64 {
    if c {
        CF
    } else {
        0
    }
}

fn add(s: &State, a: u64, b: u64, c: u64) -> (u64, u64) {
    let bits = s.bits;
    let full = a as u128 + b as u128 + c as u128;
    let r = full as u64 & mask(bits);
    let f = szp(r, bits)
        | cf_if(full >> bits & 1 != 0)
        | of_if(((a ^ r) & (b ^ r)) >> (bits - 1) & 1 != 0)
        | if (a ^ b ^ r) & 0x10 != 0 { AF } else { 0 };
    (r, f)
}

fn sub(s: &State, a: u64, b: u64, c: u64) -> (u64, u64) {
    let bits = s.bits;
    let full = a as i128 - b as i128 - c as i128;
    let r = full as u64 & mask(bits);
    let f = szp(r, bits)
        | cf_if(full < 0)
        | of_if(((a ^ b) & (a ^ r)) >> (bits - 1) & 1 != 0)
        | if (a ^ b ^ r) & 0x10 != 0 { AF } else { 0 };
    (r, f)
}

fn cond(cc: &str, f: u64) -> bool {
    let (cf, zf, sf, of, pf) = (f & CF != 0, f & ZF != 0, f & SF != 0, f & OF != 0, f & PF != 0);
    match cc {
        "o" => of,
        "no" => !of,
        "b" => cf,
        "ae" => !cf,
        "e" => zf,
        "ne" => !zf,
        "be" => cf || zf,
        "a" => !cf && !zf,
        "s" => sf,
        "ns" => !sf,
        "p" => pf,
        "np" => !pf,
        "l" => sf != of,
        "ge" => sf == of,
        "le" => zf || sf != of,
        "g" => !zf && sf == of,
        _ => unreachable!(),
    }
}

const CCS: [&str; 16] = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"];

type Reference = Box<dyn Fn(&mut State)>;
type Setup = Box<dyn Fn(&mut Rng, &mut [u64; 16], u32)>;

struct Spec {
    instr: Instruction,
    bits: u32,
    reference: Reference,
    setup: Option<Setup>,
}

fn spec(name: &str, ops: &[Register], bits: u32, reference: impl Fn(&mut State) + 'static) -> Spec {
    let c = code(name);
    let instr = match ops {
        [a] => Instruction::with1(c, *a),
        [a, b] => Instruction::with2(c, *a, *b),
        [a, b, d] => Instruction::with3(c, *a, *b, *d),
        _ => unreachable!(),
    }
    .unwrap_or_else(|e| panic!("{name}: {e}"));
    Spec { instr, bits, reference: Box::new(reference), setup: None }
}

impl Spec {
    fn setup(mut self, f: impl Fn(&mut Rng, &mut [u64; 16], u32) + 'static) -> Self {
        self.setup = Some(Box::new(f));
        self
    }
}

fn check(mode: Mode, specs: Vec<Spec>, seed: u64) {
    let long = mode == Mode::Bits64;
    let mut m = Machine::new(mode);
    let mut rng = Rng(seed);
    let mut total = 0;
    for sp in &specs {
        m.load(&[sp.instr]);
        let iced_undef = arch_flags(sp.instr.rflags_undefined());
        let iced_touch = arch_flags(sp.instr.rflags_modified()) | iced_undef;
        for case in 0..CASES {
            let mut g = [0u64; 16];
            for (i, v) in g.iter_mut().enumerate() {
                let bits = if i < 4 { sp.bits } else { 64 };
                *v = rng.next() & !mask(bits) | rng.operand(bits);
                if rng.below(4) == 0 && i < 4 {
                    // Also feed the high-byte registers edge values.
                    *v = *v & !0xFF00 | rng.operand(8) << 8;
                }
                if !long {
                    *v &= 0xFFFF_FFFF;
                }
            }
            if !long {
                g[8..].fill(0);
            }
            if let Some(setup) = &sp.setup {
                setup(&mut rng, &mut g, sp.bits);
                if !long {
                    g.iter_mut().for_each(|v| *v &= 0xFFFF_FFFF);
                }
            }
            let f0 = rng.next() & STATUS;
            m.cpu.gpr = g;
            m.cpu.rflags = 0x202 | f0;
            let got = m.run();

            let mut s = State {
                g,
                f: f0,
                bits: sp.bits,
                long,
                undef: 0,
                exact: false,
                cmp: [u64::MAX; 16],
                fault: None,
            };
            (sp.reference)(&mut s);
            let what = || {
                format!(
                    "{} (case {case}, seed {seed:#x})\n  in : {:x?} flags {f0:#x}",
                    sp.instr,
                    &g[..4]
                )
            };
            match s.fault {
                Some(e) => {
                    assert_eq!(got, Err(e), "{}", what());
                    assert_eq!(m.cpu.gpr, g, "registers changed on fault: {}", what());
                    assert_eq!(m.cpu.rip, CODE, "rip advanced on fault: {}", what());
                    continue;
                }
                None => assert_eq!(got, Ok(None), "{}", what()),
            }
            for i in 0..16 {
                assert_eq!(
                    m.cpu.gpr[i] & s.cmp[i],
                    s.g[i] & s.cmp[i],
                    "gpr[{i}] {}\n  out: {:x?}\n  ref: {:x?}",
                    what(),
                    &m.cpu.gpr[..4],
                    &s.g[..4]
                );
            }
            let undef = s.undef | if s.exact { 0 } else { iced_undef };
            let cmp = STATUS & !undef;
            let flags = m.cpu.rflags & STATUS;
            assert_eq!(flags & cmp, s.f & cmp, "flags {} (got {flags:#x}, ref {:#x}, compared {cmp:#x})", what(), s.f);
            assert_eq!((flags ^ f0) & STATUS & !iced_touch, 0, "touched a flag iced says is preserved: {}", what());
            assert_eq!(m.cpu.rflags & !STATUS, 0x202, "non-status flags changed: {}", what());
            total += 1;
        }
    }
    assert!(total > specs.len() * CASES / 2, "too many faulting cases: {total}");
}

fn sizes(mode: Mode) -> &'static [u32] {
    if mode == Mode::Bits64 {
        &[8, 16, 32, 64]
    } else {
        &[8, 16, 32]
    }
}

fn alu_specs(mode: Mode) -> Vec<Spec> {
    let mut v = Vec::new();
    for &b in sizes(mode) {
        let mut pairs = vec![(A, C)];
        if b == 8 {
            pairs.push((AH, BH));
        }
        for (dst, src) in pairs {
            let regs = [register(dst, b), register(src, b)];
            for op in ["Add", "Or", "Adc", "Sbb", "And", "Sub", "Xor", "Cmp", "Test"] {
                v.push(spec(&format!("{op}_rm{b}_r{b}"), &regs, b, move |s| {
                    let (a, c) = (s.get(dst), s.get(src));
                    let cf = s.f & CF;
                    let (r, f, write) = match op {
                        "Add" => (add(s, a, c, 0).0, add(s, a, c, 0).1, true),
                        "Adc" => (add(s, a, c, cf).0, add(s, a, c, cf).1, true),
                        "Sub" => (sub(s, a, c, 0).0, sub(s, a, c, 0).1, true),
                        "Sbb" => (sub(s, a, c, cf).0, sub(s, a, c, cf).1, true),
                        "Cmp" => (a, sub(s, a, c, 0).1, false),
                        "And" => (a & c, szp(a & c, s.bits), true),
                        "Or" => (a | c, szp(a | c, s.bits), true),
                        "Xor" => (a ^ c, szp(a ^ c, s.bits), true),
                        "Test" => (a, szp(a & c, s.bits), false),
                        _ => unreachable!(),
                    };
                    if write {
                        s.put(dst, r);
                    }
                    s.set(STATUS, f);
                }));
            }
        }
        let reg = [register(A, b)];
        for op in ["Inc", "Dec", "Neg", "Not"] {
            v.push(spec(&format!("{op}_rm{b}"), &reg, b, move |s| {
                let a = s.get(A);
                match op {
                    "Inc" => {
                        let (r, f) = add(s, a, 1, 0);
                        s.put(A, r);
                        s.set(STATUS & !CF, f);
                    }
                    "Dec" => {
                        let (r, f) = sub(s, a, 1, 0);
                        s.put(A, r);
                        s.set(STATUS & !CF, f);
                    }
                    "Neg" => {
                        let (r, f) = sub(s, 0, a, 0);
                        s.put(A, r);
                        s.set(STATUS, f);
                    }
                    _ => s.put(A, !a),
                }
            }));
        }
    }
    v
}

fn shift_specs(mode: Mode) -> Vec<Spec> {
    let mut v = Vec::new();
    for &b in sizes(mode) {
        let regs = [register(A, b), Register::CL];
        for op in ["Rol", "Ror", "Rcl", "Rcr", "Shl", "Shr", "Sar"] {
            let sp = spec(&format!("{op}_rm{b}_CL"), &regs, b, move |s| {
                let bits = s.bits;
                let m = mask(bits);
                let cnt = (s.g[1] & if bits == 64 { 0x3F } else { 0x1F }) as u32;
                if cnt == 0 {
                    s.exact = true;
                    s.upper_dont_care(A);
                    return;
                }
                let a = s.get(A);
                let cf_in = s.f & CF;
                match op {
                    "Shl" | "Shr" | "Sar" => {
                        let (r, cf, of) = match op {
                            "Shl" => {
                                let r = if cnt >= bits { 0 } else { a << cnt & m };
                                let cf = if cnt <= bits { a >> (bits - cnt) & 1 } else { 0 };
                                (r, cf, s.msb(r) ^ cf)
                            }
                            "Shr" => {
                                let r = if cnt >= bits { 0 } else { a >> cnt };
                                let cf = if cnt <= bits { a >> (cnt - 1) & 1 } else { 0 };
                                (r, cf, s.msb(a))
                            }
                            _ => {
                                let sa = s.sx(a);
                                let r = (sa >> cnt.min(bits - 1)) as u64 & m;
                                let cf = (sa >> (cnt - 1).min(bits - 1)) as u64 & 1;
                                (r, cf, 0)
                            }
                        };
                        s.put(A, r);
                        s.set(STATUS & !AF, szp(r, bits) | cf_if(cf != 0) | of_if(of != 0));
                        if cnt >= bits {
                            s.undef |= CF;
                        }
                    }
                    "Rol" | "Ror" => {
                        let t = cnt % bits;
                        let r = if t == 0 {
                            a
                        } else if op == "Rol" {
                            (a << t | a >> (bits - t)) & m
                        } else {
                            (a >> t | a << (bits - t)) & m
                        };
                        let (cf, of) = if op == "Rol" {
                            (r & 1, s.msb(r) ^ (r & 1))
                        } else {
                            (s.msb(r), s.msb(r) ^ (r >> (bits - 2) & 1))
                        };
                        s.put(A, r);
                        s.set(CF | OF, cf_if(cf != 0) | of_if(of != 0));
                    }
                    _ => {
                        let t = match bits {
                            8 => cnt % 9,
                            16 => cnt % 17,
                            _ => cnt,
                        };
                        let w = bits + 1;
                        let full = (cf_in as u128) << bits | a as u128;
                        let wm = (1u128 << w) - 1;
                        let rot = if t == 0 {
                            full
                        } else if op == "Rcl" {
                            (full << t | full >> (w - t)) & wm
                        } else {
                            (full >> t | full << (w - t)) & wm
                        };
                        let r = rot as u64 & m;
                        let cf = (rot >> bits) as u64 & 1;
                        let of = if op == "Rcl" { s.msb(r) ^ cf } else { s.msb(a) ^ cf_in };
                        s.put(A, r);
                        s.set(CF | OF, cf_if(cf != 0) | of_if(of != 0));
                    }
                }
                if cnt != 1 {
                    s.undef |= OF;
                }
            })
            .setup(|rng, g, _| {
                let c = match rng.below(4) {
                    0 => rng.below(4),
                    1 => rng.below(70),
                    2 => [7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64][rng.below(11) as usize],
                    _ => rng.next() & 0xFF,
                };
                g[1] = g[1] & !0xFF | c;
            });
            v.push(sp);
        }
    }
    v
}

fn muldiv_specs(mode: Mode) -> Vec<Spec> {
    let mut v = Vec::new();
    for &b in sizes(mode) {
        let src = [register(C, b)];
        for op in ["Mul", "Imul"] {
            v.push(spec(&format!("{op}_rm{b}"), &src, b, move |s| {
                let bits = s.bits;
                let (a, c) = (s.get(A), s.get(C));
                let (lo, hi, over) = if op == "Mul" {
                    let full = a as u128 * c as u128;
                    (full as u64 & mask(bits), (full >> bits) as u64 & mask(bits), full >> bits != 0)
                } else {
                    let full = s.sx(a) * s.sx(c);
                    let lo = full as u64 & mask(bits);
                    (lo, (full >> bits) as u64 & mask(bits), full != s.sx(lo))
                };
                if bits == 8 {
                    s.put_n(A, 16, hi << 8 | lo);
                } else {
                    s.put(A, lo);
                    s.put(D, hi);
                }
                s.set(CF | OF, if over { CF | OF } else { 0 });
            }));
        }
        if b != 8 {
            let regs = [register(A, b), register(C, b)];
            v.push(spec(&format!("Imul_r{b}_rm{b}"), &regs, b, |s| {
                let full = s.sx(s.get(A)) * s.sx(s.get(C));
                let lo = full as u64 & mask(s.bits);
                s.put(A, lo);
                s.set(CF | OF, if full != s.sx(lo) { CF | OF } else { 0 });
            }));
        }
        for op in ["Div", "Idiv"] {
            let sp = spec(&format!("{op}_rm{b}"), &src, b, move |s| {
                let bits = s.bits;
                let divisor = s.get(C);
                let (hi, lo) = if bits == 8 { (s.g[0] >> 8 & 0xFF, s.g[0] & 0xFF) } else { (s.get(D), s.get(A)) };
                let n = (hi as u128) << bits | lo as u128;
                let result = if op == "Div" {
                    match (n.checked_div(divisor as u128), n.checked_rem(divisor as u128)) {
                        (Some(q), Some(r)) if q <= mask(bits) as u128 => Some((q as u64, r as u64)),
                        _ => None,
                    }
                } else {
                    let sn = ((n << (128 - 2 * bits)) as i128) >> (128 - 2 * bits);
                    let d = s.sx(divisor);
                    let lim = 1i128 << (bits - 1);
                    match (sn.checked_div(d), sn.checked_rem(d)) {
                        (Some(q), Some(r)) if (-lim..lim).contains(&q) => Some((q as u64, r as u64)),
                        _ => None,
                    }
                };
                match result {
                    None => s.fault = Some(Exception::DivideError),
                    Some((q, r)) if bits == 8 => s.put_n(A, 16, (r & 0xFF) << 8 | q & 0xFF),
                    Some((q, r)) => {
                        s.put(A, q);
                        s.put(D, r);
                    }
                }
            })
            .setup(|rng, g, bits| {
                // Mostly in-range quotients: high half of the dividend small.
                if rng.below(4) != 0 {
                    let small = rng.below(4) & mask(bits);
                    let neg = if rng.bool() { mask(bits) - small } else { small };
                    if bits == 8 {
                        g[0] = g[0] & !0xFF00 | (neg & 0xFF) << 8;
                    } else {
                        g[2] = g[2] & !mask(bits) | neg;
                    }
                }
            });
            v.push(sp);
        }
    }
    v
}

fn bit_specs(mode: Mode) -> Vec<Spec> {
    let mut v = Vec::new();
    for &b in &sizes(mode)[1..] {
        let regs = [register(A, b), register(C, b)];
        for op in ["Bsf", "Bsr", "Popcnt", "Tzcnt", "Lzcnt"] {
            v.push(spec(&format!("{op}_r{b}_rm{b}"), &regs, b, move |s| {
                let bits = s.bits;
                let c = s.get(C);
                let tz = if c == 0 { bits } else { c.trailing_zeros() };
                let lz = if c == 0 { bits } else { c.leading_zeros() - (64 - bits) };
                match op {
                    "Bsf" | "Bsr" => {
                        if c == 0 {
                            s.cmp[A.idx] = 0;
                            s.set(ZF, ZF);
                        } else {
                            s.put(A, if op == "Bsf" { tz } else { bits - 1 - lz } as u64);
                            s.set(ZF, 0);
                        }
                    }
                    "Popcnt" => {
                        s.put(A, c.count_ones() as u64);
                        s.set(STATUS, if c == 0 { ZF } else { 0 });
                    }
                    _ => {
                        let r = if op == "Tzcnt" { tz } else { lz } as u64;
                        s.put(A, r);
                        s.set(CF | ZF, cf_if(c == 0) | if r == 0 { ZF } else { 0 });
                    }
                }
            }));
        }
        for op in ["Bt", "Bts", "Btr", "Btc"] {
            v.push(spec(&format!("{op}_rm{b}_r{b}"), &regs, b, move |s| {
                let a = s.get(A);
                let bit = s.get(C) & (s.bits as u64 - 1);
                s.set(CF, cf_if(a >> bit & 1 != 0));
                match op {
                    "Bts" => s.put(A, a | 1 << bit),
                    "Btr" => s.put(A, a & !(1 << bit)),
                    "Btc" => s.put(A, a ^ 1 << bit),
                    _ => {}
                }
            }));
        }
        for cc in CCS {
            v.push(spec(&format!("Cmov{cc}_r{b}_rm{b}"), &regs, b, move |s| {
                let r = if cond(cc, s.f) { s.get(C) } else { s.get(A) };
                s.put(A, r);
            }));
        }
        v.push(spec(&format!("Xadd_rm{b}_r{b}"), &regs, b, |s| {
            let (a, c) = (s.get(A), s.get(C));
            let (r, f) = add(s, a, c, 0);
            s.put(C, a);
            s.put(A, r);
            s.set(STATUS, f);
        }));
        let xchg = [register(D, b), register(C, b)];
        v.push(spec(&format!("Cmpxchg_rm{b}_r{b}"), &xchg, b, |s| {
            let (acc, dst, src) = (s.get(A), s.get(D), s.get(C));
            let (_, f) = sub(s, acc, dst, 0);
            s.set(STATUS, f);
            if acc == dst {
                s.put(D, src);
            } else {
                s.put(A, dst);
            }
            s.upper_dont_care(A);
            s.upper_dont_care(D);
        })
        .setup(|rng, g, bits| {
            if rng.bool() {
                g[2] = g[2] & !mask(bits) | g[0] & mask(bits);
            }
        }));
        if b >= 32 {
            v.push(spec(&format!("Bswap_r{b}"), &[register(A, b)], b, |s| {
                let a = s.get(A);
                let r = if s.bits == 32 { (a as u32).swap_bytes() as u64 } else { a.swap_bytes() };
                s.put(A, r);
            }));
            let three = [register(A, b), register(D, b), Register::CL];
            for op in ["Shld", "Shrd"] {
                v.push(
                    spec(&format!("{op}_rm{b}_r{b}_CL"), &three, b, move |s| {
                        let bits = s.bits;
                        let cnt = (s.g[1] & if bits == 64 { 0x3F } else { 0x1F }) as u32;
                        if cnt == 0 {
                            s.exact = true;
                            s.upper_dont_care(A);
                            return;
                        }
                        let (a, d) = (s.get(A), s.get(D));
                        let m = mask(bits);
                        let (r, cf) = if op == "Shld" {
                            ((a << cnt | d >> (bits - cnt)) & m, a >> (bits - cnt) & 1)
                        } else {
                            ((a >> cnt | d << (bits - cnt)) & m, a >> (cnt - 1) & 1)
                        };
                        s.put(A, r);
                        let of = s.msb(r) ^ s.msb(a);
                        s.set(STATUS & !AF, szp(r, bits) | cf_if(cf != 0) | of_if(of != 0));
                        if cnt != 1 {
                            s.undef |= OF;
                        }
                    })
                    .setup(|rng, g, _| g[1] = g[1] & !0xFF | rng.below(80)),
                );
            }
        }
    }
    for cc in CCS {
        v.push(spec(&format!("Set{cc}_rm8"), &[Register::AL], 8, move |s| {
            s.put(A, cond(cc, s.f) as u64);
        }));
    }
    v
}

/// Without BMI1/LZCNT, TZCNT and LZCNT are REP-prefixed BSF/BSR and must
/// behave exactly like them (compilers emit `rep bsf` for ctz on purpose).
#[test]
fn tzcnt_lzcnt_fall_back_to_bsf_bsr() {
    use binb_x86::iced_x86::Decoder;
    for (new, old) in [("Tzcnt", "Bsf"), ("Lzcnt", "Bsr")] {
        for b in [16u32, 32, 64] {
            let regs = [register(A, b), register(C, b)];
            let mk = |name: &str| spec(&format!("{name}_r{b}_rm{b}"), &regs, b, |_| {}).instr;
            let (instr_new, instr_old) = (mk(new), mk(old));
            let mut rng = Rng(0xE0 + b as u64);
            let mut a = Machine::new(Mode::Bits64);
            let mut r = Machine::new(Mode::Bits64);
            a.cpu.cpuid = binb_x86::CpuidModel::BASELINE;
            a.load(&[instr_new]);
            r.load(&[instr_old]);
            let mut bytes = [0u8; 6];
            a.mem.peek(CODE, &mut bytes).unwrap();
            assert!(bytes[..2].contains(&0xF3), "{new} is REP-prefixed: {bytes:02x?}");
            assert_eq!(Decoder::new(64, &bytes, 0).decode().mnemonic(), instr_new.mnemonic());
            for _ in 0..CASES {
                let g: [u64; 16] = std::array::from_fn(|_| rng.operand(b) | rng.next() & !mask(b));
                let f = 0x202 | rng.next() & STATUS;
                for m in [&mut a, &mut r] {
                    m.cpu.gpr = g;
                    m.cpu.rflags = f;
                    assert_eq!(m.run(), Ok(None), "{new}{b} on baseline");
                }
                assert_eq!(a.cpu.gpr, r.cpu.gpr, "{new}{b} vs {old}: {:#x}", g[1]);
                assert_eq!(a.cpu.rflags, r.cpu.rflags, "{new}{b} vs {old} flags: {:#x}", g[1]);
            }
        }
    }
}

#[test]
fn alu_long_mode() {
    check(Mode::Bits64, alu_specs(Mode::Bits64), 0xA1);
}

#[test]
fn alu_protected_mode() {
    check(Mode::Bits32, alu_specs(Mode::Bits32), 0xA2);
}

#[test]
fn shifts_and_rotates() {
    check(Mode::Bits64, shift_specs(Mode::Bits64), 0xB1);
    check(Mode::Bits32, shift_specs(Mode::Bits32), 0xB2);
}

#[test]
fn multiply_and_divide() {
    check(Mode::Bits64, muldiv_specs(Mode::Bits64), 0xC1);
    check(Mode::Bits32, muldiv_specs(Mode::Bits32), 0xC2);
}

#[test]
fn bit_ops_cmov_setcc_xadd_cmpxchg() {
    check(Mode::Bits64, bit_specs(Mode::Bits64), 0xD1);
    check(Mode::Bits32, bit_specs(Mode::Bits32), 0xD2);
}
