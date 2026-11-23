//! Packed-integer SSE2/SSSE3/SSE4 instructions and PCMPxSTRx against
//! lane-by-lane reference code written from the SDM pseudo-code.

mod common;

use binb_x86::iced_x86::{Instruction, Register};
use binb_x86::Mode;
use common::*;

const CASES: usize = 1_500;

fn lane(v: u128, w: u32, i: u32) -> u64 {
    (v >> (w * i)) as u64 & mask(w)
}

fn sx(v: u64, w: u32) -> i64 {
    let s = 64 - w;
    (v << s) as i64 >> s
}

fn build(w: u32, mut f: impl FnMut(u32) -> u64) -> u128 {
    (0..128 / w).fold(0, |acc, i| acc | ((f(i) & mask(w)) as u128) << (w * i))
}

fn map2(a: u128, b: u128, w: u32, f: impl Fn(u64, u64) -> u64) -> u128 {
    build(w, |i| f(lane(a, w, i), lane(b, w, i)))
}

fn sat_s(v: i64, w: u32) -> u64 {
    let (lo, hi) = (-(1i64 << (w - 1)), (1i64 << (w - 1)) - 1);
    v.clamp(lo, hi) as u64 & mask(w)
}

fn sat_u(v: i64, w: u32) -> u64 {
    v.clamp(0, mask(w) as i64) as u64
}

/// Vectors whose lanes are biased towards saturation / sign edge cases.
fn vector(rng: &mut Rng) -> u128 {
    let w = [8, 16, 32, 64][rng.below(4) as usize];
    match rng.below(3) {
        0 => rng.next() as u128 | (rng.next() as u128) << 64,
        _ => build(w, |_| {
            let m = mask(w);
            let s = 1u64 << (w - 1);
            match rng.below(9) {
                0 => 0,
                1 => 1,
                2 => m,
                3 => s,
                4 => s - 1,
                5 => s + 1,
                6 => rng.below(4),
                7 => m - rng.below(4),
                _ => rng.next(),
            }
        }),
    }
}

type Ref = dyn Fn(u128, u128, u32) -> u128;

fn simd(m: &mut Machine, rng: &mut Rng, name: &str, imms: &[u32], f: &Ref) {
    for &imm in imms {
        let c = code(name);
        let instr = if name.ends_with("_imm8") {
            if name.contains("_xmmm") {
                Instruction::with3(c, Register::XMM0, Register::XMM1, imm)
            } else {
                Instruction::with2(c, Register::XMM0, imm)
            }
        } else {
            Instruction::with2(c, Register::XMM0, Register::XMM1)
        }
        .unwrap();
        m.load(&[instr]);
        let cases = if imms.len() > 1 { CASES / 4 } else { CASES };
        for case in 0..cases {
            let (a, mut b) = (vector(rng), vector(rng));
            if name.ends_with("_xmmm128") && name.starts_with("Ps") && rng.below(4) != 0 {
                // Shift counts: mostly in or near the lane width.
                b = b & !(u64::MAX as u128) | rng.below(70) as u128;
            }
            m.cpu.xmm[0] = a;
            m.cpu.xmm[1] = b;
            assert_eq!(m.run(), Ok(None), "{instr}");
            let want = f(a, b, imm);
            assert_eq!(
                m.cpu.xmm[0], want,
                "{instr} case {case}\n  a   = {a:#034x}\n  b   = {b:#034x}\n  got = {:#034x}\n  ref = {want:#034x}",
                m.cpu.xmm[0]
            );
        }
    }
}

fn r(f: impl Fn(u128, u128, u32) -> u128 + 'static) -> Box<Ref> {
    Box::new(f)
}

fn lanewise(w: u32, f: impl Fn(u64, u64) -> u64 + 'static) -> Box<Ref> {
    r(move |a, b, _| map2(a, b, w, &f))
}

#[test]
fn packed_arithmetic_compare_logic() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0x5A);
    let mut table: Vec<(String, Box<Ref>)> = Vec::new();
    for (sfx, w) in [("b", 8u32), ("w", 16), ("d", 32), ("q", 64)] {
        table.push((format!("Padd{sfx}"), lanewise(w, |x, y| x.wrapping_add(y))));
        table.push((format!("Psub{sfx}"), lanewise(w, |x, y| x.wrapping_sub(y))));
        table.push((format!("Pcmpeq{sfx}"), lanewise(w, move |x, y| if x == y { mask(w) } else { 0 })));
        table.push((format!("Pcmpgt{sfx}"), lanewise(w, move |x, y| if sx(x, w) > sx(y, w) { mask(w) } else { 0 })));
    }
    for (sfx, w) in [("b", 8u32), ("w", 16)] {
        table.push((format!("Padds{sfx}"), lanewise(w, move |x, y| sat_s(sx(x, w) + sx(y, w), w))));
        table.push((format!("Psubs{sfx}"), lanewise(w, move |x, y| sat_s(sx(x, w) - sx(y, w), w))));
        table.push((format!("Paddus{sfx}"), lanewise(w, move |x, y| sat_u(x as i64 + y as i64, w))));
        table.push((format!("Psubus{sfx}"), lanewise(w, move |x, y| sat_u(x as i64 - y as i64, w))));
        table.push((format!("Pavg{sfx}"), lanewise(w, |x, y| (x + y + 1) >> 1)));
    }
    for (sfx, w) in [("b", 8u32), ("w", 16), ("d", 32)] {
        table.push((format!("Pmins{sfx}"), lanewise(w, move |x, y| if sx(x, w) < sx(y, w) { x } else { y })));
        table.push((format!("Pmaxs{sfx}"), lanewise(w, move |x, y| if sx(x, w) > sx(y, w) { x } else { y })));
        table.push((format!("Pminu{sfx}"), lanewise(w, |x, y| x.min(y))));
        table.push((format!("Pmaxu{sfx}"), lanewise(w, |x, y| x.max(y))));
        table.push((format!("Psign{sfx}"), lanewise(w, move |x, y| match sx(y, w).signum() {
            -1 => x.wrapping_neg(),
            0 => 0,
            _ => x,
        })));
        table.push((format!("Pabs{sfx}"), lanewise(w, move |_, y| sx(y, w).unsigned_abs())));
    }
    table.push(("Pand".into(), r(|a, b, _| a & b)));
    table.push(("Pandn".into(), r(|a, b, _| !a & b)));
    table.push(("Por".into(), r(|a, b, _| a | b)));
    table.push(("Pxor".into(), r(|a, b, _| a ^ b)));
    table.push(("Pmullw".into(), lanewise(16, |x, y| x * y)));
    table.push(("Pmulhw".into(), lanewise(16, |x, y| ((sx(x, 16) * sx(y, 16)) >> 16) as u64)));
    table.push(("Pmulhuw".into(), lanewise(16, |x, y| (x * y) >> 16)));
    table.push(("Pmulld".into(), lanewise(32, |x, y| x.wrapping_mul(y))));
    table.push(("Pmulhrsw".into(), lanewise(16, |x, y| ((((sx(x, 16) * sx(y, 16)) >> 14) + 1) >> 1) as u64)));
    table.push(("Pmuludq".into(), lanewise(64, |x, y| (x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF))));
    table.push(("Pmuldq".into(), lanewise(64, |x, y| (sx(x, 32) * sx(y, 32)) as u64)));
    table.push(("Pmaddwd".into(), r(|a, b, _| {
        build(32, |i| {
            let p = |k| sx(lane(a, 16, k), 16) * sx(lane(b, 16, k), 16);
            (p(2 * i) + p(2 * i + 1)) as u64
        })
    })));
    table.push(("Pmaddubsw".into(), r(|a, b, _| {
        build(16, |i| {
            let p = |k| lane(a, 8, k) as i64 * sx(lane(b, 8, k), 8);
            sat_s(p(2 * i) + p(2 * i + 1), 16)
        })
    })));
    table.push(("Psadbw".into(), r(|a, b, _| {
        build(64, |h| (0..8).map(|k| lane(a, 8, 8 * h + k).abs_diff(lane(b, 8, 8 * h + k))).sum())
    })));
    for (op, sat) in [("Phaddw", false), ("Phaddsw", true), ("Phsubw", false), ("Phsubsw", true)] {
        let sub = op.starts_with("Phsub");
        table.push((op.into(), r(move |a, b, _| {
            build(16, |i| {
                let src = if i < 4 { a } else { b };
                let (x, y) = (sx(lane(src, 16, 2 * (i % 4)), 16), sx(lane(src, 16, 2 * (i % 4) + 1), 16));
                let v = if sub { x - y } else { x + y };
                if sat { sat_s(v, 16) } else { v as u64 }
            })
        })));
    }
    for (op, sub) in [("Phaddd", false), ("Phsubd", true)] {
        table.push((op.into(), r(move |a, b, _| {
            build(32, |i| {
                let src = if i < 2 { a } else { b };
                let (x, y) = (lane(src, 32, 2 * (i % 2)), lane(src, 32, 2 * (i % 2) + 1));
                if sub { x.wrapping_sub(y) } else { x.wrapping_add(y) }
            })
        })));
    }
    table.push(("Pcmpgtq".into(), lanewise(64, |x, y| if (x as i64) > (y as i64) { u64::MAX } else { 0 })));
    table.push(("Phminposuw".into(), r(|_, b, _| {
        let (idx, min) = (0..8).map(|i| (i, lane(b, 16, i))).min_by_key(|&(i, v)| (v, i)).unwrap();
        (min | (idx as u64) << 16) as u128
    })));
    for (name, f) in table {
        simd(&mut m, &mut rng, &format!("{name}_xmm_xmmm128"), &[0], &*f);
    }
}

#[test]
fn shuffles_packs_unpacks_and_moves() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0x5B);
    let all_imm: Vec<u32> = (0..256).step_by(7).chain([0, 0x1B, 0xE4, 0xFF]).collect();

    simd(&mut m, &mut rng, "Pshufb_xmm_xmmm128", &[0], &|a, b, _| {
        build(8, |i| {
            let s = lane(b, 8, i);
            if s & 0x80 != 0 { 0 } else { lane(a, 8, (s & 15) as u32) }
        })
    });
    simd(&mut m, &mut rng, "Palignr_xmm_xmmm128_imm8", &(0..40).collect::<Vec<_>>(), &|a, b, imm| {
        // (a:b) as a 256-bit value shifted right by imm bytes.
        build(8, |i| {
            let k = imm + i;
            match k {
                0..=15 => lane(b, 8, k),
                16..=31 => lane(a, 8, k - 16),
                _ => 0,
            }
        })
    });
    simd(&mut m, &mut rng, "Pshufd_xmm_xmmm128_imm8", &all_imm, &|_, b, imm| {
        build(32, |i| lane(b, 32, imm >> (2 * i) & 3))
    });
    simd(&mut m, &mut rng, "Pshuflw_xmm_xmmm128_imm8", &all_imm, &|_, b, imm| {
        build(16, |i| if i < 4 { lane(b, 16, imm >> (2 * i) & 3) } else { lane(b, 16, i) })
    });
    simd(&mut m, &mut rng, "Pshufhw_xmm_xmmm128_imm8", &all_imm, &|_, b, imm| {
        build(16, |i| if i >= 4 { lane(b, 16, 4 + (imm >> (2 * (i - 4)) & 3)) } else { lane(b, 16, i) })
    });
    simd(&mut m, &mut rng, "Pblendw_xmm_xmmm128_imm8", &all_imm, &|a, b, imm| {
        build(16, |i| if imm >> i & 1 != 0 { lane(b, 16, i) } else { lane(a, 16, i) })
    });

    for (name, w, signed, unsigned_dst) in [
        ("Packsswb", 16u32, true, false),
        ("Packssdw", 32, true, false),
        ("Packuswb", 16, true, true),
        ("Packusdw", 32, true, true),
    ] {
        let _ = signed;
        simd(&mut m, &mut rng, &format!("{name}_xmm_xmmm128"), &[0], &move |a, b, _| {
            let n = 128 / w;
            build(w / 2, |i| {
                let src = if i < n { a } else { b };
                let v = sx(lane(src, w, i % n), w);
                if unsigned_dst { sat_u(v, w / 2) } else { sat_s(v, w / 2) }
            })
        });
    }
    for (sfx, w) in [("bw", 8u32), ("wd", 16), ("dq", 32), ("qdq", 64)] {
        for high in [false, true] {
            let name = format!("Punpck{}{sfx}_xmm_xmmm128", if high { "h" } else { "l" });
            simd(&mut m, &mut rng, &name, &[0], &move |a, b, _| {
                let base = if high { 64 / w } else { 0 };
                build(w, |i| lane(if i % 2 == 0 { a } else { b }, w, base + i / 2))
            });
        }
    }
    for (from, to, w_from, w_to) in [
        ("b", "w", 8u32, 16u32),
        ("b", "d", 8, 32),
        ("b", "q", 8, 64),
        ("w", "d", 16, 32),
        ("w", "q", 16, 64),
        ("d", "q", 32, 64),
    ] {
        let src_bits = 128 / (w_to / w_from);
        for signed in [false, true] {
            let name = format!("Pmov{}x{from}{to}_xmm_xmmm{src_bits}", if signed { "s" } else { "z" });
            simd(&mut m, &mut rng, &name, &[0], &move |_, b, _| {
                build(w_to, |i| {
                    let v = lane(b, w_from, i);
                    if signed { sx(v, w_from) as u64 } else { v }
                })
            });
        }
    }
}

#[test]
fn shifts_by_register_and_immediate() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0x5C);
    let imms: Vec<u32> = (0..70).chain([127, 128, 255]).collect();
    for (sfx, w) in [("w", 16u32), ("d", 32), ("q", 64)] {
        for kind in ["Psll", "Psrl", "Psra"] {
            if kind == "Psra" && w == 64 {
                continue;
            }
            let f = move |x: u64, c: u64| -> u64 {
                match kind {
                    "Psll" => if c >= w as u64 { 0 } else { x << c },
                    "Psrl" => if c >= w as u64 { 0 } else { x >> c },
                    _ => (sx(x, w) >> c.min(w as u64 - 1)) as u64,
                }
            };
            simd(&mut m, &mut rng, &format!("{kind}{sfx}_xmm_xmmm128"), &[0], &move |a, b, _| {
                build(w, |i| f(lane(a, w, i), b as u64))
            });
            simd(&mut m, &mut rng, &format!("{kind}{sfx}_xmm_imm8"), &imms, &move |a, _, imm| {
                build(w, |i| f(lane(a, w, i), imm as u64))
            });
        }
    }
    simd(&mut m, &mut rng, "Pslldq_xmm_imm8", &(0..20).collect::<Vec<_>>(), &|a, _, imm| {
        if imm > 15 { 0 } else { a << (8 * imm) }
    });
    simd(&mut m, &mut rng, "Psrldq_xmm_imm8", &(0..20).collect::<Vec<_>>(), &|a, _, imm| {
        if imm > 15 { 0 } else { a >> (8 * imm) }
    });
}

#[test]
fn ptest_and_pmovmskb() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0x5D);
    m.load(&[Instruction::with2(code("Ptest_xmm_xmmm128"), Register::XMM0, Register::XMM1).unwrap()]);
    for _ in 0..CASES {
        let (a, b) = (vector(&mut rng), if rng.bool() { vector(&mut rng) } else { 0 });
        m.cpu.xmm[0] = a;
        m.cpu.xmm[1] = b;
        m.cpu.rflags = 0x202 | rng.next() & STATUS;
        assert_eq!(m.run(), Ok(None));
        let want = if a & b == 0 { ZF } else { 0 } | if !a & b == 0 { CF } else { 0 };
        assert_eq!(m.cpu.rflags & STATUS, want, "ptest {a:#x} {b:#x}");
    }
    m.load(&[Instruction::with2(code("Pmovmskb_r32_xmm"), Register::EAX, Register::XMM1).unwrap()]);
    for _ in 0..CASES {
        let b = vector(&mut rng);
        m.cpu.xmm[1] = b;
        m.cpu.gpr[0] = rng.next();
        assert_eq!(m.run(), Ok(None));
        let want = (0..16).fold(0u64, |acc, i| acc | (lane(b, 8, i) >> 7) << i);
        assert_eq!(m.cpu.gpr[0], want, "pmovmskb {b:#x}");
    }
}

// ── PCMPxSTRx ───────────────────────────────────────────────────────────

struct StrResult {
    int_res2: u32,
    la: u32,
    lb: u32,
    n: u32,
}

/// SDM "Packed String Compare": BoolRes matrix, aggregation, polarity.
fn pcmpstr(a: u128, b: u128, imm: u32, explicit: Option<(i64, i64)>) -> StrResult {
    let words = imm & 1 != 0;
    let signed = imm & 2 != 0;
    let w = if words { 16 } else { 8 };
    let n = 128 / w;
    let el = |v: u128, i: u32| -> i64 {
        let x = lane(v, w, i);
        if signed { sx(x, w) } else { x as i64 }
    };
    let len = |v: u128, e: Option<i64>| -> u32 {
        match e {
            Some(l) => l.unsigned_abs().min(n as u64) as u32,
            None => (0..n).find(|&i| lane(v, w, i) == 0).unwrap_or(n),
        }
    };
    let (la, lb) = (len(a, explicit.map(|e| e.0)), len(b, explicit.map(|e| e.1)));
    let (av, bv) = (|i: u32| i < la, |j: u32| j < lb);
    let agg = imm >> 2 & 3;
    let mut res1 = 0u32;
    for j in 0..n {
        let bit = match agg {
            0 => bv(j) && (0..n).any(|i| av(i) && el(a, i) == el(b, j)),
            1 => bv(j) && (0..n / 2).any(|p| {
                let (lo, hi) = (2 * p, 2 * p + 1);
                av(lo) && av(hi) && el(a, lo) <= el(b, j) && el(b, j) <= el(a, hi)
            }),
            2 => match (av(j), bv(j)) {
                (false, false) => true,
                (true, true) => el(a, j) == el(b, j),
                _ => false,
            },
            _ => (0..n - j).all(|i| match (av(i), bv(j + i)) {
                (false, _) => true,
                (true, false) => false,
                (true, true) => el(a, i) == el(b, j + i),
            }),
        };
        res1 |= (bit as u32) << j;
    }
    let all = (1u32 << n) - 1;
    let int_res2 = match imm >> 4 & 3 {
        1 => !res1 & all,
        3 => res1 ^ ((1u32 << lb) - 1),
        _ => res1,
    };
    StrResult { int_res2, la, lb, n }
}

fn str_flags(s: &StrResult) -> u64 {
    let mut f = 0;
    if s.int_res2 != 0 {
        f |= CF;
    }
    if s.lb < s.n {
        f |= ZF;
    }
    if s.la < s.n {
        f |= SF;
    }
    if s.int_res2 & 1 != 0 {
        f |= OF;
    }
    f
}

/// Strings over a tiny alphabet so matches, ranges and terminators are common.
fn string_vec(rng: &mut Rng, words: bool) -> u128 {
    let w = if words { 16 } else { 8 };
    let alphabet: [u64; 6] = [0x61, 0x62, 0x63, 0x7F, 0x80, mask(w)];
    let zero_at = if rng.bool() { rng.below(128 / w as u64 + 1) as u32 } else { 99 };
    build(w, |i| {
        if i == zero_at || (i > zero_at && rng.bool()) {
            0
        } else if rng.below(8) == 0 {
            rng.next()
        } else {
            alphabet[rng.below(6) as usize]
        }
    })
}

#[test]
fn pcmpistri_pcmpestri_pcmpistrm_pcmpestrm() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0x5E);
    for imm in 0..128u32 {
        for (name, explicit, index) in [
            ("Pcmpistri_xmm_xmmm128_imm8", false, true),
            ("Pcmpestri_xmm_xmmm128_imm8", true, true),
            ("Pcmpistrm_xmm_xmmm128_imm8", false, false),
            ("Pcmpestrm_xmm_xmmm128_imm8", true, false),
        ] {
            let instr = Instruction::with3(code(name), Register::XMM0, Register::XMM1, imm).unwrap();
            m.load(&[instr]);
            for case in 0..60 {
                let (a, b) = (string_vec(&mut rng, imm & 1 != 0), string_vec(&mut rng, imm & 1 != 0));
                let lens = explicit.then(|| {
                    let mut l = || match rng.below(5) {
                        0 => rng.next() as i32 as i64,
                        _ => rng.below(40) as i64 - 20,
                    };
                    (l(), l())
                });
                let g0 = rng.next();
                m.cpu.gpr = [0; 16];
                m.cpu.gpr[1] = g0;
                if let Some((la, lb)) = lens {
                    m.cpu.gpr[0] = la as u32 as u64 | rng.next() << 32;
                    m.cpu.gpr[2] = lb as u32 as u64 | rng.next() << 32;
                }
                let (rax, rdx) = (m.cpu.gpr[0], m.cpu.gpr[2]);
                m.cpu.xmm[0] = a;
                m.cpu.xmm[1] = b;
                m.cpu.rflags = 0x202 | rng.next() & STATUS;
                assert_eq!(m.run(), Ok(None), "{instr}");

                let s = pcmpstr(a, b, imm, lens);
                let ctx = format!("{instr} case {case}\n  a = {a:#034x}\n  b = {b:#034x}\n  lens = {lens:?}");
                assert_eq!(m.cpu.rflags & STATUS, str_flags(&s), "flags of {ctx}");
                if index {
                    let idx = if s.int_res2 == 0 {
                        s.n
                    } else if imm & 0x40 != 0 {
                        31 - s.int_res2.leading_zeros()
                    } else {
                        s.int_res2.trailing_zeros()
                    };
                    assert_eq!(m.cpu.gpr[1], idx as u64, "ecx of {ctx} (IntRes2 {:#x})", s.int_res2);
                    assert_eq!(m.cpu.xmm[0], a, "xmm0 changed by {ctx}");
                } else {
                    let w = if imm & 1 != 0 { 16 } else { 8 };
                    let want = if imm & 0x40 != 0 {
                        build(w, |i| if s.int_res2 >> i & 1 != 0 { mask(w) } else { 0 })
                    } else {
                        s.int_res2 as u128
                    };
                    assert_eq!(m.cpu.xmm[0], want, "xmm0 of {ctx}");
                    assert_eq!(m.cpu.gpr[1], g0, "rcx changed by {ctx}");
                }
                assert_eq!((m.cpu.gpr[0], m.cpu.gpr[2]), (rax, rdx), "rax/rdx changed by {ctx}");
            }
        }
    }
}
