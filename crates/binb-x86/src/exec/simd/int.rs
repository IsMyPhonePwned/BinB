//! Packed integer instructions (MMX, SSE2, SSSE3, SSE4.1, SSE4.2 PCMPGTQ).

use iced_x86::{Mnemonic, OpKind};

use super::{lane, map1, map2, set_lane, width_mask};
use crate::cpu::{AF, CF, OF, PF, SF, ZF};
use crate::exec::ops::{mask, sext, Ctx};
use crate::exec::R;

pub(super) fn handles(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq | Paddsb | Paddsw | Paddusb | Paddusw
            | Psubsb | Psubsw | Psubusb | Psubusw | Pmullw | Pmulhw | Pmulhuw | Pmulld | Pmuludq | Pmuldq
            | Pmaddwd | Pmaddubsw | Pmulhrsw | Psadbw | Pavgb | Pavgw | Pminub | Pmaxub | Pminsw | Pmaxsw
            | Pminsb | Pmaxsb | Pminuw | Pmaxuw | Pminsd | Pmaxsd | Pminud | Pmaxud | Pcmpeqb | Pcmpeqw
            | Pcmpeqd | Pcmpeqq | Pcmpgtb | Pcmpgtw | Pcmpgtd | Pcmpgtq | Pand | Pandn | Por | Pxor | Andps
            | Andpd | Andnps | Andnpd | Orps | Orpd | Xorps | Xorpd | Packsswb | Packssdw | Packuswb
            | Packusdw | Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq | Punpckhbw | Punpckhwd | Punpckhdq
            | Punpckhqdq | Unpcklps | Unpckhps | Unpcklpd | Unpckhpd | Psignb | Psignw | Psignd | Pabsb
            | Pabsw | Pabsd | Phaddw | Phaddd | Phaddsw | Phsubw | Phsubd | Phsubsw | Pshufb | Palignr
            | Pshufd | Pshuflw | Pshufhw | Pshufw | Shufps | Shufpd | Psllw | Pslld | Psllq | Psrlw | Psrld
            | Psrlq | Psraw | Psrad | Pslldq | Psrldq | Pmovmskb | Movmskps | Movmskpd | Pextrb | Pextrw
            | Pextrd | Pextrq | Pinsrb | Pinsrw | Pinsrd | Pinsrq | Extractps | Insertps | Pblendw
            | Pblendvb | Blendps | Blendpd | Blendvps | Blendvpd | Pmovsxbw | Pmovsxbd | Pmovsxbq
            | Pmovsxwd | Pmovsxwq | Pmovsxdq | Pmovzxbw | Pmovzxbd | Pmovzxbq | Pmovzxwd | Pmovzxwq
            | Pmovzxdq | Ptest | Phminposuw | Mpsadbw
    )
}

#[inline]
fn s(v: u64, size: usize) -> i64 {
    sext(v, size) as i64
}

#[inline]
fn sat_s(v: i64, size: usize) -> u64 {
    let bits = size * 8;
    let max = (1i64 << (bits - 1)) - 1;
    let min = -(1i64 << (bits - 1));
    (v.clamp(min, max) as u64) & mask(size)
}

#[inline]
fn sat_u(v: i64, size: usize) -> u64 {
    v.clamp(0, mask(size) as i64) as u64
}

/// Interleave lanes from the low (`hi == false`) or high halves.
fn unpack(a: u128, b: u128, size: usize, width: usize, hi: bool) -> u128 {
    let n = width / size;
    let base = if hi { n / 2 } else { 0 };
    let mut r = 0u128;
    for k in 0..n / 2 {
        set_lane(&mut r, size, 2 * k, lane(a, size, base + k));
        set_lane(&mut r, size, 2 * k + 1, lane(b, size, base + k));
    }
    r
}

/// Narrow lanes of `a` then `b` from `size` to `size / 2` with `f`.
fn pack(a: u128, b: u128, size: usize, width: usize, f: impl Fn(i64) -> u64) -> u128 {
    let n = width / size;
    let mut r = 0u128;
    for k in 0..n {
        set_lane(&mut r, size / 2, k, f(s(lane(a, size, k), size)));
        set_lane(&mut r, size / 2, n + k, f(s(lane(b, size, k), size)));
    }
    r
}

/// Horizontal pairwise op: low half from `a`, high half from `b`.
fn horiz(a: u128, b: u128, size: usize, width: usize, f: impl Fn(u64, u64) -> u64) -> u128 {
    let n = width / size;
    let mut r = 0u128;
    for k in 0..n / 2 {
        set_lane(&mut r, size, k, f(lane(a, size, 2 * k), lane(a, size, 2 * k + 1)));
        set_lane(&mut r, size, n / 2 + k, f(lane(b, size, 2 * k), lane(b, size, 2 * k + 1)));
    }
    r
}

/// Shift count of a PSxx instruction: an immediate, or the low 64 bits of
/// the source operand.
fn shift_count(x: &Ctx, b: u128) -> u64 {
    match x.i.op_kind(1) {
        OpKind::Immediate8 => x.i.immediate8() as u64,
        _ => b as u64,
    }
}

fn shift(a: u128, count: u64, size: usize, width: usize, m: Mnemonic) -> u128 {
    use Mnemonic::*;
    let bits = (size * 8) as u64;
    match m {
        Psllw | Pslld | Psllq => {
            if count >= bits {
                0
            } else {
                map1(a, size, width, |v| v << count)
            }
        }
        Psrlw | Psrld | Psrlq => {
            if count >= bits {
                0
            } else {
                map1(a, size, width, |v| v >> count)
            }
        }
        _ => {
            let c = count.min(bits - 1);
            map1(a, size, width, |v| (s(v, size) >> c) as u64)
        }
    }
}

fn pmovx(a: u128, from: usize, to: usize, signed: bool) -> u128 {
    let mut r = 0u128;
    for k in 0..16 / to {
        let v = lane(a, from, k);
        set_lane(&mut r, to, k, if signed { sext(v, from) } else { v });
    }
    r
}

pub(super) fn exec(x: &mut Ctx, m: Mnemonic) -> R {
    use Mnemonic::*;
    let w = x.vwidth(0).clamp(8, 16);
    match m {
        // ── Extract / insert / mask moves (GPR destinations) ─────────────
        Pmovmskb | Movmskps | Movmskpd => {
            let a = x.vread(1)?;
            let size = match m {
                Pmovmskb => 1,
                Movmskps => 4,
                _ => 8,
            };
            let src_w = x.vwidth(1);
            let mut r = 0u64;
            for k in 0..src_w / size {
                r |= (lane(a, size, k) >> (size * 8 - 1)) << k;
            }
            return x.vwrite(0, r as u128);
        }
        Pextrb | Pextrw | Pextrd | Pextrq | Extractps => {
            let a = x.vread(1)?;
            let size = match m {
                Pextrb => 1,
                Pextrw => 2,
                Pextrd | Extractps => 4,
                _ => 8,
            };
            let n = x.vwidth(1) / size;
            let k = (x.i.immediate8() as usize) & (n - 1);
            return x.vwrite(0, lane(a, size, k) as u128);
        }
        Pinsrb | Pinsrw | Pinsrd | Pinsrq => {
            let size = match m {
                Pinsrb => 1,
                Pinsrw => 2,
                Pinsrd => 4,
                _ => 8,
            };
            let mut a = x.vread(0)?;
            let v = x.vread(1)? as u64;
            let k = (x.i.immediate8() as usize) & (w / size - 1);
            set_lane(&mut a, size, k, v);
            return x.vwrite(0, a);
        }
        Insertps => {
            let mut a = x.vread(0)?;
            let imm = x.i.immediate8();
            let v = if x.i.op_kind(1) == OpKind::Memory {
                x.vread(1)? as u32 as u64
            } else {
                lane(x.vread(1)?, 4, (imm >> 6) as usize & 3)
            };
            set_lane(&mut a, 4, (imm >> 4) as usize & 3, v);
            for k in 0..4 {
                if imm & (1 << k) != 0 {
                    set_lane(&mut a, 4, k, 0);
                }
            }
            return x.vwrite(0, a);
        }
        Ptest => {
            let a = x.vread(0)?;
            let b = x.vread(1)?;
            let mut f = x.c.rflags & !(CF | PF | AF | ZF | SF | OF);
            if a & b == 0 {
                f |= ZF;
            }
            if !a & b == 0 {
                f |= CF;
            }
            x.c.rflags = f;
            return Ok(());
        }
        _ => {}
    }

    let a = x.vread(0)?;
    let b = x.vread(1)?;
    let wm = width_mask(w);
    let r: u128 = match m {
        Paddb => map2(a, b, 1, w, u64::wrapping_add),
        Paddw => map2(a, b, 2, w, u64::wrapping_add),
        Paddd => map2(a, b, 4, w, u64::wrapping_add),
        Paddq => map2(a, b, 8, w, u64::wrapping_add),
        Psubb => map2(a, b, 1, w, u64::wrapping_sub),
        Psubw => map2(a, b, 2, w, u64::wrapping_sub),
        Psubd => map2(a, b, 4, w, u64::wrapping_sub),
        Psubq => map2(a, b, 8, w, u64::wrapping_sub),
        Paddsb => map2(a, b, 1, w, |p, q| sat_s(s(p, 1) + s(q, 1), 1)),
        Paddsw => map2(a, b, 2, w, |p, q| sat_s(s(p, 2) + s(q, 2), 2)),
        Psubsb => map2(a, b, 1, w, |p, q| sat_s(s(p, 1) - s(q, 1), 1)),
        Psubsw => map2(a, b, 2, w, |p, q| sat_s(s(p, 2) - s(q, 2), 2)),
        Paddusb => map2(a, b, 1, w, |p, q| sat_u(p as i64 + q as i64, 1)),
        Paddusw => map2(a, b, 2, w, |p, q| sat_u(p as i64 + q as i64, 2)),
        Psubusb => map2(a, b, 1, w, |p, q| sat_u(p as i64 - q as i64, 1)),
        Psubusw => map2(a, b, 2, w, |p, q| sat_u(p as i64 - q as i64, 2)),
        Pmullw => map2(a, b, 2, w, |p, q| p.wrapping_mul(q)),
        Pmulld => map2(a, b, 4, w, |p, q| p.wrapping_mul(q)),
        Pmulhw => map2(a, b, 2, w, |p, q| ((s(p, 2) * s(q, 2)) >> 16) as u64),
        Pmulhuw => map2(a, b, 2, w, |p, q| (p * q) >> 16),
        Pmulhrsw => map2(a, b, 2, w, |p, q| ((((s(p, 2) * s(q, 2)) >> 14) + 1) >> 1) as u64),
        Pmuludq => map2(a, b, 8, w, |p, q| (p & 0xFFFF_FFFF).wrapping_mul(q & 0xFFFF_FFFF)),
        Pmuldq => map2(a, b, 8, w, |p, q| (s(p, 4).wrapping_mul(s(q, 4))) as u64),
        Pmaddwd => {
            let mut r = 0u128;
            for k in 0..w / 4 {
                let lo = s(lane(a, 2, 2 * k), 2) * s(lane(b, 2, 2 * k), 2);
                let hi = s(lane(a, 2, 2 * k + 1), 2) * s(lane(b, 2, 2 * k + 1), 2);
                set_lane(&mut r, 4, k, lo.wrapping_add(hi) as u64);
            }
            r
        }
        Pmaddubsw => {
            let mut r = 0u128;
            for k in 0..w / 2 {
                let lo = lane(a, 1, 2 * k) as i64 * s(lane(b, 1, 2 * k), 1);
                let hi = lane(a, 1, 2 * k + 1) as i64 * s(lane(b, 1, 2 * k + 1), 1);
                set_lane(&mut r, 2, k, sat_s(lo + hi, 2));
            }
            r
        }
        Psadbw => {
            let mut r = 0u128;
            for q in 0..w / 8 {
                let mut sum = 0u64;
                for k in 0..8 {
                    let i = q * 8 + k;
                    sum += lane(a, 1, i).abs_diff(lane(b, 1, i));
                }
                set_lane(&mut r, 8, q, sum);
            }
            r
        }
        Pavgb => map2(a, b, 1, w, |p, q| (p + q + 1) >> 1),
        Pavgw => map2(a, b, 2, w, |p, q| (p + q + 1) >> 1),
        Pminub => map2(a, b, 1, w, u64::min),
        Pmaxub => map2(a, b, 1, w, u64::max),
        Pminuw => map2(a, b, 2, w, u64::min),
        Pmaxuw => map2(a, b, 2, w, u64::max),
        Pminud => map2(a, b, 4, w, u64::min),
        Pmaxud => map2(a, b, 4, w, u64::max),
        Pminsb => map2(a, b, 1, w, |p, q| if s(p, 1) < s(q, 1) { p } else { q }),
        Pmaxsb => map2(a, b, 1, w, |p, q| if s(p, 1) > s(q, 1) { p } else { q }),
        Pminsw => map2(a, b, 2, w, |p, q| if s(p, 2) < s(q, 2) { p } else { q }),
        Pmaxsw => map2(a, b, 2, w, |p, q| if s(p, 2) > s(q, 2) { p } else { q }),
        Pminsd => map2(a, b, 4, w, |p, q| if s(p, 4) < s(q, 4) { p } else { q }),
        Pmaxsd => map2(a, b, 4, w, |p, q| if s(p, 4) > s(q, 4) { p } else { q }),
        Pcmpeqb => map2(a, b, 1, w, |p, q| if p == q { u64::MAX } else { 0 }),
        Pcmpeqw => map2(a, b, 2, w, |p, q| if p == q { u64::MAX } else { 0 }),
        Pcmpeqd => map2(a, b, 4, w, |p, q| if p == q { u64::MAX } else { 0 }),
        Pcmpeqq => map2(a, b, 8, w, |p, q| if p == q { u64::MAX } else { 0 }),
        Pcmpgtb => map2(a, b, 1, w, |p, q| if s(p, 1) > s(q, 1) { u64::MAX } else { 0 }),
        Pcmpgtw => map2(a, b, 2, w, |p, q| if s(p, 2) > s(q, 2) { u64::MAX } else { 0 }),
        Pcmpgtd => map2(a, b, 4, w, |p, q| if s(p, 4) > s(q, 4) { u64::MAX } else { 0 }),
        Pcmpgtq => map2(a, b, 8, w, |p, q| if (p as i64) > (q as i64) { u64::MAX } else { 0 }),
        Pand | Andps | Andpd => a & b,
        Pandn | Andnps | Andnpd => !a & b & wm,
        Por | Orps | Orpd => a | b,
        Pxor | Xorps | Xorpd => a ^ b,
        Packsswb => pack(a, b, 2, w, |v| sat_s(v, 1)),
        Packssdw => pack(a, b, 4, w, |v| sat_s(v, 2)),
        Packuswb => pack(a, b, 2, w, |v| sat_u(v, 1)),
        Packusdw => pack(a, b, 4, w, |v| sat_u(v, 2)),
        Punpcklbw => unpack(a, b, 1, w, false),
        Punpcklwd => unpack(a, b, 2, w, false),
        Punpckldq | Unpcklps => unpack(a, b, 4, w, false),
        Punpcklqdq | Unpcklpd => unpack(a, b, 8, w, false),
        Punpckhbw => unpack(a, b, 1, w, true),
        Punpckhwd => unpack(a, b, 2, w, true),
        Punpckhdq | Unpckhps => unpack(a, b, 4, w, true),
        Punpckhqdq | Unpckhpd => unpack(a, b, 8, w, true),
        Psignb | Psignw | Psignd => {
            let size = match m {
                Psignb => 1,
                Psignw => 2,
                _ => 4,
            };
            map2(a, b, size, w, |p, q| match s(q, size) {
                0 => 0,
                n if n < 0 => p.wrapping_neg(),
                _ => p,
            })
        }
        Pabsb => map1(b, 1, w, |v| s(v, 1).unsigned_abs()),
        Pabsw => map1(b, 2, w, |v| s(v, 2).unsigned_abs()),
        Pabsd => map1(b, 4, w, |v| s(v, 4).unsigned_abs()),
        Phaddw => horiz(a, b, 2, w, u64::wrapping_add),
        Phaddd => horiz(a, b, 4, w, u64::wrapping_add),
        Phsubw => horiz(a, b, 2, w, u64::wrapping_sub),
        Phsubd => horiz(a, b, 4, w, u64::wrapping_sub),
        Phaddsw => horiz(a, b, 2, w, |p, q| sat_s(s(p, 2) + s(q, 2), 2)),
        Phsubsw => horiz(a, b, 2, w, |p, q| sat_s(s(p, 2) - s(q, 2), 2)),
        Pshufb => {
            let mut r = 0u128;
            for k in 0..w {
                let idx = lane(b, 1, k);
                if idx & 0x80 == 0 {
                    set_lane(&mut r, 1, k, lane(a, 1, idx as usize & (w - 1)));
                }
            }
            r
        }
        Palignr => {
            let sh = x.i.immediate8() as usize;
            let mut r = 0u128;
            for k in 0..w {
                let i = k + sh;
                let v = if i < w {
                    lane(b, 1, i)
                } else if i < 2 * w {
                    lane(a, 1, i - w)
                } else {
                    0
                };
                set_lane(&mut r, 1, k, v);
            }
            r
        }
        Pshufd => {
            let imm = x.i.immediate8() as usize;
            let mut r = 0u128;
            for k in 0..4 {
                set_lane(&mut r, 4, k, lane(b, 4, (imm >> (2 * k)) & 3));
            }
            r
        }
        Pshufw | Pshuflw | Pshufhw => {
            let imm = x.i.immediate8() as usize;
            let base = if m == Pshufhw { 4 } else { 0 };
            let mut r = b;
            for k in 0..4 {
                set_lane(&mut r, 2, base + k, lane(b, 2, base + ((imm >> (2 * k)) & 3)));
            }
            r & wm
        }
        Shufps => {
            let imm = x.i.immediate8() as usize;
            let mut r = 0u128;
            set_lane(&mut r, 4, 0, lane(a, 4, imm & 3));
            set_lane(&mut r, 4, 1, lane(a, 4, (imm >> 2) & 3));
            set_lane(&mut r, 4, 2, lane(b, 4, (imm >> 4) & 3));
            set_lane(&mut r, 4, 3, lane(b, 4, (imm >> 6) & 3));
            r
        }
        Shufpd => {
            let imm = x.i.immediate8() as usize;
            let mut r = 0u128;
            set_lane(&mut r, 8, 0, lane(a, 8, imm & 1));
            set_lane(&mut r, 8, 1, lane(b, 8, (imm >> 1) & 1));
            r
        }
        Psllw | Psrlw | Psraw => shift(a, shift_count(x, b), 2, w, m),
        Pslld | Psrld | Psrad => shift(a, shift_count(x, b), 4, w, m),
        Psllq | Psrlq => shift(a, shift_count(x, b), 8, w, m),
        Pslldq => {
            let n = x.i.immediate8() as u32;
            if n > 15 {
                0
            } else {
                a << (n * 8)
            }
        }
        Psrldq => {
            let n = x.i.immediate8() as u32;
            if n > 15 {
                0
            } else {
                a >> (n * 8)
            }
        }
        Pblendw => {
            let imm = x.i.immediate8() as usize;
            let mut r = a;
            for k in 0..8 {
                if imm & (1 << k) != 0 {
                    set_lane(&mut r, 2, k, lane(b, 2, k));
                }
            }
            r
        }
        Blendps | Blendpd => {
            let size = if m == Blendps { 4 } else { 8 };
            let imm = x.i.immediate8() as usize;
            let mut r = a;
            for k in 0..16 / size {
                if imm & (1 << k) != 0 {
                    set_lane(&mut r, size, k, lane(b, size, k));
                }
            }
            r
        }
        Pblendvb | Blendvps | Blendvpd => {
            let size = match m {
                Pblendvb => 1,
                Blendvps => 4,
                _ => 8,
            };
            let sel = x.c.xmm[0];
            let mut r = a;
            for k in 0..16 / size {
                if lane(sel, size, k) >> (size * 8 - 1) != 0 {
                    set_lane(&mut r, size, k, lane(b, size, k));
                }
            }
            r
        }
        Pmovsxbw => pmovx(b, 1, 2, true),
        Pmovsxbd => pmovx(b, 1, 4, true),
        Pmovsxbq => pmovx(b, 1, 8, true),
        Pmovsxwd => pmovx(b, 2, 4, true),
        Pmovsxwq => pmovx(b, 2, 8, true),
        Pmovsxdq => pmovx(b, 4, 8, true),
        Pmovzxbw => pmovx(b, 1, 2, false),
        Pmovzxbd => pmovx(b, 1, 4, false),
        Pmovzxbq => pmovx(b, 1, 8, false),
        Pmovzxwd => pmovx(b, 2, 4, false),
        Pmovzxwq => pmovx(b, 2, 8, false),
        Pmovzxdq => pmovx(b, 4, 8, false),
        Phminposuw => {
            let (mut min, mut idx) = (lane(b, 2, 0), 0u64);
            for k in 1..8 {
                let v = lane(b, 2, k);
                if v < min {
                    min = v;
                    idx = k as u64;
                }
            }
            (min | (idx << 16)) as u128
        }
        Mpsadbw => {
            let imm = x.i.immediate8() as usize;
            let blk1 = ((imm >> 2) & 1) * 4;
            let blk2 = (imm & 3) * 4;
            let mut r = 0u128;
            for i in 0..8 {
                let mut sum = 0u64;
                for k in 0..4 {
                    sum += lane(a, 1, blk1 + i + k).abs_diff(lane(b, 1, blk2 + k));
                }
                set_lane(&mut r, 2, i, sum);
            }
            r
        }
        _ => unreachable!("{m:?}"),
    };
    x.vwrite(0, r & wm)
}
