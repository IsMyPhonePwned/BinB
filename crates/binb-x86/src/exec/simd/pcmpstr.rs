//! SSE4.2 packed string comparisons: PCMPESTRI/M, PCMPISTRI/M.

use iced_x86::Mnemonic;

use super::{lane, set_lane};
use crate::cpu::{AF, CF, OF, PF, SF, ZF};
use crate::exec::ops::{sext, Ctx};
use crate::exec::R;

pub(super) fn handles(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(m, Pcmpestri | Pcmpestri64 | Pcmpestrm | Pcmpestrm64 | Pcmpistri | Pcmpistrm)
}

/// Explicit length: |reg| saturated to `n` elements.
fn explicit_len(v: u64, wide: bool, n: usize) -> usize {
    let v = if wide { v as i64 } else { v as u32 as i32 as i64 };
    (v.unsigned_abs()).min(n as u64) as usize
}

fn implicit_len(v: u128, size: usize, n: usize) -> usize {
    (0..n).find(|&k| lane(v, size, k) == 0).unwrap_or(n)
}

/// Core of all four instructions: returns IntRes2 (one bit per element).
pub(crate) fn compute(a: u128, b: u128, la: usize, lb: usize, imm: u8) -> u32 {
    let size = if imm & 1 != 0 { 2 } else { 1 };
    let n = 16 / size;
    let signed = imm & 2 != 0;
    let elem = |v: u128, k: usize| -> i64 {
        let e = lane(v, size, k);
        if signed {
            sext(e, size) as i64
        } else {
            e as i64
        }
    };
    let agg = (imm >> 2) & 3;
    let full = (1u32 << n) - 1;
    let mut res1 = 0u32;
    match agg {
        // Equal any: is b[j] one of the valid a[i]?
        0 => {
            for j in 0..lb {
                if (0..la).any(|i| elem(a, i) == elem(b, j)) {
                    res1 |= 1 << j;
                }
            }
        }
        // Ranges: a holds (lo, hi) pairs.
        1 => {
            for j in 0..lb {
                let bj = elem(b, j);
                let mut hit = false;
                let mut i = 0;
                while i + 1 < n {
                    let lo_ok = i < la && elem(a, i) <= bj;
                    let hi_ok = i + 1 < la && elem(a, i + 1) >= bj;
                    hit |= lo_ok && hi_ok;
                    i += 2;
                }
                if hit {
                    res1 |= 1 << j;
                }
            }
        }
        // Equal each: element-wise string compare.
        2 => {
            for j in 0..n {
                let (va, vb) = (j < la, j < lb);
                let r = match (va, vb) {
                    (false, false) => true,
                    (true, true) => elem(a, j) == elem(b, j),
                    _ => false,
                };
                if r {
                    res1 |= 1 << j;
                }
            }
        }
        // Equal ordered: substring search of a in b.
        _ => {
            for j in 0..n {
                let mut r = true;
                for i in 0..n - j {
                    let k = i + j;
                    let ok = match (i < la, k < lb) {
                        (false, _) => true,
                        (true, false) => false,
                        (true, true) => elem(a, i) == elem(b, k),
                    };
                    if !ok {
                        r = false;
                        break;
                    }
                }
                if r {
                    res1 |= 1 << j;
                }
            }
        }
    }
    match (imm >> 4) & 3 {
        1 => !res1 & full,
        3 => {
            let valid = if lb >= 32 { u32::MAX } else { (1u32 << lb) - 1 };
            (res1 ^ valid) & full
        }
        _ => res1,
    }
}

pub(super) fn exec(x: &mut Ctx, m: Mnemonic) -> R {
    use Mnemonic::*;
    let imm = x.i.immediate8();
    let size = if imm & 1 != 0 { 2 } else { 1 };
    let n = 16 / size;
    let a = x.vread(0)?;
    let b = x.vread(1)?;
    let (la, lb) = match m {
        Pcmpistri | Pcmpistrm => (implicit_len(a, size, n), implicit_len(b, size, n)),
        _ => {
            let wide = matches!(m, Pcmpestri64 | Pcmpestrm64);
            (explicit_len(x.c.gpr[0], wide, n), explicit_len(x.c.gpr[2], wide, n))
        }
    };
    let res = compute(a, b, la, lb, imm);

    match m {
        Pcmpestri | Pcmpestri64 | Pcmpistri => {
            let idx = if res == 0 {
                n as u64
            } else if imm & 0x40 != 0 {
                31 - res.leading_zeros() as u64
            } else {
                res.trailing_zeros() as u64
            };
            x.c.gpr[1] = idx;
        }
        _ => {
            x.c.xmm[0] = if imm & 0x40 != 0 {
                let mut v = 0u128;
                for k in 0..n {
                    if res & (1 << k) != 0 {
                        set_lane(&mut v, size, k, u64::MAX);
                    }
                }
                v
            } else {
                res as u128
            };
        }
    }

    let mut f = x.c.rflags & !(CF | PF | AF | ZF | SF | OF);
    if res != 0 {
        f |= CF;
    }
    if lb < n {
        f |= ZF;
    }
    if la < n {
        f |= SF;
    }
    if res & 1 != 0 {
        f |= OF;
    }
    x.c.rflags = f;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(bytes: &[u8]) -> u128 {
        let mut b = [0u8; 16];
        b[..bytes.len()].copy_from_slice(bytes);
        u128::from_le_bytes(b)
    }

    #[test]
    fn strlen_style_equal_each_against_zero() {
        // pcmpistri with "equal each, negative masked": first byte that differs.
        let a = s(b"hello");
        let b = s(b"help!");
        let r = compute(a, b, 5, 5, 0b0001_1000);
        assert_eq!(r.trailing_zeros(), 3);
    }

    #[test]
    fn equal_any_finds_delimiter() {
        let set = s(b",;");
        let text = s(b"abc;def");
        assert_eq!(compute(set, text, 2, 7, 0b0000_0000), 1 << 3);
    }

    #[test]
    fn ranges_match_lowercase() {
        let range = s(b"az");
        let text = s(b"aB c");
        assert_eq!(compute(range, text, 2, 4, 0b0000_0100), 0b1001);
    }

    #[test]
    fn equal_ordered_substring() {
        let needle = s(b"lo");
        let hay = s(b"hello world");
        let r = compute(needle, hay, 2, 11, 0b0000_1100);
        assert_eq!(r.trailing_zeros(), 3);
    }
}
