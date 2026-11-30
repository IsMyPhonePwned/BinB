//! AArch64 / AArch32 architectural state.

use serde::Serialize;

/// Execution mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Mode {
    AArch64,
    /// AArch32 (ARM/Thumb) user-mode subset.
    AArch32,
}

/// Indices into [`Cpu::x`]. X0–X30 live at 0–30; index 31 stores SP_EL0 / SP.
pub mod reg {
    pub const SP: usize = 31;
    pub const LR: usize = 30;
    pub const FP: usize = 29;
}

/// NZCV / PSTATE flag bits (stored in [`Cpu::pstate`]).
pub const N: u64 = 1 << 31;
pub const Z: u64 = 1 << 30;
pub const C: u64 = 1 << 29;
pub const V: u64 = 1 << 28;

/// Maximum SVE vector length in bytes we soft-emulate (VL = 128 bits by default).
pub const SVE_VL_MAX: usize = 256; // up to 2048-bit architectural max soft-capped
pub const SVE_VL_DEFAULT: usize = 16; // 128-bit VL

/// Local exclusive monitor (single-PE user-mode).
#[derive(Clone, Debug, Default, Serialize)]
pub struct ExclusiveMonitor {
    pub valid: bool,
    pub addr: u64,
    pub size: u8,
    /// Bumped on successful exclusive load; STXR checks this generation.
    pub tag: u64,
}

/// Full user-mode register file (AArch64 + extensions).
#[derive(Clone, Serialize)]
pub struct Cpu {
    pub mode: Mode,
    /// X0–X30 at `[0..30]`; SP at `[31]`. In AArch32, low halves are R0–R14/SP.
    pub x: [u64; 32],
    pub pc: u64,
    /// NZCV in the architectural bit positions (N=31 … V=28); also holds AArch32 CPSR NZCV.
    pub pstate: u64,
    /// V0–V31 / Q/D/S/H/B (also lower bits of Z0–Z31 when SVE VL≤128).
    pub v: [u128; 32],
    pub fpcr: u32,
    pub fpsr: u32,
    /// `TPIDR_EL0`.
    pub tpidr_el0: u64,
    pub icount: u64,

    // ── Exclusive monitor ──────────────────────────────────────────────
    pub exclusive: ExclusiveMonitor,

    // ── Pointer authentication keys (APIA/B, APDA/B, APGA) ─────────────
    pub apia_key: [u64; 2],
    pub apib_key: [u64; 2],
    pub apda_key: [u64; 2],
    pub apdb_key: [u64; 2],
    pub apga_key: [u64; 2],

    // ── MTE ────────────────────────────────────────────────────────────
    /// `TCO` — Tag Check Override (PSTATE.TCO).
    pub tco: bool,
    /// `RGSR_EL1`-ish random tag seed (user soft model).
    pub mte_seed: u64,
    /// Whether tag checks are enforced on tagged accesses.
    pub mte_enabled: bool,

    // ── SVE / SME ──────────────────────────────────────────────────────
    /// Current SVE vector length in bytes (multiple of 16, ≤ [`SVE_VL_MAX`]).
    pub sve_vl: usize,
    /// Z0–Z31: each VL bytes (stored densely; only `sve_vl` bytes live).
    #[serde(skip)]
    pub z: [[u8; SVE_VL_MAX]; 32],
    /// P0–P15 predicate registers (VL/8 bytes each, soft-capped).
    #[serde(skip)]
    pub p: [[u8; SVE_VL_MAX / 8]; 16],
    /// FFR (first-fault register), same width as a predicate.
    #[serde(skip)]
    pub ffr: [u8; SVE_VL_MAX / 8],
    /// SME ZA array enabled / tile state (soft: one VL×VL byte tile).
    pub sme_enabled: bool,
    #[serde(skip)]
    pub za: Vec<u8>,

    // ── AArch32 extras ─────────────────────────────────────────────────
    /// Thumb bit (CPSR.T) when in [`Mode::AArch32`].
    pub thumb: bool,
    /// SPSR (user soft model — one bank).
    pub spsr: u64,
}

impl Mode {
    /// 64 for AArch64, 32 for AArch32.
    pub fn bitness(self) -> u32 {
        match self {
            Mode::AArch64 => 64,
            Mode::AArch32 => 32,
        }
    }
}

impl Cpu {
    /// Multi-line register dump for debugging / Python `dump()`.
    pub fn dump(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "mode={} pc={:#x} pstate={:#010x} icount={}\n",
            match self.mode {
                Mode::AArch64 => "AArch64",
                Mode::AArch32 => "AArch32",
            },
            self.pc,
            self.pstate,
            self.icount
        ));
        for i in 0..31 {
            if i % 4 == 0 && i != 0 {
                s.push('\n');
            }
            s.push_str(&format!("x{i:<2}={:#018x}  ", self.x[i]));
        }
        s.push_str(&format!("\nsp ={:#018x}\n", self.x[reg::SP]));
        s
    }

    pub fn new(mode: Mode) -> Self {
        let thumb = matches!(mode, Mode::AArch32);
        Self {
            mode,
            x: [0; 32],
            pc: 0,
            pstate: 0,
            v: [0; 32],
            fpcr: 0,
            fpsr: 0,
            tpidr_el0: 0,
            icount: 0,
            exclusive: ExclusiveMonitor::default(),
            apia_key: [0; 2],
            apib_key: [0; 2],
            apda_key: [0; 2],
            apdb_key: [0; 2],
            apga_key: [0; 2],
            tco: false,
            mte_seed: 1,
            mte_enabled: false,
            sve_vl: SVE_VL_DEFAULT,
            z: [[0; SVE_VL_MAX]; 32],
            p: [[0; SVE_VL_MAX / 8]; 16],
            ffr: [0; SVE_VL_MAX / 8],
            sme_enabled: false,
            za: Vec::new(),
            thumb,
            spsr: 0,
        }
    }

    #[inline]
    pub fn sp(&self) -> u64 {
        self.x[reg::SP]
    }

    #[inline]
    pub fn set_sp(&mut self, val: u64) {
        self.x[reg::SP] = val;
    }

    #[inline]
    pub fn clrex(&mut self) {
        self.exclusive.valid = false;
    }

    #[inline]
    pub fn mark_exclusive(&mut self, addr: u64, size: u8) {
        self.exclusive.valid = true;
        self.exclusive.addr = addr;
        self.exclusive.size = size;
        self.exclusive.tag = self.exclusive.tag.wrapping_add(1);
    }

    /// Returns `true` if the exclusive store may succeed (and clears the monitor).
    pub fn check_exclusive(&mut self, addr: u64, size: u8) -> bool {
        let ok = self.exclusive.valid
            && self.exclusive.addr == addr
            && self.exclusive.size == size;
        self.exclusive.valid = false;
        ok
    }

    /// Sync low 16 bytes of Z[n] from V[n] (when VL≥16).
    pub fn sync_z_from_v(&mut self, n: usize) {
        let bytes = self.v[n].to_le_bytes();
        let n = n & 31;
        self.z[n][..16].copy_from_slice(&bytes);
    }

    /// Sync V[n] from low 16 bytes of Z[n].
    pub fn sync_v_from_z(&mut self, n: usize) {
        let n = n & 31;
        let mut b = [0u8; 16];
        b.copy_from_slice(&self.z[n][..16]);
        self.v[n] = u128::from_le_bytes(b);
    }

    #[inline]
    pub fn arm64_n(&self) -> bool {
        self.pstate & N != 0
    }
    #[inline]
    pub fn arm64_z(&self) -> bool {
        self.pstate & Z != 0
    }
    #[inline]
    pub fn arm64_c(&self) -> bool {
        self.pstate & C != 0
    }
    #[inline]
    pub fn arm64_v(&self) -> bool {
        self.pstate & V != 0
    }

    #[inline]
    pub fn arm64_set_nzcv_64(&mut self, result: u64, carry: bool, overflow: bool) {
        let mut f = 0u64;
        if (result as i64) < 0 {
            f |= N;
        }
        if result == 0 {
            f |= Z;
        }
        if carry {
            f |= C;
        }
        if overflow {
            f |= V;
        }
        self.pstate = f;
    }

    #[inline]
    pub fn arm64_set_nzcv_32(&mut self, result: u32, carry: bool, overflow: bool) {
        let mut f = 0u64;
        if (result as i32) < 0 {
            f |= N;
        }
        if result == 0 {
            f |= Z;
        }
        if carry {
            f |= C;
        }
        if overflow {
            f |= V;
        }
        self.pstate = f;
    }

    #[inline]
    pub fn set_nzcv_fp(&mut self, n: bool, z: bool, c: bool, v: bool) {
        let mut f = 0u64;
        if n {
            f |= N;
        }
        if z {
            f |= Z;
        }
        if c {
            f |= C;
        }
        if v {
            f |= V;
        }
        self.pstate = f;
    }

    #[inline]
    pub fn fp_rmode(&self) -> u32 {
        (self.fpcr >> 22) & 3
    }

    /// FPCR exception enable bits (IDE/IXE/UFE/OFE/DZE/IOE) — bits [15:8] loosely.
    #[inline]
    pub fn fp_trap_enabled(&self, fpsr_bit: u32) -> bool {
        // Map FPSR sticky bit index → FPCR enable (ARM: IOC→IOE etc. at FPCR[8+]).
        let enable = 1u32 << (8 + fpsr_bit);
        self.fpcr & enable != 0
    }
}
