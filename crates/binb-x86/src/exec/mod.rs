//! Instruction decode, caching and dispatch.

mod alu;
mod bits;
mod ctrl;
mod flags;
mod mov;
mod ops;
mod shift;
mod simd;
mod string;
mod system;
mod x87;

use std::collections::HashMap;

use binb_mem::{Access, Fault, FaultKind, Memory, PAGE_SHIFT};
use iced_x86::{CpuidFeature, Decoder, DecoderOptions, EncodingKind, Instruction, Mnemonic};

use crate::cpu::{Cpu, Mode};
use crate::cpuid::CpuidModel;
use crate::exception::{Event, Exception};

pub(crate) use ops::Ctx;

pub(crate) type R<T = ()> = Result<T, Exception>;

// ── Decoded-instruction cache ───────────────────────────────────────────────

#[derive(Clone, Copy)]
struct Decoded {
    instr: Instruction,
    /// The instruction is valid in this mode and its CPUID features are
    /// enabled in the CPU model.
    allowed: bool,
}

/// Per-page cache of decoded instructions, invalidated through the memory's
/// dirty-code tracking.
#[derive(Clone, Default)]
pub(crate) struct ICache {
    pages: HashMap<u64, HashMap<u16, Decoded>>,
}

impl ICache {
    pub(crate) fn clear(&mut self) {
        self.pages.clear();
    }

    fn invalidate(&mut self, mem: &mut Memory) {
        for pn in mem.take_dirty_code() {
            self.pages.remove(&pn);
            // Instructions that start on the previous page may extend into it.
            self.pages.remove(&pn.wrapping_sub(1));
        }
    }
}

fn feature_enabled(model: &CpuidModel, mode: Mode, f: CpuidFeature) -> bool {
    use CpuidFeature as F;
    match f {
        F::INTEL8086 | F::INTEL8086_ONLY | F::INTEL186 | F::INTEL286 | F::INTEL386 | F::INTEL486 => true,
        F::FPU | F::FPU287 | F::FPU387 | F::CMOV | F::CX8 | F::FXSR | F::MMX | F::SSE | F::SSE2 => true,
        F::CPUID | F::TSC | F::CLFSH | F::MULTIBYTENOP | F::PAUSE | F::PREFETCHW => true,
        // ENDBR32/64 and RDSSP live in the NOP space when CET is disabled.
        F::CET_IBT | F::CET_SS => true,
        F::X64 => mode == Mode::Bits64,
        F::SSE3 => model.sse3,
        F::SSSE3 => model.ssse3,
        F::SSE4_1 => model.sse4_1,
        F::SSE4_2 => model.sse4_2,
        F::POPCNT => model.popcnt,
        F::CMPXCHG16B => model.cx16,
        F::MOVBE => model.movbe,
        F::BMI1 => model.bmi1,
        F::BMI2 => model.bmi2,
        F::LZCNT => true, // decoded as BSR when the model lacks LZCNT
        F::SYSCALL => mode == Mode::Bits64,
        F::SEP => true,
        _ => false,
    }
}

fn is_allowed(model: &CpuidModel, mode: Mode, i: &Instruction) -> bool {
    if i.is_invalid() {
        return false;
    }
    match i.encoding() {
        EncodingKind::Legacy => {}
        EncodingKind::VEX => {
            // Only the GPR-only VEX extensions are implemented (no AVX state).
            use Mnemonic::*;
            if !matches!(
                i.mnemonic(),
                Andn | Bextr | Blsi | Blsmsk | Blsr | Bzhi | Mulx | Pdep | Pext | Rorx | Sarx | Shlx | Shrx
            ) {
                return false;
            }
        }
        _ => return false,
    }
    // TZCNT is REP BSF: without BMI1 it executes as BSF (see `bits::scan`).
    if i.mnemonic() == Mnemonic::Tzcnt {
        return true;
    }
    i.cpuid_features().iter().all(|&f| feature_enabled(model, mode, f))
}

fn decode(cpu: &mut Cpu, mem: &mut Memory, ip: u64) -> R<Decoded> {
    let pn = ip >> PAGE_SHIFT;
    let off = (ip & 0xFFF) as u16;
    if let Some(d) = cpu.icache.pages.get(&pn).and_then(|p| p.get(&off)) {
        return Ok(*d);
    }
    let mut buf = [0u8; 15];
    let n = mem.fetch(ip, &mut buf)?;
    let mut dec = Decoder::with_ip(cpu.mode.bitness(), &buf[..n], ip, DecoderOptions::NONE);
    let instr = dec.decode();
    if instr.is_invalid() && dec.last_error() == iced_x86::DecoderError::NoMoreBytes && n < 15 {
        return Err(Exception::PageFault(Fault {
            addr: ip.wrapping_add(n as u64),
            access: Access::Fetch,
            kind: if mem.is_mapped(ip.wrapping_add(n as u64)) { FaultKind::Protection } else { FaultKind::NotMapped },
        }));
    }
    let d = Decoded { allowed: is_allowed(&cpu.cpuid, cpu.mode, &instr), instr };
    cpu.icache.pages.entry(pn).or_default().insert(off, d);
    Ok(d)
}

/// Decode the instruction at `addr` without executing it.
pub fn decode_at(cpu: &mut Cpu, mem: &mut Memory, addr: u64) -> Result<Instruction, Exception> {
    if mem.has_dirty_code() {
        cpu.icache.invalidate(mem);
    }
    decode(cpu, mem, addr).map(|d| d.instr)
}

/// Execute exactly one instruction.
///
/// Returns `Ok(None)` for ordinary instructions, `Ok(Some(event))` when the
/// instruction needs the OS layer (system calls), and `Err(exception)` when
/// the instruction faulted (in which case `rip` is left at the instruction,
/// except for traps such as INT3 where it points past it).
pub fn step(cpu: &mut Cpu, mem: &mut Memory) -> Result<Option<Event>, Exception> {
    if mem.has_dirty_code() {
        cpu.icache.invalidate(mem);
    }
    let ip = cpu.rip;
    let d = decode(cpu, mem, ip)?;
    if !d.allowed {
        return Err(Exception::InvalidOpcode);
    }
    let i = &d.instr;
    let next = match cpu.mode {
        Mode::Bits64 => i.next_ip(),
        Mode::Bits32 => i.next_ip() & 0xFFFF_FFFF,
    };
    let saved_flags = cpu.rflags;
    cpu.rip = next;
    let r = {
        let mut x = Ctx { c: cpu, m: mem, i };
        dispatch(&mut x)
    };
    match r {
        Ok(ev) => {
            cpu.icount += 1;
            cpu.tsc = cpu.tsc.wrapping_add(1);
            Ok(ev)
        }
        Err(e) => {
            match e {
                Exception::Breakpoint | Exception::Overflow => {
                    cpu.icount += 1;
                }
                _ => {
                    cpu.rip = ip;
                    // REP string instructions keep their partial progress
                    // (including flags of the last completed iteration).
                    if !is_string(i) {
                        cpu.rflags = saved_flags;
                    }
                }
            }
            Err(e)
        }
    }
}

fn is_string(i: &Instruction) -> bool {
    ops::is_string_op(i)
}

fn unimplemented(x: &Ctx) -> Exception {
    Exception::Unimplemented { mnemonic: format!("{:?}", x.i.mnemonic()), addr: x.i.ip() }
}

fn dispatch(x: &mut Ctx) -> R<Option<Event>> {
    use Mnemonic::*;
    let m = x.i.mnemonic();
    match m {
        // ── Integer ALU ────────────────────────────────────────────────
        Add | Or | Adc | Sbb | And | Sub | Xor | Cmp | Test => alu::binary(x, m)?,
        Inc | Dec | Neg | Not => alu::unary(x, m)?,
        Mul | Imul => alu::mul(x, m)?,
        Div | Idiv => alu::div(x, m)?,
        Xadd => alu::xadd(x)?,
        Cmpxchg => alu::cmpxchg(x)?,
        Cmpxchg8b | Cmpxchg16b => alu::cmpxchg_wide(x)?,
        Daa | Das | Aaa | Aas | Aam | Aad => alu::bcd(x, m)?,

        Shl | Sal | Shr | Sar | Rol | Ror | Rcl | Rcr => shift::shift(x, m)?,
        Shld | Shrd => shift::shiftd(x, m)?,
        Sarx | Shlx | Shrx | Rorx => shift::bmi2_shift(x, m)?,

        Bt | Bts | Btr | Btc => bits::bt(x, m)?,
        Bsf | Bsr | Tzcnt | Lzcnt | Popcnt => bits::scan(x, m)?,
        Andn | Bextr | Blsi | Blsmsk | Blsr | Bzhi | Pdep | Pext | Mulx => bits::bmi(x, m)?,
        Bswap => bits::bswap(x)?,
        Movbe => bits::movbe(x)?,
        Crc32 => bits::crc32(x)?,

        // ── Data movement ──────────────────────────────────────────────
        Mov => mov::mov(x)?,
        Movzx => mov::movzx(x)?,
        Movsx | Movsxd => mov::movsx(x)?,
        Lea => mov::lea(x)?,
        Xchg => mov::xchg(x)?,
        Xlatb => mov::xlat(x)?,
        Cbw | Cwde | Cdqe => mov::cbw(x, m)?,
        Cwd | Cdq | Cqo => mov::cwd(x, m)?,
        Cmove | Cmovne | Cmovb | Cmovae | Cmovbe | Cmova | Cmovl | Cmovge | Cmovle | Cmovg | Cmovs | Cmovns
        | Cmovo | Cmovno | Cmovp | Cmovnp => mov::cmov(x, m)?,
        Sete | Setne | Setb | Setae | Setbe | Seta | Setl | Setge | Setle | Setg | Sets | Setns | Seto
        | Setno | Setp | Setnp => mov::setcc(x, m)?,
        Push => mov::push(x)?,
        Pop => mov::pop(x)?,
        Pushad | Pusha => mov::pusha(x)?,
        Popad | Popa => mov::popa(x)?,
        Pushf | Pushfd | Pushfq => mov::pushf(x)?,
        Popf | Popfd | Popfq => mov::popf(x)?,
        Lahf => mov::lahf(x)?,
        Sahf => mov::sahf(x)?,
        Enter => mov::enter(x)?,
        Leave => mov::leave(x)?,
        Movnti => mov::mov(x)?,
        Clc => x.c.set_flag(crate::cpu::CF, false),
        Stc => x.c.set_flag(crate::cpu::CF, true),
        Cmc => {
            let v = x.c.flag(crate::cpu::CF);
            x.c.set_flag(crate::cpu::CF, !v)
        }
        Cld => x.c.set_flag(crate::cpu::DF, false),
        Std => x.c.set_flag(crate::cpu::DF, true),

        // ── Control flow ───────────────────────────────────────────────
        Jmp => ctrl::jmp(x)?,
        Jo | Jno | Jb | Jae | Je | Jne | Jbe | Ja | Js | Jns | Jp | Jnp | Jl | Jge | Jle | Jg => ctrl::jcc(x, m)?,
        Jcxz | Jecxz | Jrcxz | Loop | Loope | Loopne => ctrl::loop_(x, m)?,
        Call => ctrl::call(x)?,
        Ret => ctrl::ret(x)?,

        // ── Strings ────────────────────────────────────────────────────
        Movsb | Movsw | Movsq | Stosb | Stosw | Stosd | Stosq | Lodsb | Lodsw | Lodsd | Lodsq | Cmpsb | Cmpsw
        | Cmpsq | Scasb | Scasw | Scasd | Scasq => string::string(x, m)?,
        Movsd | Cmpsd if ops::is_string_op(x.i) => string::string(x, m)?,

        // ── System ─────────────────────────────────────────────────────
        Nop | Pause | Endbr32 | Endbr64 | Lfence | Mfence | Sfence | Prefetchnta | Prefetcht0 | Prefetcht1
        | Prefetcht2 | Prefetchw | Prefetch | Clflush | Rdsspd | Rdsspq => {}
        Wait => x87::wait(x)?,
        Syscall => return system::syscall(x),
        Sysenter => return Ok(Some(Event::Sysenter)),
        Int => return system::int(x),
        Int3 => return Err(Exception::Breakpoint),
        Into => system::into(x)?,
        Int1 => return Err(Exception::Breakpoint),
        Ud0 | Ud1 | Ud2 => return Err(Exception::InvalidOpcode),
        Hlt | Cli | Sti | In | Out | Insb | Insw | Insd | Outsb | Outsw | Outsd | Lgdt | Lidt | Lldt | Ltr
        | Invd | Wbinvd | Invlpg | Rdmsr | Wrmsr | Rdpmc | Swapgs | Sysret | Sysexit | Iret | Iretd | Iretq
        | Clts | Lmsw => return Err(Exception::GeneralProtection(0)),
        Cpuid => system::cpuid(x)?,
        Rdtsc => system::rdtsc(x)?,
        Xgetbv => return Err(Exception::InvalidOpcode),
        Fxsave | Fxsave64 => x87::fxsave(x)?,
        Fxrstor | Fxrstor64 => x87::fxrstor(x)?,
        Ldmxcsr => simd::ldmxcsr(x)?,
        Stmxcsr => simd::stmxcsr(x)?,
        Emms => x87::emms(x),

        _ if x87::handles(m) => x87::exec(x, m)?,
        _ if simd::handles(m) => simd::exec(x, m)?,
        _ => {
            // Segment register moves and far transfers.
            if let Some(r) = system::try_segment(x, m) {
                r?;
            } else {
                return Err(unimplemented(x));
            }
        }
    }
    Ok(None)
}
