//! Minimal ARM64 disassembly for logging and UI.

use binb_mem::Memory;

use super::helpers::{bit, bits, sign_extend};

pub(crate) fn disasm_brief(insn: u32, pc: u64) -> String {
    format!("{:#010x}: {:08x}", pc, insn)
}

/// Disassemble one ARM64 instruction at the given address.
pub fn disasm_at(memory: &Memory, addr: u64) -> String {
    match memory.read_u32(addr) {
        Ok(insn) => disasm_insn(insn, addr),
        Err(_) => "<unmapped>".into(),
    }
}

/// Disassemble `count` ARM64 instructions starting at `addr`.
/// Returns (addr, len, text, branch_target); branch_target is None (ARM64 branch targets not yet exposed).
pub fn disasm_range(memory: &Memory, addr: u64, count: usize) -> Vec<(u64, usize, String, Option<u64>)> {
    let mut results = Vec::with_capacity(count);
    for i in 0..count {
        let a = addr + (i as u64) * 4;
        match memory.read_u32(a) {
            Ok(insn) => results.push((a, 4, disasm_insn(insn, a), None)),
            Err(_) => break,
        }
    }
    results
}

/// Minimal ARM64 instruction disassembly (human-readable).
fn disasm_insn(insn: u32, pc: u64) -> String {
    if insn == 0xd503201f { return "nop".into(); }
    if insn == 0xd65f03c0 { return "ret".into(); }
    if insn & 0xFFE0001F == 0xD4000001 {
        let imm16 = bits(insn, 20, 5);
        return format!("svc #{:#x}", imm16);
    }
    if bits(insn, 30, 26) == 0b00101 {
        let op = bit(insn, 31);
        let imm26 = bits(insn, 25, 0) as u64;
        let offset = sign_extend(imm26 << 2, 28) as i64;
        let target = (pc as i64 + offset) as u64;
        return format!("{} {:#x}", if op != 0 { "bl" } else { "b" }, target);
    }
    if bits(insn, 31, 25) == 0b0101010 && bit(insn, 4) == 0 {
        let cond = bits(insn, 3, 0);
        let imm19 = bits(insn, 23, 5) as u64;
        let offset = sign_extend(imm19 << 2, 21) as i64;
        let target = (pc as i64 + offset) as u64;
        let cc = ["eq","ne","cs","cc","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","al","nv"];
        return format!("b.{} {:#x}", cc[cond as usize], target);
    }
    if bits(insn, 30, 25) == 0b011010 {
        let sf = bit(insn, 31);
        let op = bit(insn, 24);
        let rt = bits(insn, 4, 0);
        let imm19 = bits(insn, 23, 5) as u64;
        let offset = sign_extend(imm19 << 2, 21) as i64;
        let target = (pc as i64 + offset) as u64;
        let rn = if sf != 0 { format!("x{}", rt) } else { format!("w{}", rt) };
        return format!("{} {}, {:#x}", if op == 0 { "cbz" } else { "cbnz" }, rn, target);
    }
    if bits(insn, 31, 25) == 0b1101011 {
        let opc = bits(insn, 24, 21);
        let rn = bits(insn, 9, 5);
        let name = match opc { 0 => "br", 1 => "blr", 2 => "ret", _ => "?" };
        return format!("{} x{}", name, rn);
    }
    // ADR / ADRP
    if bits(insn, 28, 24) == 0b10000 {
        let rd = bits(insn, 4, 0);
        let immlo = bits(insn, 30, 29) as u64;
        let immhi = bits(insn, 23, 5) as u64;
        let imm = (immhi << 2) | immlo;
        let op = bit(insn, 31);
        if op == 0 {
            let offset = sign_extend(imm, 21);
            let target = pc.wrapping_add(offset);
            return format!("adr x{}, {:#x}", rd, target);
        } else {
            let offset = sign_extend(imm, 21) << 12;
            let target = (pc & !0xFFF).wrapping_add(offset);
            return format!("adrp x{}, {:#x}", rd, target);
        }
    }
    if bits(insn, 28, 23) == 0b100101 {
        let sf = bit(insn, 31);
        let opc = bits(insn, 30, 29);
        let hw = bits(insn, 22, 21);
        let imm16 = bits(insn, 20, 5);
        let rd = bits(insn, 4, 0);
        let rn = if sf != 0 { format!("x{}", rd) } else { format!("w{}", rd) };
        let name = match opc { 0 => "movn", 2 => "movz", 3 => "movk", _ => "mov?" };
        return format!("{} {}, #{:#x}, lsl #{}", name, rn, imm16, hw * 16);
    }
    if bits(insn, 28, 24) == 0b10001 {
        let sf = bit(insn, 31);
        let op = bit(insn, 30);
        let s = bit(insn, 29);
        let imm12 = bits(insn, 21, 10);
        let rn_idx = bits(insn, 9, 5);
        let rd_idx = bits(insn, 4, 0);
        let prefix = if sf != 0 { "x" } else { "w" };
        let name = match (op, s) { (0,0) => "add", (0,1) => "adds", (1,0) => "sub", (1,1) => "subs", _ => "?" };
        return format!("{} {}{}, {}{}, #{:#x}", name, prefix, rd_idx, prefix, rn_idx, imm12);
    }
    if bits(insn, 29, 27) == 0b111 && bit(insn, 26) == 0 && bit(insn, 24) == 1 {
        let size = bits(insn, 31, 30);
        let opc = bits(insn, 23, 22);
        let imm12 = bits(insn, 21, 10);
        let rn_idx = bits(insn, 9, 5);
        let rt_idx = bits(insn, 4, 0);
        let (name, prefix) = match (size, opc) {
            (0, 0) => ("strb", "w"), (0, 1) => ("ldrb", "w"),
            (1, 0) => ("strh", "w"), (1, 1) => ("ldrh", "w"),
            (2, 0) => ("str",  "w"), (2, 1) => ("ldr",  "w"), (2, 2) => ("ldrsw", "x"),
            (3, 0) => ("str",  "x"), (3, 1) => ("ldr",  "x"),
            _ => ("?", "?"),
        };
        let offset = (imm12 as u64) << size;
        let rn_name = if rn_idx == 31 { "sp".into() } else { format!("x{}", rn_idx) };
        return format!("{} {}{}, [{}, #{}]", name, prefix, rt_idx, rn_name, offset);
    }
    if bits(insn, 29, 27) == 0b101 && bit(insn, 26) == 0 {
        let opc = bits(insn, 31, 30);
        let is_load = bit(insn, 22) != 0;
        let imm7 = bits(insn, 21, 15) as i32;
        let imm7 = if imm7 & 0x40 != 0 { imm7 | !0x3F } else { imm7 };
        let rt2 = bits(insn, 14, 10);
        let rn_idx = bits(insn, 9, 5);
        let rt = bits(insn, 4, 0);
        let (prefix, scale) = if opc >= 2 { ("x", 8) } else { ("w", 4) };
        let offset = imm7 * scale;
        let rn_name = if rn_idx == 31 { "sp".into() } else { format!("x{}", rn_idx) };
        let name = if is_load { "ldp" } else { "stp" };
        return format!("{} {}{}, {}{}, [{}, #{}]", name, prefix, rt, prefix, rt2, rn_name, offset);
    }
    format!(".inst {:#010x}", insn)
}
