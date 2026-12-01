//! Build longer demo shellcode for x86-64 and arm64.
//!
//! TUI auto-step ≈ 240ms/insn, so:
//!   long_*    ≈ 5 min  (~1250 insns)
//!   longer_*  ≈ 10 min (~2500 insns)
//!
//!     cargo run -p binb-tui --example gen_long_demos
//!
//! Writes (and self-checks):
//!   examples/long_x86_64.hex    examples/long_arm64.hex
//!   examples/longer_x86_64.hex  examples/longer_arm64.hex

use std::fs;
use std::path::PathBuf;

use binb_linux::{Dispatch, SyscallStub};
use binb_mem::{Memory, Perms};

const CODE: u64 = 0x1000_0000;
const STACK: u64 = 0x7FFF_0000;
const HEX_DIGITS: u32 = 8;
/// Bytes filled on the stack then folded into the digest.
const BUF_LEN: u32 = 64;

#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    /// Mix-loop iterations (5 guest insns each).
    mix_iters: u32,
    /// Expected icount window.
    min_insns: u64,
    max_insns: u64,
    mins_label: &'static str,
}

// Cost model (approx): fill 64×5 + fold 64×7 ≈ 770, plus mix_iters×5, plus ~120 epilogue.
const PROFILES: &[Profile] = &[
    Profile {
        name: "long",
        // ~770 + 100×5 + 120 ≈ 1390 → ~5.5 min @ 240ms/insn
        mix_iters: 100,
        min_insns: 1_200,
        max_insns: 1_600,
        mins_label: "~5 min",
    },
    Profile {
        name: "longer",
        // ~770 + 360×5 + 120 ≈ 2690 → ~11 min
        mix_iters: 360,
        min_insns: 2_400,
        max_insns: 3_000,
        mins_label: "~10 min",
    },
];

fn main() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples");

    for p in PROFILES {
        let x86 = build_x86_64(p.mix_iters);
        let (x86_n, x86_out) = run_x86(&x86);
        assert!(
            (p.min_insns..=p.max_insns).contains(&x86_n),
            "{} x86 icount {x86_n} outside {}..={}; stdout={x86_out:?}",
            p.name,
            p.min_insns,
            p.max_insns
        );
        assert!(
            x86_out.contains("checksum=") && x86_out.contains("binb"),
            "{} x86 stdout={x86_out:?}",
            p.name
        );
        let x86_path = out_dir.join(format!("{}_x86_64.hex", p.name));
        write_hex(
            &x86_path,
            &format!(
                "x86-64 {} demo ({} @ TUI auto-step ≈240ms/insn)",
                p.name, p.mins_label
            ),
            &format!(
                "cargo run -p binb-tui -- --file crates/binb-tui/examples/{}_x86_64.hex",
                p.name
            ),
            &x86,
            x86_n,
            &x86_out,
            p.mix_iters,
        );

        let arm = build_arm64(p.mix_iters);
        let (arm_n, arm_out) = run_arm64(&arm);
        assert!(
            (p.min_insns..=p.max_insns).contains(&arm_n),
            "{} arm64 icount {arm_n} outside {}..={}; stdout={arm_out:?}",
            p.name,
            p.min_insns,
            p.max_insns
        );
        assert!(
            arm_out.contains("checksum=") && arm_out.contains("binb"),
            "{} arm64 stdout={arm_out:?}",
            p.name
        );
        // Digests must match across arches (same algorithm + seed).
        let x86_dig = digest_line(&x86_out);
        let arm_dig = digest_line(&arm_out);
        assert_eq!(
            x86_dig, arm_dig,
            "{} digests diverge: x86={x86_dig:?} arm64={arm_dig:?}",
            p.name
        );

        let arm_path = out_dir.join(format!("{}_arm64.hex", p.name));
        write_hex(
            &arm_path,
            &format!(
                "AArch64 {} demo ({} @ TUI auto-step ≈240ms/insn)",
                p.name, p.mins_label
            ),
            &format!(
                "cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/{}_arm64.hex",
                p.name
            ),
            &arm,
            arm_n,
            &arm_out,
            p.mix_iters,
        );

        println!(
            "{:<8} x86={x86_n:>5} arm64={arm_n:>5}  (~{:.0}s / ~{:.0}s)  digest={x86_dig}",
            p.name,
            x86_n as f64 * 0.24,
            arm_n as f64 * 0.24,
        );
    }
}

fn digest_line(stdout: &str) -> String {
    stdout
        .lines()
        .find(|l| l.starts_with("checksum="))
        .unwrap_or("")
        .to_string()
}

fn write_hex(
    path: &PathBuf,
    title: &str,
    load: &str,
    bytes: &[u8],
    icount: u64,
    stdout: &str,
    mix_iters: u32,
) {
    let mut s = format!(
        "# {title}\n# Load: {load}\n# {} bytes · {icount} retired insns · MIX={mix_iters} BUF={BUF_LEN} HEX={HEX_DIGITS}\n# expected stdout: {}\n\n",
        bytes.len(),
        stdout.replace('\n', "\\n")
    );
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let hex: Vec<_> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        s.push_str(&format!("{}   # +{:#04x}\n", hex.join(" "), i * 16));
    }
    fs::write(path, s).unwrap();
}

fn patch_rel32(code: &mut [u8], at: usize, target: usize) {
    let next = at + 4;
    let disp = target as i32 - next as i32;
    code[at..at + 4].copy_from_slice(&disp.to_le_bytes());
}

// ── x86-64 ──────────────────────────────────────────────────────────────────
//
// write(banner)
// fill BUF_LEN stack bytes with a rolling pattern; fold them into rax
// seed ^= 0xC0FFEE; mix_iters of xor/ror/add
// write("checksum=") + hex digits + '\n'
// exit(0)

fn build_x86_64(mix_iters: u32) -> Vec<u8> {
    let banner = b"binb long x86-64 demo\n";
    let prefix = b"checksum=";
    let mut c = Vec::new();

    let lea_banner = c.len();
    c.extend_from_slice(&[0x48, 0x8D, 0x35, 0, 0, 0, 0]);
    c.extend_from_slice(&[0xBF, 1, 0, 0, 0]);
    c.extend_from_slice(&[0xBA, banner.len() as u8, 0, 0, 0]);
    c.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]);

    // --- stack buffer fill: [rsp-BUF_LEN .. rsp) ---
    c.extend_from_slice(&[0x48, 0x83, 0xEC, BUF_LEN as u8]); // sub rsp, BUF_LEN
    c.extend_from_slice(&[0x48, 0x89, 0xE7]); // mov rdi, rsp
    c.extend_from_slice(&[0xB9]);
    c.extend_from_slice(&BUF_LEN.to_le_bytes()); // mov ecx, BUF_LEN
    c.extend_from_slice(&[0xB0, 0xA5]); // mov al, 0xA5

    let fill = c.len();
    c.extend_from_slice(&[0x88, 0x07]); // mov [rdi], al
    c.extend_from_slice(&[0x04, 0x3D]); // add al, 0x3d   (rolling pattern)
    c.extend_from_slice(&[0x48, 0xFF, 0xC7]); // inc rdi
    c.extend_from_slice(&[0xFF, 0xC9]); // dec ecx
    let jnz_fill = c.len();
    c.extend_from_slice(&[0x75, 0]);
    c[jnz_fill + 1] = (fill as i32 - (jnz_fill as i32 + 2)) as i8 as u8;

    // --- fold buffer into rax ---
    c.extend_from_slice(&[0x48, 0x89, 0xE6]); // mov rsi, rsp
    c.extend_from_slice(&[0xB9]);
    c.extend_from_slice(&BUF_LEN.to_le_bytes());
    c.extend_from_slice(&[0x48, 0x31, 0xC0]); // xor rax, rax

    let fold = c.len();
    c.extend_from_slice(&[0x0F, 0xB6, 0x16]); // movzx edx, byte [rsi]
    c.extend_from_slice(&[0x48, 0x31, 0xD0]); // xor rax, rdx
    c.extend_from_slice(&[0x48, 0xC1, 0xC0, 0x05]); // rol rax, 5
    c.extend_from_slice(&[0x48, 0x01, 0xD0]); // add rax, rdx
    c.extend_from_slice(&[0x48, 0xFF, 0xC6]); // inc rsi
    c.extend_from_slice(&[0xFF, 0xC9]); // dec ecx
    let jnz_fold = c.len();
    c.extend_from_slice(&[0x75, 0]);
    c[jnz_fold + 1] = (fold as i32 - (jnz_fold as i32 + 2)) as i8 as u8;

    c.extend_from_slice(&[0x48, 0x83, 0xC4, BUF_LEN as u8]); // add rsp, BUF_LEN

    // seed ^= 0xC0FFEE then mix
    c.extend_from_slice(&[0x48, 0x35, 0xEE, 0xFF, 0xC0, 0x00]); // xor rax, 0xC0FFEE
    c.extend_from_slice(&[0xB9]);
    c.extend_from_slice(&mix_iters.to_le_bytes());

    let mix = c.len();
    c.extend_from_slice(&[0x48, 0x31, 0xC8]); // xor rax, rcx
    c.extend_from_slice(&[0x48, 0xC1, 0xC8, 0x03]); // ror rax, 3
    c.extend_from_slice(&[0x48, 0x01, 0xC8]); // add rax, rcx
    c.extend_from_slice(&[0xFF, 0xC9]); // dec ecx
    let jnz_mix = c.len();
    c.extend_from_slice(&[0x75, 0]);
    c[jnz_mix + 1] = (mix as i32 - (jnz_mix as i32 + 2)) as i8 as u8;

    c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

    let lea_prefix = c.len();
    c.extend_from_slice(&[0x48, 0x8D, 0x35, 0, 0, 0, 0]);
    c.extend_from_slice(&[0xBF, 1, 0, 0, 0]);
    c.extend_from_slice(&[0xBA, prefix.len() as u8, 0, 0, 0]);
    c.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]);

    c.extend_from_slice(&[0x4C, 0x89, 0xE3]); // mov rbx, r12
    let lea_scratch = c.len();
    c.extend_from_slice(&[0x48, 0x8D, 0x3D, 0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x83, 0xC7, (HEX_DIGITS as u8) - 1]);
    c.extend_from_slice(&[0xB9]);
    c.extend_from_slice(&HEX_DIGITS.to_le_bytes());

    let hex_loop = c.len();
    c.extend_from_slice(&[0x88, 0xD8]);
    c.extend_from_slice(&[0x24, 0x0F]);
    c.extend_from_slice(&[0x3C, 0x0A]);
    let jb = c.len();
    c.extend_from_slice(&[0x72, 0]);
    c.extend_from_slice(&[0x04, 39]);
    let dig = c.len();
    c[jb + 1] = (dig as i32 - (jb as i32 + 2)) as i8 as u8;
    c.extend_from_slice(&[0x04, b'0']);
    c.extend_from_slice(&[0x88, 0x07]);
    c.extend_from_slice(&[0x48, 0xFF, 0xCF]);
    c.extend_from_slice(&[0x48, 0xC1, 0xEB, 0x04]);
    c.extend_from_slice(&[0xFF, 0xC9]);
    let jnz_hex = c.len();
    c.extend_from_slice(&[0x75, 0]);
    c[jnz_hex + 1] = (hex_loop as i32 - (jnz_hex as i32 + 2)) as i8 as u8;

    let lea_nl = c.len();
    c.extend_from_slice(&[0x48, 0x8D, 0x3D, 0, 0, 0, 0]);
    c.extend_from_slice(&[0xC6, 0x47, HEX_DIGITS as u8, b'\n']);

    let lea_scratch2 = c.len();
    c.extend_from_slice(&[0x48, 0x8D, 0x35, 0, 0, 0, 0]);
    c.extend_from_slice(&[0xBF, 1, 0, 0, 0]);
    c.extend_from_slice(&[0xBA, (HEX_DIGITS as u8) + 1, 0, 0, 0]);
    c.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]);

    c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05]);

    let banner_off = c.len();
    c.extend_from_slice(banner);
    let prefix_off = c.len();
    c.extend_from_slice(prefix);
    let scratch_off = c.len();
    c.extend_from_slice(&[0u8; 32]);

    patch_rel32(&mut c, lea_banner + 3, banner_off);
    patch_rel32(&mut c, lea_prefix + 3, prefix_off);
    patch_rel32(&mut c, lea_scratch + 3, scratch_off);
    patch_rel32(&mut c, lea_nl + 3, scratch_off);
    patch_rel32(&mut c, lea_scratch2 + 3, scratch_off);
    c
}

fn run_x86(code: &[u8]) -> (u64, String) {
    use binb_x86::cpu::reg;
    use binb_x86::{step, Cpu, Mode};

    let mut mem = Memory::new();
    let map = ((code.len() as u64 + 0xFFF) & !0xFFF).max(0x1000);
    mem.map(CODE, map, Perms::RX);
    mem.poke(CODE, code).unwrap();
    mem.map(STACK - 0x10000, 0x10000, Perms::RW);
    let mut cpu = Cpu::new(Mode::Bits64);
    cpu.rip = CODE;
    cpu.gpr[reg::RSP] = STACK;
    let mut linux = SyscallStub::new();
    linux.map_heap(&mut mem);
    loop {
        match step(&mut cpu, &mut mem) {
            Ok(None) => {}
            Ok(Some(ev)) => match linux.dispatch(&mut cpu, &mut mem, ev) {
                Dispatch::Continue { .. } => {}
                Dispatch::Exit { .. } => break,
                Dispatch::Unsupported { note } => panic!("{note}"),
            },
            Err(e) => panic!("x86 fault {e:?} @ {:#x}", cpu.rip),
        }
        assert!(cpu.icount < 200_000, "runaway");
    }
    (
        cpu.icount,
        String::from_utf8_lossy(&linux.stdout).into_owned(),
    )
}

// ── arm64 ───────────────────────────────────────────────────────────────────

fn emit(c: &mut Vec<u8>, w: u32) {
    c.extend_from_slice(&w.to_le_bytes());
}

fn patch_adr(code: &mut [u8], at: usize, target: usize) {
    let delta = target as i64 - at as i64;
    let immlo = (delta as u32) & 3;
    let immhi = ((delta as u32) >> 2) & 0x7_FFFF;
    let rd = u32::from_le_bytes(code[at..at + 4].try_into().unwrap()) & 0x1F;
    let insn = 0x1000_0000 | (immlo << 29) | (immhi << 5) | rd;
    code[at..at + 4].copy_from_slice(&insn.to_le_bytes());
}

fn patch_cbnz(code: &mut [u8], at: usize, target: usize, rt: u32) {
    let byte_off = target as i64 - at as i64;
    assert!(byte_off % 4 == 0);
    let imm19 = ((byte_off / 4) as i32) & 0x7_FFFF;
    let insn = 0xB500_0000 | ((imm19 as u32) << 5) | rt;
    code[at..at + 4].copy_from_slice(&insn.to_le_bytes());
}

fn patch_bcond(code: &mut [u8], at: usize, target: usize, cond: u32) {
    let byte_off = target as i64 - at as i64;
    assert!(byte_off % 4 == 0);
    let imm19 = ((byte_off / 4) as i32) & 0x7_FFFF;
    let insn = 0x5400_0000 | ((imm19 as u32) << 5) | (cond & 0xF);
    code[at..at + 4].copy_from_slice(&insn.to_le_bytes());
}

fn build_arm64(mix_iters: u32) -> Vec<u8> {
    let banner = b"binb long arm64 demo\n";
    let prefix = b"checksum=";
    let mut c = Vec::new();

    let adr_banner = c.len();
    emit(&mut c, 0xD2800020);
    emit(&mut c, 0x10000001);
    emit(&mut c, 0xD2800000 | ((banner.len() as u32) << 5) | 2);
    emit(&mut c, 0xD2800808);
    emit(&mut c, 0xD4000001);

    // sub sp, sp, #BUF_LEN
    emit(&mut c, 0xD10003FF | ((BUF_LEN as u32) << 10));
    emit(&mut c, 0x910003E1); // mov x1, sp
    emit(&mut c, 0xD2800000 | (BUF_LEN << 5) | 3); // movz x3, #BUF_LEN
    emit(&mut c, 0xD28014A5); // movz x5, #0xA5

    let fill = c.len();
    emit(&mut c, 0x39000025); // strb w5, [x1]
    emit(&mut c, 0x9100F4A5); // add x5, x5, #0x3d
    emit(&mut c, 0x91000421); // add x1, x1, #1
    emit(&mut c, 0xD1000463); // sub x3, x3, #1
    let cbnz_fill = c.len();
    emit(&mut c, 0xB5000003);
    patch_cbnz(&mut c, cbnz_fill, fill, 3);

    // fold
    emit(&mut c, 0x910003E1); // mov x1, sp
    emit(&mut c, 0xD2800000 | (BUF_LEN << 5) | 3);
    emit(&mut c, 0xD2800000); // movz x0, #0

    let fold = c.len();
    emit(&mut c, 0x39400025); // ldrb w5, [x1]
    emit(&mut c, 0xCA050000); // eor x0, x0, x5
    // ror x0, x0, #59  (= rol 5): extr with imms=59
    emit(&mut c, 0x93C0EC00); // ror x0, x0, #59
    emit(&mut c, 0x8B050000); // add x0, x0, x5
    emit(&mut c, 0x91000421); // add x1, x1, #1
    emit(&mut c, 0xD1000463); // sub x3, x3, #1
    let cbnz_fold = c.len();
    emit(&mut c, 0xB5000003);
    patch_cbnz(&mut c, cbnz_fold, fold, 3);

    emit(&mut c, 0x910003FF | ((BUF_LEN as u32) << 10)); // add sp, sp, #BUF_LEN

    // xor with 0xC0FFEE: movz/movk into x6 then eor
    emit(&mut c, 0xD29FFDC6); // movz x6, #0xFFEE
    emit(&mut c, 0xF2A01806); // movk x6, #0xC0, lsl #16
    emit(&mut c, 0xCA060000); // eor x0, x0, x6

    emit(&mut c, 0xD2800000 | (mix_iters << 5) | 3); // movz x3, #mix_iters
    // mix_iters may be > 65535? No, max 450.

    let mix = c.len();
    emit(&mut c, 0xCA030000); // eor x0, x0, x3
    emit(&mut c, 0x93C00C00); // ror x0, x0, #3
    emit(&mut c, 0x8B030000); // add x0, x0, x3
    emit(&mut c, 0xD1000463); // sub x3, x3, #1
    let cbnz_mix = c.len();
    emit(&mut c, 0xB5000003);
    patch_cbnz(&mut c, cbnz_mix, mix, 3);

    emit(&mut c, 0xAA0003E9); // mov x9, x0

    let adr_prefix = c.len();
    emit(&mut c, 0xD2800020);
    emit(&mut c, 0x10000001);
    emit(&mut c, 0xD2800000 | ((prefix.len() as u32) << 5) | 2);
    emit(&mut c, 0xD2800808);
    emit(&mut c, 0xD4000001);

    emit(&mut c, 0xAA0903E4); // mov x4, x9
    let adr_scratch = c.len();
    emit(&mut c, 0x10000001);
    emit(&mut c, 0x91000021 | (((HEX_DIGITS - 1) as u32) << 10));
    emit(&mut c, 0xD2800000 | (HEX_DIGITS << 5) | 3);

    let hex_loop = c.len();
    emit(&mut c, 0x92400C85);
    emit(&mut c, 0xF10028BF);
    let blt = c.len();
    emit(&mut c, 0x5400000B);
    emit(&mut c, 0x91009CA5);
    let dig = c.len();
    patch_bcond(&mut c, blt, dig, 0xB);
    emit(&mut c, 0x9100C0A5);
    emit(&mut c, 0x39000025);
    emit(&mut c, 0xD1000421);
    emit(&mut c, 0xD344FC84);
    emit(&mut c, 0xD1000463);
    let cbnz_hex = c.len();
    emit(&mut c, 0xB5000003);
    patch_cbnz(&mut c, cbnz_hex, hex_loop, 3);

    let adr_nl = c.len();
    emit(&mut c, 0x10000001);
    emit(&mut c, 0x91000021 | ((HEX_DIGITS as u32) << 10));
    emit(&mut c, 0xD2800145);
    emit(&mut c, 0x39000025);

    let adr_scratch2 = c.len();
    emit(&mut c, 0xD2800020);
    emit(&mut c, 0x10000001);
    emit(&mut c, 0xD2800000 | (((HEX_DIGITS + 1) as u32) << 5) | 2);
    emit(&mut c, 0xD2800808);
    emit(&mut c, 0xD4000001);

    emit(&mut c, 0xD2800000);
    emit(&mut c, 0xD2800BA8);
    emit(&mut c, 0xD4000001);

    let banner_off = c.len();
    c.extend_from_slice(banner);
    let prefix_off = c.len();
    c.extend_from_slice(prefix);
    let scratch_off = c.len();
    c.extend_from_slice(&[0u8; 32]);

    patch_adr(&mut c, adr_banner + 4, banner_off);
    patch_adr(&mut c, adr_prefix + 4, prefix_off);
    patch_adr(&mut c, adr_scratch, scratch_off);
    patch_adr(&mut c, adr_nl, scratch_off);
    patch_adr(&mut c, adr_scratch2 + 4, scratch_off);
    c
}

fn run_arm64(code: &[u8]) -> (u64, String) {
    use binb_arm64::{step, Cpu, Event, Mode};

    let mut mem = Memory::new();
    let map = ((code.len() as u64 + 0xFFF) & !0xFFF).max(0x1000);
    mem.map(CODE, map, Perms::RX);
    mem.poke(CODE, code).unwrap();
    mem.map(STACK - 0x10000, 0x10000, Perms::RW);
    let mut cpu = Cpu::new(Mode::AArch64);
    cpu.pc = CODE;
    cpu.set_sp(STACK);
    let mut stdout = Vec::new();
    loop {
        match step(&mut cpu, &mut mem) {
            Ok(None) => {}
            Ok(Some(Event::Syscall)) => match cpu.x[8] {
                64 => {
                    let data = mem.read_vec(cpu.x[1], cpu.x[2] as usize).unwrap();
                    if cpu.x[0] == 1 || cpu.x[0] == 2 {
                        stdout.extend_from_slice(&data);
                    }
                    cpu.x[0] = data.len() as u64;
                }
                93 | 94 => break,
                other => panic!("unexpected syscall {other}"),
            },
            Err(e) => panic!("arm64 fault {e:?} @ {:#x}", cpu.pc),
        }
        assert!(cpu.icount < 200_000, "runaway");
    }
    (cpu.icount, String::from_utf8_lossy(&stdout).into_owned())
}
