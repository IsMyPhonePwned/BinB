//! Run Linux shellcode under a tiny system-call layer (write, exit,
//! exit_group) and report what it did: its output, exit status, retired
//! instruction count, or the signal a fault would raise.
//!
//!     cargo run -p binb-x86 --example run_shellcode
//!     cargo run -p binb-x86 --example run_shellcode -- --32
//!     cargo run -p binb-x86 --example run_shellcode -- 4831ff b83c000000 0f05

use binb_mem::{Memory, Perms};
use binb_x86::cpu::reg;
use binb_x86::{step, Cpu, Event, Mode};

const CODE: u64 = 0x1000_0000;
const STACK_TOP: u64 = 0x7FFF_0000;
const MSG: &[u8] = b"Hello from shellcode!\n";

/// jmp/call/pop to find the message, write(1, msg, len), exit(0).
fn default_shellcode(mode: Mode) -> Vec<u8> {
    let len = MSG.len() as u8;
    #[rustfmt::skip]
    let mut code = match mode {
        Mode::Bits64 => vec![
            0xEB, 0x1B,                 // jmp  get
            0x5E,                       // back: pop rsi
            0xBF, 1, 0, 0, 0,           // mov  edi, 1
            0xBA, len, 0, 0, 0,         // mov  edx, len
            0xB8, 1, 0, 0, 0,           // mov  eax, 1     ; SYS_write
            0x0F, 0x05,                 // syscall
            0x31, 0xFF,                 // xor  edi, edi
            0xB8, 60, 0, 0, 0,          // mov  eax, 60    ; SYS_exit
            0x0F, 0x05,                 // syscall
            0xE8, 0xE0, 0xFF, 0xFF, 0xFF, // get: call back
        ],
        _ => vec![
            0xEB, 0x1B,                 // jmp  get
            0x59,                       // back: pop ecx
            0xBB, 1, 0, 0, 0,           // mov  ebx, 1
            0xBA, len, 0, 0, 0,         // mov  edx, len
            0xB8, 4, 0, 0, 0,           // mov  eax, 4     ; __NR_write
            0xCD, 0x80,                 // int  0x80
            0x31, 0xDB,                 // xor  ebx, ebx
            0xB8, 1, 0, 0, 0,           // mov  eax, 1     ; __NR_exit
            0xCD, 0x80,                 // int  0x80
            0xE8, 0xE0, 0xFF, 0xFF, 0xFF, // get: call back
        ],
    };
    code.extend_from_slice(MSG);
    code
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Exited(u64),
    Signal(i32, String),
    Budget,
}

fn run(mode: Mode, code: &[u8], stdout: &mut Vec<u8>) -> (Outcome, u64) {
    let mut mem = Memory::new();
    mem.map(CODE, (code.len() as u64 + 0xFFF) & !0xFFF, Perms::RX);
    mem.poke(CODE, code).unwrap();
    mem.map(STACK_TOP - 0x10000, 0x10000, Perms::RW);
    let mut cpu = Cpu::new(mode);
    cpu.rip = CODE;
    cpu.gpr[reg::RSP] = STACK_TOP;

    let enosys = if mode == Mode::Bits64 { (-38i64) as u64 } else { (-38i32) as u32 as u64 };
    for _ in 0..10_000_000 {
        let event = match step(&mut cpu, &mut mem) {
            Ok(None) => continue,
            Ok(Some(e)) => e,
            Err(e) => return (Outcome::Signal(e.signal(), format!("{e:?} at {:#x}", cpu.rip)), cpu.icount),
        };
        let g = cpu.gpr;
        // (nr, arg0, arg1, arg2) in the ABI of the instruction used.
        let (nr, a0, a1, a2, write, exit) = match (mode, event) {
            (Mode::Bits64, Event::Syscall) => (g[reg::RAX], g[reg::RDI], g[reg::RSI], g[reg::RDX], 1, [60, 231]),
            (_, Event::Interrupt(0x80)) => (g[reg::RAX], g[reg::RBX], g[reg::RCX], g[reg::RDX], 4, [1, 252]),
            (_, other) => return (Outcome::Signal(11, format!("unsupported {other:?}")), cpu.icount),
        };
        cpu.gpr[reg::RAX] = if nr == write {
            match mem.read_vec(a1, a2 as usize) {
                Ok(data) if a0 == 1 || a0 == 2 => {
                    stdout.extend_from_slice(&data);
                    a2
                }
                Ok(_) => (-9i64) as u64 & if mode == Mode::Bits64 { u64::MAX } else { 0xFFFF_FFFF }, // -EBADF
                Err(_) => (-14i64) as u64 & if mode == Mode::Bits64 { u64::MAX } else { 0xFFFF_FFFF }, // -EFAULT
            }
        } else if exit.contains(&nr) {
            return (Outcome::Exited(a0 & 0xFF), cpu.icount);
        } else {
            enosys
        };
    }
    (Outcome::Budget, cpu.icount)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mode = if args.first().is_some_and(|a| a == "--32") {
        args.remove(0);
        Mode::Bits32
    } else {
        Mode::Bits64
    };
    let code = if args.is_empty() {
        default_shellcode(mode)
    } else {
        let hex: String = args.concat().replace("\\x", "").chars().filter(char::is_ascii_hexdigit).collect();
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect()
    };

    let mut stdout = Vec::new();
    let (outcome, icount) = run(mode, &code, &mut stdout);
    print!("{}", String::from_utf8_lossy(&stdout));
    println!("--- {outcome:?} after {icount} instructions ({} bytes of {}-bit code)", code.len(), mode.bitness());

    if args.is_empty() {
        assert_eq!(stdout, MSG);
        assert_eq!(outcome, Outcome::Exited(0));
        assert_eq!(icount, 10);
        // The same bytes in the other mode decode differently: a good way
        // to see why the mode matters.
        let other = if mode == Mode::Bits64 { Mode::Bits32 } else { Mode::Bits64 };
        let (o, _) = run(other, &code, &mut Vec::new());
        println!("--- the same bytes as {}-bit code: {o:?}", other.bitness());
    }
}
