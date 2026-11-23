"""Recover a password from an instruction-count side channel, using snapshots.

The guest compares the input with a secret byte by byte and bails out at the
first mismatch, so a longer correct prefix executes more instructions. The
script never reads the secret: it snapshots the machine once at the entry
point, then for each position restores the snapshot, tries every printable
character and keeps the one whose run retires the most instructions
(`Cpu.icount`, which is exact and deterministic).

    python python/examples/crackme_snapshots.py
"""

import binb_mem
import binb_x86

CODE, INPUT, SECRET = 0x40_0000, 0x60_0000, 0x70_0000
PASSWORD = b"pwn!3"

# check(rdi = input, rsi = secret, ecx = length): exit(1) if equal, else exit(0)
# fmt: off
check = bytes([
    0x31, 0xC0,                    # 00 xor  eax, eax
    0x8A, 0x14, 0x07,              # 02 .l: mov dl, [rdi+rax]
    0x3A, 0x14, 0x06,              # 05 cmp  dl, [rsi+rax]
    0x75, 0x0D,                    # 08 jne  .fail
    0xFF, 0xC0,                    # 0a inc  eax
    0x39, 0xC8,                    # 0c cmp  eax, ecx
    0x75, 0xF2,                    # 0e jne  .l
    0xB8, 0x01, 0x00, 0x00, 0x00,  # 10 mov  eax, 1
    0xEB, 0x02,                    # 15 jmp  .exit
    0x31, 0xC0,                    # 17 .fail: xor eax, eax
    0x89, 0xC7,                    # 19 .exit: mov edi, eax
    0xB8, 0x3C, 0x00, 0x00, 0x00,  # 1b mov  eax, 60    ; SYS_exit
    0x0F, 0x05,                    # 20 syscall
])
# fmt: on

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, check)
mem.map(INPUT, 0x1000, "rw-")
mem.map(SECRET, 0x1000, "r--")
mem.poke(SECRET, PASSWORD)

cpu = binb_x86.Cpu(64)
cpu.rip = CODE
cpu["rdi"], cpu["rsi"], cpu["ecx"] = INPUT, SECRET, len(PASSWORD)
entry = cpu.copy(), mem.copy()  # the snapshot every attempt starts from


def attempt(guess: bytes):
    """Run check(guess) from the snapshot; return (exit status, instructions)."""
    c, m = entry[0].copy(), entry[1].copy()
    m.write(INPUT, guess)
    stop = c.run(m, max_insns=10_000)
    assert stop is not None and stop.kind == "syscall" and c["eax"] == 60
    return c["edi"], c.icount


alphabet = bytes(range(0x20, 0x7F))
known = b""
tries = 0
for pos in range(len(PASSWORD)):
    pad = b"\0" * (len(PASSWORD) - pos - 1)
    costs = {ch: attempt(known + bytes([ch]) + pad)[1] for ch in alphabet}
    tries += len(costs)
    best = max(costs, key=costs.get)
    known += bytes([best])
    print(f"position {pos}: {chr(best)!r} ({costs[best]} instructions vs {min(costs.values())})")

status, icount = attempt(known)
print(f"recovered {known.decode()!r} in {tries} runs; check() returns {status} after {icount} instructions")
assert known == PASSWORD and status == 1
