"""Instruction coverage: single-step a function, count how often each
instruction retires and print an annotated listing (like `gcov`, but for
machine code). Never-executed instructions are flagged with `#####`.

    python python/examples/coverage.py
"""

from collections import Counter

import binb_mem
import binb_x86

CODE = 0x40_0000

# collatz_steps(edi = n): exit(number of steps to reach 1), or exit(-1) for n == 0
# fmt: off
code = bytes([
    0x85, 0xFF,                    # test edi, edi
    0x74, 0x22,                    # je   .zero
    0x31, 0xC0,                    # xor  eax, eax
    0x83, 0xFF, 0x01,              # .loop: cmp edi, 1
    0x74, 0x12,                    # je   .done
    0xFF, 0xC0,                    # inc  eax
    0x40, 0xF6, 0xC7, 0x01,        # test dil, 1
    0x75, 0x04,                    # jne  .odd
    0xD1, 0xEF,                    # shr  edi, 1
    0xEB, 0xEF,                    # jmp  .loop
    0x8D, 0x7C, 0x7F, 0x01,        # .odd: lea edi, [rdi+rdi*2+1]
    0xEB, 0xE9,                    # jmp  .loop
    0x89, 0xC7,                    # .done: mov edi, eax
    0xB8, 0x3C, 0x00, 0x00, 0x00,  # mov  eax, 60    ; SYS_exit
    0x0F, 0x05,                    # syscall
    0xB8, 0xFF, 0xFF, 0xFF, 0xFF,  # .zero: mov eax, -1
    0xEB, 0xF0,                    # jmp  .done
])
# fmt: on

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, code)
cpu = binb_x86.Cpu(64)
cpu.rip, cpu["edi"] = CODE, 27

hits = Counter()
taken = Counter()  # control transfers: (from, to)
while True:
    pc = cpu.rip
    hits[pc] += 1
    [(_, length, _)] = cpu.disassemble(mem, pc)
    stop = cpu.step(mem)
    if cpu.rip != pc + length:
        taken[pc, cpu.rip] += 1
    if stop is not None:
        break

listing = cpu.disassemble(mem, CODE, count=17)
assert sum(length for _, length, _ in listing) == len(code)
for addr, length, text in listing:
    n = hits.get(addr, 0)
    jumps = ", ".join(f"-> {to:#x} x{k}" for (frm, to), k in taken.items() if frm == addr)
    print(f"{n if n else '#####':>6}  {addr:#08x}  {text:<28} {jumps}")

covered = sum(1 for addr, _, _ in listing if hits[addr])
print(f"\nexit({cpu['edi']}) after {cpu.icount} instructions; "
      f"{covered}/{len(listing)} instructions covered")

assert cpu["edi"] == 111  # collatz(27) takes 111 steps
assert hits[CODE + 6] == 112  # loop head: 111 iterations + the final check
assert not hits[CODE + 38] and not hits[CODE + 43]  # the n == 0 path is dead
assert sum(hits.values()) == cpu.icount
