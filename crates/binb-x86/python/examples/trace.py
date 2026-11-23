"""Single-step a snippet with a disassembly trace until it faults.

    python python/examples/trace.py
"""

import binb_mem
import binb_x86

CODE = 0x1000

# fmt: off
code = bytes([
    0xB9, 0x05, 0x00, 0x00, 0x00,              # mov  ecx, 5
    0xB8, 0x01, 0x00, 0x00, 0x00,              # mov  eax, 1
    0x0F, 0xAF, 0xC1,                          # .l: imul eax, ecx
    0xFF, 0xC9,                                # dec  ecx
    0x75, 0xF9,                                # jnz  .l
    0x89, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00,  # mov  [0], eax   -> page fault
])
# fmt: on

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, code)

cpu = binb_x86.Cpu(64)
cpu.rip = CODE

while True:
    [(addr, length, text)] = cpu.disassemble(mem)
    try:
        cpu.step(mem)
    except binb_x86.CpuFault as e:
        print(f"{addr:#06x}  {text:<24} !! {e.kind} {e.access} at {e.addr:#x} -> signal {e.signal}")
        break
    print(f"{addr:#06x}  {text:<24} eax={cpu['eax']:<4} ecx={cpu['ecx']} ZF={int(cpu.flag('ZF'))}")

assert cpu["eax"] == 120 and cpu.rip == addr  # 5!, rip still at the faulting instruction
