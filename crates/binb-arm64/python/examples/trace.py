"""Single-step a snippet with a disassembly trace until it faults.

    python python/examples/trace.py
"""

import binb_mem
import binb_arm64

CODE = 0x1000

# x0=5, x1=1; while x0: x1+=x0; x0-=1; then str x1,[x0] with x0==0 → page fault
# fmt: off
code = bytes([
    0xa0, 0x00, 0x80, 0xd2,  # movz x0, #5
    0x21, 0x00, 0x80, 0xd2,  # movz x1, #1
    0x21, 0x00, 0x00, 0x8b,  # .l: add x1, x1, x0
    0x00, 0x04, 0x00, 0xd1,  # sub  x0, x0, #1
    0xc0, 0xff, 0xff, 0xb5,  # cbnz x0, .l
    0x01, 0x00, 0x00, 0xf9,  # str  x1, [x0]  -> page fault at 0
])
# fmt: on

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, code)

cpu = binb_arm64.Cpu(64)
cpu.pc = CODE

while True:
    [(addr, _length, text)] = cpu.disassemble(mem)
    try:
        cpu.step(mem)
    except binb_arm64.CpuFault as e:
        print(
            f"{addr:#06x}  {text:<28} !! {e.kind} {e.access} at {e.addr:#x} -> signal {e.signal}"
        )
        break
    print(f"{addr:#06x}  {text:<28} x0={cpu['x0']:<4} x1={cpu['x1']} Z={int(cpu.flag('Z'))}")

assert cpu["x1"] == 1 + 5 + 4 + 3 + 2 + 1 and cpu.pc == addr
