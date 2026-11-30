"""LSE LDADD: atomic add via the interpreter.

    python python/examples/lse_atomics.py
"""

import binb_mem
import binb_arm64

CODE, DATA = 0x1000, 0x2000

# movz x0, #5 ; ldadd x0, x1, [x2]   encoding: f8200041
code = bytes([0xa0, 0x00, 0x80, 0xd2]) + (0xF8200041).to_bytes(4, "little")

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, code)
mem.map(DATA, 0x1000, "rw-")
mem.write_int(DATA, 10, 8)

cpu = binb_arm64.Cpu(64)
cpu.pc = CODE
cpu["x2"] = DATA
cpu.step(mem)
cpu.step(mem)

print(f"old={cpu['x1']} mem={mem.read_int(DATA, 8)}")
assert cpu["x1"] == 10 and mem.read_int(DATA, 8) == 15
