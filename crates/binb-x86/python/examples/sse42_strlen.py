"""The classic SSE4.2 strlen (PCMPISTRI), run on the emulator.

Also shows CPU models: the same code raises #UD on a "baseline" (SSE2-only)
CPU, exactly like real hardware without SSE4.2.

    python python/examples/sse42_strlen.py
"""

import binb_mem
import binb_x86

CODE, DATA = 0x1000, 0x10000

# rdi = string; result in rax
# fmt: off
strlen = bytes([
    0x48, 0xC7, 0xC0, 0xF0, 0xFF, 0xFF, 0xFF,  # mov  rax, -16
    0x66, 0x0F, 0xEF, 0xC0,                    # pxor xmm0, xmm0
    0x48, 0x83, 0xC0, 0x10,                    # .loop: add rax, 16
    0x66, 0x0F, 0x3A, 0x63, 0x04, 0x07, 0x08,  # pcmpistri xmm0, [rdi+rax], 0x08
    0x75, 0xF3,                                # jnz  .loop   (ZF=0: no NUL in this block)
    0x48, 0x01, 0xC8,                          # add  rax, rcx
    0xF4,                                      # hlt
])
# fmt: on


def run_strlen(cpu_model: str, s: bytes) -> int:
    mem = binb_mem.Memory()
    mem.map(CODE, 0x1000, "r-x")
    mem.poke(CODE, strlen)
    mem.map(DATA, 0x1000, "rw-")
    mem.write(DATA, s + b"\0")

    cpu = binb_x86.Cpu(64, cpuid=cpu_model)
    cpu.rip = CODE
    cpu["rdi"] = DATA
    try:
        cpu.run(mem)
    except binb_x86.CpuFault as e:
        if e.kind == "#GP":  # hlt is privileged: that's our "return"
            return cpu["rax"]
        raise
    raise RuntimeError("unreachable")


for s in [b"", b"hello", b"exactly sixteen!", b"a much longer string that spans several blocks"]:
    n = run_strlen("v2", s)
    assert n == len(s)
    print(f"strlen({s.decode()!r}) = {n}")

try:
    run_strlen("baseline", b"hello")
except binb_x86.CpuFault as e:
    print(f"on a baseline CPU: {e.kind} (signal {e.signal}) -> {e}")
