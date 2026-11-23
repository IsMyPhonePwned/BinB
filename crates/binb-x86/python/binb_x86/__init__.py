"""Instruction-accurate x86 / x86-64 interpreter.

Guest memory is a :class:`binb_mem.Memory`.

>>> import binb_mem, binb_x86
>>> mem = binb_mem.Memory()
>>> mem.map(0x1000, 0x1000, "r-x")
>>> mem.poke(0x1000, bytes.fromhex("b82a000000"))  # mov eax, 42
>>> cpu = binb_x86.Cpu(64)
>>> cpu.rip = 0x1000
>>> cpu.step(mem)
>>> cpu["eax"]
42
"""

import binb_mem as _binb_mem  # noqa: F401  (loads the memory C API first)

from ._binb_x86 import Cpu, CpuFault, Stop, __version__

__all__ = ["Cpu", "CpuFault", "Stop", "__version__"]
