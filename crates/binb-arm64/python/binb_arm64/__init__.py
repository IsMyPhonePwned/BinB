"""Instruction-accurate AArch64 / AArch32 interpreter.

Guest memory is a :class:`binb_mem.Memory`.

>>> import binb_mem, binb_arm64
>>> mem = binb_mem.Memory()
>>> mem.map(0x1000, 0x1000, "r-x")
>>> mem.poke(0x1000, bytes.fromhex("400580d2"))  # movz x0, #42
>>> cpu = binb_arm64.Cpu(64)
>>> cpu.pc = 0x1000
>>> cpu.step(mem)
>>> cpu["x0"]
42
"""

import binb_mem as _binb_mem  # noqa: F401  (loads the memory C API first)

from ._binb_arm64 import Cpu, CpuFault, Stop, __version__

__all__ = ["Cpu", "CpuFault", "Stop", "__version__"]
