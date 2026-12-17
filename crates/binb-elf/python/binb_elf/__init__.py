"""Linux ELF image loader for BinB.

Maps ``PT_LOAD`` (and ``PT_INTERP`` when a VFS dict is supplied) into a
:class:`binb_mem.Memory`, then builds the Linux argc/argv/envp/auxv stack.

>>> import binb_mem, binb_elf, pathlib
>>> path = pathlib.Path(__file__).resolve().parents[2] / "testdata"
>>> # doctest runs without the exec testdata; see python/tests
"""

import binb_mem as _binb_mem  # noqa: F401

from ._binb_elf import __version__, load_elf, setup_stack

__all__ = ["load_elf", "setup_stack", "__version__"]
