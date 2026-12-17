"""Run Linux ELF binaries on BinB.

>>> # See python/tests and python/examples for runnable demos.
"""

from ._binb_exec import DEFAULT_MAX_INSTRUCTIONS, Machine, __version__

__all__ = ["Machine", "DEFAULT_MAX_INSTRUCTIONS", "__version__"]
