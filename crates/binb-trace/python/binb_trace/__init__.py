"""Timeless debugger: ring-buffer execution trace.

>>> import binb_trace
>>> r = binb_trace.TraceRecorder(8)
>>> r.enabled = True
>>> r.record(0x1000, [1, 2, 3], 0x202)
>>> r.record(0x1001, [1, 2, 4], 0x202)
>>> len(r)
2
>>> r.search_by_rip(0x1000)
[0]
"""

from ._binb_trace import (
    DEFAULT_MAX_ENTRIES,
    PRIOR_WRITE,
    READ,
    WRITE,
    TraceRecorder,
    __version__,
)

__all__ = [
    "TraceRecorder",
    "DEFAULT_MAX_ENTRIES",
    "PRIOR_WRITE",
    "READ",
    "WRITE",
    "__version__",
]
