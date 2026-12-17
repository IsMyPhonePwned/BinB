#!/usr/bin/env python3
"""Record a tiny synthetic trace and search it."""

import binb_trace

r = binb_trace.TraceRecorder(16)
r.enabled = True
for i in range(10):
    r.record(0x400000 + i * 4, [i], rflags=0x202)
print("len", len(r), "timeline", r.rip_timeline())
print("hits at 0x400010", r.search_by_rip(0x400010))
