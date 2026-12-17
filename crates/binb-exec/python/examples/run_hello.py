#!/usr/bin/env python3
"""Run the bundled static musl hello ELF."""

import pathlib
import binb_exec

path = pathlib.Path(__file__).resolve().parents[2] / "testdata" / "hello-x64"
m = binb_exec.Machine.from_path(str(path), args=["./hello-x64"])
reason = m.run()
print("reason:", reason)
print(bytes(m.stdout).decode(), end="")
