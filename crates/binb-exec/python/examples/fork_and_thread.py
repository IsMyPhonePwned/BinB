#!/usr/bin/env python3
"""Run fork + pthread ELF demos under BinB."""

import pathlib
import binb_exec

DATA = pathlib.Path(__file__).resolve().parents[2] / "testdata"


def run(name: str, budget: int = 80_000_000) -> None:
    path = DATA / name
    print(f"=== {name} ===")
    m = binb_exec.Machine.from_path(str(path), args=[f"./{name}"])
    m.max_instructions = budget
    reason = m.run()
    print("reason:", reason)
    print("stdout:", bytes(m.stdout).decode(errors="replace"), end="")
    print("procs/threads at end:", m.process_count(), m.thread_count())
    print()


if __name__ == "__main__":
    run("fork_hello-x64")
    run("thread_hello-x64")
