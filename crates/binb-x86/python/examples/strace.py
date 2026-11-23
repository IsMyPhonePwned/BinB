"""An strace-like tracer: every x86-64 syscall the guest makes is decoded,
emulated in Python and logged with its arguments and result.

    python python/examples/strace.py
"""

import struct

import binb_mem
import binb_x86

CODE, STACK = 0x40_0000, 0x7FFF_0000
MSG = b"hi from the guest\n"
ENOSYS = 38
# Guest (Linux) errno values; the host's `errno` module may differ.
LINUX_ERRNO = {ENOSYS: ("ENOSYS", "Function not implemented")}
MASK = 2**64 - 1

# fmt: off
body = b"".join([
    bytes([0xBF, 1, 0, 0, 0]),                    # mov  edi, 1
    bytes([0xBA, len(MSG), 0, 0, 0]),             # mov  edx, len(MSG)
    bytes([0xB8, 1, 0, 0, 0]),                    # mov  eax, 1        ; write
    bytes([0x0F, 0x05]),                          # syscall
    bytes([0xB8, 39, 0, 0, 0, 0x0F, 0x05]),       # getpid()
    bytes([0x48, 0x81, 0xEC, 0x90, 0x01, 0, 0]),  # sub  rsp, 400
    bytes([0x48, 0x89, 0xE7]),                    # mov  rdi, rsp
    bytes([0xB8, 63, 0, 0, 0, 0x0F, 0x05]),       # uname(rsp)
    bytes([0x48, 0x89, 0xE6]),                    # mov  rsi, rsp      ; utsname.sysname
    bytes([0xBF, 1, 0, 0, 0]),                    # mov  edi, 1
    bytes([0xBA, 5, 0, 0, 0]),                    # mov  edx, 5
    bytes([0xB8, 1, 0, 0, 0, 0x0F, 0x05]),        # write(1, sysname, 5)
    bytes([0xB8, 0xE8, 0x03, 0, 0, 0x0F, 0x05]),  # syscall 1000       ; -> -ENOSYS
    bytes([0xF7, 0xD8]),                          # neg  eax
    bytes([0x89, 0xC7]),                          # mov  edi, eax
    bytes([0xB8, 231, 0, 0, 0, 0x0F, 0x05]),      # exit_group(ENOSYS)
])
# lea rsi, [rip + MSG] comes first; MSG follows the code.
program = bytes([0x48, 0x8D, 0x35]) + struct.pack("<i", len(body)) + body + MSG
# fmt: on


def cstr(b: bytes) -> str:
    return '"' + repr(bytes(b))[2:-1].replace('"', '\\"') + '"'


class Kernel:
    def __init__(self, mem):
        self.mem, self.stdout, self.log, self.status = mem, b"", [], None

    def write(self, fd, buf, count):
        data = self.mem.read(buf, count)
        if fd == 1:
            self.stdout += data
        return count, f"write({fd}, {cstr(data[:32])}, {count})"

    def getpid(self):
        return 4242, "getpid()"

    def uname(self, buf):
        fields = [b"Linux", b"binb", b"6.8.0-binb", b"#1 SMP", b"x86_64", b"(none)"]
        self.mem.write(buf, b"".join(f.ljust(65, b"\0") for f in fields))
        return 0, f'uname({{sysname="Linux", nodename="binb", ...}}) @ {buf:#x}'

    def exit_group(self, status):
        self.status = status
        return None, f"exit_group({status})"

    TABLE = {1: ("write", 3), 39: ("getpid", 0), 63: ("uname", 1), 231: ("exit_group", 1)}

    def dispatch(self, cpu):
        nr = cpu["rax"]
        args = [cpu[r] for r in ("rdi", "rsi", "rdx", "r10", "r8", "r9")]
        if nr in self.TABLE:
            name, argc = self.TABLE[nr]
            ret, text = getattr(self, name)(*args[:argc])
        else:
            ret, text = -ENOSYS, f"syscall_{nr}({', '.join(hex(a) for a in args[:3])}, ...)"
        if ret is None:
            line = f"{text} = ?"
        elif ret < 0:
            name, desc = LINUX_ERRNO[-ret]
            line = f"{text} = -1 {name} ({desc})"
        else:
            line = f"{text} = {ret}"
        self.log.append((nr, line))
        print(f"[{cpu.icount:>3}] {line}")
        if ret is not None:
            cpu["rax"] = ret & MASK


mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, program)
mem.map(STACK - 0x10000, 0x10000, "rw-")
cpu = binb_x86.Cpu(64)
cpu.rip, cpu["rsp"] = CODE, STACK

kernel = Kernel(mem)
while kernel.status is None:
    stop = cpu.run(mem, max_insns=1000)
    assert stop is not None and stop.kind == "syscall", stop
    kernel.dispatch(cpu)

print(f"guest stdout: {kernel.stdout!r}")
print(f"+++ exited with {kernel.status} +++")
assert [nr for nr, _ in kernel.log] == [1, 39, 63, 1, 1000, 231]
assert kernel.stdout == MSG + b"Linux" and kernel.status == ENOSYS
