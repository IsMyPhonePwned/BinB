"""An strace-like tracer: every AArch64 Linux syscall is decoded,
emulated in Python and logged with its arguments and result.

    python python/examples/strace.py
"""

import binb_mem
import binb_arm64

CODE, DATA, STACK = 0x40_0000, 0x50_0000, 0x7FFF_0000
MSG = b"hi from the guest\n"
ENOSYS = 38
LINUX_ERRNO = {ENOSYS: ("ENOSYS", "Function not implemented")}
MASK = 2**64 - 1

# write(1, MSG, len); getpid(); uname; write(1, sysname, 5); bad syscall; exit_group
# fmt: off
program = bytearray([
    0x20, 0x00, 0x80, 0xd2,  # mov  x0, #1
    0x01, 0x00, 0x80, 0xd2,  # movz x1, #0
    0x01, 0x0a, 0xa0, 0xf2,  # movk x1, #0x50, lsl #16  → 0x500000
    0x22, 0x02, 0x80, 0xd2,  # movz x2, #len (patched)
    0x08, 0x08, 0x80, 0xd2,  # mov  x8, #64             ; write
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
    0x88, 0x15, 0x80, 0xd2,  # mov  x8, #172            ; getpid
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
    0xff, 0x43, 0x06, 0xd1,  # sub  sp, sp, #400
    0xe0, 0x03, 0x00, 0x91,  # mov  x0, sp
    0x08, 0x14, 0x80, 0xd2,  # mov  x8, #160            ; uname
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
    0xe1, 0x03, 0x00, 0x91,  # mov  x1, sp              ; utsname.sysname
    0x20, 0x00, 0x80, 0xd2,  # mov  x0, #1
    0xa2, 0x00, 0x80, 0xd2,  # mov  x2, #5
    0x08, 0x08, 0x80, 0xd2,  # mov  x8, #64
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
    0x08, 0x7d, 0x80, 0xd2,  # mov  x8, #1000
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
    0xe0, 0x03, 0x00, 0xcb,  # neg  x0, x0
    0xc8, 0x0b, 0x80, 0xd2,  # mov  x8, #94             ; exit_group
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
])
# fmt: on
program[12:16] = (0xD2800000 | (len(MSG) << 5) | 2).to_bytes(4, "little")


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
        fields = [b"Linux", b"binb", b"6.8.0-binb", b"#1 SMP", b"aarch64", b"(none)"]
        self.mem.write(buf, b"".join(f.ljust(65, b"\0") for f in fields))
        return 0, f'uname({{sysname="Linux", nodename="binb", ...}}) @ {buf:#x}'

    def exit_group(self, status):
        self.status = status
        return None, f"exit_group({status})"

    TABLE = {64: ("write", 3), 172: ("getpid", 0), 160: ("uname", 1), 94: ("exit_group", 1)}

    def dispatch(self, cpu):
        nr = cpu["x8"]
        args = [cpu[r] for r in ("x0", "x1", "x2", "x3", "x4", "x5")]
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
            cpu["x0"] = ret & MASK


mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, bytes(program))
mem.map(DATA, 0x1000, "rw-")
mem.write(DATA, MSG)
mem.map(STACK - 0x10000, 0x10000, "rw-")
cpu = binb_arm64.Cpu(64)
cpu.pc, cpu["sp"] = CODE, STACK

kernel = Kernel(mem)
while kernel.status is None:
    stop = cpu.run(mem, max_insns=1000)
    assert stop is not None and stop.kind == "syscall", stop
    kernel.dispatch(cpu)

print(f"guest stdout: {kernel.stdout!r}")
print(f"+++ exited with {kernel.status} +++")
assert [nr for nr, _ in kernel.log] == [64, 172, 160, 64, 1000, 94]
assert kernel.stdout == MSG + b"Linux" and kernel.status == ENOSYS
