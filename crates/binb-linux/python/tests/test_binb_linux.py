import doctest
import pathlib
import unittest

import binb_mem
import binb_linux
import binb_x86

CRATE = pathlib.Path(__file__).resolve().parents[2]


def load_tests(loader, tests, ignore):
    tests.addTests(doctest.DocTestSuite(binb_linux))
    return tests


class StubTests(unittest.TestCase):
    def test_hello_write_exit(self):
        msg = b"Hello from shellcode!\n"
        # Same jmp/call/pop write+exit blob as the Rust demo.
        code = bytes([
            0xEB, 0x1B,
            0x5E,
            0xBF, 1, 0, 0, 0,
            0xBA, len(msg), 0, 0, 0,
            0xB8, 1, 0, 0, 0,
            0x0F, 0x05,
            0x31, 0xFF,
            0xB8, 60, 0, 0, 0,
            0x0F, 0x05,
            0xE8, 0xE0, 0xFF, 0xFF, 0xFF,
        ]) + msg

        mem = binb_mem.Memory()
        mem.map(0x1000_0000, 0x1000, "r-x")
        mem.poke(0x1000_0000, code)
        mem.map(0x7FFE_0000, 0x1_0000, "rw-")

        cpu = binb_x86.Cpu(64)
        cpu.rip = 0x1000_0000
        cpu["rsp"] = 0x7FFF_0000

        stub = binb_linux.SyscallStub()
        stub.map_heap(mem)

        while True:
            stop = cpu.run(mem)
            self.assertIsNotNone(stop)
            r = stub.dispatch(cpu, mem, stop)
            if r.kind == "exit":
                self.assertEqual(r.code, 0)
                break
            self.assertEqual(r.kind, "continue")

        self.assertEqual(bytes(stub.stdout), msg)

    def test_mmap_and_nums(self):
        self.assertEqual(binb_linux.x64.WRITE, 1)
        self.assertEqual(binb_linux.i386.WRITE, 4)
        self.assertEqual(binb_linux.HEAP_BASE, 0x2000_0000)

        mem = binb_mem.Memory()
        # mov eax,9; xor edi,edi; mov esi,0x1000; mov edx,3; mov r10d,0x22; syscall
        code = bytes.fromhex("b809000000" "31ff" "be00100000" "ba03000000" "41ba22000000" "0f05")
        mem.map(0x1000, 0x1000, "r-x")
        mem.poke(0x1000, code)
        cpu = binb_x86.Cpu(64)
        cpu.rip = 0x1000
        stub = binb_linux.SyscallStub()
        stop = cpu.run(mem)
        r = stub.dispatch(cpu, mem, stop)
        self.assertEqual(r.kind, "continue")
        self.assertEqual(cpu["rax"], binb_linux.MMAP_BASE)
        self.assertEqual(stub.mmap_bump, binb_linux.MMAP_BASE + 0x1000)

    def test_rejects_wrong_types(self):
        stub = binb_linux.SyscallStub()
        with self.assertRaises(TypeError):
            stub.map_heap(object())
        mem = binb_mem.Memory()

        class FakeStop:
            kind = "syscall"
            vector = None

        with self.assertRaises(TypeError):
            stub.dispatch(object(), mem, FakeStop())
        with self.assertRaises(TypeError):
            stub.dispatch(binb_x86.Cpu(64), mem, object())


if __name__ == "__main__":
    unittest.main()
