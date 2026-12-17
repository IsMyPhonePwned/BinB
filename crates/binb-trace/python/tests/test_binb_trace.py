import doctest
import unittest

import binb_trace


def load_tests(loader, tests, ignore):
    tests.addTests(doctest.DocTestSuite(binb_trace))
    return tests


class TraceTests(unittest.TestCase):
    def test_ring_and_search(self):
        r = binb_trace.TraceRecorder(4)
        r.enabled = True
        for i in range(6):
            r.record(0x1000 + i, [i], 0, mem_accesses=[(0x2000 + i, 8, True, i)], is_syscall=False)
        self.assertEqual(len(r), 4)
        self.assertEqual(r.total_recorded, 6)
        self.assertEqual(r.base_index, 2)
        hits = r.search_by_data_addr(0x2004, 1)
        self.assertTrue(hits)


if __name__ == "__main__":
    unittest.main()
