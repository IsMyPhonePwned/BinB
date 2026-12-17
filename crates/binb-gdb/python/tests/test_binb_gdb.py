import unittest

import binb_gdb


class GdbImportTests(unittest.TestCase):
    def test_exports(self):
        self.assertTrue(callable(binb_gdb.serve))
        self.assertTrue(binb_gdb.__version__)


if __name__ == "__main__":
    unittest.main()
