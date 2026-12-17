"""GDB Remote Serial Protocol stub for BinB.

Load an ELF and serve GDB/LLDB over TCP:

.. code-block:: python

    import binb_gdb
    binb_gdb.serve("127.0.0.1:1234", "hello-x64")
"""

from ._binb_gdb import __version__, serve

__all__ = ["serve", "__version__"]
