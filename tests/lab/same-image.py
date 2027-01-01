#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Are two sparse image files the same? Holes are zeros and are not read.

Usage: same-image.py A B
Exit status: 0 the same, 1 different (the first difference is printed).
"""
import errno
import os
import sys

CHUNK = 1 << 20


def data(fd, size):
    """Yield the (start, end) ranges of @fd that hold data."""
    at = 0
    while at < size:
        try:
            start = os.lseek(fd, at, os.SEEK_DATA)
        except OSError as e:
            if e.errno == errno.ENXIO:
                return
            raise
        at = min(os.lseek(fd, start, os.SEEK_HOLE), size)
        yield start, at


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    a, b = (os.open(p, os.O_RDONLY) for p in sys.argv[1:])
    size = os.fstat(a).st_size
    if size != os.fstat(b).st_size:
        print("sizes differ")
        return 1
    # the data of either file against the same range of the other
    for one, two in ((a, b), (b, a)):
        for start, end in data(one, size):
            for off in range(start, end, CHUNK):
                n = min(CHUNK, end - off)
                if os.pread(one, n, off) != os.pread(two, n, off):
                    print(f"differ in the {n} bytes at {off:#x}")
                    return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
