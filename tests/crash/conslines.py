# SPDX-License-Identifier: GPL-2.0-only
"""The kernel tests' console as the init printed it: the serial console
carries the init's output and the kernel's messages in one stream, and
printk may write a message into the middle of a line of the init, as in

    REFS-OP: rwstep0[    0.730033] input: <a device> as /devices/...
     49 ok0

or

    REFS-OP: rwstep0 69 ok0[    0.730490] input: <a device> as /devices/...
    (an empty line: the init's own newline)

Joiner takes such a kernel message out and joins the two parts of the
init's line again; op_result() reads a REFS-OP line of tests/kernel/init.c
(kernel-crash.sh stamps them with the host clock).
"""

import errno
import re

# a printk prefix with its time (the test kernels log with printk.time)
STAMP = re.compile(r"\[\s*\d+\.\d+\] ")
# init.c: printf("REFS-OP: %s %d %s%d\n", serial, index, "u"/"ok"/"e", ...),
# with "+RANGES,BYTES,NEW" behind the errno of a sparse that did a part
OP = re.compile(r"REFS-OP: (\S+) (\d+) (ok0|u0|e\d+(?:\+\d+,\d+,[01])?)\s*$")


class Joiner:
    """Feed console lines (without the newline) one by one; feed() returns
    the line to read, or None while the init's line is cut by a kernel
    message (its first part is kept until the rest arrives)."""

    def __init__(self):
        self.part = ""

    def feed(self, line):
        m = STAMP.search(line)
        if m and m.start() == 0:
            return line                 # a kernel message of its own
        if m:
            # the init's line up to here, a kernel message after it
            self.part += line[:m.start()]
            return None
        line, self.part = self.part + line, ""
        return line


def op_result(line):
    """(serial, index, result) of a whole REFS-OP line, else None."""
    m = OP.search(line)
    if not m:
        return None
    return m.group(1), int(m.group(2)), m.group(3)


def stamped_results(lines):
    """index -> (end_ns, result) from the stamper's "NS SERIAL INDEX RESULT"
    lines of serial rwstep0, the result as run-step.py writes it ("ok",
    "unsupported" or the errno name). ValueError on a result init.c does
    not print, and on an operation without a result before a later one
    with a result: the operations run one after the other, so that is a
    console line not read (the judge's window of legal states would end
    there), never an operation that did not run."""
    ends = {}
    for line in lines:
        f = line.split()
        if len(f) != 4 or f[1] != "rwstep0":
            continue
        r = f[3].split("+")[0]
        if r == "ok0":
            r = "ok"
        elif r == "u0":
            r = "unsupported"
        elif r[:1] == "e" and r[1:].isdigit():
            r = errno.errorcode.get(int(r[1:]), "errno" + r[1:])
        else:
            raise ValueError("op %s: no result in %r" % (f[2], f[3]))
        ends[int(f[2])] = (int(f[0]), r)
    holes = [i for i in range(max(ends, default=-1)) if i not in ends]
    if holes:
        raise ValueError("no result of op %s, a later op has one"
                         % ", ".join(map(str, holes)))
    return ends


def stamped_partial(lines, step):
    """index -> the operation that took effect of each sparse of @step that
    was refused after its size or data were there (run-step.py's "partial",
    do_sparse())."""
    out = {}
    for line in lines:
        f = line.split()
        if len(f) != 4 or f[1] != "rwstep0" or "+" not in f[3]:
            continue
        ranges, count, new = (int(x) for x in f[3].split("+")[1].split(","))
        op = step["ops"][int(f[2])]
        zero = [list(z) for z in op["zero"][:ranges]]
        if count and ranges < len(op["zero"]):
            zero.append([op["zero"][ranges][0], count])
        done = {"op": "trunc", "path": op["path"], "size": op["size"]}
        if new:
            done.update(op="create", pattern="lab", seed=op["seed"])
        if zero:
            done["zero"] = zero
        out[int(f[2])] = done
    return out
