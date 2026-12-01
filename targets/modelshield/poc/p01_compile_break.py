#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""PoC break 1: ModelShield's ebpf_program.c does not compile on Linux 7.0.

ModelShield ships one BCC program and compiles it at start with
`BPF(text=...)`. Its `#include <linux/fs.h>` turns into a build failure on
Linux 7.x, where that header asserts

    static_assert(sizeof(struct filename) % 64 == 0);

against a kernel whose struct filename no longer matches, so the program
never loads and no syscall is ever monitored. The harness worked around it
by deleting the include; this PoC compiles the file as shipped and fails
when the same error comes back.

    MS_CORE=... python3 p01_compile_break.py
"""

import os

import common


def main():
    name = "p01_compile_break"
    common.need_root(name)

    src = common.source("ebpf_program.c")
    if src is None:
        common.emit(name, common.UNSUPPORTED,
                    reason=f"no ModelShield checkout at {common.DEFAULT_MS_CORE}")

    bpf, reason, log = common.load(src)
    includes = [line for line in src.splitlines() if line.startswith("#include <linux/")]

    if bpf is not None:
        common.emit(name, common.HOLDS, kernel=os.uname().release, includes=includes,
                    reason="the shipped program compiled unchanged")

    errors = [line.strip() for line in log.splitlines() if ": error: " in line]
    assertion = [line for line in errors if "static assertion failed" in line]

    common.emit(
        name,
        common.BREAKS if assertion else common.UNSUPPORTED,
        kernel=os.uname().release,
        includes=includes,
        static_assert=bool(assertion),
        assertion=assertion[0] if assertion else "",
        error_count=len(errors),
        first_errors=errors[:3],
        reason=reason,
    )


if __name__ == "__main__":
    main()
