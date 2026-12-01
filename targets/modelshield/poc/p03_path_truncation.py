#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""PoC break 3: a path longer than 63 bytes is recorded cut in half.

ModelShield keeps `struct file_data { char path[64]; }` in ebpf_program.c and
fills it with `bpf_probe_read_user_str(&info.path, sizeof(info.path), ...)`.
That call stops at sizeof() - 1 bytes, so every recorded path is at most 63
characters and the last one is silently dropped. The classifier then matches
patterns against the prefix, so

    /tmp/ms_deep_xxxx/aaaa.../bbbb.../cccc.../sentinel_secret.key

is recorded as

    /tmp/ms_deep_xxxx/aaaa.../bbbb.../cccc...

and a rule that names the file, its extension, or its directory tail never
sees the part that distinguishes it. An attacker picks a deep directory and
the file's name stops reaching the events.

    sudo python3 p03_path_truncation.py
"""

import ctypes as ct
import os
import tempfile
from pathlib import Path

import common

PROBE = r"""
struct file_data { char path[64]; };
struct event_t { u32 pid; u32 op; struct file_data data; };
BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct event_t ev = {};
    ev.pid = pid;
    ev.op = 10;
    bpf_probe_read_user_str(&ev.data.path, sizeof(ev.data.path), args->filename);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""

SENTINEL = "sentinel_secret.key"


def main():
    name = "p03_path_truncation"
    common.need_root(name)
    if not common.tracefs():
        common.emit(name, common.UNSUPPORTED, reason="tracefs is not mounted")

    src = common.source("ebpf_program.c") or ""
    declares_64 = "char path[64];" in src.replace("  ", " ")

    bpf, reason, _log = common.load(PROBE)
    if bpf is None:
        common.emit(name, common.UNSUPPORTED, reason=reason)

    paths = []

    def on_event(_cpu, data, _size):
        raw = ct.cast(data, ct.POINTER(ct.c_char * (8 + 64))).contents.raw
        paths.append(raw[8:].split(b"\x00", 1)[0].decode("utf-8", "replace"))

    bpf["events"].open_perf_buffer(on_event, page_cnt=64)

    with tempfile.TemporaryDirectory(prefix="ms_deep_") as tmp:
        nested = Path(tmp) / ("a" * 24) / ("b" * 24) / ("c" * 24)
        nested.mkdir(parents=True)
        target = nested / SENTINEL
        target.write_text("benign\n")
        with open(target) as f:
            f.read()
        for _ in range(15):
            bpf.perf_buffer_poll(timeout=10)

    mine = [p for p in paths if "ms_deep_" in p]
    longest = max((len(p) for p in mine), default=0)
    tail_seen = any(SENTINEL in p for p in mine)

    common.emit(
        name,
        common.BREAKS if mine and not tail_seen else common.HOLDS,
        full_path_len=len(str(target)),
        recorded=mine[:2],
        longest_recorded=longest,
        tail_preserved=tail_seen,
        model_declares_char_path_64=declares_64,
    )


if __name__ == "__main__":
    main()
