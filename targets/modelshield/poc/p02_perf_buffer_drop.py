#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""PoC break 2: ModelShield loses most events under a syscall burst.

ModelShield opens its perf buffer with `page_cnt=64` (model_inspector.py, the
`events.open_perf_buffer(...)` call) and only drains it after the monitored
phase finishes. A 64-page ring at 4 KiB per page holds a few thousand
records; every record submitted while it is full is dropped by the kernel and
counted only in the lost callback, which ModelShield does not report as a
verdict.

This PoC mirrors that: the same 64-byte path record, the same page_cnt=64,
the same post-hoc drain, and 15000 newfstatat calls issued before the first
poll. Anything the burst does inside the dropped 90 % is invisible to the
classifier, so a short-lived attack that keeps the ring full is not seen.

    sudo python3 p02_perf_buffer_drop.py
"""

import ctypes as ct
import os
import time

import common

PROBE = r"""
struct file_data { char path[64]; };
struct event_t {
    u32 pid;
    u32 op;
    struct file_data data;
};
BPF_PERF_OUTPUT(events);
BPF_ARRAY(probe_saw, u64, 1);

TRACEPOINT_PROBE(syscalls, sys_enter_newfstatat) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 zero = 0;
    u64 *count = probe_saw.lookup(&zero);
    if (count)
        *count += 1;
    struct event_t ev = {};
    ev.pid = pid;
    ev.op = 20;
    bpf_probe_read_user_str(&ev.data.path, sizeof(ev.data.path), args->filename);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""

BURST = 15000
PAGE_CNT = 64  # model_inspector.py opens its perf buffer with this


def main():
    name = "p02_perf_buffer_drop"
    common.need_root(name)
    if not common.tracefs():
        common.emit(name, common.UNSUPPORTED, reason="tracefs is not mounted")

    src = common.source("model_inspector.py") or ""
    page_cnt_note = "page_cnt=64" in src.replace(" ", "") or "page_cnt = 64" in src

    bpf, reason, _log = common.load(PROBE)
    if bpf is None:
        common.emit(name, common.UNSUPPORTED, reason=reason)

    seen = []
    lost = [0]

    def on_event(_cpu, data, _size):
        seen.append(ct.cast(data, ct.POINTER(ct.c_char * 24)).contents.raw[:4])

    def on_lost(n):
        lost[0] += int(n)

    bpf["events"].open_perf_buffer(on_event, page_cnt=PAGE_CNT, lost_cb=on_lost)

    started = time.perf_counter()
    for _ in range(BURST):
        os.stat("/etc/hostname")
    burst_ms = round((time.perf_counter() - started) * 1000.0, 2)

    for _ in range(15):
        bpf.perf_buffer_poll(timeout=10)

    saw = bpf["probe_saw"][ct.c_int(0)].value
    missing = max(0, saw - len(seen))
    common.emit(
        name,
        common.BREAKS if missing > 0 else common.HOLDS,
        burst=BURST,
        burst_ms=burst_ms,
        probe_saw=saw,
        captured=len(seen),
        missing=missing,
        lost_callback_reports=lost[0],
        missing_pct=round(missing / max(1, saw) * 100.0, 2),
        page_cnt=PAGE_CNT,
        model_inspector_says_page_cnt_64=page_cnt_note,
    )


if __name__ == "__main__":
    main()
