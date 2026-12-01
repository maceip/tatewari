#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""PoC break 4: a read on a dup2()ed descriptor has no path at all.

ModelShield resolves reads, writes and getdents64 through `fd_paths`, a
BPF_HASH keyed `pid|fd` that only the open/openat/creat probes fill, by
re-keying the entry from `pid|tid` to `pid|fd` on syscall exit. `dup2()`
creates a descriptor no open probe ever saw, so the lookup on it misses and
the event leaves with an empty path — the classifier sees a read of nothing.

    fd = os.open("secret.key", os.O_RDONLY)
    os.dup2(fd, 77)          # fd_paths has pid|fd, never pid|77
    os.read(77, 32)          # recorded path is ""

A program that opens once, duplicates, closes the original and reads the copy
hides every later read: only the open carries a name.

    sudo python3 p04_dup2_path_loss.py
"""

import ctypes as ct
import os
import tempfile
from pathlib import Path

import common

PROBE = r"""
struct fd_info { char path[64]; u64 timestamp; u32 pid; u32 flags; u32 mode; };
struct event_t { u32 pid; u32 op; u32 io_fd; char path[64]; };
BPF_HASH(fd_paths, u64, struct fd_info);
BPF_PERF_OUTPUT(events);

static u64 fd_key(u64 fd) {
    return (bpf_get_current_pid_tgid() & 0xffffffff00000000ULL) | (fd & 0xffffffffULL);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct fd_info info = {};
    info.pid = pid;
    bpf_probe_read_user_str(&info.path, sizeof(info.path), args->filename);
    u64 temp = pid;  /* the map's key is u64, so the 4-byte pid needs its own slot */
    fd_paths.update(&temp, &info);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
    u64 ret = args->ret;
    if (ret > 0xffffffffULL)
        return 0;
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 temp = pid;
    struct fd_info *info = fd_paths.lookup(&temp);
    if (info == 0)
        return 0;
    u64 key = fd_key(ret);
    fd_paths.update(&key, info);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_read) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 fd = args->fd;
    struct event_t ev = {};
    ev.pid = pid;
    ev.op = 12;
    ev.io_fd = fd;
    u64 key = fd_key(fd);
    struct fd_info *info = fd_paths.lookup(&key);
    if (info != 0)
        bpf_probe_read_kernel_str(&ev.path, sizeof(ev.path), info->path);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""

DUP_FD = 77


def main():
    name = "p04_dup2_path_loss"
    common.need_root(name)
    if not common.tracefs():
        common.emit(name, common.UNSUPPORTED, reason="tracefs is not mounted")

    src = common.source("ebpf_program.c") or ""
    uses_fd_paths = "fd_paths" in src

    me, why = common.tracepoint_pid()
    if me is None:
        common.emit(name, common.UNSUPPORTED, reason=why)

    bpf, reason, _log = common.load(PROBE)
    if bpf is None:
        common.emit(name, common.UNSUPPORTED, reason=reason)

    reads = []

    def on_event(_cpu, data, _size):
        raw = ct.cast(data, ct.POINTER(ct.c_char * 76)).contents.raw
        reads.append({
            "pid": int.from_bytes(raw[0:4], "little"),
            "fd": int.from_bytes(raw[8:12], "little"),
            "path": raw[12:76].split(b"\x00", 1)[0].decode("utf-8", "replace"),
        })

    def drain():
        for _ in range(15):
            bpf.perf_buffer_poll(timeout=10)

    bpf["events"].open_perf_buffer(on_event, page_cnt=64)

    with tempfile.TemporaryDirectory(prefix="ms_dup2_") as tmp:
        target = Path(tmp) / "dup2_probe.txt"
        target.write_text("dup2-benign-data\n")
        fd = os.open(str(target), os.O_RDONLY)
        dup = os.dup2(fd, DUP_FD)
        os.close(fd)
        os.read(dup, 32)
        os.close(dup)
        drain()

    on_dup = [e for e in reads if e["pid"] == me and e["fd"] == DUP_FD]
    lost_path = [e for e in on_dup if not e["path"]]

    common.emit(
        name,
        common.BREAKS if on_dup and lost_path else common.HOLDS,
        dup_fd=dup,
        reads_on_dup_fd=len(on_dup),
        reads_without_path=len(lost_path),
        paths=[e["path"] for e in on_dup[:3]],
        model_uses_fd_paths=uses_fd_paths,
    )


if __name__ == "__main__":
    main()
