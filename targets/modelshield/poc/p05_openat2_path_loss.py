#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""PoC break 5: openat2() is not probed, so its descriptors carry no path.

ModelShield probes `sys_enter_open`, `sys_enter_openat` and `sys_enter_creat`
and nothing else for opening a file: `ebpf_program.c` has no
`TRACEPOINT_PROBE(syscalls, sys_enter_openat2)`. openat2 is the syscall glibc,
systemd and every modern loader reach for when they want RESOLVE_NO_SYMLINKS
or RESOLVE_BENEATH, so a descriptor opened that way is never put in
`fd_paths`.

Because `ebpf_program.c` has no `sys_enter_openat2` or `sys_exit_openat2`
probe, an `openat2()` descriptor is never inserted into `fd_paths`, so every
read, write and getdents on that descriptor afterwards has an empty path and
the classifier cannot tell what was read. (In the original Azure harness run,
`open_events_captured: 1` came from the un-drained setup `write_text()` call.)

    sudo python3 p05_openat2_path_loss.py
"""

import ctypes as ct
import os
import tempfile
from pathlib import Path

import common

SYS_OPENAT2 = 437  # same number on x86-64 and arm64

PROBE = r"""
struct fd_info { char path[64]; u64 timestamp; u32 pid; u32 flags; u32 mode; };
struct file_data { char path[64]; };
struct event_t { u32 pid; u32 op; u32 io_fd; struct file_data data; };
BPF_HASH(target_pids, u32, u8);
BPF_HASH(fd_paths, u64, struct fd_info);
BPF_PERF_OUTPUT(events);

static u64 fd_key(u64 fd) {
    return (bpf_get_current_pid_tgid() & 0xffffffff00000000ULL) | (fd & 0xffffffffULL);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pids.lookup(&pid) == 0)
        return 0;
    struct fd_info info = {};
    info.pid = pid;
    bpf_probe_read_user_str(&info.path, sizeof(info.path), args->filename);
    u64 temp = pid;  /* the map's key is u64, so the 4-byte pid needs its own slot */
    fd_paths.update(&temp, &info);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
    u64 ret = args->ret;
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pids.lookup(&pid) == 0 || ret > 0xffffffffULL)
        return 0;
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
    if (target_pids.lookup(&pid) == 0)
        return 0;
    u64 fd = args->fd;
    struct event_t ev = {};
    ev.pid = pid;
    ev.op = 12;
    ev.io_fd = fd;
    u64 key = fd_key(fd);
    struct fd_info *info = fd_paths.lookup(&key);
    if (info != 0)
        bpf_probe_read_kernel_str(&ev.data.path, sizeof(ev.data.path), info->path);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""


class OpenHow(ct.Structure):
    _fields_ = [("flags", ct.c_uint64), ("mode", ct.c_uint64), ("resolve", ct.c_uint64)]


def main():
    name = "p05_openat2_path_loss"
    common.need_root(name)
    if not common.tracefs():
        common.emit(name, common.UNSUPPORTED, reason="tracefs is not mounted")

    src = common.source("ebpf_program.c") or ""
    probes_openat2 = "sys_enter_openat2" in src

    me, why = common.tracepoint_pid()
    if me is None:
        common.emit(name, common.UNSUPPORTED, reason=why)

    libc = ct.CDLL("libc.so.6", use_errno=True)
    with tempfile.TemporaryDirectory(prefix="ms_openat2_") as tmp:
        # The file is created before the probe is loaded, so no openat of this
        # process has put its descriptor into fd_paths. Whatever the read on the
        # openat2 descriptor resolves to therefore comes from openat2, or from
        # nothing at all.
        target = Path(tmp) / "openat2_probe.txt"
        target.write_text("openat2-benign\n")

        bpf, reason, _log = common.load(PROBE)
        if bpf is None:
            common.emit(name, common.UNSUPPORTED, reason=reason)

        reads = []

        def on_event(_cpu, data, _size):
            raw = ct.cast(data, ct.POINTER(ct.c_char * 76)).contents.raw
            reads.append({"fd": int.from_bytes(raw[8:12], "little"),
                          "path": raw[12:76].split(b"\x00", 1)[0].decode("utf-8", "replace")})

        bpf["events"].open_perf_buffer(on_event, page_cnt=64)
        bpf["target_pids"][ct.c_uint32(me)] = ct.c_uint8(1)

        # RESOLVE_NO_SYMLINKS (0x04) is what a loader reaches for openat2 to get.
        how = OpenHow(0, 0, 0x04)
        fd = int(libc.syscall(SYS_OPENAT2, ct.c_int(-100), str(target).encode(),
                              ct.byref(how), ct.sizeof(how)))
        if fd < 0:
            common.emit(name, common.UNSUPPORTED,
                        reason=f"openat2 failed: errno {ct.get_errno()}")
        os.read(fd, 32)
        os.close(fd)
        for _ in range(15):
            bpf.perf_buffer_poll(timeout=10)

        on_fd = [e for e in reads if e["fd"] == fd]
        with_path = [e for e in on_fd if e["path"]]

        common.emit(
            name,
            common.BREAKS if on_fd and not with_path else common.HOLDS,
            openat2_fd=fd,
            openat2_path=str(target),
            reads_on_fd=len(on_fd),
            reads_with_path=len(with_path),
            paths=[e["path"] for e in on_fd[:3]],
            model_probes_openat2=probes_openat2,
        )


if __name__ == "__main__":
    main()
