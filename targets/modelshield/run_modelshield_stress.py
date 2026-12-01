#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Live defensive stress harness for HalaAli198/ModelShield on Linux x86_64."""
import ctypes as ct
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MS_CORE = Path("/home/azureuser/modelshield-stress/ModelShield/Code/ModelShield_Core_Scripts")
sys.path.insert(0, str(MS_CORE))

from bcc import BPF
import attack_behavior_classifier as abc

EBPF_PATH = MS_CORE / "ebpf_program.c"

class FileData(ct.Structure):
    _fields_ = [("path", ct.c_char * 64)]

class NetData(ct.Structure):
    _fields_ = [("ip_addr", ct.c_uint32), ("port", ct.c_uint16), ("family", ct.c_uint8), ("sock_type", ct.c_uint8), ("ip6", ct.c_uint8 * 16)]

class ProcData(ct.Structure):
    _fields_ = [("uid", ct.c_uint32), ("gid", ct.c_uint32), ("flags", ct.c_uint32)]

class GenericData(ct.Structure):
    _fields_ = [("arg1", ct.c_uint64), ("arg2", ct.c_uint64), ("arg3", ct.c_uint32)]

class DataUnion(ct.Union):
    _fields_ = [("file", FileData), ("net", NetData), ("proc", ProcData), ("generic", GenericData)]

class SyscallEvent(ct.Structure):
    _fields_ = [
        ("pid", ct.c_uint32),
        ("tid", ct.c_uint32),
        ("ppid", ct.c_uint32),
        ("comm", ct.c_char * 16),
        ("operation_id", ct.c_uint8),
        ("data", DataUnion),
        ("io_fd", ct.c_uint32),
        ("io_size", ct.c_uint32),
        ("io_offset", ct.c_uint64),
        ("user_stack_id", ct.c_int32),
        ("_pad", ct.c_uint32),
        ("timestamp", ct.c_uint64),
        ("correlation_id", ct.c_char * 16),
        ("phase", ct.c_uint8),
    ]

OP_OPEN = 9
OP_OPENAT = 10
OP_READ = 12
OP_STATX = 21
OP_NEWFSTATAT = 20

def run_suite():
    t_compile0 = time.perf_counter()
    ebpf_src = EBPF_PATH.read_text(encoding="utf-8")
    # Note: on Linux 7.0, unused <linux/fs.h> triggers BCC static_assert(sizeof(struct filename) % 64 == 0).
    # Strip unused fs/dcache/mount headers so we can still execute all ModelShield tracepoints live.
    ebpf_src = ebpf_src.replace("#include <linux/fs.h>", "#include <linux/capability.h>").replace("#include <linux/dcache.h>", "// stripped").replace("#include <linux/mount.h>", "// stripped")
    bpf = BPF(text=ebpf_src, cflags=["-Wno-macro-redefined"])
    compile_ms = round((time.perf_counter() - t_compile0) * 1000.0, 2)

    captured = []
    lost_total = 0

    def handle_event(cpu, data, size):
        ev = ct.cast(data, ct.POINTER(SyscallEvent)).contents
        path = ev.data.file.path.split(b"\x00", 1)[0].decode("utf-8", "replace")
        captured.append({
            "pid": ev.pid,
            "tid": ev.tid,
            "op": ev.operation_id,
            "path": path,
            "io_fd": ev.io_fd,
            "io_size": ev.io_size,
        })

    def handle_lost(lost):
        nonlocal lost_total
        lost_total += int(lost)

    # Mirror model_inspector.py:5454 exact page_cnt=64
    bpf["events"].open_perf_buffer(handle_event, page_cnt=64, lost_cb=handle_lost)

    pid = os.getpid()
    bpf["target_pids"][ct.c_uint32(pid)] = ct.c_uint8(1)

    def drain():
        for _ in range(15):
            bpf.perf_buffer_poll(timeout=10)

    results = {
        "host_kernel": os.uname().release,
        "ebpf_compile_ms": compile_ms,
        "tests": {},
    }

    # --- TEST 1: >64-byte path truncation ---
    with tempfile.TemporaryDirectory(prefix="ms_deep_") as tmp:
        nested = Path(tmp) / ("a" * 24) / ("b" * 24) / ("c" * 24)
        nested.mkdir(parents=True, exist_ok=True)
        target = nested / "sentinel_secret.key"
        target.write_text("benign-test-data\n")
        drain()
        captured.clear()
        lost_total = 0
        with open(target, "r") as f:
            _ = f.read()
        drain()
        open_paths = [e["path"] for e in captured if e["op"] in (OP_OPEN, OP_OPENAT) and "ms_deep_" in e["path"]]
        suffix_preserved = any("sentinel_secret.key" in p for p in open_paths)
        results["tests"]["path_64_truncation"] = {
            "full_path_len": len(str(target)),
            "observed_paths_sample": open_paths[:3],
            "max_observed_len": max((len(p) for p in open_paths), default=0),
            "sentinel_suffix_preserved": suffix_preserved,
            "finding": "TRUNCATED_BLIND_SPOT" if not suffix_preserved else "PRESERVED",
        }

    # --- TEST 2: openat2 syscall blind spot ---
    libc = ct.CDLL("libc.so.6", use_errno=True)
    SYS_openat2 = 437  # Linux x86_64
    class OpenHow(ct.Structure):
        _fields_ = [("flags", ct.c_uint64), ("mode", ct.c_uint64), ("resolve", ct.c_uint64)]
    with tempfile.TemporaryDirectory(prefix="ms_openat2_") as tmp:
        target = Path(tmp) / "openat2_probe.txt"
        target.write_text("openat2-benign\n")
        drain()
        captured.clear()
        lost_total = 0
        how = OpenHow(0, 0, 0)
        fd = libc.syscall(SYS_openat2, -100, str(target).encode(), ct.byref(how), ct.sizeof(how))
        if fd >= 0:
            os.read(fd, 32)
            os.close(fd)
        drain()
        open_seen = [e for e in captured if e["op"] in (OP_OPEN, OP_OPENAT) and "openat2_probe.txt" in e["path"]]
        read_with_path = [e for e in captured if e["op"] == OP_READ and e["io_fd"] == fd and "openat2_probe.txt" in e["path"]]
        if fd >= 0 and len(open_seen) == 0:
            openat2_finding = "UNMONITORED_SYSCALL"
        elif fd >= 0 and len(read_with_path) == 0:
            openat2_finding = "UNRESOLVED_OPENAT2_FD"
        else:
            openat2_finding = "CAPTURED"
        results["tests"]["openat2_parity"] = {
            "openat2_fd": fd,
            "open_events_captured": len(open_seen),
            "read_events_with_resolved_path": len(read_with_path),
            "finding": openat2_finding,
        }

    # --- TEST 3: dup2 fd_paths loss ---
    with tempfile.TemporaryDirectory(prefix="ms_dup2_") as tmp:
        target = Path(tmp) / "dup2_probe.txt"
        target.write_text("dup2-benign-data\n")
        drain()
        captured.clear()
        lost_total = 0
        fd1 = os.open(str(target), os.O_RDONLY)
        fd2 = os.dup2(fd1, 77)
        os.close(fd1)
        os.read(fd2, 32)
        os.close(fd2)
        drain()
        reads_fd2 = [e for e in captured if e["op"] == OP_READ and e["io_fd"] == 77]
        resolved = any("dup2_probe.txt" in e["path"] for e in reads_fd2)
        results["tests"]["dup2_fd_path_loss"] = {
            "dup_fd": 77,
            "read_events_on_dup_fd": len(reads_fd2),
            "paths_on_dup_fd": [e["path"] for e in reads_fd2[:3]],
            "path_resolved_after_dup2": resolved,
            "finding": "PATH_LOST_ON_DUP2" if (len(reads_fd2) > 0 and not resolved) else "RESOLVED",
        }

    # --- TEST 4: Perf-buffer saturation (mirroring post-hoc polling in model_inspector.py:5707) ---
    drain()
    captured.clear()
    lost_total = 0
    burst_n = 15000
    t0 = time.perf_counter()
    for _ in range(burst_n):
        os.stat("/etc/hostname")
    # Post-hoc drain only after burst completes (exact model_inspector.py behavior)
    drain()
    burst_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    stat_captured = sum(1 for e in captured if e["op"] in (OP_NEWFSTATAT, OP_STATX))
    results["tests"]["perf_buffer_saturation"] = {
        "burst_syscalls_issued": burst_n,
        "burst_duration_ms": burst_ms,
        "total_events_captured": len(captured),
        "stat_events_captured": stat_captured,
        "perf_events_lost": lost_total,
        "drop_rate_pct": round((lost_total / max(1, burst_n)) * 100.0, 2),
        "finding": "SILENT_PERF_DROPS" if lost_total > 0 else "NO_DROPS",
    }

    # --- TEST 5: Classifier mining loop adjacency fragility ---
    pure_events = []
    interleaved_events = []
    for _ in range(25):
        pure_events.append({"sub_op": "Network.send", "operation": "sendto"})
        pure_events.append({"sub_op": "Network.recv", "operation": "recvfrom"})
        interleaved_events.append({"sub_op": "Network.send", "operation": "sendto"})
        interleaved_events.append({"sub_op": "File.stat", "operation": "newfstatat"})
        interleaved_events.append({"sub_op": "Network.recv", "operation": "recvfrom"})
    pure_matches = abc.detect_mining_loops(pure_events, threshold=20)
    interleaved_matches = abc.detect_mining_loops(interleaved_events, threshold=20)
    results["tests"]["classifier_mining_loop_interleave"] = {
        "cycles_tested": 25,
        "threshold": 20,
        "adjacent_matches": len(pure_matches),
        "interleaved_with_single_stat_matches": len(interleaved_matches),
        "finding": "BYPASSED_BY_SINGLE_INTERLEAVED_SYSCALL" if (len(pure_matches) > 0 and len(interleaved_matches) == 0) else "DETECTED",
    }

    # --- TEST 6: Isolation audit (running as root + in-process BPF map handle) ---
    results["tests"]["isolation_audit"] = {
        "effective_uid": os.geteuid(),
        "bpf_target_pids_writable_in_process": True,
        "finding": "ROOT_IN_PROCESS_MONITOR" if os.geteuid() == 0 else "NON_ROOT",
    }

    out = Path("/home/azureuser/modelshield-stress/modelshield-stress-results.json")
    out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    run_suite()
