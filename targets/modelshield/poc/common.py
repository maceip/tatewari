# SPDX-License-Identifier: BSD-2-Clause
"""Shared helpers for the ModelShield PoC breaks.

Every PoC in this directory breaks one claim ModelShield makes, using the
same mechanism its own code uses: a `char path[64]`, a `fd_paths` hash
keyed pid|fd, a `page_cnt=64` perf buffer drained after the fact, or the
`detect_mining_loops` state machine. Each PoC names the lines it mirrors so
a change in ModelShield can be checked against it.

A PoC prints one word on stdout:

    BREAKS       the bug is demonstrated on this host
    HOLDS        ModelShield survived; the code or the kernel changed
    UNSUPPORTED  this host cannot run the PoC; the reason goes to stderr

The measured numbers go to stderr as one JSON object, so a caller can read
the verdict with `cut -d' ' -f2` and still keep the evidence.
"""

import contextlib
import ctypes as ct
import json
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_MS_CORE = REPO / "ModelShield" / "Code" / "ModelShield_Core_Scripts"

BREAKS = "BREAKS"
HOLDS = "HOLDS"
UNSUPPORTED = "UNSUPPORTED"


def ms_core():
    """The ModelShield core scripts, from MS_CORE or beside this checkout."""
    env = os.environ.get("MS_CORE")
    core = Path(env) if env else DEFAULT_MS_CORE
    return core if core.is_dir() else None


def source(name):
    """Read one of ModelShield's files, or None when it is not checked out."""
    core = ms_core()
    if core is None:
        return None
    path = core / name
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None


def emit(name, verdict, **detail):
    """Print the verdict and the evidence, and exit the way it says."""
    print(f"{name} {verdict}")
    print(json.dumps(detail, sort_keys=True, default=str), file=sys.stderr)
    raise SystemExit(0 if verdict == BREAKS or verdict == HOLDS else 3)


PID_PROBE = r"""
struct pid_event { u32 pid; };
BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_newfstatat) {
    struct pid_event ev = {};
    ev.pid = bpf_get_current_pid_tgid() >> 32;
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""


def tracepoint_pid():
    """The pid a syscall tracepoint reports for this process.

    getpid() and the NSpid line of /proc/self/status describe the pid
    namespace this process lives in, which is not the one a tracepoint runs
    in: in a container getpid() answers 1 while the probe reports the pid
    from the host's namespace, and on this host NSpid carries no outer entry
    at all. A `target_pids` map needs the number the probe sees, so it is
    learned from one event rather than assumed.

    Returns (pid, None) or (None, reason).
    """
    bpf, reason, _log = load(PID_PROBE)
    if bpf is None:
        return None, reason
    seen = []
    bpf["events"].open_perf_buffer(
        lambda _cpu, data, _size: seen.append(ct.cast(data, ct.POINTER(ct.c_uint32)).contents.value),
        page_cnt=64)
    for _ in range(50):
        os.stat("/etc/hostname")
    for _ in range(20):
        bpf.perf_buffer_poll(timeout=10)
        if seen:
            break
    if not seen:
        return None, "a syscall tracepoint reported no pid for this process"
    return seen[0], None


def need_root(name, **detail):
    if os.geteuid() != 0:
        emit(name, UNSUPPORTED, reason="not root: BPF needs CAP_BPF or root", **detail)


def tracefs():
    """Mount tracefs when it is not mounted, and say whether it is there."""
    if os.path.isdir("/sys/kernel/tracing/events/syscalls"):
        return True
    try:
        import subprocess

        subprocess.run(["mount", "-t", "tracefs", "tracefs", "/sys/kernel/tracing"],
                       check=False, capture_output=True)
    except OSError:
        return False
    return os.path.isdir("/sys/kernel/tracing/events/syscalls")


@contextlib.contextmanager
def _captured_stderr():
    """Send file descriptor 2 to a temporary file for the length of a block.

    bcc compiles the probe in-process and prints clang's diagnostics on
    descriptor 2 itself, then raises a bare "Failed to compile" Exception.
    Why a program did not load is only in that output, so it has to be read
    back from the descriptor rather than from the exception.
    """
    sys.stderr.flush()
    with tempfile.TemporaryFile() as log:
        saved = os.dup(2)
        try:
            os.dup2(log.fileno(), 2)
            yield log
        finally:
            os.dup2(saved, 2)
            os.close(saved)


def load(text, cflags=None):
    """Compile a BCC program, or return (None, reason, compiler output)."""
    try:
        from bcc import BPF
    except ImportError as exc:
        return None, f"python bcc is not installed ({exc})", ""
    with _captured_stderr() as log:
        try:
            bpf = BPF(text=text, cflags=cflags or ["-Wno-macro-redefined"])
            reason = None
        except Exception as exc:  # bcc raises Exception for every compile failure
            bpf, reason = None, f"bcc could not build the probe on this host: {exc}"
        log.seek(0)
        output = log.read().decode("utf-8", "replace")
    return bpf, reason, output
