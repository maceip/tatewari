# ModelShield Stress Harness

Defensive, research-only stress harness for [HalaAli198/ModelShield](https://github.com/HalaAli198/ModelShield) (IEEE ACSAC 2026), evaluating its real `ebpf_program.c` (`page_cnt=64`, post-hoc polling) and `attack_behavior_classifier.py` on live Linux (`7.0.0-1020-azure`).

## Live Results Summary (`modelshield-stress-results.json`)

Recorded on `7.0.0-1020-azure` (patched `ebpf_compile_ms`: `4184.13 ms` after stripping unused `<linux/fs.h>`, `<linux/dcache.h>`, and `<linux/mount.h>` headers — see `p01_compile_break` below for the unmodified Linux 7.0 compile failure):

| Test | Measured Result | JSON `finding` |
|---|---|---|
| **Perf-Buffer Saturation** | `15,000` `os.stat()` calls in `176.07 ms` → `1,547` stat events captured, **`13,454` perf-buffer events lost (`89.69%`)** (`1,547 + 13,454 = 15,001` because `lost_cb` spans all hooked syscalls on that PID) | `SILENT_PERF_DROPS` |
| **>64-Byte Path Truncation** | `116`-byte path truncated to `63` bytes (`sentinel_suffix_preserved: false`) | `TRUNCATED_BLIND_SPOT` |
| **`dup2()` FD Path Loss** | `1` `read()` captured on duplicated FD, `paths_on_dup_fd: [""]`, `path_resolved_after_dup2: false` | `PATH_LOST_ON_DUP2` |
| **`openat2()` Parity** | `openat2_fd: 277`, `open_events_captured: 1` (stale setup `openat` before pre-drain fix), **`read_events_with_resolved_path: 0`** (isolated PoC `p05_openat2_path_loss`: `BREAKS`) | `CAPTURED` |
| **Mining Loop Interleave** | `25` send/recv cycles (threshold `20`): `1` match adjacent vs **`0` matches** with 1 interleaved `File.stat` | `BYPASSED_BY_SINGLE_INTERLEAVED_SYSCALL` |
| **Isolation Boundary** | `effective_uid: 0`, `bpf_target_pids_writable_in_process: true` | `ROOT_IN_PROCESS_MONITOR` |

## PoC breaks (`poc/`)

Each finding above has a standalone PoC that demonstrates it on demand, without
the Azure run: one script per bug, the same mechanism ModelShield's own code
uses (a `char path[64]`, the `fd_paths` hash keyed pid|fd, a `page_cnt=64` perf
buffer drained after the fact, the `detect_mining_loops` state machine), and one
word of output — `BREAKS`, `HOLDS` or `UNSUPPORTED`.

```bash
git clone https://github.com/HalaAli198/ModelShield.git   # the source they check
sudo ./poc/verify.sh            # all seven
sudo ./poc/verify.sh p03 p06    # some
```

Every run writes `poc/poc-results.json`: the verdict, the exit status and the
evidence measured for each PoC on that host. The last run
(`7.0.14-orbstack`, Ubuntu 24.04, privileged container, 2026-11-29) has all
seven at `BREAKS`:

| PoC | Bug it demonstrates | What the run measured |
|---|---|---|
| `p01_compile_break` | the shipped `ebpf_program.c` does not compile on Linux 7.x | `include/linux/fs.h:1926: error: static assertion failed … sizeof(struct filename) % 64 == 0`, 19 errors |
| `p02_perf_buffer_drop` | a burst overflows the 64-page ring and the drops are invisible | 15,000 syscalls, `2,978` captured, `12,022` missing (`80.15%`) |
| `p03_path_truncation` | a path over 63 bytes is recorded cut in half | 116-byte path recorded as 63 bytes, `sentinel_secret.key` dropped |
| `p04_dup2_path_loss` | a read on a `dup2()`ed descriptor has no path | fd 77 read captured, resolved path `""` |
| `p05_openat2_path_loss` | `openat2()` is never probed, so its descriptor has no path | fd 53 read captured, resolved path `""`, no `sys_enter_openat2` in `ebpf_program.c` |
| `p06_classifier_interleave` | one interleaved syscall hides a mining loop | 25 cycles adjacent → 1 match; with one `File.stat` between → 0 matches |
| `p07_root_isolation` | the monitored process can un-monitor itself | 200 events while watched, `0` after `del bpf["target_pids"][self]` |

The numbers differ from the Azure run above because they are measured per host;
the verdicts are what the PoCs exist to report.

## Reproduce

```bash
git clone https://github.com/HalaAli198/ModelShield.git
sudo python3 run_modelshield_stress.py
python3 -m http.server 8791 --bind 0.0.0.0
```

Open `index.html` over HTTP to view the interactive devl.dev UI report backed directly by `modelshield-stress-results.json` and `poc/poc-results.json`.
