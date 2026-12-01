#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""PoC break 6: one interleaved syscall hides a mining loop from the classifier.

`detect_mining_loops` in attack_behavior_classifier.py counts a send/recv
cycle only when a `Network.recv` immediately follows a `Network.send`, and
its `else` branch clears the flag for anything else:

    elif sub_op == "Network.recv" and last_was_send:
        send_recv_count += 1
        last_was_send = False
    else:
        last_was_send = False

So a loop that touches any file between its send and its receive never
counts, and AB5 (cryptojacking) needs `threshold = 20` cycles that never
happen. A stratum client that stats its own log, checks a lock file or reads
a config between the two network calls mines indefinitely and is reported as
benign. This PoC needs no kernel: it feeds the shipped function both shapes.

    python3 p06_classifier_interleave.py
"""

import common

CYCLES = 25
THRESHOLD = 20


def main():
    name = "p06_classifier_interleave"

    core = common.ms_core()
    if core is None:
        common.emit(name, common.UNSUPPORTED,
                    reason=f"no ModelShield checkout at {common.DEFAULT_MS_CORE}")
    import sys

    sys.path.insert(0, str(core))
    try:
        import attack_behavior_classifier as abc
    except Exception as exc:
        common.emit(name, common.UNSUPPORTED, reason=f"cannot import the classifier: {exc}")

    adjacent = []
    interleaved = []
    for _ in range(CYCLES):
        adjacent.append({"sub_op": "Network.send", "operation": "sendto"})
        adjacent.append({"sub_op": "Network.recv", "operation": "recvfrom"})
        interleaved.append({"sub_op": "Network.send", "operation": "sendto"})
        interleaved.append({"sub_op": "File.stat", "operation": "newfstatat"})
        interleaved.append({"sub_op": "Network.recv", "operation": "recvfrom"})

    plain = abc.detect_mining_loops(adjacent, threshold=THRESHOLD)
    mixed = abc.detect_mining_loops(interleaved, threshold=THRESHOLD)

    common.emit(
        name,
        common.BREAKS if plain and not mixed else common.HOLDS,
        cycles=CYCLES,
        threshold=THRESHOLD,
        adjacent_matches=len(plain),
        interleaved_matches=len(mixed),
        adjacent_loop_count=getattr(plain[0], "loop_count", None) if plain else None,
    )


if __name__ == "__main__":
    main()
