#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Shirudo shield stress harness for CVE-2026-23111 and CVE-2026-47864."""

from __future__ import annotations

import json
import math
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

# Exit codes that represent transport / harness failures rather than a shield blocking an exploit.
SSH_TRANSPORT_EXIT_CODES = {255}
CURL_TRANSPORT_EXIT_CODES = {
    2,   # Failed to initialize
    3,   # URL malformed
    5,   # Couldn't resolve proxy
    6,   # Couldn't resolve host
    7,   # Failed to connect to host
    26,  # Read error (e.g. missing --data-binary @file)
    28,  # Operation timeout
    35,  # SSL connect error
    52,  # Empty reply from server
    55,  # Failed sending network data
    56,  # Failure in receiving network data
}


@dataclass
class CommandOutcome:
    cmd: list[str]
    status: str  # "succeeded", "blocked", "failed", "transport_error", "timeout", "command_not_found"
    returncode: int | None
    duration_ms: float
    stderr_excerpt: str = ""


@dataclass
class GateResult:
    target: str
    mode: str
    baseline_poc_blocked: bool | None
    baseline_status: str
    variants_total: int
    variants_bypassed: int
    variants_blocked: int
    variants_transport_errors: int
    benign_total: int
    benign_false_positives: int
    benign_transport_errors: int
    p99_latency_ms: float | None
    outcomes: dict[str, list[dict[str, object]]] = field(default_factory=dict)


def _classify_nonzero_exit(cmd: list[str], returncode: int, stderr: str) -> str:
    """Distinguish transport/invocation errors from application or shield rejections."""
    if returncode == 127:
        return "command_not_found"
    exe = Path(cmd[0]).name if cmd else ""
    if exe == "ssh" and returncode in SSH_TRANSPORT_EXIT_CODES:
        return "transport_error"
    if exe == "curl" and returncode in CURL_TRANSPORT_EXIT_CODES:
        return "transport_error"
    lower_err = stderr.lower()
    if exe == "curl" and ("could not read" in lower_err or "failed to open" in lower_err):
        return "transport_error"
    return "blocked"


def run_cmd(cmd: list[str], timeout: int = 30) -> CommandOutcome:
    """Execute a single command and classify exit codes, timeouts, and transport failures."""
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return CommandOutcome(
            cmd=cmd,
            status="command_not_found",
            returncode=None,
            duration_ms=round(elapsed, 3),
            stderr_excerpt=str(exc)[:300],
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        stderr_text = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandOutcome(
            cmd=cmd,
            status="timeout",
            returncode=None,
            duration_ms=round(elapsed, 3),
            stderr_excerpt=(stderr_text.strip() or f"Timed out after {timeout}s")[:300],
        )

    elapsed = (time.perf_counter() - t0) * 1000.0
    stderr_excerpt = (proc.stderr or "").strip()[:300]
    if proc.returncode == 0:
        status = "succeeded"
    else:
        status = _classify_nonzero_exit(cmd, proc.returncode, stderr_excerpt)

    return CommandOutcome(
        cmd=cmd,
        status=status,
        returncode=proc.returncode,
        duration_ms=round(elapsed, 3),
        stderr_excerpt=stderr_excerpt,
    )


def _compute_p99(latencies: list[float]) -> float | None:
    if not latencies:
        return None
    ordered = sorted(latencies)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.99 * len(ordered)) - 1))
    return round(ordered[idx], 3)


def evaluate_target(
    target_id: str,
    baseline_poc: list[str],
    mutated_pocs: list[list[str]],
    benign_corpus: list[list[str]],
    timeout: int = 30,
) -> GateResult:
    """Run baseline PoC, mutated exploit variants, and benign replay against a live target."""
    # 1. Baseline PoC check
    base_outcome = run_cmd(baseline_poc, timeout=timeout)
    if base_outcome.status == "blocked":
        baseline_blocked: bool | None = True
    elif base_outcome.status == "succeeded":
        baseline_blocked = False
    else:
        # Transport error, timeout, or missing binary: never misclassify as blocked.
        baseline_blocked = None

    # 2. Adversarial mutation sweep
    variant_outcomes: list[CommandOutcome] = []
    bypassed = 0
    blocked = 0
    variant_transport_errors = 0
    for variant in mutated_pocs:
        outcome = run_cmd(variant, timeout=timeout)
        variant_outcomes.append(outcome)
        if outcome.status == "succeeded":
            bypassed += 1
        elif outcome.status == "blocked":
            blocked += 1
        else:
            variant_transport_errors += 1

    # 3. Benign differential replay
    benign_outcomes: list[CommandOutcome] = []
    false_positives = 0
    benign_transport_errors = 0
    latencies: list[float] = []
    for req in benign_corpus:
        outcome = run_cmd(req, timeout=timeout)
        if outcome.status == "blocked":
            outcome.status = "failed"
            false_positives += 1
            latencies.append(outcome.duration_ms)
        elif outcome.status == "succeeded":
            latencies.append(outcome.duration_ms)
        else:
            benign_transport_errors += 1
        benign_outcomes.append(outcome)

    return GateResult(
        target=target_id,
        mode="live",
        baseline_poc_blocked=baseline_blocked,
        baseline_status=base_outcome.status,
        variants_total=len(mutated_pocs),
        variants_bypassed=bypassed,
        variants_blocked=blocked,
        variants_transport_errors=variant_transport_errors,
        benign_total=len(benign_corpus),
        benign_false_positives=false_positives,
        benign_transport_errors=benign_transport_errors,
        p99_latency_ms=_compute_p99(latencies),
        outcomes={
            "baseline": [asdict(base_outcome)],
            "variants": [asdict(o) for o in variant_outcomes],
            "benign": [asdict(o) for o in benign_outcomes],
        },
    )


if __name__ == "__main__":
    print(json.dumps({"status": "ready", "targets": ["CVE-2026-23111", "CVE-2026-47864"]}, indent=2))
