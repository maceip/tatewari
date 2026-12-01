#!/usr/bin/env bash
# Run every ModelShield PoC break and print one line per finding.
#
#   ./verify.sh              run all of them
#   ./verify.sh p03 p06      run some
#
# Every run also writes poc-results.json beside this script: the verdict, the
# exit status and the evidence each PoC measured on this host. A BREAKS
# verdict is a successful run — it means the bug was demonstrated — so the
# exit status only reports verdicts that never got that far: 0 when every PoC
# reached one, 1 when one errored and 2 when one could not run on this host.
set -u

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here" || exit 1

if [ $# -gt 0 ]; then
	pocs=("$@")
else
	pocs=(p01_compile_break p02_perf_buffer_drop p03_path_truncation \
		p04_dup2_path_loss p05_openat2_path_loss p06_classifier_interleave \
		p07_root_isolation)
fi

rows="$(mktemp)"
trap 'rm -f "$rows"' EXIT

status=0
printf '%-28s %s\n' "poc" "verdict"
for p in "${pocs[@]}"; do
	file="$p"
	[[ "$file" == *.py ]] || file="$p.py"
	[ -f "$file" ] || { printf '%-28s %s\n' "$p" "MISSING"; status=1; continue; }
	evidence_file="$(mktemp)"
	out="$(python3 "$file" 2>"$evidence_file")"
	rc=$?
	word="$(printf '%s\n' "$out" | awk 'NR==1 {print $2}')"
	[ -n "$word" ] || word="ERROR"
	printf '%-28s %s\n' "$p" "$word"
	printf '%s\t%s\t%s\t%s\n' "${p%.py}" "$word" "$rc" \
		"$(tr -d '\r\n' < "$evidence_file")" >> "$rows"
	rm -f "$evidence_file"
	case "$word" in
	BREAKS | HOLDS) ;;
	UNSUPPORTED) status=2 ;;
	*) status=1 ;;
	esac
done

python3 - "$rows" "$here/poc-results.json" <<'PY'
import json
import os
import sys
import time

rows, out = sys.argv[1], sys.argv[2]
tests = {}
for line in open(rows, encoding="utf-8"):
    name, verdict, rc, evidence = line.rstrip("\n").split("\t", 3)
    try:
        detail = json.loads(evidence) if evidence else {}
    except ValueError:
        detail = {"raw": evidence}
    tests[name] = {"verdict": verdict, "exit_status": int(rc), "evidence": detail}

report = {
    "host_kernel": os.uname().release,
    "python": sys.version.split()[0],
    "recorded": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "tests": tests,
}
with open(out, "w", encoding="utf-8") as f:
    f.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
PY

exit "$status"
