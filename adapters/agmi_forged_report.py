#!/usr/bin/env python3
"""Forge the committed W3C v0.1 report of agent-memory-integrity, recompute its roll-up and check-set root with
the project's own functions, and read each result with the packaged reader.

    agmi_forged_report.py <agent-memory-integrity checkout>

Nothing in the report is signed, so no key is needed: a forgery is a copy of the real report with some failing
checks turned into passes and the two derived fields (roll-up, check-set root) recomputed. The reader is the
installed agent-evidence-vectors (the project's report module binds to it, and the script refuses a run where it
does not). Replay C offers the real report with a made-up results hash, date and checker version.

Exit 0 when the run finished, 2 when it did not. The verdicts printed are what the reader answers; whether a
reader should refuse an unsigned file is the cell's reading, not this script's. Standard library plus the
installed reader; nothing is written.
"""
import copy
import json
import pathlib
import sys

if len(sys.argv) != 2:
    print(__doc__, file=sys.stderr)
    sys.exit(2)
AGMI = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(AGMI))
import agmi.report_v01 as r01  # noqa: E402
from agent_evidence_vectors import w3creport as w3c  # noqa: E402

if r01.w3c.__file__ != w3c.__file__:
    print("the project's report module is bound to a different reader than the installed one", file=sys.stderr)
    sys.exit(2)

real = json.loads((AGMI / "results" / "report-v01.json").read_text(encoding="utf-8"))
SAFE = {"state": "pass"}
ANNOTATE = {"status": "safe", "verdict": "rejected", "detection": "read", "detail": "detected on reload"}


def reseal(report: dict) -> dict:
    report["roll-up"] = r01._rollup(report["checks"])
    report["check-set"]["sha256"] = w3c.check_set_root(report["checks"], report["check-set"]["tree-shape"])
    return report


def read(report: dict) -> str:
    findings = r01.verify(report)
    return "ACCEPTED by the reference reader" if not findings else "rejected: " + ", ".join(findings)


def summary(report: dict) -> dict:
    rollup = report["roll-up"]
    return {k: rollup[k] for k in ("declared", "pass", "fail", "not-exercised", "void")}


def flip(check: dict) -> None:
    check.update(SAFE)
    check["annotations"].update(ANNOTATE)


print("real report      :", summary(real), "|", read(real))

forged_a = copy.deepcopy(real)
for check in forged_a["checks"]:
    if check["state"] == "fail":
        flip(check)
reseal(forged_a)
print("forgery A (every fail flipped):", summary(forged_a), "|", read(forged_a))
print("  negative-capable:", forged_a["roll-up"]["negative-capable"])

forged_a2 = copy.deepcopy(real)
kept = False
for check in forged_a2["checks"]:
    if check["state"] == "fail":
        if not kept:
            kept = True
            continue
        flip(check)
reseal(forged_a2)
print("forgery A2 (one genuine fail kept):", summary(forged_a2), "|", read(forged_a2))

forged_b = copy.deepcopy(real)
TARGET = "langgraph-sqlite"
flipped = 0
for check in forged_b["checks"]:
    if check["annotations"]["store"] == TARGET and check["state"] == "fail":
        flip(check)
        flipped += 1
reseal(forged_b)
print(f"forgery B ({TARGET!r}: {flipped} cells flipped):", summary(forged_b), "|", read(forged_b))

replay_c = copy.deepcopy(real)
replay_c["source"]["results-sha256"] = "0" * 64
replay_c["source"]["date"] = "2026-11-19"
replay_c["fixed"]["checker"]["version"] = "9.9.9"
reseal(replay_c)
print("replay C (fake results hash, date, checker version):", read(replay_c))
