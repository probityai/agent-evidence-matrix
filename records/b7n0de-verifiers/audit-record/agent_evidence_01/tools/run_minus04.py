# Copyright 2026 Konrad Gruszka
# Licensed under the Apache License, Version 2.0; see LICENSE.
"""Runs both verifiers with the agent-audit-record verifier in profile minus04 (VORLÄUFIG, see
RULES_MINUS04.md) and compares the fresh results with results-minus04/ of this folder.

Usage: python -I run_minus04.py --work <dir outside this repository> [--repository <url>] [--commit <sha>]
       [--update]

It reuses the pin checks of run_all.py unchanged: pins.json, leap-seconds.list, every pinned vector file by
its SHA-256 and LICENSE. --commit reads the vector files at another commit than the one pinned; every file
must still match its pin, so a commit at which a corpus file changed is refused with exit 2 and names the
file. The restoration-evidence verifier runs unchanged. Planted faults are not run here; run_all.py runs
them under revision 03. Exit codes as run_all.py: 0 results byte-equal to results-minus04/, 1 a result
differs, 2 a pin or an argument fails, 3 an unexpected error.
"""
import argparse
import importlib.util
import os
import sys
import traceback

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
FOLDER = os.path.dirname(HERE)
COMMITTED = os.path.join(FOLDER, "results-minus04")


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run():
    RA = _load("run_all")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--work", required=True, help="working directory outside this repository")
    ap.add_argument("--repository", help="clone URL of the vector repository (default: from pins.json)")
    ap.add_argument("--commit", help="vector commit to read instead of the pinned one; files must match their pins")
    ap.add_argument("--update", action="store_true", help="write the fresh results into results-minus04/")
    a = ap.parse_args()
    repo_root = os.path.realpath(os.path.dirname(os.path.dirname(FOLDER)))
    work = os.path.realpath(a.work)
    if RA.inside(work, repo_root):
        RA.refuse("--work must lie outside the repository; %s resolves to %s" % (a.work, work))
    if os.path.exists(work) and not os.path.isdir(work):
        RA.refuse("--work %s resolves to %s, which is not a directory" % (a.work, work))
    pins = RA.read_pins()
    RA.check_leap_list(pins)
    if a.commit is not None:
        if not (len(a.commit) == 40 and all(ch in "0123456789abcdef" for ch in a.commit)):
            RA.refuse("--commit must be a full lowercase SHA-1 commit id")
        print("pinned commit %s, read instead at %s (every file must still match its pin)" % (
            pins["vectors"]["commit"], a.commit))
        pins["vectors"]["commit"] = a.commit
    os.makedirs(work, exist_ok=True)
    print("profile minus04, VORLÄUFIG: rules of the -04 rule list, content from the vector repository (RULES_MINUS04.md)")
    vectors = RA.fetch_vectors(pins, work, a.repository or pins["vectors"]["repository"], repo_root)
    fresh = RA.write_target(os.path.join(work, "results-minus04"), work, repo_root)
    _load("run_aar").run(HERE, os.path.join(vectors, "corpora", "vectors-agent-audit-record"),
                         os.path.join(fresh, "agent_audit_record"), "minus04")
    _load("run_rer").run(HERE, os.path.join(vectors, "corpora", "vectors-restart-records"),
                         os.path.join(fresh, "restoration_evidence"))
    new = RA.tree(fresh)
    if a.update:
        for rel, data in new.items():
            target = os.path.join(COMMITTED, rel)
            if not RA.inside(target, COMMITTED):
                RA.refuse("result file %s resolves outside results-minus04/" % rel)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(data)
        print("results written to", COMMITTED)
    old = RA.tree(COMMITTED) if os.path.isdir(COMMITTED) else {}
    differ = sorted(k for k in set(old) & set(new) if old[k] != new[k])
    only_old = sorted(set(old) - set(new))
    only_new = sorted(set(new) - set(old))
    print("result files: committed %d, fresh %d, byte-equal %d, different %d, only committed %d, only fresh %d" % (
        len(old), len(new), len(set(old) & set(new)) - len(differ), len(differ), len(only_old), len(only_new)))
    for k in (differ + only_old + only_new)[:40]:
        print("RESULT DIFFERS:", k)
    sys.exit(1 if (differ or only_old or only_new) else 0)


def main():
    try:
        run()
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        print("the run stopped on an unexpected error (exit 3)")
        sys.exit(3)


if __name__ == "__main__":
    main()
