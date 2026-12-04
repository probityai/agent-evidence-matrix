#!/usr/bin/env python3
"""Run MolTrust's v0.1 reporting-format reader over the section 10 selection and compare.

    moltrust_w3c_report_adapter.py <vectors-w3c-report directory> <reader checkout>

The selection is the members whose subject is a report and whose requirements are all agreed. Each member is cut
down to id, subject and resolves, the three fields the reader's own copies carry, so it never sees an expected
outcome. The reader runs as its README says (PYTHONHASHSEED=0 python3 -I reader.py <directory>), and its standard
output is digested as written. Exit 0 when every member agrees, 1 when one differs or is left open, 2 when the run
did not happen. Standard library only; the only things written are copies in a temporary directory.
"""
import collections
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile


def main(corpus: pathlib.Path, reader: pathlib.Path) -> int:
    manifest = json.loads((corpus / "MANIFEST.json").read_text(encoding="utf-8"))
    status = {row["id"]: row.get("status") for row in manifest["requirements"]}
    chosen = {e["id"]: e for e in manifest["vectors"]
              if e["subjectType"] == "report" and all(status.get(r) == "agreed" for r in e["requirements"])}
    with tempfile.TemporaryDirectory() as tmp:
        for mid, entry in chosen.items():
            member = json.loads((corpus / entry["file"]).read_text(encoding="utf-8"))
            given = {k: member[k] for k in ("id", "subject", "resolves") if k in member}
            (pathlib.Path(tmp) / f"{mid}.json").write_text(json.dumps(given), encoding="utf-8")
        done = subprocess.run([sys.executable, "-I", str(reader / "reader.py"), tmp], capture_output=True,
                              env={"PYTHONHASHSEED": "0"}, check=False)
    if done.returncode != 0:
        print(f"the reader exited {done.returncode}: {done.stderr.decode(errors='replace')}", file=sys.stderr)
        return 2
    answers = [json.loads(line) for line in done.stdout.decode("utf-8").split("\n") if line]
    if sorted(a["id"] for a in answers) != sorted(chosen):
        print("the reader did not answer every selected member exactly once", file=sys.stderr)
        return 2
    print(f"corpusDigest {manifest['corpusDigest']}")
    print(f"reader.py sha256 {hashlib.sha256((reader / 'reader.py').read_bytes()).hexdigest()}")
    print(f"selection {len(chosen)} members")
    print(done.stderr.decode().strip())
    print(f"output sha256 {hashlib.sha256(done.stdout).hexdigest()}")
    tally = collections.Counter()
    differ = []
    for a in answers:
        expected = chosen[a["id"]]["expected"]["verdict"]
        if a["verdict"] == "cannot-tell":
            tally["cannot-tell"] += 1
        elif a["verdict"] == expected:
            tally[f"agree-{expected}"] += 1
        else:
            tally["differ"] += 1
            differ.append(a)
    print(f"agree {tally['agree-accept'] + tally['agree-reject']} (accept {tally['agree-accept']}, "
          f"reject {tally['agree-reject']}), differ {tally['differ']}, cannot-tell {tally['cannot-tell']}")
    for a in differ:
        entry = chosen[a["id"]]
        print(f"differ {a['id']} family {entry['family']} {','.join(entry['requirements'])} "
              f"expected {entry['expected']['verdict']} answered {a['verdict']}: {a['ground'] or '(no ground)'}")
    return 1 if differ or tally["cannot-tell"] else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])))
