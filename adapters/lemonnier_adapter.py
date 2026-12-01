"""Replay the interop checks of dps-scitt-decision-layer (audit record 217, approval binding 37) two ways.

usage (a venv of its own with agent-evidence-vectors==0.36.3, the CI pin in the project's requirements-gilda.txt, and
cryptography==50.0.2 for their verifier; the matrix reader is newer and its corpora differ):
  git clone https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer ../dps-scitt-decision-layer
  git -C ../dps-scitt-decision-layer checkout 00d748a63d96b13905dafb4100fb694c0715469f
  python -m venv venv-0.36.3 && venv-0.36.3/bin/python -m pip install agent-evidence-vectors==0.36.3 cryptography==50.0.2
  venv-0.36.3/bin/python -I adapters/lemonnier_adapter.py ../dps-scitt-decision-layer

The record bytes are the members of the corpora vectors-agent-audit-record and vectors-approval-binding as shipped in
agent-evidence-vectors 0.36.3 (their corpusDigest values equal the ones the project's reports name). The project's
own verdicts are its committed per-member reports in interop/gilda/ (judge-20261108-0.36.3.json and
judge-approval-binding-20261108-0.36.3.json). Four comparisons, each its own cell:
  A  our reader (agent_evidence_vectors.auditrecord) on the 217 members, against the project's per-member verdicts
  B  our reader (agent_evidence_vectors.approvalbinding) on the 37 cases, against the project's per-case verdicts
  C  the project's own verifier (gilda_verify_independent.py), run here on those 217 members, against its README claim
  D  the project's own verifier (approval_binding_verify_independent.py), run here on those 37 cases
A second angle: one signed byte of one record and one payload byte of one approval case are changed in a copy, and
both our reader and the project's verifier must flip. Exit 0 when every comparison agrees; 1 when any differs.

A reader other than 0.36.3 runs the same checks on its own corpora (current mode: 0.39.0, in the hash-locked
environment of requirements.txt), which the project's reports predate: the corpus holds members and cases the reports
do not cover, and a few members whose expectation moved since. The run says which per member and exits 0 only when
every disagreement is one of those two classes:
  python -I adapters/lemonnier_adapter.py ../dps-scitt-decision-layer > adapters/lemonnier-run-0.39.0.txt
  SKEW-ADDED   in the reader's corpus and not in the project's report; their verifier answers it differently from the MANIFEST
  SKEW-MOVED   in the report, and the MANIFEST's expectation for it moved since the report
  DIFFERS      anything else, a difference no corpus change explains (exit 1)
The project's code runs from a copy in a temporary directory, with python -I, so nothing is written in its tree.
"""
import base64
import copy
import hashlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from agent_evidence_vectors import approvalbinding as ab
from agent_evidence_vectors import auditrecord as ar

PINNED = "00d748a63d96b13905dafb4100fb694c0715469f"
JUDGE_AR = "judge-20261108-0.36.3.json"
JUDGE_AB = "judge-approval-binding-20261108-0.36.3.json"
CORPORA = Path(ar.__file__).parent / "corpora"
failures = []
# A difference the replay records and explains (see REPORT.md): their verifier, handed a set bundle without a
# records member (X17), falls through to the single-envelope path and answers envelope-unreadable with no set
# result; the MANIFEST expects set-unreadable, which our reader produces. Both sides agree on the verdict.
KNOWN = {"X17"}
noted = []
skewed = []


def find(root, name):
    hits = sorted(p for p in root.rglob(name) if ".git" not in p.parts)
    if not hits:
        sys.exit("missing %s under %s" % (name, root))
    return hits[0]


def note(ok, line, known=False):
    if ok:
        print("agrees      " + line)
    elif known:
        print("DIFFERS-KNOWN " + line)
        noted.append(line)
    else:
        print("DIFFERS     " + line)
        failures.append(line)


def ours_audit(entry, raw, manifest, heads):
    """The reader's reading of one member, in the fields the project's per-member report also carries."""
    policy = ar.policy_for(manifest, entry)
    expected = entry.get("expected") or {}
    extra = ""
    if "dating" in expected:
        report, dated = ar.verify_retained(raw, policy, heads)
        extra = "dating=%s %s" % (",".join(dated.codes) or dated.entry,
                                  "datedAt=" + dated.dated_at if dated.dated_at else "not dated")
    elif "set" in expected:
        reports, joint = ar.verify_set(raw, policy)
        bad = any(r.verdict != "valid" for r in reports) or not reports
        report = ar.Report("malformed" if bad else "valid", [c for r in reports for c in r.codes],
                           reports[0].derived_tier if reports else None)
        extra = "set=valid" if joint.verdict == "valid" else "set=%s" % (list(joint.codes),)
    else:
        report = ar.verify(raw, policy)
    return report.verdict, list(report.codes), report.derived_tier, extra


def section_a(gilda_dir):
    print("== A. audit record: our reader on the 217 members, against the project's per-member verdicts")
    root = CORPORA / "vectors-agent-audit-record"
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    judge = json.loads((gilda_dir / JUDGE_AR).read_text(encoding="utf-8"))
    heads = ar.tree_heads(manifest)
    own = {mid: findings for mid, _kind, findings in ar.judge(str(root)).members}
    rows = {r["draftId"]: r for r in judge["rows"]}
    entries = manifest["vectors"]
    print("corpusDigest %s members %d project-report-members %d" % (manifest["corpusDigest"], len(entries), len(rows)))
    tally = {"ours=theirs": 0, "ours=manifest": 0, "theirs=manifest": 0, "first-code": 0, "rejects": 0}
    for entry in entries:
        did = entry["draftId"]
        raw = (root / entry["file"]).read_bytes()
        v, codes, tier, extra = ours_audit(entry, raw, manifest, heads)
        row = rows.get(did)
        ok = row is not None
        conform = ar.conforming_verdicts(entry)
        ours_manifest = not own[entry["id"]]
        tally["ours=manifest"] += ours_manifest
        if row is None:
            note(False, "%s %s: no row in the project's report" % (did, entry["kind"]))
            continue
        their_note = " ".join(row["notes"])
        ours_theirs = (v == row["got"] and codes == row["codes"] and (v != "valid" or tier == row["derivedTier"])
                       and (extra == their_note if extra else not their_note))
        theirs_manifest = bool(row["agree"])
        tally["ours=theirs"] += ours_theirs
        tally["theirs=manifest"] += theirs_manifest
        if entry["kind"] == "reject":
            tally["rejects"] += 1
            tally["first-code"] += bool(codes and row["codes"] and codes[0] == row["codes"][0])
        note(ours_theirs and ours_manifest, ("%s %-13s ours=%s%s%s%s theirs=%s%s%s%s" % (
            did, entry["kind"], v, codes, "/" + tier if v == "valid" else "", " " + extra if extra else "",
            row["got"], row["codes"], "/" + str(row["derivedTier"]) if row["got"] == "valid" else "",
            " " + their_note if their_note else "")), known=did in KNOWN)
        tally["verdict"] = tally.get("verdict", 0) + (v == row["got"] or (entry["kind"] == "indeterminate" and v in conform and row["got"] in conform))
    n = len(entries)
    print("A-summary: verdict equal %d of %d; full per-member surface ours=theirs %d of %d; ours=manifest %d of %d; theirs=manifest %d of %d; "
          "first refusal code equal on %d of %d reject members" % (
              tally["verdict"], n, tally["ours=theirs"], n, tally["ours=manifest"], n, tally["theirs=manifest"], n,
              tally["first-code"], tally["rejects"]))
    return manifest


def section_b(gilda_dir):
    print("== B. approval binding: our reader on the 37 cases, against the project's per-case verdicts")
    root = CORPORA / "vectors-approval-binding"
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    judge = json.loads((gilda_dir / JUDGE_AB).read_text(encoding="utf-8"))
    rows = {r["id"]: r for r in judge["rows"]}
    print("corpusDigest %s cases %d project-report-cases %d" % (manifest["corpusDigest"], len(manifest["vectors"]), len(rows)))
    both = 0
    for entry in manifest["vectors"]:
        got = ab.verify(root / entry["path"] / "record.json")
        row = rows.get(entry["id"])
        theirs = row["got"] if row else None
        ok = bool(row) and got == theirs and got == entry["expected"] and theirs == row["expected"]
        both += ok
        note(ok, "%s ours=%s/%s theirs=%s/%s manifest=%s/%s" % (
            entry["id"], got["decision"], got["reason"], (theirs or {}).get("decision"), (theirs or {}).get("reason"),
            entry["expected"]["decision"], entry["expected"]["reason"]))
    print("B-summary: ours=theirs=manifest %d of %d" % (both, len(manifest["vectors"])))


def run_theirs(work, script, args, env=None):
    proc = subprocess.run([sys.executable, "-I", str(work / script)] + args, capture_output=True, text=True,
                          env=dict(os.environ, **(env or {})), timeout=900)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def section_cd(gilda_dir, work):
    print("== C. the project's verifier gilda_verify_independent.py, run here on the 217 members")
    rc, out, err = run_theirs(work, "gilda_verify_independent.py",
                              ["--corpus", str(CORPORA / "vectors-agent-audit-record"), "--report", str(work / "judge-c.json")])
    print("exit", rc)
    print("stdout-last-line:", out.splitlines()[-1] if out else "(none) " + err[-300:])
    fresh = json.loads((work / "judge-c.json").read_text(encoding="utf-8"))
    kept = json.loads((gilda_dir / JUDGE_AR).read_text(encoding="utf-8"))
    claim = {"members": 217, "agree": 217, "firstCodeAgree": 123, "rejectMembers": 123, "datingNotAttempted": 0}
    for key, want in claim.items():
        note(fresh.get(key) == want, "C %s fresh=%s claimed=%s" % (key, fresh.get(key), want))
    same = fresh["rows"] == kept["rows"]
    note(same, "C per-member rows of this run equal the committed judge-20261108-0.36.3.json: %s of %d" % (
        sum(a == b for a, b in zip(fresh["rows"], kept["rows"])), len(kept["rows"])))
    note(rc == 0, "C verifier exit code 0")
    print("== D. the project's verifier approval_binding_verify_independent.py, run here on the 37 cases")
    rc, out, err = run_theirs(work, "approval_binding_verify_independent.py",
                              ["--corpus", str(CORPORA / "vectors-approval-binding"), "--report", str(work / "judge-d.json")])
    print("exit", rc)
    print("stdout-last-line:", out.splitlines()[-1] if out else "(none) " + err[-300:])
    fresh = json.loads((work / "judge-d.json").read_text(encoding="utf-8"))
    kept = json.loads((gilda_dir / JUDGE_AB).read_text(encoding="utf-8"))
    for key, want in {"cases": 37, "agree": 37, "checks": 16}.items():
        note(fresh.get(key) == want, "D %s fresh=%s claimed=%s" % (key, fresh.get(key), want))
    note(fresh["rows"] == kept["rows"], "D per-case rows of this run equal the committed judge-approval-binding-20261108-0.36.3.json: %s of %d" % (
        sum(a == b for a, b in zip(fresh["rows"], kept["rows"])), len(kept["rows"])))
    note(rc == 0, "D verifier exit code 0")
    proc = subprocess.run([sys.executable, "-I", "-m", "unittest", "discover", "-s", str(work), "-p", "test_gilda_aggregation.py"],
                          capture_output=True, text=True, env=dict(os.environ, GILDA_CORPUS=str(CORPORA / "vectors-agent-audit-record")), timeout=900)
    lines = proc.stderr.strip().splitlines()
    ran = next((l for l in lines if l.startswith("Ran ")), "")
    note(proc.returncode == 0 and lines[-1] == "OK", "C their aggregation regression tests: exit %d, %s, %s" % (proc.returncode, ran.split(" in ")[0], lines[-1]))


def flip_payload(envelope_bytes):
    envelope = json.loads(envelope_bytes)
    payload = base64.b64decode(envelope["payload"])
    marker = b'"2026-'
    at = payload.index(marker) + 4
    payload = payload[:at] + b"7" + payload[at + 1:]
    envelope["payload"] = base64.b64encode(payload).decode("ascii")
    return json.dumps(envelope).encode("utf-8")


def section_tamper(work):
    print("== T. second angle: one signed byte of one record, one payload byte of one approval case, in copies")
    root = CORPORA / "vectors-agent-audit-record"
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    entry = next(e for e in manifest["vectors"] if e["draftId"] == "A1")
    raw = (root / entry["file"]).read_bytes()
    bad = flip_payload(raw)
    pay = lambda b: base64.b64decode(json.loads(b)["payload"])
    print("A1 signed payload: %d bytes, %d changed (one digit of a signed timestamp, year 2026 to 2027)" % (
        len(pay(raw)), sum(x != y for x, y in zip(pay(raw), pay(bad)))))
    tdir = work / "tamper" / "statements"
    tdir.mkdir(parents=True)
    shutil.copy(root / "MANIFEST.json", work / "tamper" / "MANIFEST.json")
    (tdir / "tampered-A1.json").write_bytes(bad)
    policy = ar.policy_for(manifest, entry)
    before, after = ar.verify(raw, policy), ar.verify(bad, policy)
    note(before.verdict == "valid" and after.verdict == "malformed",
         "T ours A1: untouched %s%s, tampered %s%s" % (before.verdict, before.codes, after.verdict, after.codes))
    rc, out, _ = run_theirs(work, "gilda_verify_independent.py", [str(tdir / "tampered-A1.json"), "--json", "--manifest", str(work / "tamper" / "MANIFEST.json")])
    got = json.loads(out)
    note(got["verdict"] == "malformed" and rc == 1, "T theirs A1 tampered: %s %s exit %d" % (got["verdict"], got["codes"], rc))
    ab_root = CORPORA / "vectors-approval-binding" / "cases" / "allow-bound"
    cdir = work / "tamper-ab"
    shutil.copytree(ab_root, cdir)
    payload = bytearray((cdir / "payload.bin").read_bytes())
    payload[-1] ^= 1
    (cdir / "payload.bin").write_bytes(bytes(payload))
    before, after = ab.verify(ab_root / "record.json"), ab.verify(cdir / "record.json")
    note(before["decision"] == "allow" and after["decision"] == "deny",
         "T ours allow-bound: untouched %s/%s, one payload byte changed %s/%s" % (
             before["decision"], before["reason"], after["decision"], after["reason"]))
    rc, out, _ = run_theirs(work, "approval_binding_verify_independent.py", [str(cdir / "record.json"), "--json"])
    got = json.loads(out)
    note(got["decision"] == "deny" and rc != 0, "T theirs allow-bound tampered: %s/%s" % (got["decision"], got["reason"]))


# --- current mode: the corpora of a reader newer than the project's pin -------------------------------------------

def surface(row):
    return (row["got"], row["codes"], row.get("derivedTier"), row["notes"])


def current_audit(gilda_dir, work):
    root = CORPORA / "vectors-agent-audit-record"
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    heads = ar.tree_heads(manifest)
    own = {mid: findings for mid, _kind, findings in ar.judge(str(root)).members}
    kept = {r["draftId"]: r for r in json.loads((gilda_dir / JUDGE_AR).read_text(encoding="utf-8"))["rows"]}
    rc, out, err = run_theirs(work, "gilda_verify_independent.py", ["--corpus", str(root), "--report", str(work / "judge-c.json")])
    rows = {r["draftId"]: r for r in json.loads((work / "judge-c.json").read_text(encoding="utf-8"))["rows"]}
    entries = manifest["vectors"]
    print("== A. audit record, corpus of this reader: %d members; the project's report covers %d" % (len(entries), len(kept)))
    print("corpusDigest %s" % manifest["corpusDigest"])
    print("their verifier, run fresh here: exit %d" % rc)
    print("stdout-last-line:", out.splitlines()[-1] if out else "(none) " + err[-300:])
    c = dict.fromkeys(("ours=manifest", "theirs=manifest", "answers-unchanged", "ours=report", "not-in-report", "added", "moved"), 0)
    for entry in entries:
        did = entry["draftId"]
        raw = (root / entry["file"]).read_bytes()
        v, codes, tier, _extra = ours_audit(entry, raw, manifest, heads)
        mine = not own[entry["id"]]
        row, old = rows[did], kept.get(did)
        c["ours=manifest"] += mine
        c["theirs=manifest"] += bool(row["agree"])
        line = "%s %-13s ours=%s%s%s theirs=%s%s%s manifest-expects=%s%s; %s" % (
            did, entry["kind"], v, codes, "/" + tier if v == "valid" else "", row["got"], row["codes"],
            "/" + str(row["derivedTier"]) if row["got"] == "valid" else "", row["expected"], row["expectedCodes"],
            "not in the project's report" if old is None else "in the project's report")
        if old is None:
            c["not-in-report"] += 1
            klass = None if row["agree"] else "SKEW-ADDED"
        else:
            c["answers-unchanged"] += surface(old) == surface(row)
            c["ours=report"] += v == old["got"] and codes == old["codes"] and (v != "valid" or tier == old["derivedTier"])
            moved = (old["kind"], old["expected"], old["expectedCodes"]) != (row["kind"], row["expected"], row["expectedCodes"])
            klass = "SKEW-MOVED" if moved else None
        if not mine:
            note(False, line)
        elif klass:
            c["added" if klass == "SKEW-ADDED" else "moved"] += 1
            print("%-11s %s" % (klass, line))
            skewed.append(line)
        elif old is None:
            note(bool(row["agree"]), line)
        else:
            same = v == old["got"] and codes == old["codes"] and (v != "valid" or tier == old["derivedTier"])
            note(same and surface(old) == surface(row) and row["agree"], line, known=did in KNOWN)
    n, r = len(entries), len(kept)
    print("A-summary: ours=manifest %d of %d; their verifier=manifest %d of %d (%d SKEW-ADDED, %d SKEW-MOVED); "
          "their answers on the %d members of their report equal their committed report on %d; ours=their report on %d of %d "
          "(the %d that differ: %d SKEW-MOVED, %d known and explained); %d members not in their report" % (
              c["ours=manifest"], n, c["theirs=manifest"], n, c["added"], c["moved"], r, c["answers-unchanged"],
              c["ours=report"], r, r - c["ours=report"], c["moved"], r - c["ours=report"] - c["moved"], c["not-in-report"]))


def current_approval(gilda_dir, work):
    root = CORPORA / "vectors-approval-binding"
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    kept = {r["id"]: r for r in json.loads((gilda_dir / JUDGE_AB).read_text(encoding="utf-8"))["rows"]}
    rc, out, err = run_theirs(work, "approval_binding_verify_independent.py", ["--corpus", str(root), "--report", str(work / "judge-d.json")])
    fresh = {r["id"]: r for r in json.loads((work / "judge-d.json").read_text(encoding="utf-8"))["rows"]}
    print("== B. approval binding, corpus of this reader: %d cases; the project's report covers %d" % (len(manifest["vectors"]), len(kept)))
    print("corpusDigest %s" % manifest["corpusDigest"])
    print("their verifier, run fresh here: exit %d" % rc)
    print("stdout-last-line:", out.splitlines()[-1] if out else "(none) " + err[-300:])
    ours = theirs = same = added = 0
    for entry in manifest["vectors"]:
        got = ab.verify(root / entry["path"] / "record.json")
        row, old = fresh[entry["id"]], kept.get(entry["id"])
        ours += got == entry["expected"]
        theirs += row["got"] == entry["expected"]
        same += old is not None and old == row
        line = "%s ours=%s/%s theirs=%s/%s manifest=%s/%s; %s" % (
            entry["id"], got["decision"], got["reason"], row["got"]["decision"], row["got"]["reason"],
            entry["expected"]["decision"], entry["expected"]["reason"], "not in the project's report" if old is None else "in the project's report")
        if row["got"] != entry["expected"] and got == entry["expected"] and old is None:
            added += 1
            print("%-11s %s" % ("SKEW-ADDED", line))
            skewed.append(line)
        else:
            note(got == entry["expected"] and row["got"] == entry["expected"] and (old is None or old == row), line)
    n = len(manifest["vectors"])
    print("B-summary: ours=manifest %d of %d; their verifier=manifest %d of %d (%d SKEW-ADDED); their rows for the %d cases of their "
          "report equal their committed report on %d; %d cases not in their report" % (
              ours, n, theirs, n, added, len(kept), same, n - len(kept)))


def main_current(version, verifier):
    print("note: the project's CI pins 0.36.3; this run uses", version, "on the corpora that reader ships, which postdate the project's reports")
    gilda_dir = verifier.parent
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name in ("gilda_verify_independent.py", "approval_binding_verify_independent.py", "test_gilda_aggregation.py"):
            shutil.copy(find(gilda_dir, name), work / name)
        print("their verifier sha256", hashlib.sha256((work / "gilda_verify_independent.py").read_bytes()).hexdigest()[:16],
              "approval", hashlib.sha256((work / "approval_binding_verify_independent.py").read_bytes()).hexdigest()[:16])
        current_audit(gilda_dir, work)
        current_approval(gilda_dir, work)
        proc = subprocess.run([sys.executable, "-I", "-m", "unittest", "discover", "-s", str(work), "-p", "test_gilda_aggregation.py"],
                              capture_output=True, text=True, env=dict(os.environ, GILDA_CORPUS=str(CORPORA / "vectors-agent-audit-record")), timeout=900)
        lines = proc.stderr.strip().splitlines()
        ran = next((l for l in lines if l.startswith("Ran ")), "")
        note(proc.returncode == 0 and lines[-1] == "OK", "C their aggregation regression tests: exit %d, %s, %s" % (proc.returncode, ran.split(" in ")[0], lines[-1]))
        section_tamper(work)
    print("SUMMARY: %d comparisons differ with no corpus change to explain them; %d disagreements explained by the corpus (SKEW-ADDED, SKEW-MOVED); %d known and explained" % (
        len(failures), len(skewed), len(noted)))
    sys.exit(1 if failures else 0)


def main():
    root = Path(sys.argv[1]).resolve()
    version = importlib.metadata.version("agent-evidence-vectors")
    print("reader agent-evidence-vectors", version, "| project commit expected", PINNED)
    verifier = find(root, "gilda_verify_independent.py")
    if version != "0.36.3":
        main_current(version, verifier)
    gilda_dir = verifier.parent
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name in ("gilda_verify_independent.py", "approval_binding_verify_independent.py", "test_gilda_aggregation.py"):
            shutil.copy(find(gilda_dir, name), work / name)
        print("their verifier sha256", hashlib.sha256((work / "gilda_verify_independent.py").read_bytes()).hexdigest()[:16],
              "approval", hashlib.sha256((work / "approval_binding_verify_independent.py").read_bytes()).hexdigest()[:16])
        section_a(gilda_dir)
        section_b(gilda_dir)
        section_cd(gilda_dir, work)
        section_tamper(work)
    print("SUMMARY: %d comparisons differ, %d known and explained" % (len(failures), len(noted)))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
