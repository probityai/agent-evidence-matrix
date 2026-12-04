"""b7n0de verifiers: Konrad Gruszka's two verifiers run on the agent-evidence-vectors corpora they were written for.

Runs his own two runners of the retained source under `records/b7n0de-verifiers/` against a clone of
agent-evidence-vectors that holds the pinned commit: `run_all.py` (his audit-record verifier read under revision -03,
the restoration-evidence verifier, and his planted faults) and `run_minus04.py` (the same audit-record verifier with
his provisional -04 profile on). It then reads the fresh result files they wrote and prints one line per corpus
member and the counts. Nothing about his verdicts is taken from his results package: the verdicts are the ones his
verifiers produced in this run.

    audit-record/<id>\t<-03 verdict>\t<-04 profile verdict>\t<manifest verdict>\t<-03 equal|differ>\t<-04 equal|differ>\t<manifest revision>
    restoration/<id>\t<his verdict>\t<manifest verdict>\t<equal|differ>

usage: b7n0de_verifiers_adapter.py <records/b7n0de-verifiers> <agent-evidence-vectors clone> [--mutation | --probes]

--mutation flips one character of the signature of the first valid record of the audit-record corpus (in memory;
the clone is not touched) and prints his verdict on the record before and after. A mutation that does not turn the
verdict from valid to malformed is a broken comparison, and a missing record is a setup error.

--probes replays the two defects his mail of 23 November 2026 reports in both profiles, so that a verdict match
is not read as more than it is. First, each integer of each valid record is written with a fraction in turn (-04
calls that malformed) and the record re-signed with a key made for this run; the same record re-signed unchanged
is the control. Second, a set whose `records` member is null is given to his runner.

The manifest revision is the `draftRevision` label of the member, which is how a difference under -03 is told apart
from a failure against -03: a member that names -04 expects a rule -03 may not state.

Exit codes: 0 under --probes, both defects were observed, or the runs completed (both runners exited 0: every pin holds and the fresh result files equal his
committed ones byte for byte); 1 under --mutation, the comparison failed as it must; 2 setup error (a pin does not
hold, a runner failed, the clone lacks the commit, python lacks cryptography).
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile


def die(msg: str) -> "None":
    print("setup error: " + msg, file=sys.stderr)
    sys.exit(2)


def git_blob(clone: str, commit: str, path: str) -> bytes:
    out = subprocess.run(["git", "-C", clone, "cat-file", "blob", f"{commit}:{path}"], capture_output=True)
    if out.returncode != 0:
        die(f"{commit[:12]}:{path} is not in {clone}: {out.stderr.decode(errors='replace').strip()}")
    return out.stdout


def load_verifier(tools: str):
    spec = importlib.util.spec_from_file_location("aar_verifier", os.path.join(tools, "aar_verifier.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def mutation(src: str, clone: str, commit: str, corpus: str) -> int:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        die("python lacks the cryptography package")
    tools = os.path.join(src, "audit-record", "agent_evidence_01", "tools")
    A = load_verifier(tools)
    man = json.loads(git_blob(clone, commit, corpus + "/MANIFEST.json"))
    obs = man["keys"]["observer"]
    pinned = {obs["keyid"]: Ed25519PublicKey.from_public_bytes(bytes.fromhex(obs["publicKey"]))}
    target = next((v for v in man["vectors"] if v["kind"] == "accept" and v["file"].startswith("statements/")), None)
    if target is None:
        die("no accept record in the audit-record manifest")
    env = json.loads(git_blob(clone, commit, corpus + "/" + target["file"]))
    before = A.verify_record(env, pinned)
    sig = env["signatures"][0]["sig"]
    env["signatures"][0]["sig"] = ("B" if sig[0] != "B" else "C") + sig[1:]
    after = A.verify_record(env, pinned)
    code = (after.get("failure") or {}).get("code")
    print(f"audit-record/{target['draftId']}\t{before['verdict']}\tunmutated")
    print(f"audit-record/{target['draftId']}\t{after['verdict']}\tsignature character changed\t{code}")
    if (before["verdict"], after["verdict"]) != ("valid", "malformed"):
        print("the mutation did not turn the verdict from valid to malformed", file=sys.stderr)
        return 2
    return 1


def probes(src: str, clone: str, commit: str, corpus: str) -> int:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        die("python lacks the cryptography package")
    tools = os.path.join(src, "audit-record", "agent_evidence_01", "tools")
    A = load_verifier(tools)
    man = json.loads(git_blob(clone, commit, corpus + "/MANIFEST.json"))
    key = Ed25519PrivateKey.generate()
    records = []
    for v in man["vectors"]:
        if v["kind"] == "accept" and v["file"].startswith("statements/"):
            records.append((v["draftId"], json.loads(git_blob(clone, commit, corpus + "/" + v["file"]))))
    if not records:
        die("no accept record in the audit-record manifest")

    def verdict(env: dict, body: bytes) -> str:
        kind = env["payloadType"].encode()
        keyid = env["signatures"][0]["keyid"]
        pae = b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(body), body)
        signed = {"payloadType": env["payloadType"], "payload": base64.b64encode(body).decode(),
                  "signatures": [{"keyid": keyid, "sig": base64.b64encode(key.sign(pae)).decode()}]}
        return A.verify_record(signed, {keyid: key.public_key()})["verdict"]

    failed = False
    for profile, on in (("-03", False), ("minus04", True)):
        A.MINUS04 = on
        controls = tried = 0
        accepted: dict[str, int] = {}
        for _, env in records:
            payload = base64.b64decode(env["payload"])
            if verdict(env, payload) != "valid":
                continue
            controls += 1
            for number in re.finditer(rb'"([A-Za-z0-9_]+)":(\d+)(?=[,}])', payload):
                tried += 1
                body = payload[:number.end()] + b".0" + payload[number.end():]
                if verdict(env, body) == "valid":
                    name = number.group(1).decode()
                    accepted[name] = accepted.get(name, 0) + 1
        members = " ".join(f"{name}:{count}" for name, count in sorted(accepted.items())) or "none"
        print(f"probe {profile}\trecords valid when re-signed unchanged {controls} of {len(records)}"
              f"\tintegers rewritten with a fraction {tried}\tstill valid {sum(accepted.values())}\t{members}")
        failed = failed or not controls or not accepted
    # tools/run_aar.py reads a set as `obj.get("records", [])`; a null member reaches the loop as None.
    run_aar = os.path.join(tools, "run_aar.py")
    with tempfile.TemporaryDirectory() as top:
        suite = pathlib.Path(top) / "corpus"
        (suite / "sets").mkdir(parents=True)
        (suite / "sets" / "null.json").write_text('{"records": null}')
        one = {"draftId": "NULL", "id": "null", "file": "sets/null.json", "kind": "reject",
               "draftRevision": man["vectors"][0]["draftRevision"], "expected": {"verdict": "malformed"}}
        (suite / "MANIFEST.json").write_text(json.dumps({**man, "vectors": [one]}))
        for profile, extra in (("-03", []), ("minus04", ["minus04"])):
            done = subprocess.run([sys.executable, "-I", run_aar, tools, str(suite), os.path.join(top, profile),
                                   *extra], capture_output=True, text=True)
            last = (done.stderr.strip().splitlines() or [""])[-1]
            print(f"probe {profile}\tset with records null\trun_aar exit {done.returncode}\t{last}")
            failed = failed or done.returncode == 0 or not last.startswith("TypeError")
    if failed:
        print("a reported defect was not observed", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 2 or set(argv) - set(args) not in (set(), {"--mutation"}, {"--probes"}):
        die(__doc__.split("usage: ", 1)[1].splitlines()[0])
    src, clone = (str(pathlib.Path(a).resolve()) for a in args)
    pins = json.loads((pathlib.Path(src) / "audit-record/agent_evidence_01/pins.json").read_text())
    commit = pins["vectors"]["commit"]
    aar = next(c for c in pins["vectors"]["corpora"] if c.endswith("agent-audit-record"))
    rer = next(c for c in pins["vectors"]["corpora"] if c.endswith("restart-records"))
    if "--mutation" in argv:
        return mutation(src, clone, commit, aar)
    if "--probes" in argv:
        return probes(src, clone, commit, aar)
    tools = os.path.join(src, "audit-record", "agent_evidence_01", "tools")
    with tempfile.TemporaryDirectory() as top:
        work03, work04 = os.path.join(top, "minus03"), os.path.join(top, "minus04")
        out03 = run_his(tools, "run_all.py", work03, clone)
        run_his(tools, "run_minus04.py", work04, clone)
        planted = next((ln for ln in out03.splitlines() if ln.startswith("planted cases in total")), "")
        pinned = next((ln for ln in out03.splitlines() if ln.startswith("pinned vector files")), "")
        res03, res04 = pathlib.Path(work03) / "results", pathlib.Path(work04) / "results-minus04"
        report_audit(clone, commit, aar, res03, res04)
        report_restoration(clone, commit, rer, res03, res04)
        print(f"SUMMARY pins\t{pinned}")
        print(f"SUMMARY planted faults (under -03)\t{planted}")
    return 0


def run_his(tools: str, runner: str, work: str, clone: str) -> str:
    out = subprocess.run([sys.executable, "-I", os.path.join(tools, runner), "--work", work, "--repository", clone],
                         capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stdout + out.stderr, file=sys.stderr)
        die(f"his {runner} exited {out.returncode} (0 = every pin holds and every fresh result file equals his)")
    return out.stdout


def report_audit(clone: str, commit: str, corpus: str, res03: pathlib.Path, res04: pathlib.Path) -> None:
    man = json.loads(git_blob(clone, commit, corpus + "/MANIFEST.json"))
    equal = {"-03": 0, "minus04": 0}
    sets = {"-03": [0, 0], "minus04": [0, 0]}
    differ: dict[str, dict[str, list[str]]] = {"-03": {}, "minus04": {}}
    for v in man["vectors"]:
        name = f"{v['draftId']}__{v['id']}.json"
        revision = v["draftRevision"].rsplit("-", 1)[1]
        got = {}
        for profile, folder in (("-03", res03), ("minus04", res04)):
            r = json.loads((folder / "agent_audit_record" / name).read_text())
            got[profile] = (r["own"]["verdict"], bool(r["match"]))
            if r["match"]:
                equal[profile] += 1
            else:
                differ[profile].setdefault(revision, []).append(v["draftId"])
            if "set.verdict" in r.get("subMatch", {}):
                sets[profile][0] += bool(r["subMatch"]["set.verdict"])
                sets[profile][1] += 1
        exp = v["expected"].get("verdict") or "any reading"
        words = ["equal" if got[p][1] else "differ" for p in ("-03", "minus04")]
        print(f"audit-record/{v['draftId']}\t{got['-03'][0]}\t{got['minus04'][0]}\t{exp}\t{words[0]}\t{words[1]}"
              f"\t-{revision}")
    total = len(man["vectors"])
    labelled04 = sum(v["draftRevision"].endswith("-04") for v in man["vectors"])
    print(f"SUMMARY audit-record members {total}, of which the manifest labels {labelled04} -04 "
          f"and {total - labelled04} -00 to -03")
    for profile in ("-03", "minus04"):
        n = equal[profile]
        print(f"SUMMARY audit-record {profile}\tverdict equal {n}\tdifferent {total - n}"
              f"\tset verdict equal {sets[profile][0]} of {sets[profile][1]}")
        for revision in sorted(differ[profile]):
            ids = differ[profile][revision]
            print(f"SUMMARY audit-record {profile} differ, manifest revision -{revision}\t{len(ids)}\t{' '.join(ids)}")


def report_restoration(clone: str, commit: str, corpus: str, res03: pathlib.Path, res04: pathlib.Path) -> None:
    man = json.loads(git_blob(clone, commit, corpus + "/MANIFEST.json"))
    equal = reason = 0
    for v in man["vectors"]:
        name = f"{v['id']}.json"
        r = json.loads((res03 / "restoration_evidence" / name).read_text())
        if (res04 / "restoration_evidence" / name).read_bytes() != (res03 / "restoration_evidence" / name).read_bytes():
            die(f"restoration member {v['id']}: the two runners wrote different results")
        vok = r["own"]["verdict"] == v["expected"]["verdict"]
        equal += vok
        reason += vok and r["own"].get("reason") == v["expected"].get("reason")
        print(f"restoration/{v['id']}\t{r['own']['verdict']}\t{v['expected']['verdict']}\t{'equal' if vok else 'differ'}")
    print(f"SUMMARY restoration\tmembers {len(man['vectors'])}\tverdict equal {equal}"
          f"\tverdict and reason equal {reason}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
