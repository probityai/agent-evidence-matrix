"""Probe the shared reader's lifecycle_binding/v1 admission of pinned AIREP bytes.

Use the matrix's hash-locked requirements in the same Python environment.
Run: python -I adapters/airep-reader-probe.py AIREP_CHECKOUT
Returns 0 when the observations match this probe, 1 on a changed observation,
or 2 when an input or the reader cannot be used. The reader's exit 0 means that
it emitted a decision. It does not indicate that the record set was admitted.
"""

import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

AIREP_REV = "3d62af2a3c217939a3556b741550c2563430322f"
VECTORS_VERSION = "0.39.0"
VECTORS_REV = "87eae0bddf217e242c1d85c25c6271c5725f819f"
CONTROL = "cases/shape-complete/record.json"
CONTROL_SHA = "7219d260ce364db516d15c921d619f3e6191f58c3825c5844fe44e0a8aef496d"
POLICIES = "reports/beta-2026-09-08/release-validation/lifecycle"
CLAIM = "lifecycle_binding/v1"
READER_ARGS = ("-I", "-m", "agent_evidence_verify", "case.json", "--policy", "policy.json", "--json")
AIREP_CASES = ("complete", "no-execution", "toctou-mismatch")


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def pinned_blob(repo, revision, path):
    """Read the committed bytes, independent of checkout spelling or local edits."""
    raw = subprocess.check_output(["git", "-C", str(repo), "show", f"{revision}:{path}"])
    print(f"input {path} sha256:{sha256(raw).hexdigest()}")
    return raw


def observe(name, records, bindings, revocation):
    """Bind the evidence files into a Probity case and preserve the raw packet."""
    print(f"\ncase {name}")
    with TemporaryDirectory(prefix="airep-reader-") as tmp:
        root = Path(tmp)
        artifacts = {}
        for role, raw in (("records", records), ("bindings", encode(bindings)),
                          ("revocation", encode(revocation))):
            filename = f"{role}.json"
            digest = sha256(raw).hexdigest()
            (root / filename).write_bytes(raw)
            artifacts[role] = {"path": filename, "sha256": digest, "length": len(raw)}
            print(f"artifact {filename} sha256:{digest} bytes:{len(raw)}")
        (root / "case.json").write_bytes(encode({
            "schema_version": "probity-case/v1", "case_id": name, "artifacts": artifacts,
        }))
        (root / "policy.json").write_bytes(encode({
            "schema_version": "probity-policy/v1",
            "assessments": {name: {"claim_type": CLAIM, **{role: role for role in artifacts}}},
        }))
        print("command: python " + " ".join(READER_ARGS))
        run = subprocess.run([sys.executable, *READER_ARGS], cwd=root, capture_output=True)
    print(f"exit: {run.returncode}")
    print("stdout:", run.stdout.decode("utf-8").rstrip("\n"), sep="\n")
    print("stderr:", run.stderr.decode("utf-8").rstrip("\n") or "(empty)", sep="\n")
    if run.returncode != 0:
        raise ValueError(f"{name}: reader did not emit a decision")
    packet = json.loads(run.stdout)
    bound = packet["scope"]["records"]
    if (packet["case_id"] != name or packet["claim_type"] != CLAIM
            or bound != {**artifacts["records"], "status": "bound"}):
        raise ValueError(f"{name}: decision does not bind the chosen record bytes and claim")
    return packet["decision"], packet["reason"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("airep", type=Path)
    args = parser.parse_args()
    reader_version = version("agent-evidence-verify")
    if reader_version != "0.10.0":
        raise ValueError(f"requires agent-evidence-verify 0.10.0, found {reader_version}")
    vectors_version = version("agent-evidence-vectors")
    if vectors_version != VECTORS_VERSION:
        raise ValueError(f"requires agent-evidence-vectors {VECTORS_VERSION}, found {vectors_version}")
    from agent_evidence_vectors.run_vectors import corpus_dir

    print("replay: venv/bin/python -I adapters/airep-reader-probe.py AIREP_CHECKOUT")
    print(f"reader agent-evidence-verify {reader_version} claim {CLAIM}")
    print(f"AIREP v0.2 fixtures at {AIREP_REV}")
    print(f"ProbityAI control at agent-evidence-vectors {vectors_version} ({VECTORS_REV})")
    corpus = Path(corpus_dir("vectors-lifecycle-binding"))
    raw = (corpus / CONTROL).read_bytes()
    control_sha = sha256(raw).hexdigest()
    print(f"input vectors-lifecycle-binding/{CONTROL} sha256:{control_sha}")
    if control_sha != CONTROL_SHA:
        raise ValueError("positive control disagrees with the pinned corpus manifest")
    control = json.loads(raw)
    control_records = control["records_text"].encode("utf-8")
    positive = observe("probity-shape-complete", control_records, control["bindings"], control["revocation"])

    # Change exactly one version field to elicit refusal from the tag registry.
    # Only the synthetic control is edited. Its case envelope binds the new bytes.
    native_version = b'"lifecycle_version": "v1"'
    if not control_records.startswith(b"[{" + native_version):
        raise ValueError("pinned positive control no longer starts with the expected version field")
    mutated = control_records.replace(native_version, b'"lifecycle_version": "unknown"', 1)
    negative = observe("probity-shape-complete-invalid-tag", mutated, control["bindings"], control["revocation"])

    # Project public demo operator metadata into the reader's policy shape.
    # Record bytes, including their original signatures, stay untouched.
    bindings = json.loads(pinned_blob(args.airep, AIREP_REV, f"{POLICIES}/bindings.json"))
    revocation = json.loads(pinned_blob(args.airep, AIREP_REV, f"{POLICIES}/revocation.json"))
    producers = bindings["producer_bindings"]
    keys = {producer: {k: bindings["bindings"][binding_id][k] for k in ("public_key_hex", "suite")}
            for producer, binding_id in producers.items()}
    states = {producer: revocation["bindings"][binding_id] for producer, binding_id in producers.items()}
    results = []
    for case in AIREP_CASES:
        records = pinned_blob(args.airep, AIREP_REV, f"examples/v02/fixtures/{case}.json")
        results.append(observe(f"airep-{case}", records, keys, states))

    refusal = ("contradicted", "unregistered_tag")
    if positive != ("supported", "satisfied") or negative != refusal or results != [refusal] * len(AIREP_CASES):
        print("\nprobe: observation changed")
        return 1
    print("\nmatrix: unsupported for this reader version and admission route")
    print("controls: 1 accepted and 1 refused after tag mutation")
    print("unchanged AIREP: 3 refused at admission")
    print("scope: record bytes were bound, and AIREP signature and lifecycle evaluation were unreached")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ImportError, OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"probe setup/reader error: {exc}", file=sys.stderr)
        sys.exit(2)
