#!/usr/bin/env python3
"""Run agent-memory-integrity's own anchored-chain verifier over the anchored-record-chain corpus and compare
every decision with the corpus's expected one.

    agmi_chain_disagree.py <agent-memory-integrity checkout> <vectors-anchored-chain directory>

The corpus is the one shipped in agent-evidence-vectors (a MANIFEST.json whose vectors name a case directory and
an expected {decision, reason}). The project's verifier (agmi/anchored_chain.py, verify_case) reads each case
exactly as its own tests do. Exit 0 when every case matches, 1 when any differs, 2 when the run did not happen.
Needs the cryptography package that the verifier itself imports; nothing is written.
"""
import json
import pathlib
import sys

if len(sys.argv) != 3:
    print(__doc__, file=sys.stderr)
    sys.exit(2)
AGMI = pathlib.Path(sys.argv[1]).resolve()
CORPUS = pathlib.Path(sys.argv[2]).resolve()
sys.path.insert(0, str(AGMI))
from agmi.anchored_chain import verify_case  # noqa: E402

manifest = json.loads((CORPUS / "MANIFEST.json").read_text(encoding="utf-8"))
differ = 0
for vector in sorted(manifest["vectors"], key=lambda v: v["id"]):
    expected = vector["expected"]
    try:
        got = verify_case(CORPUS / vector["path"] / "case.json")
    except Exception as exc:  # noqa: BLE001  a verifier that raises has not answered
        got = {"error": type(exc).__name__}
    same = got == expected
    differ += not same
    if same:
        print(f"{vector['id']}\tsame\t{expected['decision']}:{expected['reason']}")
    else:
        print(f"{vector['id']}\tDIFFERS\texpected {expected['decision']}:{expected['reason']}\tgot {got}")
print(f"{differ} of {len(manifest['vectors'])} cases differ from the corpus's expected decision")
sys.exit(1 if differ else 0)
