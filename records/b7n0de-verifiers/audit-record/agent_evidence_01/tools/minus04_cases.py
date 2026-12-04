# Copyright 2026 Konrad Gruszka
# Licensed under the Apache License, Version 2.0; see LICENSE.
"""Cases, counter-cases and separation runs for profile minus04 (VORLÄUFIG, see RULES_MINUS04.md).

Usage: python -I minus04_cases.py <tools_dir> <aar_corpus_dir> <cases.json> <out_dir>

1. Every case of cases.json is judged with all checks on and compared with its expectation.
2. Separation: for every check identifier a case names, the cases are judged again with exactly that check
   left out (aar_verifier.CHECKS_OFF). A counter-case separates when its outcome then changes. The list of
   every case whose outcome changes is written beside it, so "exactly this counter-case" can be read off.
3. Corpus sweep: every member of the corpus is judged with each check left out in turn, and the members
   whose verdict or set verdict changes are listed.

Base members come from the corpus. A case with "mutate" is the base member with those changes, re-signed
with a deterministic Ed25519 test key derived from the seed below. The seed is public and the key is no
secret; it exists so that the cases give the same bytes on every machine.
Exit 0 when every case meets its expectation and every counter-case separates, 1 otherwise.
"""
import base64
import copy
import hashlib
import importlib.util
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SEED = hashlib.sha256(b"b7n0de minus04 cases, test key, not a secret").digest()


def load(tools_dir):
    spec = importlib.util.spec_from_file_location("aar_verifier", os.path.join(tools_dir, "aar_verifier.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.MINUS04 = True
    return m


def payload(A, env):
    return A.parse_profile(A.b64d(env["payload"]))


def apply(A, st, ops):
    p = st["predicate"]
    for op in ops:
        path = list(op["path"])
        node = p
        if path[0] == "$consumption":
            node = [e for e in p["evaluation"]["inputs"] if "consumption" in e][0]["consumption"]
            path = path[1:]
        for k in path[:-1]:
            node = node[k]
        if op["op"] == "set":
            node[path[-1]] = copy.deepcopy(op["value"])
        elif op["op"] == "del":
            del node[path[-1]]
        else:
            raise ValueError(op["op"])
    return st


def main(tools_dir, kdir, cases_file, odir):
    A = load(tools_dir)
    man = A.read_json(open(os.path.join(kdir, "MANIFEST.json"), "rb").read())
    obs = man["keys"]["observer"]
    PIN = {obs["keyid"]: Ed25519PublicKey.from_public_bytes(bytes.fromhex(obs["publicKey"]))}
    TRUST = man["anchorTrust"]
    KEY = Ed25519PrivateKey.from_private_bytes(SEED)
    KID = "minus04-case-key-" + hashlib.sha256(KEY.public_key().public_bytes_raw()).hexdigest()[:16]
    PIN_CASE = {KID: KEY.public_key()}
    by_id = {v["draftId"]: v for v in man["vectors"]}
    spec = A.read_json(open(cases_file, "rb").read())
    os.makedirs(odir, exist_ok=True)

    def sign(st):
        body = A.jcs(st)
        sig = KEY.sign(A.pae(A.PAYLOAD_TYPE, body))
        return {"payload": base64.b64encode(body).decode(), "payloadType": A.PAYLOAD_TYPE,
                "signatures": [{"keyid": KID, "sig": base64.b64encode(sig).decode()}]}

    def build(c):
        v = by_id[c["base"]]
        obj = A.read_json(open(os.path.join(kdir, v["file"]), "rb").read())
        if not c["resign"]:
            return obj, PIN
        if "records" in obj:
            raise ValueError("set cases are not mutated in this file")
        st = apply(A, payload(A, obj), c.get("mutate", []))
        return sign(st), PIN_CASE

    def judge(obj, pin):
        if isinstance(obj, dict) and "records" in obj:
            outs, ok = [], []
            for env in obj["records"]:
                o = A.verify_record(env, pin)
                outs.append(o["verdict"] if o["verdict"] == "valid" else "%s:%s" % (o["verdict"], o["failure"]["code"]))
                if o["verdict"] == "valid":
                    ok.append((o, o["_statement"]))
            fails = A.check_consumption_set(ok) if len(ok) == len(obj["records"]) else ["record malformed"]
            codes = sorted({f.get("code", f.get("check")) if isinstance(f, dict) else f for f in fails})
            setv = "valid" if not fails else "malformed:" + ",".join(codes)
            return "records=%s;set=%s" % (",".join(outs), setv)
        o = A.verify_record(obj, pin)
        return o["verdict"] if o["verdict"] == "valid" else "%s:%s" % (o["verdict"], o["failure"]["code"])

    built = {c["id"]: build(c) for c in spec["cases"]}

    def run_all_cases(off):
        A.CHECKS_OFF = set(off)
        try:
            return {cid: judge(*built[cid]) for cid in built}
        finally:
            A.CHECKS_OFF = set()

    base = run_all_cases(())
    rows = []
    for c in spec["cases"]:
        rows.append({"id": c["id"], "rule": c["rule"], "check": c["check"], "role": c["role"],
                     "base": c["base"], "expect": c["expect"], "got": base[c["id"]],
                     "meets": base[c["id"]] == c["expect"]})
    checks = sorted({c["check"] for c in spec["cases"] if c["check"] != "*"})
    sep = {}
    for cid in checks:
        res = run_all_cases([cid])
        changed = sorted(k for k in res if res[k] != base[k])
        sep[cid] = {"changed": changed, "outcomes": {k: res[k] for k in changed}}
    for r in rows:
        if r["role"] == "gegenfall":
            ch = sep[r["check"]]["changed"]
            r["separates"] = r["id"] in ch
            r["withoutCheck"] = sep[r["check"]]["outcomes"].get(r["id"], r["got"])
            r["alsoChanged"] = [k for k in ch if k != r["id"]]
        elif r["check"] != "*":
            r["withoutCheck"] = sep[r["check"]]["outcomes"].get(r["id"], r["got"])

    # corpus sweep
    def corpus_outcomes():
        out = {}
        for v in man["vectors"]:
            obj = A.read_json(open(os.path.join(kdir, v["file"]), "rb").read())
            top = v["file"].split("/")[0]
            if top == "retained":
                rec, _d = A.check_retained(obj, PIN, TRUST)
                out[v["draftId"]] = rec["verdict"]
            else:
                out[v["draftId"]] = judge(obj, PIN)
        return out
    corpus_base = corpus_outcomes()
    sweep = {}
    for cid in checks:
        A.CHECKS_OFF = {cid}
        try:
            res = corpus_outcomes()
        finally:
            A.CHECKS_OFF = set()
        sweep[cid] = sorted((k for k in res if res[k] != corpus_base[k]), key=lambda s: (s.rstrip("0123456789b"), len(s), s))

    meets = sum(r["meets"] for r in rows)
    gegen = [r for r in rows if r["role"] == "gegenfall"]
    seps = sum(r["separates"] for r in gegen)
    summary = {"cases": len(rows), "meetExpectation": meets, "counterCases": len(gegen), "separating": seps,
               "caseKeyId": KID, "checks": checks}
    json.dump({"summary": summary, "rows": rows, "separation": sep}, open(os.path.join(odir, "cases_result.json"), "w"),
              indent=1, sort_keys=True, ensure_ascii=False)
    json.dump({"base": corpus_base, "sweep": sweep}, open(os.path.join(odir, "corpus_sweep.json"), "w"),
              indent=1, sort_keys=True)
    print("cases %d, as expected %d; counter-cases %d, separating %d; case key %s" % (
        len(rows), meets, len(gegen), seps, KID))
    for r in rows:
        tag = "OK " if r["meets"] else "BAD"
        extra = ""
        if r["role"] == "gegenfall":
            extra = " | without %s: %s, separates %s, also changed %s" % (
                r["check"], r["withoutCheck"], "yes" if r["separates"] else "NO", r["alsoChanged"] or "none")
        elif "withoutCheck" in r:
            extra = " | without %s: %s" % (r["check"], r["withoutCheck"])
        print("%s %-32s %-9s %-6s got %s%s" % (tag, r["id"], r["role"], r["base"], r["got"], extra))
    print("corpus sweep, members whose outcome changes when one check is left out:")
    for cid in checks:
        print("  %-16s %s" % (cid, ", ".join(sweep[cid]) or "none"))
    return 0 if (meets == len(rows) and seps == len(gegen)) else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:5]))
