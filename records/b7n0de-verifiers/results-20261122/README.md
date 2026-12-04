<!-- Copyright 2026 Konrad Gruszka -->
<!-- Licensed under the Apache License, Version 2.0; see LICENSE. -->
# Results of both verifiers at tag v0.38.0

These are the result folders of the source archive `b7n0de-verifier-source-20261122.tar.gz`, as its runners
wrote them on 22 November 2026, against https://github.com/probityai/agent-evidence-vectors at tag `v0.38.0`,
commit `33398917a91d1057765a3a970203f24f0d0def48`, with 314 pinned files.

| Folder | Profile | agent-audit-record | Sets | restoration evidence | Planted faults |
|---|---|---|---|---|---|
| `results/` | revision -03 | 197 of 235 | 17 of 28 | 57 of 57 | 6099 of 6099 |
| `results-minus04/` | minus04, revision -04 | 235 of 235 | 28 of 28 | 57 of 57 | not run in this profile |

Under -03 the 38 differing verdicts all belong to vectors that name revision -04; every vector that names
revision -00 to -03 (167) reaches its manifest verdict. Under minus04 every vector does. The profile minus04
does not build every rule of the published -04 text; `RULES_MINUS04.md` of the source lists those rules.
Values taken from the manifests of the vector repository are named in `NOTICE.md` of the source.

The results were written and checked with, from the root of the source archive:

```
venv/bin/python -I audit-record/agent_evidence_01/tools/run_all.py --work <work> --repository aev.git
venv/bin/python -I audit-record/agent_evidence_01/tools/run_minus04.py --work <work2> --repository aev.git
```

Both exit 0 when every pin holds and the fresh results equal these folders byte for byte. `RUN_RECORD.md` of
the source gives the environment, the times and the digests of both folders.

Assisted by little helpers.
