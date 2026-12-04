<!-- Copyright 2026 Konrad Gruszka -->
<!-- Licensed under the Apache License, Version 2.0; see LICENSE. -->
# Run record

These are the runs that wrote `results/` and `results-minus04/`, with every command, its exit code and the environment they ran in. Times are read from the clock of the machine the runs used, in UTC. The runs of 15 and 19 November 2026 that wrote the earlier results are kept below only as a comparison.

## Environment

| Item | Value |
|---|---|
| tree | this archive, as it is shipped |
| interpreter | Python 3.11.18 (CPython), Linux x86_64 with glibc 2.39 |
| packages | cryptography 50.0.2 for the runner, pytest 9.2.0 for the checks, in a fresh virtual environment; the runner imports only cryptography |
| git | 2.43.0 |
| network | none; every run below ran in its own network namespace without an interface to the outside (`unshare -n`) |
| time of the run that wrote `results/` | 2026-11-22T21:46:29Z |
| time of the run that wrote `results-minus04/` | 2026-11-22T21:46:43Z |

## Inputs and when they were fetched

| Input | Pinned as | Fetched |
|---|---|---|
| revision 03 of the agent audit record draft, txt, 3976 lines | SHA-256 `c5d0b74686b62b5d1fd954b2dae0cf02b402c87a06efa6fc82abf8fa847ed786`, address in `pins.json` | 2026-11-07T21:57:23Z, HTTP 200, datatracker time of the revision 2026-10-29T22:20:04Z; not fetched again. The vector repository carries the same bytes at the pinned commit, `corpora/vectors-agent-audit-record/spec-vendored/draft-gilda-audit-agent-audit-record-03.txt`, compared on 2026-11-22 |
| revision 00 of the restoration evidence draft, txt, 1344 lines | SHA-256 `0ae1b94c226cf85b006dfb34abf2180e9dcbda34ad30b9933067df37eafec745`, address in `pins.json` | 2026-11-07T21:57:23Z, HTTP 200, datatracker time of the revision 2026-11-02T07:15:01Z; not fetched again, and not compared on 2026-11-22, because the IETF archive was not reachable from the machine of these runs |
| revision 04 of the agent audit record draft, txt, 5264 lines, read for the profile minus04 | not pinned in `pins.json`; SHA-256 `5592994311a3db303405eacebcb203f589b7aa083d81bcdb291a3a78d4adbde6` | read on 2026-11-22 from `corpora/vectors-agent-audit-record/spec-vendored/draft-gilda-audit-agent-audit-record-04.txt` at the pinned commit; the same SHA-256 as fetched from the IETF archive on 2026-11-19 |
| probityai/agent-evidence-vectors | commit `33398917a91d1057765a3a970203f24f0d0def48`, the commit of tag `v0.38.0` (tag object `e76c3e3b337f7a3ff209ca717d3ee6cd2d62ccf7`), 314 file digests and the SHA-256 of LICENSE | cloned bare from GitHub on 2026-11-22 before the runs, HEAD of that clone `33398917a91d1057765a3a970203f24f0d0def48`; the runner then cloned this local copy bare and read the pinned commit by its hash |
| leap-seconds.list of the IERS, as published by IANA | SHA-256 `db5a895f16853b03bfc865e8d68f9fc8710ef1740e3400c701cd46a5bbbc3433`, own hash line `a9bad145 84c31c70 758402aa b37bfd54 5923836a`, expires 28 June 2027 | 2026-11-08T03:33:17Z, from https://data.iana.org/time-zones/data/leap-seconds.list; not fetched again |

The drafts and the leap-second list are checked against their pins as described in `README.md`: the runner checks the list itself, the drafts are compared by hand.

## Commands

From the root of this archive, with `<work>` a directory outside it and `aev.git` a local clone of the vector repository:

```
python3 -m venv venv && venv/bin/pip install cryptography==50.0.2 pytest==9.2.0
git clone --bare https://github.com/probityai/agent-evidence-vectors aev.git
unshare -n venv/bin/python -I audit-record/agent_evidence_01/tools/run_all.py --work <work> --repository aev.git --update
unshare -n venv/bin/python -I audit-record/agent_evidence_01/tools/run_minus04.py --work <work2> --repository aev.git --update
unshare -n venv/bin/python -I audit-record/agent_evidence_01/tools/run_all.py --work <work3> --repository aev.git
unshare -n venv/bin/python -I audit-record/agent_evidence_01/tools/run_minus04.py --work <work4> --repository aev.git
unshare -n venv/bin/python -m pytest -q -p no:cacheprovider audit-record/agent_evidence_01/tests
unshare -n venv/bin/python -I audit-record/agent_evidence_01/tools/minus04_cases.py audit-record/agent_evidence_01/tools \
  <work4>/vectors/corpora/vectors-agent-audit-record audit-record/agent_evidence_01/cases_minus04.json <work5>
```

| Command | Exit | Output |
|---|---|---|
| `run_all.py --update` | 0 | leap-seconds.list equal to both pins and its hash line; 314 pinned files, 314 digests equal, LICENSE equal to its pin and to `LICENSE.agent-evidence-vectors`; agent-audit-record 197 of 235 equal; restoration evidence 57 of 57 equal, reason 57 of 57; planted cases 6099, as expected 6099; 296 result files written |
| `run_minus04.py --update` | 0 | the same pins; agent-audit-record 235 of 235 equal, set verdict 28 of 28; restoration evidence 57 of 57; 295 result files written |
| `run_all.py` | 0 | the same counts, 296 result files byte-equal to `results/`, none different, none missing, none new |
| `run_minus04.py` | 0 | the same counts, 295 result files byte-equal to `results-minus04/`, none different, none missing, none new |
| `pytest` of `tests/` | 0 | 1032 passed, 0 failed, 0 skipped |
| `minus04_cases.py` | 0 | 79 cases, 79 as expected; 50 counter-cases, 50 separating |

Each run of `run_all.py` generates its own throwaway test key, so the planted-fault cases are signed with a different key every time, and only their verdicts are compared. `minus04_cases.py` signs its cases with a fixed test key derived from a public seed.

## Output of the runs

agent-audit-record under -03, 235 vectors, verdict equal 197, not equal 38. The 38 are CS18, CS19, CS20, CS21, CS22, CS26, CS27, CS28, CS29, CS30, CS31, CS34, CS38, CS39, CS40, CS41, CS43, CS48, CS49, CS50, CS53, CS54, PR4, PR5, PR6, PR7, PR8, PR9, PR10, PR11, DS4, DS5, DS6, DS7, DS8, DS9, DS10 and X6, all of them vectors that name revision -04. CS32 agrees in its verdict and differs in its set verdict.

| Secondary result | Equal under -03 | Not equal under -03 | Equal under minus04 | Not equal under minus04 |
|---|---|---|---|---|
| derivedTier | 83 | 0 | 105 | 0 |
| withinLimit | 7 | 0 | 11 | 0 |
| dating.entry | 28 | 0 | 28 | 0 |
| dating.datedAt | 28 | 0 | 28 | 0 |
| dating.delegationRoot | 28 | 0 | 28 | 0 |
| dating.receipt | 7 | 0 | 7 | 0 |
| set.missing | 1 | 0 | 1 | 0 |
| set.verdict | 17 | 11 | 28 | 0 |

agent-audit-record under minus04, 235 vectors, verdict equal 235.

restoration evidence, 57 vectors, verdict equal 57, verdict and reason equal 57, file digests as stated in its MANIFEST.json 57 of 57.

Planted faults, 6099 cases, 6099 as expected, 0 deviating.

| Data type | signature-byte | field | key | required | reference | control | profile | time | jcs | retained |
|---|---|---|---|---|---|---|---|---|---|---|
| aar | 83 | 249 | 249 | 2158 | 509 | 166 | 830 | 1162 | 166 | 3 |
| rer | 15 | 15 | 15 | 178 | 9 | 15 | 130 | 117 | 30 | 0 |

## Comparison with the runs of 15 and 19 November 2026

The run of 15 November 2026 wrote `results/` at commit `250de75575a945d00211415d7af41894d15427fa`, with 304 pins: agent-audit-record 187 of 225, restoration evidence 57 of 57, planted cases 5620 of 5620, 286 result files. The run of 19 November 2026 wrote `results-minus04/` at the same commit: agent-audit-record 225 of 225, set verdict 28 of 28, 285 result files. Both were measured again on 22 November 2026 with that source and that pin, and gave the same counts and byte-equal results.

Between that commit and the pinned one, the corpus of restoration evidence did not change. Of the agent-audit-record corpus, 303 of the 304 files are byte-equal, `MANIFEST.json` changed, and 10 files are new: FR19, FR20, FR20a and FR20b, statements under Section 5.4, and R19 to R24, retained records under Section 4.7.1. LICENSE is byte-equal. In the manifest no expected result changed; 156 vectors changed only their draftRevision, and FR9 the text of its row.

Against the results of 19 November 2026, in both profiles:

- 127 of the earlier result files are byte-equal, all 58 of restoration evidence among them.
- The files of the 156 vectors with a new draftRevision differ in that field alone. No verdict, failure code or secondary result of any vector changed.
- `_summary.json` and `_by_revision.json` differ in their counts, and under -03 `planted_faults_summary.json` as well.
- The 10 new vectors have new files. Each reaches its manifest verdict in both profiles: FR19, FR20 and FR20a are malformed with the first failure `unsafe-integer`, FR20b and R19 to R24 are valid, and for R19 to R24 the dating results equal the manifest.

## Digests

| File | SHA-256 |
|---|---|
| `pins.json` | `0e1235feff0a57ff7639179a5d7a9d0f8943e066962eb47fb5d8a73eae40fb94` |
| `leap-seconds.list` | `db5a895f16853b03bfc865e8d68f9fc8710ef1740e3400c701cd46a5bbbc3433` |
| `LICENSE.agent-evidence-vectors` | `8b506a9d145be0a6fbef3f0519996faf84c770f8ab8d32d120c8682f2ad6181f` |
| `tools/aar_verifier.py` | `9381ce4cf5f1dc22af0ae7755d3db67056af36234cb48a4d4cebb531cd9b54c3` |
| `tools/rer_verifier.py` | `831ced476b8862eb2a5b4740b1554adefab01f3f45c85c5276fc06eab85d3c91` |
| `tools/leap_seconds.py` | `6114f06761e5407c3d90d06e77468b9f1dfce2b342cbbe1f9cd4aab631d08f80` |
| `tools/run_aar.py` | `a35fac74875a39896bcf77a0006df2f71e8dec2f74d369ac34a63f07cb41c589` |
| `tools/run_rer.py` | `670e8de7dd1a5298d7370abc4529e70334e2673202daf2bc1708172af359dd31` |
| `tools/run_faults.py` | `a2633b76af30892ee91e6e1e342f7bbd6ac182264e572391e871ea9edb4d66ea` |
| `tools/run_all.py` | `60a6709dcab662433cd9f0066f030238b1ef41d2b509f579af118b88c36df2cc` |
| `tools/run_minus04.py` | `a28d81a62dc71f3d59049a086b0cd1e87cb92c42fa2da97a0b9c5697fe7b0f3a` |
| `tools/minus04_cases.py` | `a10becf89b7f0165b29b60ccacd6a4d951bdbc181e6032e44a6acc71d9cb5771` |
| `tests/check_runner_exit_codes_and_paths.py` | `fee253cec7634796acc84ee4f2ac547638cc3d1970db9be04e7ebb09bb41a84a` |
| `tests/check_json_profile_and_times.py` | `ff9cd1723c2ee7c60368cd0e8bca08a2cd19060b13f2416eec87691a11c546d5` |
| `results/planted_faults_summary.json` | `70a73623b21a717b4ae3562e3c582ad12827b04394dfc77508be6300c273ea14` |
| the 296 files under `results/`, as `sha256sum` lines sorted by path, hashed again | `b27c01cc99c1aab3e3dccaa5659857ee3718f912c9da97b5f71d7f5427ef6d7a` |
| the 295 files under `results-minus04/`, the same way | `eb635f5950da073cf39ff6d9011f4f0e09d52a7a637ee6421a6eb6dc8301012f` |

The last two values are reproduced from this directory with `find results -type f | LC_ALL=C sort | xargs sha256sum | sha256sum`, and the same with `results-minus04`.
