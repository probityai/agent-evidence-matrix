<!-- Copyright 2026 Konrad Gruszka -->
<!-- Licensed under the Apache License, Version 2.0; see LICENSE. -->
# Build and run

Nothing is compiled. The verifiers need Python 3.11 or later, git, and one package, `cryptography`, for Ed25519.
The checks under `tests/` need `pytest` as well. All commands below run from the root of this archive, and each
names the exit code it gives when the archive and the corpus are as pinned.

## Environment

```sh
python3 -m venv venv
venv/bin/pip install cryptography==50.0.2 pytest==9.2.0
```

Exit 0. These are the versions the results were written with.

## Corpus

```sh
git clone --bare https://github.com/probityai/agent-evidence-vectors aev.git
```

Exit 0. The runner reads only the commit pinned in `audit-record/agent_evidence_01/pins.json`,
`33398917a91d1057765a3a970203f24f0d0def48`, the commit of tag `v0.38.0`, by its hash, so a clone made later works as
long as it holds that commit.

## Verifiers and planted faults

```sh
venv/bin/python -I audit-record/agent_evidence_01/tools/run_all.py --work ../agent-evidence-run --repository aev.git
```

Exit 0: every pin holds and the 296 fresh result files are byte-equal to `audit-record/agent_evidence_01/results/`.
With `--repository aev.git` the runner reads the local clone and needs no network. Without `--repository` it clones
`https://github.com/probityai/agent-evidence-vectors` itself, which needs network access to GitHub, and also exits 0.
The working directory must lie outside this archive. Exit 1 means a result file differs, 2 that a pin does not
hold or a path is refused, 3 an unexpected error; `audit-record/agent_evidence_01/README.md` gives the details.

## Checks

```sh
venv/bin/python -m pytest -q audit-record/agent_evidence_01/tests
```

Exit 0, 1032 passed. They need no network. When run as root, some checks run the runner as the user nobody,
so the virtual environment and this archive must lie where nobody can read them (not below a directory of
mode 700).

## Profile minus04, VORLÄUFIG

Added on 19 November 2026 for the rule list of revision -04 of the agent audit record draft, before that
revision was published. On 22 November 2026 its checks were compared with the published text of -04.
`audit-record/agent_evidence_01/RULES_MINUS04.md` names every check with its source and the lines of that
text, and lists the rules of the text the profile does not build. The profile is off unless a command below
switches it on, so the commands above give what they gave before.

```sh
venv/bin/python -I audit-record/agent_evidence_01/tools/run_minus04.py --work ../agent-evidence-run-04 --repository aev.git
```

Exit 0: every pin holds and the 295 fresh result files equal `audit-record/agent_evidence_01/results-minus04/`
byte for byte, agent-audit-record 235 of 235 and restoration evidence 57 of 57. With `--commit <sha>` the
runner reads the corpus at that commit instead of the pinned one. Every file must still match its pin, so a
commit at which a corpus file changed, was added or was removed is refused with exit 2 and named. At
`48fc55989e272401f406b417497d95f4fc416bfe`, the commit of 19 November 2026, ten pinned files do not exist yet,
and the run exits 2.

```sh
venv/bin/python -I audit-record/agent_evidence_01/tools/minus04_cases.py audit-record/agent_evidence_01/tools \
  ../agent-evidence-run-04/vectors/corpora/vectors-agent-audit-record \
  audit-record/agent_evidence_01/cases_minus04.json ../minus04-cases
```

Exit 0: the 79 cases of `cases_minus04.json` meet their expectations and each of the 50 counter-cases changes
its outcome when its check is left out. It reads the vectors that `run_minus04.py` wrote and needs no network.
Every member the cases are built from has the same bytes at the pinned commit as on 19 November 2026.

## External-verifier contract

The contract runner `packaging/run_vectors.py` belongs to the vector repository and is used as it is, at the head of
its pull request 575.

```sh
git -C aev.git fetch origin 34704695b763814f2f56d7926939131553465208
git -C aev.git worktree add ../../pr575 34704695b763814f2f56d7926939131553465208
venv/bin/python ../pr575/packaging/run_vectors.py --vectors ../pr575/corpora/vectors-agent-audit-record \
  --verifier "venv/bin/python -I contract-adapter/contract_adapter.py audit-record/agent_evidence_01/tools" \
  --report ../contract-report.json
```

Exit 1, because 45 of the 225 members do not conform. The totals are vectors 225, conform 180, fail 45,
reasonParityMismatch 32 and suiteRefusals 0, as in `contract/report.json` of the results package of
15 November 2026. The `fetch` needs network access and can be left out when the clone already holds that
commit. This run reads the corpus of that pull request, not the pinned commit, and was not repeated at tag
`v0.38.0`.
