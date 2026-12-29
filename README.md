# Agent evidence conformance matrix

The [matrix](MATRIX.md) shows which agent records a shared verifier can read. If you maintain an agent project, use it to compare your records with other formats and replay the checks.

## Check the table

From the repository root, use Python 3.12 to check the table without changing it.

```sh
python build_matrix.py --check
```

To rebuild `MATRIX.md`, the files in `badges/` and the counts below, run `python build_matrix.py`.

<!-- counts:start -->
`python build_matrix.py` prints `N of 30: 28; no record read yet: 2 of 30` today. Rows with no record we can open: 2 of 30 (projects 9, 24): every cell is unsupported or not run. Rows whose source is withheld under the small-project rule: 1 (project 21); their inputs are named by SHA-256 under Replay in MATRIX.md.
<!-- counts:end -->

## Replay one check

In a fresh virtual environment, install the same reader versions CI uses. Then try the PRIA reference check for [project 4](MATRIX.md#project-4). Its input is already in this repository.

```sh
python -m pip install --require-hashes -r requirements.txt
python -I adapters/pria_reference.py records/pria-reference/statement.cose
```

This check compares digests. Expect `3/3 agree`. Each result matches its expected outcome, including the mismatch and the indeterminate result. Add `--mutation` to the second command to change the reference digest in memory. You should see `2/3 agree` and exit code 1.

For other projects, follow the [replay instructions](MATRIX.md#replay) and compare the output with the file the cell cites. Some replays require a separate checkout.

## Read a result

“Their records” means the reader used the project's own bytes. “Our adapter” means code in [adapters/](adapters/) supplied the record to the reader or ran the project's code against the corpus. A cell with no run can have no source.

A verdict can be `agrees`, `contradicted`, `cannot-tell`, `unsupported` or `not run`. A contradiction names its basis, the point of divergence and the revision tested. A refusal under the project's declared profile counts as `unsupported`. The builder checks these rules and verifies evidence paths. The properties table covers independence, edit detection and digest inputs.

## Link a row

Look up the project's file in [badges/](badges/). Replace both occurrences of `<id>` with the project number. Frozen reviews have no badge. You can still link directly to the row in `MATRIX.md`.

```
[![evidence matrix](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/probityai/agent-evidence-matrix/main/badges/<id>.json)](https://github.com/probityai/agent-evidence-matrix/blob/main/MATRIX.md#project-<id>)
```

## Contribute

The first run took place at the IETF 127 Hackathon on 10 November 2026. To propose a project, follow [Bring your verifier](docs/BRING-YOUR-VERIFIER.md). Open an issue or submit a pull request with a `matrix.json` entry, the adapter and its output. A maintainer records the review in `reviews.json` before the row lands.

CI replays selected projects, checks that changed records affect results and runs the RFC 8785 corpus through `adapters/rfc8785_cli.py`. The daily build warns when a pinned upstream has moved. Before publication, `tools/seal.py` seals answer sets with `SEAL.sha256` and two RFC 3161 tokens.

| Page | What it holds |
|---|---|
| [MATRIX.md](MATRIX.md) | the table, the properties and the replay commands |
| [matrix.json](matrix.json) | the cells, source of the table |
| [reviews.json](reviews.json) | one review entry per project |
| [adapters/](adapters) | the adapters and their recorded runs |
| [records/](records) | project records kept here because their source expires |
| [docs/BRING-YOUR-VERIFIER.md](docs/BRING-YOUR-VERIFIER.md) | how a project adds its own verifier or canonicalizer, the producer-mode route for a project that emits no records, and the review gate |
| [libraries/RESULTS.md](libraries/RESULTS.md) | 20,121 of 20,140 JCS cases agree byte for byte and 400 of 400 DSSE PAE cases agree at the tested versions |
