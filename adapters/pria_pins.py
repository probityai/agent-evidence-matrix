"""The PRIA V2 statement is pinned in two places; this script fails when the pins and the kept bytes differ.

records/pria-reference/vectors.json names the statement URL and its sha256, and matrix.json lists the same URL with
a sha256 under the upstream.also of exactly one project. Both must equal the sha256 of
records/pria-reference/statement.cose. Exit 0 when the three agree, 1 when they differ, 2 on a setup error.
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def problems(root: Path | None = None) -> list[str]:
    root = ROOT if root is None else root
    vectors = json.loads((root / "records/pria-reference/vectors.json").read_bytes())
    matrix = json.loads((root / "matrix.json").read_bytes())
    kept = hashlib.sha256((root / "records/pria-reference/statement.cose").read_bytes()).hexdigest()
    url = vectors["statement_url"]
    listed = [also.get("sha256") for project in matrix["projects"]
              for also in (project.get("upstream") or {}).get("also", []) if also.get("url") == url]
    out = []
    if vectors["statement_sha256"] != kept:
        out.append(f"vectors.json pins {vectors['statement_sha256']} but statement.cose is {kept}")
    if listed != [kept]:
        out.append(f"matrix.json lists {url} with sha256 {listed}, expected exactly [{kept}]")
    return out


def main() -> int:
    try:
        found = problems()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    if not found:
        print("statement pins agree")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
