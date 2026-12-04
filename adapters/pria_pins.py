"""The PRIA V2 statement is pinned in two places; this script fails when the pins and the kept bytes differ.

records/pria-reference/vectors.json names the statement URL and its sha256, and matrix.json lists the same URL with
a sha256 under the upstream.also of exactly one project. Both must equal the sha256 of
records/pria-reference/statement.cose. The issuer key pin, records/pria-reference/issuer-key.json, must name as its
source the key file at that project's upstream url and sha, so the key's provenance moves only with the project's
pinned upstream (pria_key_source.py compares the bytes there). Exit 0 when all agree, 1 when they differ, 2 on a setup
error.
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
KEY_PATH = "interop/one-chain/registration/issuer-ed25519.pub.pem"


def problems(root: Path | None = None) -> list[str]:
    root = ROOT if root is None else root
    vectors = json.loads((root / "records/pria-reference/vectors.json").read_bytes())
    matrix = json.loads((root / "matrix.json").read_bytes())
    kept = hashlib.sha256((root / "records/pria-reference/statement.cose").read_bytes()).hexdigest()
    url = vectors["statement_url"]
    listed = [also.get("sha256") for project in matrix["projects"]
              for also in (project.get("upstream") or {}).get("also", []) if also.get("url") == url]
    owners = [project["upstream"] for project in matrix["projects"]
              if any(also.get("url") == url for also in (project.get("upstream") or {}).get("also", []))]
    key_pin = json.loads((root / "records/pria-reference/issuer-key.json").read_bytes())
    out = []
    if len(owners) == 1:
        upstream = owners[0]
        source = f"{upstream['url']}/blob/{upstream['sha']}/{KEY_PATH}"
        if key_pin["source_commit"] != upstream["sha"]:
            out.append(f"issuer-key.json source_commit {key_pin['source_commit']} is not the upstream sha "
                       f"{upstream['sha']}")
        if key_pin["source_url"] != source:
            out.append(f"issuer-key.json source_url {key_pin['source_url']} is not {source}")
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
        print("statement pins agree, and the key pin names the project's upstream")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
