"""The kept PRIA issuer key must be the file the author's repository holds at the project's pinned commit.

pria_signature.py verifies the statement under records/pria-reference/issuer-ed25519.pub.pem, and the cell detail says
that key comes from the author's repository. This script makes that a check: it takes the repository and commit from
the upstream url and sha of the one matrix.json project that lists the statement (never from issuer-key.json, which a
change to the kept key would edit too), fetches interop/one-chain/registration/issuer-ed25519.pub.pem at that commit,
and requires its bytes to equal the kept file and its git blob id to equal the pin. A commit-addressed file does not
change, so a difference means the kept key is not the author's.

This runs as the pull request's own code on the pull request's own matrix.json, so it catches a kept key that drifted
from its pin, not a pull request that edits the upstream entry and the key together. That edit is refused by
tools/intake.py, which runs from the base branch and lets only a maintainer change a project of matrix.json or a file
under records/.

Exit 0: the bytes are equal. Exit 1: they differ. Exit 2: setup error (a file or field missing, an upstream that is not
a GitHub repository, or a fetch that failed).
"""
import hashlib
import json
from pathlib import Path
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
KEY_PATH = "interop/one-chain/registration/issuer-ed25519.pub.pem"
GITHUB = "https://github.com/"


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def source(root: Path) -> str:
    """The raw URL of the key file at the pinned upstream commit of the project that lists the statement."""
    statement_url = json.loads((root / "records/pria-reference/vectors.json").read_bytes())["statement_url"]
    matrix = json.loads((root / "matrix.json").read_bytes())
    owners = [project["upstream"] for project in matrix["projects"]
              if any(also.get("url") == statement_url for also in (project.get("upstream") or {}).get("also", []))]
    if len(owners) != 1:
        raise ValueError(f"{len(owners)} projects list the statement, expected exactly one")
    url, sha = owners[0]["url"], owners[0]["sha"]
    repository = url.removeprefix(GITHUB)
    if not url.startswith(GITHUB) or repository.count("/") != 1 or len(sha) != 40:
        raise ValueError(f"upstream {url} at {sha} is not a GitHub repository at a full commit")
    return f"https://raw.githubusercontent.com/{repository}/{sha}/{KEY_PATH}"


def main(root: Path | None = None, get=fetch) -> int:
    root = ROOT if root is None else root
    try:
        pin = json.loads((root / "records/pria-reference/issuer-key.json").read_bytes())
        kept = (root / "records/pria-reference" / Path(pin["pem"]).name).read_bytes()
        url = source(root)
        published = get(url)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    blob = hashlib.sha1(b"blob %d\0" % len(published) + published).hexdigest()
    if published != kept or blob != pin["pem_git_blob"]:
        print(f"issuer key\tdiffers\t{url}")
        return 1
    print(f"issuer key\tequals\t{url}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
