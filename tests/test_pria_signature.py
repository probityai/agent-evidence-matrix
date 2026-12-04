"""pria_signature.py and pria_pins.py, the checks the PRIA V2 reference-comparison cell adds beside its replay.

Counter-example behind pria_signature.py: a statement re-pinned in vectors.json with the same protected header and
payload and an all-zero signature made the reference-comparison replay print 3/3 agree, because it compares
digests and never reads the signature. Counter-example behind pria_pins.py: the statement's sha256 sits in
vectors.json and in matrix.json, and nothing failed when one moved without the other.
"""
import hashlib
import importlib.util
import json
import pathlib
import os
import shutil
import subprocess
import sys

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = pathlib.Path(__file__).resolve().parents[1]
RECORDS = ROOT / "records/pria-reference"
STATEMENT = (RECORDS / "statement.cose").read_bytes()


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "adapters" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sig = load("pria_signature")
pins = load("pria_pins")
key_source = load("pria_key_source")


def parts():
    protected, unprotected, payload, signature = cbor2.loads(STATEMENT).value
    return protected, unprotected, payload, signature


def sign1(protected, payload, key=None, unprotected=None, signature=None):
    tbs = cbor2.dumps(["Signature1", protected, b"", payload])
    if signature is None:
        signature = key.sign(tbs)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {} if unprotected is None else unprotected, payload, signature]))


def check(tmp_path, data: bytes, capsys):
    path = tmp_path / "input.cose"
    path.write_bytes(data)
    rc = sig.main([str(path)])
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_the_kept_statement_verifies_and_equals_the_recorded_run(tmp_path, capsys):
    rc, out, _ = check(tmp_path, STATEMENT, capsys)
    assert rc == 0 and out == (ROOT / "adapters/pria-signature-run.txt").read_text()


def test_the_key_pin_names_its_source_and_the_kept_pem():
    pin = json.loads((RECORDS / "issuer-key.json").read_bytes())
    pem = (ROOT / pin["pem"]).read_bytes()
    assert hashlib.sha256(pem).hexdigest() == pin["pem_sha256"]
    assert pin["source_url"].startswith(
        f"https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/blob/{pin['source_commit']}/")
    assert pin["source_url"].endswith("/interop/one-chain/registration/issuer-ed25519.pub.pem")


def test_an_all_zero_signature_fails(tmp_path, capsys):
    p, _, payload, _ = parts()
    rc, out, _ = check(tmp_path, sign1(p, payload, signature=bytes(64)), capsys)
    assert rc == 1 and out.startswith("signature\tfails\t")


@pytest.mark.parametrize("index", [0, 31, 32, 63])
def test_one_changed_signature_byte_fails(tmp_path, capsys, index):
    p, _, payload, signature = parts()
    changed = bytearray(signature)
    changed[index] ^= 1
    rc, out, _ = check(tmp_path, sign1(p, payload, signature=bytes(changed)), capsys)
    assert rc == 1 and out.startswith("signature\tfails\t")


def test_a_short_signature_fails(tmp_path, capsys):
    p, _, payload, signature = parts()
    rc, out, _ = check(tmp_path, sign1(p, payload, signature=signature[:63]), capsys)
    assert rc == 1 and out.startswith("signature\tfails\t")


def test_a_valid_signature_by_another_key_under_the_pinned_kid_fails(tmp_path, capsys):
    p, _, payload, _ = parts()
    rc, out, _ = check(tmp_path, sign1(p, payload, Ed25519PrivateKey.generate()), capsys)
    assert rc == 1 and out.startswith("signature\tfails\t")


def test_the_original_signature_over_a_changed_payload_fails(tmp_path, capsys):
    p, _, payload, signature = parts()
    rc, out, _ = check(tmp_path, sign1(p, payload.replace(b"1946", b"1947"), signature=signature), capsys)
    assert payload != payload.replace(b"1946", b"1947")
    assert rc == 1 and out.startswith("signature\tfails\t")


def _refused():
    p, u, payload, signature = parts()
    header = cbor2.loads(p)
    key = Ed25519PrivateKey.generate()
    return {
        "alg -8": (sign1(cbor2.dumps({**header, 1: -8}), payload, key), "alg -8 is not the pinned -19"),
        "other kid": (sign1(cbor2.dumps({**header, 4: b"isoluce-case18-issuer-2"}), payload, key), "kid "),
        "no kid": (sign1(cbor2.dumps({k: v for k, v in header.items() if k != 4}), payload, key), "kid None"),
        "kid in unprotected": (sign1(p, payload, signature=signature, unprotected={4: b"x"}), "unprotected"),
        "trailing byte": (STATEMENT + b"\x00", "re-encodes"),
        "second item": (STATEMENT + cbor2.dumps(0), "re-encodes"),
        "truncated": (STATEMENT[:-1], "not CBOR"),
        "untagged": (cbor2.dumps([p, u, payload, signature]), "tagged COSE_Sign1"),
        "other tag": (cbor2.dumps(cbor2.CBORTag(98, [p, u, payload, signature])), "tagged COSE_Sign1"),
        "three items": (cbor2.dumps(cbor2.CBORTag(18, [p, u, payload])), "four items"),
        "protected as a map": (cbor2.dumps(cbor2.CBORTag(18, [header, u, payload, signature])), "wrong types"),
        "protected not a map": (sign1(cbor2.dumps([1, -19]), payload, key), "protected header"),
    }


@pytest.mark.parametrize("name", sorted(_refused()))
def test_refuses_an_envelope_off_the_pin_as_a_setup_error(tmp_path, capsys, name):
    data, message = _refused()[name]
    rc, out, err = check(tmp_path, data, capsys)
    assert rc == 2 and out == "" and err.startswith("setup error: ") and message in err, (name, err)


def test_refuses_a_missing_statement(tmp_path, capsys):
    assert sig.main([str(tmp_path / "nope.cose")]) == 2
    assert capsys.readouterr().out == ""


def _pin_tree(tmp_path, pem: bytes, **override):
    (tmp_path / "records/pria-reference").mkdir(parents=True)
    (tmp_path / "records/pria-reference/key.pem").write_bytes(pem)
    pin = json.loads((RECORDS / "issuer-key.json").read_bytes())
    pin.update(pem="records/pria-reference/key.pem", pem_sha256=hashlib.sha256(pem).hexdigest(),
               pem_git_blob=sig.git_blob_id(pem))
    pin.update(override)
    path = tmp_path / "records/pria-reference/issuer-key.json"
    path.write_text(json.dumps(pin))
    return path


def test_the_kept_key_must_match_its_sha256_pin(tmp_path, monkeypatch, capsys):
    path = _pin_tree(tmp_path, (RECORDS / "issuer-ed25519.pub.pem").read_bytes(), pem_sha256="00" * 32)
    monkeypatch.setattr(sig, "PIN", path)
    rc, out, err = check(tmp_path, STATEMENT, capsys)
    assert rc == 2 and "sha256 pin" in err


def test_the_kept_key_must_match_the_pinned_raw_key(tmp_path, monkeypatch, capsys):
    other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setattr(sig, "PIN", _pin_tree(tmp_path, other))
    rc, out, err = check(tmp_path, STATEMENT, capsys)
    assert rc == 2 and "pinned raw key" in err


def test_the_kept_key_must_be_ed25519(tmp_path, monkeypatch, capsys):
    ec = generate_private_key(SECP256R1()).public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setattr(sig, "PIN", _pin_tree(tmp_path, ec))
    rc, out, err = check(tmp_path, STATEMENT, capsys)
    assert rc == 2 and "not an Ed25519" in err


# ---- pria_pins.py ----------------------------------------------------------------------------------------------------

@pytest.fixture
def pin_root(tmp_path):
    (tmp_path / "records").mkdir()
    shutil.copytree(RECORDS, tmp_path / "records/pria-reference")
    shutil.copy(ROOT / "matrix.json", tmp_path / "matrix.json")
    return tmp_path


def _edit_json(path, edit):
    data = json.loads(path.read_bytes())
    edit(data)
    path.write_text(json.dumps(data))


def _pria_also(matrix):
    url = json.loads((RECORDS / "vectors.json").read_bytes())["statement_url"]
    return [a for p in matrix["projects"] for a in (p.get("upstream") or {}).get("also", []) if a.get("url") == url]


def test_the_committed_pins_agree(monkeypatch, capsys):
    assert pins.problems() == []
    monkeypatch.setattr(pins, "ROOT", ROOT)
    assert pins.main() == 0 and capsys.readouterr().out == "statement pins agree, and the key pin names the project's upstream\n"


def test_a_moved_vectors_pin_fails(pin_root, monkeypatch, capsys):
    _edit_json(pin_root / "records/pria-reference/vectors.json", lambda v: v.update(statement_sha256="00" * 32))
    monkeypatch.setattr(pins, "ROOT", pin_root)
    assert pins.main() == 1 and "vectors.json pins" in capsys.readouterr().out


def test_a_moved_matrix_pin_fails(pin_root):
    _edit_json(pin_root / "matrix.json", lambda m: _pria_also(m)[0].update(sha256="00" * 32))
    assert [p.split(" with ")[0] for p in pins.problems(pin_root)] == [
        f"matrix.json lists {json.loads((RECORDS / 'vectors.json').read_bytes())['statement_url']}"]


def test_a_dropped_or_doubled_matrix_pin_fails(pin_root):
    def drop(m):
        for p in m["projects"]:
            also = (p.get("upstream") or {}).get("also", [])
            also[:] = [a for a in also if a not in _pria_also(m)]
    _edit_json(pin_root / "matrix.json", drop)
    assert len(pins.problems(pin_root)) == 1

    def double(m):
        entry = dict(_pria_also(json.loads((ROOT / "matrix.json").read_bytes()))[0])
        m["projects"][0].setdefault("upstream", {}).setdefault("also", []).append(entry)
    shutil.copy(ROOT / "matrix.json", pin_root / "matrix.json")
    _edit_json(pin_root / "matrix.json", double)
    assert len(pins.problems(pin_root)) == 1


def test_changed_kept_bytes_fail_both_pins(pin_root):
    (pin_root / "records/pria-reference/statement.cose").write_bytes(STATEMENT + b"\x00")
    assert len(pins.problems(pin_root)) == 2


def test_a_missing_file_is_a_setup_error(pin_root, monkeypatch, capsys):
    (pin_root / "matrix.json").unlink()
    monkeypatch.setattr(pins, "ROOT", pin_root)
    assert pins.main() == 2 and capsys.readouterr().err.startswith("setup error: ")


# ---- one attack per family, named on its own -------------------------------------------------------------------------

def test_an_indefinite_length_envelope_is_refused(tmp_path, capsys):
    """encoding-case: the same four items under an indefinite-length array head decode to the same value, so only the
    re-encode check tells them apart; the bytes the signature check reads must be the one definite encoding."""
    p, u, payload, signature = parts()
    indefinite = bytes([0xD2, 0x9F]) + b"".join(cbor2.dumps(x) for x in (p, u, payload, signature)) + bytes([0xFF])
    assert cbor2.loads(indefinite).value == cbor2.loads(STATEMENT).value
    rc, out, err = check(tmp_path, indefinite, capsys)
    assert rc == 2 and out == "" and "re-encodes" in err


def test_a_duplicate_protected_header_key_is_refused(tmp_path, capsys):
    """order-duplicates: a protected map with alg twice (the second -8) decodes to one entry, so a reader that keeps the
    last value and one that keeps the first would disagree on the algorithm; the map must be refused, even when the
    signature over those bytes verifies under some key."""
    p, _, payload, _ = parts()
    duplicated = bytes([0xA5]) + p[1:] + bytes([0x01, 0x27])
    rc, out, err = check(tmp_path, sign1(duplicated, payload, Ed25519PrivateKey.generate()), capsys)
    assert rc == 2 and out == "" and "protected header" in err


def test_a_long_signature_fails(tmp_path, capsys):
    """limits-integer-time: 65 bytes, one past the Ed25519 length, is a failed signature, never a pass."""
    p, _, payload, signature = parts()
    rc, out, _ = check(tmp_path, sign1(p, payload, signature=signature + b"\x00"), capsys)
    assert rc == 1 and out.startswith("signature\tfails\t")


def _stdlib_sign1(raw: bytes):
    """A second reader: a minimal definite-length CBOR walk with no cbor2, enough for a tagged COSE_Sign1 whose
    unprotected map is empty. Returns protected, payload and signature."""
    def head(i):
        major, info = raw[i] >> 5, raw[i] & 0x1F
        if info < 24:
            return major, info, i + 1
        size = {24: 1, 25: 2, 26: 4, 27: 8}[info]
        return major, int.from_bytes(raw[i + 1:i + 1 + size], "big"), i + 1 + size

    major, tag, i = head(0)
    assert (major, tag) == (6, 18)
    major, count, i = head(i)
    assert (major, count) == (4, 4)
    items = []
    for _ in range(4):
        major, length, i = head(i)
        if major == 2:
            items.append(raw[i:i + length])
            i += length
        else:
            assert (major, length) == (5, 0)
            items.append({})
    assert i == len(raw)
    protected, _, payload, signature = items
    return protected, payload, signature


def test_a_standard_library_reader_agrees_with_the_check(tmp_path, capsys):
    """second-reader: the envelope read without cbor2, the Sig_structure built by hand, and the pinned raw key used
    directly give the same verdict as pria_signature.py on the kept statement and on a one-byte-changed signature."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw_key = bytes.fromhex(json.loads((RECORDS / "issuer-key.json").read_bytes())["public_key_raw"])
    changed = bytearray(STATEMENT)
    changed[-33] ^= 1
    for data, expected in ((STATEMENT, 0), (bytes(changed), 1)):
        protected, payload, signature = _stdlib_sign1(data)
        # Sig_structure: array(4), text "Signature1", bstr protected, empty bstr, bstr payload
        def bstr(b):
            n = len(b)
            return (bytes([0x40 + n]) if n < 24 else bytes([0x58, n]) if n < 256 else bytes([0x59]) + n.to_bytes(2, "big")) + b
        tbs = bytes([0x84, 0x6A]) + b"Signature1" + bstr(protected) + b"\x40" + bstr(payload)
        try:
            Ed25519PublicKey.from_public_bytes(raw_key).verify(signature, tbs)
            second = 0
        except InvalidSignature:
            second = 1
        rc, _, _ = check(tmp_path, data, capsys)
        assert second == rc == expected


# ---- the key pin, its provenance and the header as COSE reads it ---------------------------------------------------

KID = b"isoluce-case18-issuer-1"


def _rekey(root: pathlib.Path, key: Ed25519PrivateKey) -> pathlib.Path:
    """Swap the kept issuer key for `key` and move every pin of it (sha256, git blob, raw key), keeping kid, alg,
    source_url and source_commit: the edit a pull request that wanted its own key in the cell would make."""
    pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    (root / "records/pria-reference/issuer-ed25519.pub.pem").write_bytes(pem)
    path = root / "records/pria-reference/issuer-key.json"
    _edit_json(path, lambda pin: pin.update(
        public_key_raw=key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
        pem_sha256=hashlib.sha256(pem).hexdigest(), pem_git_blob=sig.git_blob_id(pem)))
    return path


def test_the_kept_key_must_match_its_git_blob_pin(tmp_path, monkeypatch, capsys):
    path = _pin_tree(tmp_path, (RECORDS / "issuer-ed25519.pub.pem").read_bytes(), pem_git_blob="00" * 20)
    monkeypatch.setattr(sig, "PIN", path)
    rc, out, err = check(tmp_path, STATEMENT, capsys)
    assert rc == 2 and "git blob pin" in err


def test_the_committed_blob_pin_is_the_authors_blob():
    """6dcb1417 is the blob id of interop/one-chain/registration/issuer-ed25519.pub.pem at 00d748a, 615c0e0 and
    e444fff of Laurent-Lemonnier/dps-scitt-decision-layer, read through the GitHub contents API on 4 Dec 2026."""
    pin = json.loads((RECORDS / "issuer-key.json").read_bytes())
    assert pin["pem_git_blob"] == "6dcb1417047beae5dbe6f3857c9005312b2cabb6"
    assert sig.git_blob_id((RECORDS / "issuer-ed25519.pub.pem").read_bytes()) == pin["pem_git_blob"]


@pytest.mark.parametrize("where", ["absolute", "parent"])
def test_the_pem_path_cannot_leave_the_records_directory(tmp_path, monkeypatch, capsys, where):
    """issuer-key.json "pem" was joined to the repository root without a bound, so an absolute path or ../ loaded a
    key that need not be a file of the repository; a statement signed by that key verified."""
    key = Ed25519PrivateKey.generate()
    pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    outside = tmp_path / "elsewhere.pem"
    outside.write_bytes(pem)
    named = str(outside) if where == "absolute" else "records/elsewhere.pem"
    (tmp_path / "records").mkdir(exist_ok=True)
    (tmp_path / "records/elsewhere.pem").write_bytes(pem)
    path = _pin_tree(tmp_path, pem, pem_git_blob=sig.git_blob_id(pem),
                     public_key_raw=key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex())
    _edit_json(path, lambda pin: pin.update(pem=named))
    monkeypatch.setattr(sig, "PIN", path)
    p, _, payload, _ = parts()
    rc, out, err = check(tmp_path, sign1(p, payload, key), capsys)
    assert rc == 2 and out == "" and "is not a file of pria-reference" in err


@pytest.mark.parametrize("name,header,message", [
    ("alg label true", {True: -19, 4: KID}, "label True"),
    ("alg label 1.0", {1.0: -19, 4: KID}, "label 1.0"),
    ("alg value -19.0", {1: -19.0, 4: KID}, "alg -19.0"),
    ("kid label 4.0", {1: -19, 4.0: KID}, "label 4.0"),
    ("kid as text", {1: -19, 4: KID.decode()}, "kid 'isoluce"),
    ("crit names an unknown label", {1: -19, 4: KID, 2: [-70000], -70000: 1}, "crit"),
])
def test_a_protected_header_a_cose_reader_would_reject_is_refused(tmp_path, monkeypatch, capsys, name, header,
                                                                   message):
    """RFC 9052: labels are int or tstr, alg is int or tstr, kid is bstr, and a crit label the reader does not
    understand is a failure. Python equality let true, 1.0 and -19.0 stand in for 1 and -19, and crit was never read.
    The statement is signed by the pinned key (a fresh one swapped into the pin), so only the header check can refuse."""
    root = tmp_path / "repo"
    shutil.copytree(RECORDS, root / "records/pria-reference")
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(sig, "PIN", _rekey(root, key))
    protected = cbor2.dumps(header)
    assert cbor2.dumps(cbor2.loads(protected)) == protected, "must survive the re-encode check to test the header"
    rc, out, err = check(tmp_path, sign1(protected, b"payload", key), capsys)
    assert rc == 2 and out == "" and message in err, (name, err)


def test_the_header_check_admits_the_same_header_with_int_labels(tmp_path, monkeypatch, capsys):
    """The control for the case above: the same key and payload under {1: -19, 4: kid} verify."""
    root = tmp_path / "repo"
    shutil.copytree(RECORDS, root / "records/pria-reference")
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(sig, "PIN", _rekey(root, key))
    rc, out, _ = check(tmp_path, sign1(cbor2.dumps({1: -19, 4: KID}), b"payload", key), capsys)
    assert rc == 0 and out.startswith("signature\tverifies\t")


def test_an_unprotected_label_that_is_not_int_or_text_is_refused(tmp_path, capsys):
    p, _, payload, signature = parts()
    rc, out, err = check(tmp_path, sign1(p, payload, signature=signature, unprotected={1.5: b"x"}), capsys)
    assert rc == 2 and out == "" and "unprotected header label" in err


def test_a_deeply_nested_input_is_a_setup_error_not_a_failed_signature(tmp_path):
    """200,000 nested one-item arrays under tag 18 make cbor2 raise RecursionError. Uncaught, it exited 1, the code
    kept for a signature that does not verify; an input the decoder cannot read is a setup error, exit 2."""
    statement = tmp_path / "deep.cose"
    statement.write_bytes(b"\xd2" + b"\x81" * 200_000 + b"\x00")
    done = subprocess.run([sys.executable, "-I", str(ROOT / "adapters/pria_signature.py"), str(statement)],
                          capture_output=True, text=True)
    assert done.returncode == 2 and done.stdout == "" and "RecursionError" in done.stderr, done.stderr[-300:]


def test_the_key_pin_must_name_the_projects_upstream_commit(pin_root):
    _edit_json(pin_root / "records/pria-reference/issuer-key.json", lambda p: p.update(source_commit="0" * 40))
    assert [p.split(" ")[1] for p in pins.problems(pin_root)] == ["source_commit"]


def test_the_key_pin_must_name_the_projects_upstream_url(pin_root):
    _edit_json(pin_root / "records/pria-reference/issuer-key.json",
               lambda p: p.update(source_url=p["source_url"].replace("Laurent-Lemonnier", "someone-else")))
    assert [p.split(" ")[1] for p in pins.problems(pin_root)] == ["source_url"]


def test_the_key_source_is_read_from_the_upstream_never_from_the_key_pin(pin_root):
    _edit_json(pin_root / "records/pria-reference/issuer-key.json", lambda p: p.update(source_url="x", source_commit="y"))
    assert key_source.source(pin_root) == ("https://raw.githubusercontent.com/Laurent-Lemonnier/dps-scitt-decision-"
                                           "layer/00d748a63d96b13905dafb4100fb694c0715469f/" + key_source.KEY_PATH)


def test_the_key_source_check_passes_on_the_authors_bytes(pin_root, capsys):
    kept = (RECORDS / "issuer-ed25519.pub.pem").read_bytes()
    assert key_source.main(pin_root, get=lambda url: kept) == 0
    assert capsys.readouterr().out.startswith("issuer key\tequals\thttps://raw.githubusercontent.com/")


def test_the_key_source_check_fails_on_a_swapped_key(pin_root, capsys):
    """The re-key attack: the kept PEM and every pin of it moved to a key of the PR's own; the author's file at the
    pinned commit is unchanged, so the bytes differ."""
    _rekey(pin_root, Ed25519PrivateKey.generate())
    published = (RECORDS / "issuer-ed25519.pub.pem").read_bytes()
    assert key_source.main(pin_root, get=lambda url: published) == 1
    assert capsys.readouterr().out.startswith("issuer key\tdiffers\t")


def test_the_key_source_check_fails_on_a_blob_pin_that_is_not_the_authors(pin_root, capsys):
    _edit_json(pin_root / "records/pria-reference/issuer-key.json", lambda p: p.update(pem_git_blob="0" * 40))
    kept = (RECORDS / "issuer-ed25519.pub.pem").read_bytes()
    assert key_source.main(pin_root, get=lambda url: kept) == 1


def test_a_failed_fetch_is_a_setup_error(pin_root, capsys):
    def refuse(url):
        raise OSError("no route")
    assert key_source.main(pin_root, get=refuse) == 2
    assert capsys.readouterr().err.startswith("setup error: no route")


@pytest.mark.parametrize("upstream,count", [({"url": "https://example.org/a/b", "sha": "0" * 40}, 1),
                                            ({"url": "https://github.com/a/b", "sha": "abc"}, 1), (None, 2)])
def test_an_upstream_the_key_source_cannot_name_is_a_setup_error(pin_root, capsys, upstream, count):
    def edit(m):
        owner = [p for p in m["projects"] if _pria_also({"projects": [p]})][0]
        if upstream is None:
            m["projects"].append(json.loads(json.dumps(owner)))
        else:
            owner["upstream"].update(upstream)
    _edit_json(pin_root / "matrix.json", edit)
    assert key_source.main(pin_root, get=lambda url: b"") == 2


def _job_steps(root: pathlib.Path) -> list[str]:
    """The run: bodies of the pria-reference job in matrix.yml, minus the dependency install (the test runs in the
    environment that install made). Read with a line walk, so the test needs no YAML library."""
    lines = (root / ".github/workflows/matrix.yml").read_text().splitlines()
    start = lines.index("  pria-reference:")
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("  ") and not lines[i].startswith("   ")
               and not lines[i].startswith("  #"))
    bodies, i = [], start
    while i < end:
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith(("run: ", "- run: ")) and not stripped.endswith("|"):
            bodies.append(stripped.split("run: ", 1)[1])
        elif stripped in ("run: |", "- run: |"):
            indent = len(line) - len(line.lstrip()) + 2
            block = []
            i += 1
            while i < end and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) >= indent):
                block.append(lines[i][indent:])
                i += 1
            bodies.append("\n".join(block))
            continue
        i += 1
    return [b for b in bodies if "pip install" not in b]


def test_a_rekeyed_and_resigned_statement_fails_the_key_source_step(tmp_path):
    """The whole attack, against every step of the pria-reference job and the build check: swap the kept key and all
    its pins for a key of the PR's own, re-sign the statement with the same protected header and payload (the
    reference digest covers only those, so the recorded run is unchanged), move both statement pins and regenerate
    MATRIX.md. Every other step passes; the key-source step, which fetches the author's file at the pinned commit,
    must fail. This test reads GitHub, as the CI step does."""
    root = tmp_path / "repo"
    shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    records = root / "records/pria-reference"
    protected, _, payload, _ = cbor2.loads(STATEMENT).value
    key = Ed25519PrivateKey.generate()
    _rekey(root, key)
    forged = sign1(protected, payload, key)
    (records / "statement.cose").write_bytes(forged)
    old, new = hashlib.sha256(STATEMENT).hexdigest(), hashlib.sha256(forged).hexdigest()
    for name in ("records/pria-reference/vectors.json", "matrix.json"):
        (root / name).write_text((root / name).read_text().replace(old, new))
    subprocess.run([sys.executable, "build_matrix.py"], cwd=root, check=True, capture_output=True)
    runner = tmp_path / "runner"
    runner.mkdir()
    env = {**os.environ, "RUNNER_TEMP": str(runner), "PATH": f"{pathlib.Path(sys.executable).parent}:{os.environ['PATH']}"}
    steps = _job_steps(root)
    assert len(steps) >= 7 and any("pria_key_source.py" in s for s in steps), steps
    results = {}
    for body in steps + [f"{sys.executable} build_matrix.py --check"]:
        done = subprocess.run(["bash", "-e", "-c", body], cwd=root, env=env, capture_output=True, text=True)
        results[body] = (done.returncode, done.stdout + done.stderr)
    failed = {body: r for body, r in results.items() if r[0] != 0}
    assert list(failed) == ["python -I adapters/pria_key_source.py"], {b[:60]: r for b, r in results.items()}
    assert failed["python -I adapters/pria_key_source.py"][0] == 1
