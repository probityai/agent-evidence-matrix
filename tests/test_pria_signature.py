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
import shutil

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
        "indefinite array": (bytes([0xD2, 0x9F]) + b"".join(cbor2.dumps(x) for x in (p, u, payload, signature))
                             + bytes([0xFF]), "re-encodes"),
        "duplicate protected key": (sign1(bytes([0xA5]) + p[1:] + bytes([0x01, 0x27]), payload, key),
                                    "protected header"),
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
    pin.update(pem="records/pria-reference/key.pem", pem_sha256=hashlib.sha256(pem).hexdigest())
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
    assert pins.main() == 0 and capsys.readouterr().out == "statement pins agree\n"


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
