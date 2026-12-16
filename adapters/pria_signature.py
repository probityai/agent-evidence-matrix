"""Signature check for the project 4 PRIA V2 reference-comparison cell.

The reference-comparison replay (pria_reference.py) compares digests and never reads the signature. This script
verifies the COSE_Sign1 signature of the statement it is given under the issuer key pinned in
records/pria-reference/issuer-key.json: alg and kid in the protected header must equal the pin, and the Ed25519
signature must verify over the Sig_structure of RFC 9052 Section 4.4 with empty external_aad.

It does not check the statement's sha256 pin, so a re-pinned or edited statement reaches the signature check.

Exit 0: the signature verifies. Exit 1: it does not. Exit 2: setup error (unreadable input, a key file that does not
match its pin, an envelope that is not a tagged COSE_Sign1 in the bytes cbor2 re-encodes it to, or a header that
differs from the pin).
"""
import argparse
from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import sys

PIN = Path(__file__).resolve().parents[1] / "records/pria-reference/issuer-key.json"
ALG, KID = 1, 4


class SetupError(Exception):
    pass


def issuer_key(pin_path: Path):
    """The pinned Ed25519 public key, after checking the kept PEM against both its sha256 and the raw key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

    pin = json.loads(pin_path.read_bytes())
    pem = (pin_path.parents[2] / pin["pem"]).read_bytes()
    if hashlib.sha256(pem).hexdigest() != pin["pem_sha256"]:
        raise SetupError("issuer key file does not match its sha256 pin")
    key = load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise SetupError("issuer key is not an Ed25519 public key")
    if key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex() != pin["public_key_raw"]:
        raise SetupError("issuer key does not match the pinned raw key")
    return pin, key


def parse(raw: bytes):
    """protected bytes, protected map, payload and signature of a tagged COSE_Sign1 in re-encodable bytes."""
    import cbor2

    try:
        tagged = cbor2.loads(raw)
        if cbor2.dumps(tagged) != raw:
            raise SetupError("statement bytes are not the bytes cbor2 re-encodes them to (trailing data, "
                             "duplicate keys or a non-minimal encoding)")
        if not isinstance(tagged, cbor2.CBORTag) or tagged.tag != 18:
            raise SetupError("expected a tagged COSE_Sign1")
        if not isinstance(tagged.value, (list, tuple)) or len(tagged.value) != 4:
            raise SetupError("COSE_Sign1 must be an array of four items")
        protected, unprotected, payload, signature = tagged.value
        if not (isinstance(protected, bytes) and isinstance(unprotected, Mapping) and isinstance(payload, bytes)
                and isinstance(signature, bytes)):
            raise SetupError("COSE_Sign1 items have the wrong types")
        header = cbor2.loads(protected)
        if not isinstance(header, dict) or cbor2.dumps(header) != protected:
            raise SetupError("protected header is not a map in re-encodable bytes")
    except cbor2.CBORDecodeError as error:
        raise SetupError(f"statement is not CBOR: {error}") from error
    if ALG in unprotected or KID in unprotected:
        raise SetupError("alg or kid in the unprotected header")
    return protected, header, payload, signature


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("statement", type=Path)
    args = parser.parse_args(argv)
    try:
        import cbor2
        from cryptography.exceptions import InvalidSignature

        pin, key = issuer_key(PIN)
        protected, header, payload, signature = parse(args.statement.read_bytes())
        if header.get(ALG) != pin["alg"]:
            raise SetupError(f"alg {header.get(ALG)!r} is not the pinned {pin['alg']}")
        if header.get(KID) != pin["kid"].encode():
            raise SetupError(f"kid {header.get(KID)!r} is not the pinned {pin['kid']}")
        to_be_signed = cbor2.dumps(["Signature1", protected, b"", payload])
    except (ImportError, OSError, ValueError, KeyError, TypeError, SetupError) as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    try:
        key.verify(signature, to_be_signed)
    except InvalidSignature:
        print(f"signature\tfails\tkid {pin['kid']} alg {pin['alg']}")
        return 1
    print(f"signature\tverifies\tkid {pin['kid']} alg {pin['alg']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
