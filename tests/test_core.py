"""Test suite for signed-receipts.

Covers: canonical determinism, content_id stability, RFC 8785 interop vector,
sign->verify round-trip, tamper detection, both envelope generations, the
honest-unsigned path, did:web identity (CONFIRMED / revoked / not-found /
unreachable), and cross-verification with the legacy consumers' wire format.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signed_receipts import (
    Receipt,
    ReceiptStatus,
    VerifyStatus,
    canonicalize,
    content_id,
    sign,
    verify,
)

SEED = bytes(range(32))  # deterministic 32-byte Ed25519 seed


# --------------------------------------------------------------------------- #
#  Canonicalisation
# --------------------------------------------------------------------------- #


def test_canonical_key_order_is_stable():
    a = canonicalize({"b": 1, "a": 2, "c": 3})
    b = canonicalize({"c": 3, "a": 2, "b": 1})
    assert a == b == b'{"a":2,"b":1,"c":3}'


def test_canonical_is_deterministic_and_whitespace_free():
    obj = {"z": [3, 2, 1], "nested": {"y": True, "x": None}}
    out = canonicalize(obj)
    assert b" " not in out and b"\n" not in out
    assert canonicalize(obj) == out  # repeatable


def test_canonical_rejects_non_json_types():
    with pytest.raises(TypeError):
        canonicalize({"k": (1, 2)})  # tuple is not JSON
    with pytest.raises(TypeError):
        canonicalize({1: "int key"})  # non-string key


def test_rfc8785_appendix_vector():
    """RFC 8785 Appendix-A canonicalisation interop vector."""
    doc = {
        "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "\u20ac$\u000f\u000aA'\u0042\u0022\u005c\\\"/",
        "literals": [None, True, False],
    }
    expect = (
        '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert canonicalize(doc).decode("utf-8") == expect


# --------------------------------------------------------------------------- #
#  content_id
# --------------------------------------------------------------------------- #


def test_content_id_is_sha256_of_canonical():
    obj = {"a": 1, "b": "x"}
    assert content_id(obj) == hashlib.sha256(canonicalize(obj)).hexdigest()


def test_content_id_stable_across_key_permutation():
    assert content_id({"a": 1, "b": 2}) == content_id({"b": 2, "a": 1})


# --------------------------------------------------------------------------- #
#  sign / verify round-trip
# --------------------------------------------------------------------------- #


def _resolver_for(seed: bytes, *, revoked: bool = False, kid_fragment: str = "#eval-1"):
    """A did:web resolver that publishes the public key for ``seed``."""
    pub_hex = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex()

    def _resolve(did: str) -> dict:
        return {
            "id": did,
            "verificationMethod": [
                {
                    "id": did + kid_fragment,
                    "type": "JsonWebKey2020",
                    "controller": did,
                    "publicKeyHex": pub_hex,
                    "revoked": revoked,
                }
            ],
        }

    return _resolve


def test_sign_then_verify_confirmed():
    r = sign({"claim": "acc=0.9", "n": 10}, SEED, kid="did:web:csoai.org#eval-1")
    assert r.status is ReceiptStatus.SIGNED
    res = verify(r.to_dict(), did_resolver=_resolver_for(SEED))
    assert res.status is VerifyStatus.CONFIRMED
    assert bool(res) is True
    assert res.generation == "receipt"


def test_sign_never_embeds_private_key():
    wire = json.dumps(sign({"x": 1}, SEED).to_dict())
    assert SEED.hex() not in wire
    assert "private" not in wire.lower()


def test_integrity_only_when_identity_not_checked():
    r = sign({"x": 1}, SEED)
    res = verify(r.to_dict(), check_identity=False)
    assert res.status is VerifyStatus.UNVERIFIABLE
    assert res.integrity_ok is True


def test_tamper_payload_fails():
    r = sign({"claim": "acc=0.9", "n": 10}, SEED)
    wire = r.to_dict()
    wire["n"] = 11  # tamper after signing
    res = verify(wire, did_resolver=_resolver_for(SEED))
    assert res.status is VerifyStatus.FAILED


def test_tamper_signature_fails():
    r = sign({"claim": "x"}, SEED)
    wire = r.to_dict()
    # flip one hex nibble of the signature
    sig = wire["signature"]["sig"]
    wire["signature"]["sig"] = ("f" if sig[0] != "f" else "0") + sig[1:]
    res = verify(wire, did_resolver=_resolver_for(SEED))
    assert res.status is VerifyStatus.FAILED


# --------------------------------------------------------------------------- #
#  did:web identity outcomes
# --------------------------------------------------------------------------- #


def test_revoked_key_fails():
    r = sign({"x": 1}, SEED)
    res = verify(r.to_dict(), did_resolver=_resolver_for(SEED, revoked=True))
    assert res.status is VerifyStatus.FAILED
    assert "REVOKED" in res.reason


def test_key_not_in_did_is_unverifiable():
    other = bytes(range(1, 33))  # a different key published
    r = sign({"x": 1}, SEED)
    res = verify(r.to_dict(), did_resolver=_resolver_for(other))
    assert res.status is VerifyStatus.UNVERIFIABLE
    assert res.integrity_ok is True


def test_trust_root_unreachable_is_unverifiable_not_failed():
    def _boom(_did):
        raise ConnectionError("proxy 403")

    r = sign({"x": 1}, SEED)
    res = verify(r.to_dict(), did_resolver=_boom)
    assert res.status is VerifyStatus.UNVERIFIABLE
    assert res.integrity_ok is True


# --------------------------------------------------------------------------- #
#  honest-unsigned path
# --------------------------------------------------------------------------- #


def test_unsigned_receipt_is_honest():
    r = sign({"x": 1}, None)
    assert r.status is ReceiptStatus.UNSIGNED
    wire = r.to_dict()
    assert wire["signed"] is False
    assert "signature" not in wire
    assert wire["content_id"] == content_id(r.payload)
    res = verify(wire)
    assert res.status is VerifyStatus.UNVERIFIABLE
    assert "UNSIGNED" in res.reason


# --------------------------------------------------------------------------- #
#  legacy "wrapped" (carder) generation
# --------------------------------------------------------------------------- #


def _make_wrapped(seed: bytes, body: dict) -> dict:
    """Reproduce the legacy inspect signer wire format: {id, signature, pubkey, body}."""
    key = Ed25519PrivateKey.from_private_bytes(seed)
    body_bytes = canonicalize(body)
    return {
        "id": hashlib.sha256(body_bytes).hexdigest(),
        "signature": key.sign(body_bytes).hex(),
        "pubkey": key.public_key().public_bytes_raw().hex(),
        "body": body,
    }


def test_wrapped_generation_verifies():
    wire = _make_wrapped(SEED, {"kind": "inspect.run-end", "n": 10, "prev": "GENESIS"})
    res = verify(wire, did_resolver=_resolver_for(SEED))
    assert res.status is VerifyStatus.CONFIRMED
    assert res.generation == "wrapped"


def test_wrapped_generation_tamper_fails():
    wire = _make_wrapped(SEED, {"kind": "inspect.run-end", "n": 10})
    wire["body"]["n"] = 11
    res = verify(wire, did_resolver=_resolver_for(SEED))
    assert res.status is VerifyStatus.FAILED


# --------------------------------------------------------------------------- #
#  cross-verification with the legacy flat "receipt" wire format
# --------------------------------------------------------------------------- #


def test_cross_verifies_legacy_flat_receipt():
    """A receipt built exactly as inspect-receipts/receipt.py builds it must
    verify here, proving the consolidation preserves the estate's wire format."""
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    payload = {"schema": "csoai.inspect-receipt/0.1", "kind": "run", "n": 3}
    body = dict(payload)
    body["content_id"] = hashlib.sha256(canonicalize(payload)).hexdigest()
    legacy = {
        **body,
        "signature": {
            "alg": "Ed25519",
            "kid": "did:web:csoai.org#eval-1",
            "signer_public_key": key.public_key().public_bytes_raw().hex(),
            "sig": key.sign(canonicalize(body)).hex(),
            "signed_over": "canonical JSON of receipt minus this signature object",
        },
    }
    res = verify(legacy, did_resolver=_resolver_for(SEED))
    assert res.status is VerifyStatus.CONFIRMED


def test_unrecognised_envelope_is_unverifiable():
    res = verify({"totally": "unknown"})
    assert res.status is VerifyStatus.UNVERIFIABLE
