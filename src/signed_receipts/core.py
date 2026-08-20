"""The signed-receipt primitive: content-id, sign, verify.

Register — read this first
==========================
A signed receipt is **non-repudiable evidence of what was claimed and when**.
It is *not* proof that the claim is true, that an eval is honest or
uncontaminated, or that a system is safe or certified. **Measurement, not
certification.** The signature binds an issuer to a byte-exact payload; judging
the payload is a separate act.

Trust root
==========
The estate's signing identity is ``did:web:csoai.org``. A receipt carries the
signer's raw Ed25519 public key inline so its *integrity* verifies fully
offline; *identity* ("was this really signed by csoai.org?") is confirmed by
resolving the DID document at ``https://csoai.org/.well-known/did.json`` and
matching the key. The private seed NEVER ships with this package or a receipt.

Envelope generations
====================
Two envelope shapes exist across the estate and both verify here:

* ``receipt`` (flat, current — inspect-receipts, a2a, codabench):
  ``{...payload, "content_id", "signature": {alg, kid, signer_public_key, sig,
  signed_over}}``. ``content_id = sha256(canon(payload))``; the signature is
  computed over ``canon(payload + content_id)`` — i.e. everything except the
  ``signature`` object itself. The signature is therefore *excluded* from the
  content hash.
* ``wrapped`` (legacy "carder" — the first inspect signer):
  ``{"id", "signature", "pubkey", "body"}``. ``id = sha256(canon(body))`` and
  the signature is computed over ``canon(body)``. The signed content is nested
  under ``body``; ``id``/``pubkey``/``signature`` are wrapper fields.

New receipts are always emitted in the flat ``receipt`` generation. ``verify``
auto-selects by envelope structure and reports which generation it used.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonicalize

__all__ = [
    "canonicalize",
    "content_id",
    "sign",
    "verify",
    "Receipt",
    "VerifyResult",
    "VerifyStatus",
    "ReceiptStatus",
    "DEFAULT_DID_WEB",
    "REGISTER",
    "ALG",
]

DEFAULT_DID_WEB = "csoai.org"
ALG = "Ed25519"
REGISTER = (
    "Non-repudiable evidence of what was claimed and when. Not proof the claim "
    "is honest, uncontaminated, correct, or certified. Measurement, not "
    "certification."
)
_SIGNED_OVER = "canonical JSON of the receipt minus this signature object"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def content_id(obj: Any) -> str:
    """SHA-256 (hex) of the RFC 8785 canonical bytes of ``obj``.

    This is the stable content identifier for a payload: identical logical
    content yields an identical ``content_id`` on any machine.
    """
    return _sha256_hex(canonicalize(obj))


# --------------------------------------------------------------------------- #
#  Result / status types
# --------------------------------------------------------------------------- #


class ReceiptStatus(str, Enum):
    """Whether a receipt carries a real signature."""

    SIGNED = "SIGNED"
    UNSIGNED = "UNSIGNED"  # honest: no key was available; no signature fabricated


class VerifyStatus(str, Enum):
    """Outcome of :func:`verify`.

    * ``CONFIRMED``  — signature valid **and** the key is published under the
      trust root's DID document (and not revoked).
    * ``FAILED``     — integrity is broken: content hash mismatch, bad
      signature, tampered payload, or a key explicitly revoked. Definitive.
    * ``UNVERIFIABLE`` — the signature is cryptographically valid over the
      key embedded in the receipt, but identity could not be established
      (trust root unreachable, no resolver, unsigned receipt, or unknown
      envelope). Never used to hide a ``FAILED``.
    """

    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"
    UNVERIFIABLE = "UNVERIFIABLE"


@dataclass(frozen=True)
class VerifyResult:
    """Result of verifying a receipt. Truthy only when ``CONFIRMED``."""

    status: VerifyStatus
    reason: str
    generation: str | None = None  # "receipt" | "wrapped" | None
    signer_public_key: str | None = None
    kid: str | None = None
    integrity_ok: bool = False  # signature valid over the embedded key

    def __bool__(self) -> bool:
        return self.status is VerifyStatus.CONFIRMED

    @property
    def confirmed(self) -> bool:
        return self.status is VerifyStatus.CONFIRMED


@dataclass
class Receipt:
    """A signed (or honestly unsigned) receipt over ``payload``.

    Attributes mirror the requested public shape; :meth:`to_dict` serialises to
    the estate-proven **flat** wire envelope so that receipts produced here
    cross-verify with the existing consumers.
    """

    payload: dict
    content_id: str
    status: ReceiptStatus
    signer: str | None = None            # kid, e.g. did:web:csoai.org#eval-1
    alg: str | None = None               # "Ed25519" when signed
    sig: str | None = None               # hex signature, None when unsigned
    public_key: str | None = None        # raw Ed25519 public key, hex
    verify_instructions: str = field(default="")
    note: str | None = None

    @property
    def signed(self) -> bool:
        return self.status is ReceiptStatus.SIGNED

    def to_dict(self) -> dict:
        """Serialise to the flat ``receipt`` wire envelope."""
        body = {**self.payload, "content_id": self.content_id}
        if self.status is ReceiptStatus.SIGNED:
            return {
                **body,
                "signature": {
                    "alg": self.alg,
                    "kid": self.signer,
                    "signer_public_key": self.public_key,
                    "sig": self.sig,
                    "signed_over": _SIGNED_OVER,
                },
            }
        # Honest unsigned: explicit status, NO fabricated signature.
        return {
            **body,
            "signed": False,
            "note": self.note or "no signing key available — receipt is honest-unsigned",
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True) + "\n"


# --------------------------------------------------------------------------- #
#  Signing
# --------------------------------------------------------------------------- #


def _load_private_key(seed: bytes | Ed25519PrivateKey) -> Ed25519PrivateKey:
    if isinstance(seed, Ed25519PrivateKey):
        return seed
    if isinstance(seed, (bytes, bytearray)):
        if len(seed) != 32:
            raise ValueError("Ed25519 private seed must be exactly 32 bytes")
        return Ed25519PrivateKey.from_private_bytes(bytes(seed))
    raise TypeError("private_key_seed must be 32 raw bytes or an Ed25519PrivateKey")


def sign(
    obj: dict,
    private_key_seed: bytes | Ed25519PrivateKey | None = None,
    *,
    kid: str = f"did:web:{DEFAULT_DID_WEB}",
    add_register: bool = True,
) -> Receipt:
    """Sign ``obj`` and return a :class:`Receipt`.

    ``obj`` is the payload to attest; it is never mutated. A ``content_id`` is
    computed over the canonical payload, then an Ed25519 signature is computed
    over the canonical payload-plus-content_id.

    If ``private_key_seed`` is ``None`` the receipt is returned **UNSIGNED**
    with an explicit status — no signature is ever fabricated. A private key is
    never embedded in the returned receipt.

    :param private_key_seed: 32 raw Ed25519 seed bytes, an ``Ed25519PrivateKey``,
        or ``None`` for an honest unsigned receipt.
    :param kid: key identifier written into the signature, e.g.
        ``did:web:csoai.org#eval-1``.
    :param add_register: prepend the "measurement, not certification" register
        string into the payload if not already present.
    """
    if not isinstance(obj, dict):
        raise TypeError("payload to sign must be a dict")

    payload = dict(obj)
    if add_register:
        payload.setdefault("register", REGISTER)

    cid = content_id(payload)
    body = {**payload, "content_id": cid}

    if private_key_seed is None:
        return Receipt(
            payload=payload,
            content_id=cid,
            status=ReceiptStatus.UNSIGNED,
            verify_instructions=(
                "UNSIGNED receipt. content_id = sha256(canonical JSON of payload). "
                "No signature present; do not treat as attested."
            ),
        )

    key = _load_private_key(private_key_seed)
    sig_bytes = key.sign(canonicalize(body))
    public_hex = key.public_key().public_bytes_raw().hex()
    return Receipt(
        payload=payload,
        content_id=cid,
        status=ReceiptStatus.SIGNED,
        signer=kid,
        alg=ALG,
        sig=sig_bytes.hex(),
        public_key=public_hex,
        verify_instructions=(
            "Recompute sha256(canonical JSON of receipt minus the signature "
            "object) and Ed25519-verify `sig` with `signer_public_key`; then "
            f"resolve `kid` at https://{DEFAULT_DID_WEB}/.well-known/did.json "
            "and match the published key."
        ),
    )


# --------------------------------------------------------------------------- #
#  did:web resolution
# --------------------------------------------------------------------------- #


def _http_did_resolver(did_web: str) -> Callable[[str], dict]:
    """Default resolver: fetch ``https://{did_web}/.well-known/did.json``.

    Uses only the standard library (``urllib``) so the package keeps a single
    hard dependency (``cryptography``). Any failure raises; :func:`verify`
    converts that into an ``UNVERIFIABLE`` result rather than crashing.
    """

    def _resolve(_did: str) -> dict:
        import urllib.request

        url = f"https://{did_web}/.well-known/did.json"
        with urllib.request.urlopen(url, timeout=10) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))

    return _resolve


def _decode_multibase(s: str) -> bytes:
    _B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    idx = {c: i for i, c in enumerate(_B58)}
    if s.startswith("z"):  # base58btc
        num = 0
        for ch in s[1:]:
            num = num * 58 + idx[ch]
        raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
        pad = len(s[1:]) - len(s[1:].lstrip("1"))
        return b"\x00" * pad + raw
    if s.startswith(("f", "F")):  # base16
        return bytes.fromhex(s[1:].lower())
    if s.startswith("u"):  # base64url
        import base64

        return base64.urlsafe_b64decode(s[1:] + "=" * (-len(s[1:]) % 4))
    raise ValueError(f"unsupported multibase prefix: {s[:1]!r}")


def _did_key_entries(doc: dict) -> list[tuple[str, bytes | None, bool]]:
    """Yield ``(vm_id, raw_public_key_bytes, revoked)`` for each method.

    Multicodec-prefixed Ed25519 multibase keys (``0xed01`` prefix) are stripped
    to the raw 32-byte key.
    """
    out: list[tuple[str, bytes | None, bool]] = []
    for vm in doc.get("verificationMethod", []) or []:
        vm_id = vm.get("id", "")
        revoked = bool(vm.get("revoked", False))
        raw: bytes | None = None
        try:
            if vm.get("publicKeyHex"):
                raw = bytes.fromhex(vm["publicKeyHex"])
            elif vm.get("publicKeyMultibase"):
                dec = _decode_multibase(vm["publicKeyMultibase"])
                if len(dec) == 34 and dec[:2] == b"\xed\x01":  # multicodec ed25519-pub
                    dec = dec[2:]
                raw = dec
            elif vm.get("publicKeyJwk"):
                jwk = vm["publicKeyJwk"]
                if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519" and jwk.get("x"):
                    import base64

                    raw = base64.urlsafe_b64decode(jwk["x"] + "=" * (-len(jwk["x"]) % 4))
        except Exception:  # noqa: BLE001 — a malformed entry just doesn't match
            raw = None
        out.append((vm_id, raw, revoked))
    return out


# --------------------------------------------------------------------------- #
#  Verification
# --------------------------------------------------------------------------- #


def _verify_flat(receipt: dict) -> tuple[bool, str, str, str]:
    """Integrity check for the flat ``receipt`` generation.

    Returns ``(integrity_ok, reason, signer_public_key_hex, kid)``. Raises only
    on structural problems that make the receipt un-parseable.
    """
    sig_env = receipt["signature"]
    body = {k: v for k, v in receipt.items() if k != "signature"}
    unsigned = {k: v for k, v in body.items() if k != "content_id"}
    expect_cid = _sha256_hex(canonicalize(unsigned))
    pub_hex = sig_env["signer_public_key"]
    kid = sig_env.get("kid", "")
    if body.get("content_id") != expect_cid:
        return False, f"content_id mismatch (expected {expect_cid[:16]}…)", pub_hex, kid
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    pub.verify(bytes.fromhex(sig_env["sig"]), canonicalize(body))
    return True, "signature valid over embedded key", pub_hex, kid


def _verify_wrapped(receipt: dict) -> tuple[bool, str, str, str]:
    """Integrity check for the legacy ``wrapped`` ("carder") generation."""
    body = receipt["body"]
    pub_hex = receipt["pubkey"]
    body_bytes = canonicalize(body)
    expect_id = _sha256_hex(body_bytes)
    if receipt.get("id") != expect_id:
        return False, f"id mismatch (expected {expect_id[:16]}…)", pub_hex, ""
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    pub.verify(bytes.fromhex(receipt["signature"]), body_bytes)
    return True, "signature valid over embedded key", pub_hex, ""


def _detect_generation(receipt: dict) -> str | None:
    if isinstance(receipt.get("signature"), dict) and "signer_public_key" in receipt["signature"]:
        return "receipt"
    if "body" in receipt and "pubkey" in receipt and isinstance(receipt.get("signature"), str):
        return "wrapped"
    return None


def verify(
    receipt: dict,
    *,
    did_web: str = DEFAULT_DID_WEB,
    did_resolver: Callable[[str], dict] | None = None,
    check_identity: bool = True,
) -> VerifyResult:
    """Verify a receipt against the ``did:web`` trust root.

    Integrity (content hash + Ed25519 signature over the embedded key) is always
    checked. Identity is confirmed by resolving the DID document for ``did_web``
    and matching the receipt's public key.

    :param did_web: trust-root host (default ``csoai.org``).
    :param did_resolver: optional ``did -> DID document`` callable. When omitted
        and ``check_identity`` is true, the DID document is fetched over HTTPS
        from ``https://{did_web}/.well-known/did.json``. Inject a resolver for
        offline / test use.
    :param check_identity: set ``False`` to stop after the offline integrity
        check (result is then ``UNVERIFIABLE`` even on a valid signature, since
        identity was deliberately not established).
    :returns: a :class:`VerifyResult`. Never raises — a malformed or unsigned
        receipt yields ``UNVERIFIABLE``, a broken signature yields ``FAILED``.
    """
    # Honest-unsigned receipts advertise themselves.
    if receipt.get("signed") is False and "signature" not in receipt:
        return VerifyResult(
            VerifyStatus.UNVERIFIABLE,
            "receipt is explicitly UNSIGNED (no signature to verify)",
            generation="receipt",
        )

    generation = _detect_generation(receipt)
    if generation is None:
        return VerifyResult(
            VerifyStatus.UNVERIFIABLE,
            "unrecognised envelope: no known signature structure",
        )

    try:
        if generation == "receipt":
            integrity_ok, reason, pub_hex, kid = _verify_flat(receipt)
        else:
            integrity_ok, reason, pub_hex, kid = _verify_wrapped(receipt)
    except InvalidSignature:
        return VerifyResult(
            VerifyStatus.FAILED,
            "INVALID — Ed25519 signature does not match",
            generation=generation,
        )
    except Exception as e:  # noqa: BLE001 — treat any parse failure as a hard fail
        return VerifyResult(
            VerifyStatus.FAILED,
            f"INVALID — {type(e).__name__}: {e}",
            generation=generation,
        )

    if not integrity_ok:
        return VerifyResult(
            VerifyStatus.FAILED, f"INVALID — {reason}", generation=generation,
            signer_public_key=pub_hex, kid=kid,
        )

    if not check_identity:
        return VerifyResult(
            VerifyStatus.UNVERIFIABLE,
            f"integrity OK ({reason}); identity not checked",
            generation=generation, signer_public_key=pub_hex, kid=kid,
            integrity_ok=True,
        )

    resolver = did_resolver or _http_did_resolver(did_web)
    try:
        doc = resolver(kid.split("#")[0] if kid else f"did:web:{did_web}")
    except Exception as e:  # noqa: BLE001 — trust root unreachable -> UNVERIFIABLE
        return VerifyResult(
            VerifyStatus.UNVERIFIABLE,
            f"integrity OK; trust root {did_web} unreachable ({type(e).__name__}) "
            "— identity not confirmed",
            generation=generation, signer_public_key=pub_hex, kid=kid,
            integrity_ok=True,
        )

    pub_raw = bytes.fromhex(pub_hex)
    for vm_id, vm_key, revoked in _did_key_entries(doc):
        if vm_key is not None and vm_key == pub_raw:
            if revoked:
                return VerifyResult(
                    VerifyStatus.FAILED,
                    f"signature valid but key REVOKED in DID document ({vm_id})",
                    generation=generation, signer_public_key=pub_hex, kid=kid,
                    integrity_ok=True,
                )
            return VerifyResult(
                VerifyStatus.CONFIRMED,
                f"CONFIRMED — key published under did:web:{did_web} ({vm_id})",
                generation=generation, signer_public_key=pub_hex, kid=kid,
                integrity_ok=True,
            )

    return VerifyResult(
        VerifyStatus.UNVERIFIABLE,
        f"integrity OK but key not found in did:web:{did_web} document "
        "— identity not confirmed",
        generation=generation, signer_public_key=pub_hex, kid=kid,
        integrity_ok=True,
    )
