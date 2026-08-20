# signed-receipts

**One audited Ed25519 signed-receipt primitive for the estate.** Canonicalise
any JSON object the same way everywhere, hash it, sign it, and verify it offline
or against a published `did:web` trust root.

This library consolidates a primitive that had been reimplemented five times
across the estate — `inspect-signed-receipt`, `a2a-signed-receipts`,
`defoneos-sign-mcp`, `codabench-gspc`, and `corpus-watch`. It distils the
*proven* scheme from those implementations; it does not invent a new one.

## Register — what a receipt is (and is not)

> A signed receipt is **non-repudiable evidence of what was claimed and when.**
> It is *not* proof that the claim is true, that an evaluation is honest or
> uncontaminated, or that a system is safe or certified.
> **Measurement, not certification.**

The signature binds an issuer to a byte-exact payload. Judging the payload is a
separate act.

## Trust root

The estate's signing identity is **`did:web:csoai.org`**. Every receipt carries
the signer's raw Ed25519 public key inline, so *integrity* verifies fully
offline. *Identity* — "was this really signed by csoai.org?" — is confirmed by
resolving the DID document at `https://csoai.org/.well-known/did.json` and
matching the key. **The private seed never ships in this package or in a
receipt.**

## Install

```bash
pip install signed-receipts        # one hard dependency: cryptography
```

## API

```python
from signed_receipts import canonicalize, content_id, sign, verify

# 1. Canonical bytes — RFC 8785 (JCS): sorted keys, no whitespace, stable
#    number & UTF-8 handling.
canonicalize({"b": 1, "a": 2})            # -> b'{"a":2,"b":1}'

# 2. Content id — sha256 hex over the canonical bytes.
content_id({"claim": "acc=0.91"})          # -> "…64 hex chars…"

# 3. Sign — Ed25519 over the canonical payload. Returns a Receipt.
#    No key -> honest UNSIGNED receipt (never a fabricated signature).
r = sign({"claim": "acc=0.91", "n": 100},
         private_key_seed=seed_bytes,           # 32 raw bytes, or None
         kid="did:web:csoai.org#eval-1")
wire = r.to_dict()                          # flat, estate-proven wire envelope

# 4. Verify — recompute canonical bytes, check the signature, then confirm the
#    key against the did:web trust root. Returns a VerifyResult, never a bare
#    bool that could hide a failure.
res = verify(wire, did_web="csoai.org")
res.status        # VerifyStatus.CONFIRMED | FAILED | UNVERIFIABLE
bool(res)         # True only when CONFIRMED
```

### `VerifyResult` states

| Status         | Meaning |
|----------------|---------|
| `CONFIRMED`    | Signature valid **and** the key is published (and not revoked) under the `did:web` trust root. |
| `FAILED`       | Integrity is broken — content-hash mismatch, bad signature, tampered payload, or an explicitly **revoked** key. Definitive. |
| `UNVERIFIABLE` | Signature is cryptographically valid over the embedded key, but identity could not be established (trust root unreachable, no resolver, unsigned receipt, or unknown envelope). Never hides a `FAILED`. |

For hermetic / offline use, inject a resolver:
`verify(wire, did_resolver=lambda did: {...})`, or stop after the integrity
check with `verify(wire, check_identity=False)`.

## Canonicalisation — RFC 8785 (JCS)

`canonicalize` is a full RFC 8785 JSON Canonicalization Scheme implementation:
UTF-16 code-unit key ordering, ES6 `Number.prototype.toString` serialisation,
and RFC 8785 string escaping (including surrogate-pair escapes for astral
characters). It passes the RFC 8785 Appendix-A interop vector.

**Deviation from a naive `json.dumps(sort_keys=True)`:** none observable in
practice. For every estate receipt (ASCII/BMP keys, string / number / bool /
nested values) the output is byte-identical, so signatures produced by the
legacy consumers cross-verify here. The single theoretical difference — key
ordering when a *key* itself contains an astral-plane character (U+10000+) —
resolves in favour of the RFC (UTF-16 order). No estate payload uses such keys.

Non-JSON inputs (tuples, sets, bytes, non-string keys, `NaN`/`Infinity`,
integers beyond 2⁵³) raise, so a non-canonicalisable value can never be silently
signed.

## Envelope generations

Two envelope shapes exist across the estate; **both verify**, auto-selected by
structure (the chosen generation is reported in `VerifyResult.generation`):

* **`receipt`** (flat, current — `inspect-signed-receipt`, `a2a`, `codabench`):
  `{…payload, "content_id", "signature": {alg, kid, signer_public_key, sig,
  signed_over}}`. `content_id = sha256(canon(payload))`; the signature is over
  `canon(payload + content_id)` — everything except the `signature` object.
  New receipts are always emitted in this generation.
* **`wrapped`** (legacy "carder" — the first inspect signer):
  `{"id", "signature", "pubkey", "body"}`. `id = sha256(canon(body))`; the
  signature is over `canon(body)`.

The DEFONEOS ledger envelope (`defoneos-sign-mcp`) is intentionally *not*
unified — see [MIGRATION.md](MIGRATION.md) for why (JS insertion-order
serialisation, hash-linked chain) and how it can still interoperate.

## CLI

```bash
signed-receipts keygen ./eval.seed            # 32-byte Ed25519 seed, mode 0600
signed-receipts verify ./receipt.json         # exit 1 on any non-CONFIRMED
signed-receipts verify --offline ./receipt.json   # integrity only, no network
```

## Test

```bash
pip install -e ".[test]" && pytest
```

## License

Apache-2.0 © CSOAI Ltd (Council of AI). See [LICENSE](LICENSE).
