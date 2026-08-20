# Migrating the estate onto `signed-receipts`

One audited library now owns the receipt primitive. This is the plan to route
each of the five prior implementations through it. `inspect-signed-receipt` is
**done** (proof of consolidation); the other four are documented here.

## What the shared core replaces

Every consumer had its own copy of some subset of:

| Primitive              | Shared API |
|------------------------|-----------|
| canonical JSON bytes   | `signed_receipts.canonicalize(obj) -> bytes` |
| content hash / id      | `signed_receipts.content_id(obj) -> str` |
| Ed25519 sign + envelope| `signed_receipts.sign(obj, seed, kid=...) -> Receipt` |
| verify + did:web trust | `signed_receipts.verify(receipt, did_web="csoai.org") -> VerifyResult` |

Wire format is unchanged: the flat **`receipt`** generation
(`{…payload, content_id, signature:{alg,kid,signer_public_key,sig,signed_over}}`).
Because `canonicalize` is byte-identical to the old `json.dumps(sort_keys=True,
separators=(",",":"), ensure_ascii=False)` for all real payloads, **existing
receipts keep verifying** and newly issued ones are indistinguishable on the wire.

---

## 1. `inspect-signed-receipt` (inspect-receipts) — DONE ✅

- Added `signed-receipts>=0.1` to `dependencies`.
- `receipt.py::canonical_bytes` → delegates to `signed_receipts.canonicalize`.
- `receipt.py::Signer.sign` → delegates to `signed_receipts.sign(...).to_dict()`.
- `receipt.py::verify` → delegates to `signed_receipts.verify(..., check_identity=False)`,
  preserving its `(bool, reason)` signature.
- Inspect-specific glue kept local: `Signer.from_env`, `base_receipt`,
  `out_dir`, `write_receipt`, `sha256_file`, the `ENV_*` constants, and the
  `_hooks.py` lifecycle hooks.
- Tests: `tests/test_receipt.py` passes (round-trip, tamper, no-key-leak,
  canonical-bytes-is-shared-core). The stale `test_signer.py` (referenced a
  removed module) was deleted.

**Envelope:** flat `receipt`, unchanged. No re-issue of historical receipts needed.

---

## 2. `a2a-signed-receipts` — LOW RISK

The shared `canonicalize` **is** a2a's `_canon` (this library adopted a2a's
RFC-8785 implementation verbatim as the reference), so behaviour is identical.

- Replace `interceptor.py`'s local `_canon`, `_sha256`, `_multibase_decode`,
  `_vm_keys`, and `verify_receipt` with imports from `signed_receipts`.
- Map `issue_receipt(key, kid, issuer_did, task_id, subject_card, claims)` onto
  `sign({...payload...}, key, kid=kid)`; keep the A2A payload shape
  (`schema`, `issuer`, `subject_card`, `task_id`, `claims`, `EXT_URI`) as the
  object passed to `sign`.
- Its DID-doc verification (multibase / JWK / revocation) is already covered by
  the shared `verify`. Keep the A2A extension-URI / task-metadata attachment
  glue local.
- **Caveat:** a2a's `verify_receipt` returns `(bool, reason)` and takes a
  `resolve_did` callable; shared `verify` returns a `VerifyResult` and takes
  `did_resolver=`. Provide a thin `(bool,str)` shim if downstream A2A code
  depends on the tuple.

**Envelope:** flat `receipt`, identical. No re-issue needed.

---

## 3. `codabench-gspc` (`scoring_program/score.py`) — LOW RISK

- Replace the local `canon`, `sha`, and the inline sign/`signed=false` block
  with `signed_receipts.sign(payload, seed, kid=CODABENCH_SIGNING_KID)`.
- The honest-unsigned path (`CODABENCH_SIGNING_SEED` absent → `signed:false`
  with a note) is already the library's `sign(payload, None)` behaviour — the
  `Receipt.to_dict()` emits `{…, "signed": false, "note": …}`, matching today's
  output.
- Keep the scorer's domain payload (`submission_sha256`, `bank_sha256`, scores,
  schema `csoai.codabench-receipt/0.1`) and the `scores.html` human line local.
- **Constraint:** the scoring container must be able to `pip install
  signed-receipts` (add to the scoring program's requirements). If Codabench
  pins an offline image, vendor the two modules (`canonical.py`, `core.py`) —
  they are dependency-light (only `cryptography`).

**Envelope:** flat `receipt`, identical. No re-issue needed.

---

## 4. `corpus-watch` (`sov_corpus_watcher.py`) — PARTIAL / DIFFERENT LAYER

corpus-watch is **not** a receipt signer today — it is a drift detector. Its
`normalise()` + `norm_hash()` (a frozen, versioned text normaliser hashed into
the record) is a *domain-specific* hashing step that must stay local. It has a
signing key on disk (`keys/corpus-watch-ed25519.pem`) but no receipt envelope.

Migration = **addition, not replacement**: wrap each signed drift report in a
shared receipt.

- Keep `normalise` / `norm_hash` exactly as they are (normaliser versioning is
  the whole game; do not touch it).
- When emitting a drift report, call
  `sign({"instrument":…, "provision":…, "status":…, "hash_before":…,
  "hash_after":…, "normaliser": NORMALISER_VERSION}, key,
  kid="did:web:csoai.org#corpus-watch")` and store `.to_dict()`.
- Its "FAIL-CLOSED → UNKNOWN, never unchanged" guard is orthogonal and stays.
- **Note:** its key is a PKCS8 PEM, not a 32-byte raw seed — load it with
  `cryptography.hazmat.primitives.serialization.load_pem_private_key` and pass
  the resulting `Ed25519PrivateKey` object to `sign` (the API accepts either).

**Envelope:** new receipts in flat `receipt` generation.

---

## 5. `defoneos-sign-mcp` — NOT UNIFIED (honest boundary)

This is the one implementation that is **genuinely incompatible** and should not
be forced onto the shared core:

- It is **JavaScript** (Node built-in `crypto`), not Python.
- It signs `utf8(JSON.stringify(message))` with `message = {i, ts, action,
  detail, prev}` in **insertion order** — *not* canonical/sorted JSON. Its bytes
  are therefore not reproducible by an RFC-8785 canonicaliser.
- It is a **hash-linked ledger** (each artifact carries `prev`), a chain
  primitive, not a standalone receipt.
- Its public verifier (`defoneos.vercel.app/verify.html`) is pinned to that
  exact message shape and SPKI-DER key encoding.

**Recommended boundary:** leave the DEFONEOS ledger as-is. If cross-verification
is ever needed, the path is to **wrap**, not replace: have DEFONEOS additionally
emit a shared `receipt` whose payload is `{message, output_sha256}` and whose
`content_id` binds the same bytes — giving one estate-canonical receipt beside
the JS ledger entry, without breaking the deployed verifier. Changing DEFONEOS's
own on-wire format would break every already-signed SIGIL ledger artifact and is
out of scope for this consolidation.

---

## Rollout order (lowest risk first)

1. **inspect-signed-receipt** — done.
2. **a2a-signed-receipts** — pure swap; the shared `canonicalize` *is* its code.
3. **codabench-gspc** — swap + ensure the scorer image can install the package.
4. **corpus-watch** — additive wrapping; do not touch the normaliser.
5. **defoneos-sign-mcp** — do **not** migrate; optionally wrap for interop.

Each consumer should, after wiring, keep a test that signs and then
`signed_receipts.verify(...).status == CONFIRMED` against a test resolver, plus a
tamper-fails test — mirroring `signed-receipts/tests/test_core.py`.
