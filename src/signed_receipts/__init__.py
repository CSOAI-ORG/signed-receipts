"""signed-receipts — the estate's Ed25519 signed-receipt provenance primitive.

One audited implementation of the receipt primitive that was previously
reimplemented across ``inspect-signed-receipt``, ``a2a-signed-receipts``,
``defoneos-sign-mcp``, ``codabench-gspc`` and ``corpus-watch``.

    from signed_receipts import canonicalize, content_id, sign, verify

    r = sign({"claim": "acc=0.91", "n": 100}, seed_bytes, kid="did:web:csoai.org#eval-1")
    result = verify(r.to_dict())          # -> VerifyResult (CONFIRMED / FAILED / UNVERIFIABLE)

Register: a receipt is evidence of what was claimed and when — measurement, not
certification. Trust root: ``did:web:csoai.org``.
"""

from __future__ import annotations

from .canonical import canonicalize
from .core import (
    ALG,
    DEFAULT_DID_WEB,
    REGISTER,
    Receipt,
    ReceiptStatus,
    VerifyResult,
    VerifyStatus,
    content_id,
    sign,
    verify,
)

__version__ = "0.1.0"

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
    "__version__",
]
