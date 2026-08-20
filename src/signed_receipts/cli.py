"""CLI: keygen + offline/online verification.

  signed-receipts keygen  <seed-file>            # write a 32-byte Ed25519 seed (0600)
  signed-receipts verify  <receipt.json> [...]   # verify; exit 1 on any non-CONFIRMED
  signed-receipts verify  --offline <r.json>     # integrity only (no did:web fetch)

The private seed is written locally and never leaves the machine — publish only
the PUBLIC key (e.g. in the did:web:csoai.org DID document).
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path

from .core import VerifyStatus, verify


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(__doc__)
        return 2
    cmd, rest = args[0], args[1:]

    if cmd == "keygen":
        if len(rest) != 1:
            print("usage: signed-receipts keygen <seed-file>")
            return 2
        path = Path(rest[0])
        if path.exists():
            print(f"refusing to overwrite existing key: {path}")
            return 1
        path.write_bytes(secrets.token_bytes(32))
        os.chmod(path, 0o600)
        print(f"wrote 32-byte Ed25519 seed to {path} (mode 0600)")
        print("Publish the PUBLIC key in did:web:csoai.org — never this file.")
        return 0

    if cmd == "verify":
        offline = "--offline" in rest
        paths = [p for p in rest if not p.startswith("-")]
        if not paths:
            print("usage: signed-receipts verify [--offline] <receipt.json> [...]")
            return 2
        bad = 0
        for p in paths:
            receipt = json.loads(Path(p).read_text(encoding="utf-8"))
            res = verify(receipt, check_identity=not offline)
            print(f"{p}: {res.status.value} — {res.reason}")
            if res.status is not VerifyStatus.CONFIRMED:
                bad += 1
        return 1 if bad else 0

    print(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
