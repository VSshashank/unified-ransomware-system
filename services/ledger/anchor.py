"""Commitments to the chain head that live outside the ledger's host.

An unkeyed hash chain proves internal consistency only: whoever can write the
database can recompute every hash the verifier will recompute. What they cannot
do is change what a *witness* they do not control already recorded. After every
`interval` blocks the ledger sends (block_id, current_hash) to a witness. The
witness signs the pair with a key the ledger host never holds, refuses to
replace or rewind an entry, and keeps it. Verification then asks two questions:

    is the chain self-consistent?                      HashChainLedger.verify_chain
    does it still contain every head that was witnessed?   verify_against_witness

What this does and does not buy. Rewriting, truncating or re-chaining anything
at or before the last witnessed block is detected. Blocks after it are reported
as `unanchored_tail`, not as verified: a forged append there looks exactly like
an honest one until the next commitment. The witness has to be on a machine the
attacker does not control; `Witness` below is the logic, and running it on the
protected host would protect nothing.
"""

import json
import os
import threading
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _message(ledger_id: str, block_id: int, head: str) -> bytes:
    return json.dumps([ledger_id, block_id, head], separators=(",", ":")).encode()


class WitnessRefused(ValueError):
    """The witness will not sign a rewind or a second hash for one block."""


class Witness:
    """Append-only, signing store of chain heads. Runs off the ledger's host."""

    def __init__(self, path: str, key: Optional[Ed25519PrivateKey] = None) -> None:
        self.path = path
        self._key = key or Ed25519PrivateKey.generate()
        self._lock = threading.Lock()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._key.public_key()

    def receipts(self, ledger_id: str) -> list[dict]:
        if not os.path.isfile(self.path):
            return []
        with open(self.path, encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
        return [r for r in rows if r["ledger_id"] == ledger_id]

    def commit(self, ledger_id: str, block_id: int, head: str) -> dict:
        with self._lock:
            held = self.receipts(ledger_id)
            if held and block_id <= held[-1]["block_id"]:
                last = held[-1]
                if (last["block_id"], last["head"]) == (block_id, head):
                    return last  # a retry of the same commitment
                raise WitnessRefused(
                    f"block {block_id} is not after witnessed block {last['block_id']}")
            receipt = {"ledger_id": ledger_id, "block_id": block_id, "head": head,
                       "signature": self._key.sign(_message(ledger_id, block_id, head)).hex()}
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(receipt) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return receipt


class Anchor:
    """The ledger's side: commit the head every `interval` blocks."""

    def __init__(self, commit: Callable[[str, int, str], dict], ledger_id: str, interval: int = 8) -> None:
        if interval < 1:
            raise ValueError("interval must be at least 1")
        self._commit = commit
        self.ledger_id = ledger_id
        self.interval = interval
        self.last_error: Optional[str] = None

    def on_block(self, block_id: int, head: str) -> Optional[dict]:
        if block_id % self.interval:
            return None
        try:
            receipt = self._commit(self.ledger_id, block_id, head)
            self.last_error = None
            return receipt
        except Exception as exc:  # noqa: BLE001 - an unreachable witness must not stop the audit log
            self.last_error = f"{type(exc).__name__}: {exc}"
            return None


def verify_against_witness(ledger, receipts: list[dict], public_key: Ed25519PublicKey) -> dict:
    """Chain check plus witness check, on a fresh read of the database."""
    chain = ledger.verify_chain()
    heads = ledger.heads()
    bad_receipt = missing = None
    for r in receipts:
        try:
            public_key.verify(bytes.fromhex(r["signature"]), _message(r["ledger_id"], r["block_id"], r["head"]))
        except InvalidSignature:
            bad_receipt = r["block_id"]
            break
        if heads.get(r["block_id"]) != r["head"]:
            missing = r["block_id"]
            break
    last = receipts[-1]["block_id"] if receipts else 0
    return {
        "chain_valid": chain["valid"],
        "invalid_block_id": chain["invalid_block_id"],
        "witness_valid": bad_receipt is None and missing is None,
        "first_missing_commitment": missing,
        "invalid_receipt": bad_receipt,
        "anchored_through": last if chain["valid"] and missing is None and bad_receipt is None else None,
        "unanchored_tail": sum(1 for block_id in heads if block_id > last),
        "valid": chain["valid"] and bad_receipt is None and missing is None,
    }
