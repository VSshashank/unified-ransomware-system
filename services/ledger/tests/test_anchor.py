"""Witness anchoring: what a commitment held off the host adds to the chain."""
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anchor import Anchor, Witness, WitnessRefused, verify_against_witness
from hash_chain import HashChainLedger


def build(tmp_path, blocks=12, interval=4):
    witness = Witness(str(tmp_path / "witness.jsonl"))
    path = str(tmp_path / "ledger.db")
    ledger = HashChainLedger(path, anchor=Anchor(witness.commit, "host-a", interval))
    for i in range(blocks):
        ledger.add_block("file_event", {"n": i})
    ledger.close()
    return path, witness


def check(path, witness, key=None):
    ledger = HashChainLedger(path)
    try:
        return verify_against_witness(ledger, witness.receipts("host-a"), key or witness.public_key)
    finally:
        ledger.close()


def rechain(path, block_id):
    """Rewrite one block and recompute every later hash: valid to the chain alone."""
    db = sqlite3.connect(path)
    previous = None
    for rid, ts, et, data, prev in db.execute(
            "SELECT id,timestamp,event_type,event_data,previous_hash FROM blocks ORDER BY id").fetchall():
        data = '{"n":"forged"}' if rid == block_id else data
        prev = previous or prev
        previous = HashChainLedger.compute_hash(ts, et, data, prev)
        db.execute("UPDATE blocks SET event_data=?,previous_hash=?,current_hash=? WHERE id=?", (data, prev, previous, rid))
    db.commit()
    db.close()


def test_an_untouched_ledger_verifies(tmp_path):
    result = check(*build(tmp_path, blocks=14))
    assert result["valid"] and result["anchored_through"] == 12 and result["unanchored_tail"] == 2


def test_a_full_rewrite_passes_the_chain_and_fails_the_witness(tmp_path):
    path, witness = build(tmp_path)
    rechain(path, 1)
    result = check(path, witness)
    assert result["chain_valid"] is True
    assert result["valid"] is False and result["first_missing_commitment"] == 4


def test_truncation_is_detected(tmp_path):
    path, witness = build(tmp_path)
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM blocks WHERE id >= 11")
    assert check(path, witness)["first_missing_commitment"] == 12


def test_the_window_after_the_last_commitment_is_reported_not_verified(tmp_path):
    path, witness = build(tmp_path, blocks=14)
    rechain(path, 13)
    result = check(path, witness)
    assert result["valid"] is True, "blocks past the last commitment cannot be judged"
    assert result["unanchored_tail"] == 2


def test_the_witness_refuses_to_rewind_or_replace(tmp_path):
    _, witness = build(tmp_path)
    with pytest.raises(WitnessRefused):
        witness.commit("host-a", 12, "0" * 64)
    with pytest.raises(WitnessRefused):
        witness.commit("host-a", 8, "0" * 64)


def test_a_receipt_signed_by_another_key_is_rejected(tmp_path):
    path, witness = build(tmp_path)
    result = check(path, witness, Ed25519PrivateKey.generate().public_key())
    assert result["valid"] is False and result["invalid_receipt"] == 4


def test_an_unreachable_witness_does_not_stop_the_log(tmp_path):
    def down(*_):
        raise ConnectionError("no route")
    anchor = Anchor(down, "host-a", 1)
    ledger = HashChainLedger(str(tmp_path / "l.db"), anchor=anchor)
    ledger.add_block("file_event", {"n": 1})
    assert ledger.verify_chain()["valid"] and "no route" in anchor.last_error
    ledger.close()
