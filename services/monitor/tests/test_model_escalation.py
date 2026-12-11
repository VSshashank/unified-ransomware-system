"""Model escalation (escalation.py): rule OR model, in-process, off by default.

What these pin:

* Off unless MODEL_ESCALATION is set, and then nothing about an event changes.
* The model only *adds* detections: a verdict the rule flagged is never
  re-scored, and an unreadable file is never scored.
* A missing or malformed model disables escalation with a stated reason; it
  never raises on the detection path.
* The Monitor's copy of the feature vector is the ML Engine's, value for value,
  and the payload `handle_event` builds is the one `extract_features` builds -
  which is what the model was trained on.
* The plain-Python tree evaluator agrees with XGBoost (when XGBoost and the
  trained model are present - they are not in the container).
* No suppression rule - path, training mode, or even a SHA-256 hash - can
  cancel a model escalation (unknown signal, strict admission).
* The model is not consulted below its training floor (512 bytes): an empty
  file - which it scored 0.56 - and a 123-byte ciphertext both pass unscored.
* End to end with the shipped model: a file whose entropy sits under the
  rule's threshold but whose bytes are mostly ciphertext is escalated, and
  ordinary text is not.
"""

from __future__ import annotations

import importlib.util
import json
import random
from pathlib import Path

import pytest

import admissibility
import app
import escalation

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _clean_escalation(monkeypatch):
    monkeypatch.delenv("MODEL_ESCALATION", raising=False)
    monkeypatch.delenv("MODEL_ESCALATION_PATH", raising=False)
    monkeypatch.delenv("MODEL_ESCALATION_THRESHOLD", raising=False)
    escalation.reset()
    yield
    escalation.reset()


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setenv("MODEL_ESCALATION", "1")
    escalation.reset()


def _random_bytes(n: int, seed: int = 20261211) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(n))


TEXT = b"Quarterly report: revenue grew in every region this year. " * 30


# ------------------------------------------------------------------ switches

def test_off_by_default_changes_nothing(tmp_path):
    path = tmp_path / "small.docx"
    path.write_bytes(_random_bytes(123))
    features = app.extract_features(str(path))
    assert features["model_escalation"] is None
    assert features["signal"] != escalation.SIGNAL
    assert escalation.status()["enabled"] is False


def test_missing_model_disables_with_a_reason(tmp_path, monkeypatch, enabled):
    monkeypatch.setenv("MODEL_ESCALATION_PATH", str(tmp_path / "absent.json"))
    verdict = {"suspicious": False, "verdict": "benign", "reason": "low entropy"}
    out, record = escalation.consider(verdict, {"shannon_entropy": 7.9, "file_size": 200})
    assert out is verdict
    assert record["available"] is False and "no model" in record["reason"]
    assert escalation.status() == {"enabled": False, "reason": record["reason"]}


def test_malformed_model_disables_with_a_reason(tmp_path, monkeypatch, enabled):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"format": "something-else"}))
    monkeypatch.setenv("MODEL_ESCALATION_PATH", str(bad))
    _, record = escalation.consider({"suspicious": False, "verdict": "benign"}, {})
    assert record["available"] is False and "rejected" in record["reason"]


def test_threshold_override(monkeypatch, enabled):
    verdict = {"suspicious": False, "verdict": "benign", "reason": "low entropy"}
    payload = {"shannon_entropy": 4.0, "file_size": 2000, "printable_ratio": 1.0}
    monkeypatch.setenv("MODEL_ESCALATION_THRESHOLD", "0.0")
    assert escalation.consider(verdict, payload)[1]["escalated"] is True
    monkeypatch.setenv("MODEL_ESCALATION_THRESHOLD", "1.01")
    assert escalation.consider(verdict, payload)[1]["escalated"] is False


# ------------------------------------------------------------------ only adds

def test_a_flagged_verdict_is_never_rescored(monkeypatch, enabled):
    monkeypatch.setenv("MODEL_ESCALATION_THRESHOLD", "1.01")  # model would say "no"
    flagged = {"suspicious": True, "verdict": "suspected_encryption", "signal": "static_entropy"}
    out, record = escalation.consider(flagged, {"shannon_entropy": 8.0})
    assert out is flagged and record is None


@pytest.mark.parametrize("kind", ["unreadable", "deleted"])
def test_unmeasured_files_are_not_scored(kind, enabled):
    verdict = {"suspicious": False, "verdict": kind}
    assert escalation.consider(verdict, {}) == (verdict, None)


def test_escalated_verdict_keeps_the_rule_answer(monkeypatch, enabled):
    monkeypatch.setenv("MODEL_ESCALATION_THRESHOLD", "0.0")
    verdict = {"suspicious": False, "verdict": "benign", "reason": "low entropy", "signal": None}
    out, record = escalation.consider(verdict, {"shannon_entropy": 3.0, "file_size": 2000})
    assert out["suspicious"] is True and out["signal"] == escalation.SIGNAL
    assert out["verdict"] == "suspected_encryption"
    assert out["rule_verdict"] == "benign" and "low entropy" in out["reason"]
    assert verdict["suspicious"] is False  # the caller's dict is not mutated


# ------------------------------------------------------------------ contracts

def _ml_engine_features():
    spec = importlib.util.spec_from_file_location(
        "ml_engine_features_for_contract", REPO_ROOT / "services" / "ml-engine" / "features.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PAYLOADS = [
    {},
    {"shannon_entropy": 7.99, "file_size": 4096},
    {"entropy": 5.1, "file_size": 0, "magic_bytes": "UNKNOWN"},
    {"shannon_entropy": 7.9, "file_size": 10_000, "container_format": "zip", "container_valid": True},
    {"shannon_entropy": 7.9, "file_size": 10_000, "magic_bytes": "377ABCAF", "container_valid": None},
    {"shannon_entropy": 7.9, "file_size": 10_000, "magic_bytes": "00000018667479706D703432"},
    {"shannon_entropy": 6.0, "file_size": 300, "container_valid": False, "ransom_extension": True,
     "printable_ratio": 0.4, "byte_value_std": 70.0, "chi_square_uniformity": 0.3,
     "entropy_max_block": 7.95, "entropy_block_spread": 2.1, "high_entropy_block_fraction": 0.5},
    {"shannon_entropy": 7.0, "magic_bytes": "not-hex"},
]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_feature_vector_is_the_ml_engines(payload):
    ml = _ml_engine_features()
    assert escalation.FEATURE_ORDER == ml.FEATURE_ORDER
    assert escalation.vector(payload) == ml.features_to_vector(payload)


def test_handle_event_scores_what_extract_features_returns(tmp_path, monkeypatch, enabled):
    seen = []
    original = escalation.consider

    def spy(verdict, payload):
        seen.append(payload)
        return original(verdict, payload)

    monkeypatch.setattr(escalation, "consider", spy)
    path = tmp_path / "doc.txt"
    path.write_bytes(TEXT)
    app.handle_event(str(path), "created")
    from_event = seen[-1]
    from_features = app.extract_features(str(path))
    assert escalation.vector(from_event) == escalation.vector(from_features)


def test_shipped_model_matches_xgboost():
    xgb = pytest.importorskip("xgboost")  # noqa: F841 - absent in the container
    joblib = pytest.importorskip("joblib")
    np = pytest.importorskip("numpy")
    source = REPO_ROOT / "models" / "behavioral_model_real.pkl"
    corpus = REPO_ROOT / "data" / "real_file_corpus" / "featurised_rows.json"
    if not (source.is_file() and corpus.is_file()):
        pytest.skip("trained model or corpus cache not present (both are gitignored)")
    shipped = json.loads(escalation.DEFAULT_MODEL_PATH.read_text())
    import hashlib
    if shipped["source"]["model_sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        pytest.skip("models/behavioral_model_real.pkl is not the model this export was made from")
    rows = json.loads(corpus.read_text())["rows"][::10]
    X = np.asarray([r["x"] for r in rows], dtype=np.float32)
    reference = joblib.load(source).predict_proba(X)[:, 1]
    model = escalation.TreeModel(shipped, "test")
    ours = np.asarray([model.probability([float(v) for v in row]) for row in X])
    assert float(np.max(np.abs(ours - reference))) < 1e-5


# ------------------------------------------------------------------ governance

@pytest.mark.parametrize("rule", ["path", "training_mode", "hash"])
def test_no_suppression_rule_cancels_a_model_escalation(rule):
    # Unknown signal -> HIGH avoidance; admission needs forgery strictly greater,
    # and nothing is priced above HIGH. Recorded as a limitation in escalation.py:
    # an operator cannot whitelist away a recurring model false positive.
    verdict = {"suspicious": True, "signal": escalation.SIGNAL}
    assert escalation.SIGNAL not in admissibility.AVOIDANCE_COST
    decision = admissibility.adjudicate(verdict, {"rule": rule, "value": "x"})
    assert decision["admitted"] is False and decision["outcome"] == "attenuated"


# ------------------------------------------------------------------ end to end

@pytest.mark.parametrize("size", [0, 123, 511])
def test_not_consulted_below_the_training_floor(tmp_path, size, enabled):
    """An empty file scored 0.56 before this floor existed, and was escalated.

    Half text, half ciphertext, so the *rule* passes it at every size here and
    the floor is what decides - pure ciphertext at 511 bytes clears 7.5 and the
    rule flags it before the model is asked."""
    path = tmp_path / "budget.xlsx"
    path.write_bytes(TEXT[: size // 2] + _random_bytes(size - size // 2))
    event = app.handle_event(str(path), "modified")
    assert event["model_escalation"]["scored"] is False
    assert event["signal"] != escalation.SIGNAL


def test_atomic_t1486_sized_ciphertext_is_still_a_gap(tmp_path, enabled):
    """LIMITATIONS §22 stays open: 123 bytes is below both floors. Pinned so
    that closing it is a deliberate change with training data behind it."""
    path = tmp_path / "budget.xlsx"
    path.write_bytes(_random_bytes(123))
    event = app.handle_event(str(path), "modified")
    assert event["suspicious"] is False


def test_shipped_model_escalates_what_the_rule_misses(tmp_path, enabled):
    """512 bytes of text, then ciphertext: entropy lands under 7.5, so the rule
    passes it; the model, trained on header-preserving encryption, does not."""
    path = tmp_path / "budget.xlsx"
    path.write_bytes(TEXT[:512] + _random_bytes(1500))
    event = app.handle_event(str(path), "modified")
    assert event["entropy"] < app.ENTROPY_THRESHOLD
    assert event["model_escalation"]["scored"] is True
    assert event["suspicious"] is True
    assert event["signal"] == escalation.SIGNAL


def test_shipped_model_leaves_plain_text_alone(tmp_path, enabled):
    path = tmp_path / "notes.txt"
    path.write_bytes(TEXT)
    event = app.handle_event(str(path), "created")
    assert event["suspicious"] is False
    assert event["model_escalation"]["escalated"] is False


def test_health_reports_escalation(enabled):
    status = app.health()["model_escalation"]
    assert status["enabled"] is True and status["model_sha256"]
