"""Model escalation: the behavioural classifier as a second detector, not a label.

Until this existed the behavioural model could not change a single response.
The Monitor consulted it only for files the inline rule had *already* flagged,
and `pipeline.effective_threat_level` used the rule's verdict as a floor of
"high" - so the model could raise a threat level and never lower or create
one. `reports/behavioral_model_real_metrics.json` measured what that left on
the table: on held-out real files the rule catches 95.1% of encryption, the
model retrained on real files catches 97.8%, and *rule OR model* catches 98.3%
- the model recovers small files (<4 KB) and header-preserving encryption the
rule misses.

This module adds the OR. When the rule says a file is not suspicious, the model
is asked, and a probability at or above the threshold turns the verdict into
`suspected_encryption` with `signal: "model"`. Everything downstream -
admissibility, attribution, the agent's responder, the ledger - sees an
ordinary suspicious verdict and handles it unchanged.

Why the model runs here, in-process, and not via the ML Engine
---------------------------------------------------------------
The agent's protection path has a 100 ms budget and keeps the ML Engine's HTTP
round trip off it on purpose (`agent/transport.py`). A second opinion that
arrives after the response has been decided is not a second opinion. So the
trees are exported once to plain JSON (`scripts/export_escalation_model.py`)
and evaluated here in plain Python: 200 trees of depth 4 is ~800 comparisons,
measured well under a millisecond, and the agent and the Monitor container
need no XGBoost, NumPy or scikit-learn. The export script asserts that this
evaluator agrees with XGBoost's own `predict_proba` on every row of the
real-file corpus before it writes anything.

What this does not do
---------------------
* It is **off by default** (`MODEL_ESCALATION=1` to enable). The rule-OR-model
  numbers are per-file and at rest; what it costs in suspensions on a live
  machine's benign writes has not been measured, and nothing in this project
  ships before its cost is measured.
* It never *lowers* a verdict. A file the rule flagged stays flagged whatever
  the model says; the model only adds detections.
* It cannot detect what its features cannot see: a password-protected 7z is a
  valid archive and scores like one (LIMITATIONS §14).
* It is not consulted below `min_file_size` (512 bytes, the smallest ordinary
  file in its training corpus). Below that it was never trained or tested: it
  scored an *empty* file 0.56 and escalated it, and it escalated 40 of 3,000
  tiny timezone binaries in a Git install. Those were extrapolations, not
  measurements, and so was its apparent catch of a 123-byte ciphertext - so
  the Atomic T1486-8 gap (LIMITATIONS §22) stays open until the corpus holds
  small files of both classes.
* Its signal is `model`, which has no entry in `admissibility.AVOIDANCE_COST`,
  so it is priced at UNKNOWN_AVOIDANCE (HIGH), and admission is strict
  (`forging > avoiding`): **no suppression rule can cancel a model escalation,
  not even a SHA-256 whitelist entry**. That fails closed, and it has a cost:
  an operator cannot silence one recurring false positive except by raising
  MODEL_ESCALATION_THRESHOLD or turning escalation off. Pricing the signal is a
  change to the declared cost table, which the method fixes in advance, so it
  is left undone here rather than chosen to make a test pass.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import struct
import threading
from pathlib import Path

logger = logging.getLogger(__name__)

SIGNAL = "model"

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent / "escalation_model.json"


def _env_enabled() -> bool:
    return os.getenv("MODEL_ESCALATION", "false").lower() in {"1", "true", "yes", "on"}


def _env_model_path() -> Path:
    return Path(os.getenv("MODEL_ESCALATION_PATH", str(DEFAULT_MODEL_PATH)))


def _env_min_bytes() -> int | None:
    raw = os.getenv("MODEL_ESCALATION_MIN_BYTES")
    return int(raw) if raw else None


def _env_threshold() -> float | None:
    raw = os.getenv("MODEL_ESCALATION_THRESHOLD")
    return float(raw) if raw else None


# ------------------------------------------------------------ feature vector
#
# A copy of `services/ml-engine/features.py::features_to_vector`, because the
# two services ship as separate images and the Monitor must not import the ML
# Engine. A copy can drift, so it is pinned: test_model_escalation.py asserts
# that both functions return the same vector for the same payload.

FEATURE_ORDER = [
    "shannon_entropy",
    "log_file_size",
    "has_container_header",
    "container_structurally_valid",
    "ransom_extension",
    "printable_ratio",
    "byte_value_std",
    "chi_square_uniformity",
    "entropy_max_block",
    "entropy_block_spread",
    "high_entropy_block_fraction",
]

CONTAINER_SIGNATURES = [
    b"PK\x03\x04", b"\x1f\x8b", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c", b"\xfd7zXZ",
    b"BZh", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF",
    b"ID3", b"OggS", b"fLaC", b"RIFF", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18",
    # Bare zlib (RFC 1950), as registered in services/monitor/detection.py.
    b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda",
    # Compound File Binary (legacy Office), as registered in detection.py.
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
]


def _has_container_header(payload: dict) -> float:
    if payload.get("container_format"):
        return 1.0
    magic_hex = payload.get("magic_bytes")
    if not magic_hex or magic_hex == "UNKNOWN":
        return 0.0
    try:
        magic = bytes.fromhex(str(magic_hex))
    except ValueError:
        return 0.0
    if any(magic.startswith(signature) for signature in CONTAINER_SIGNATURES):
        return 1.0
    return 1.0 if magic[4:8] == b"ftyp" else 0.0


def _structural_validity(payload: dict) -> float:
    value = payload.get("container_valid")
    if value is True:
        return 1.0
    if value is False:
        return -1.0
    return 0.0


def vector(payload: dict) -> list[float]:
    entropy = float(payload.get("shannon_entropy", payload.get("entropy", 0.0)) or 0.0)
    size = float(payload.get("file_size", 0) or 0)
    uniformity = min(max(entropy / 8.0, 0.0), 1.0)
    return [
        entropy,
        math.log10(max(size, 1.0)),
        _has_container_header(payload),
        _structural_validity(payload),
        1.0 if payload.get("ransom_extension") else 0.0,
        float(payload.get("printable_ratio", 1.0 - 0.629 * uniformity)),
        float(payload.get("byte_value_std", 28.0 + 45.9 * uniformity)),
        float(payload.get("chi_square_uniformity", 18.2 * (1.0 - uniformity) ** 2)),
        float(payload.get("entropy_max_block", entropy)),
        float(payload.get("entropy_block_spread", 0.0)),
        float(payload.get("high_entropy_block_fraction", 1.0 if entropy >= 7.9 else 0.0)),
    ]


# ------------------------------------------------------------ tree evaluator

def _f32(value: float) -> float:
    """Round to float32. XGBoost compares features and thresholds in float32;
    comparing in float64 would disagree with it on values near a split."""
    return struct.unpack("f", struct.pack("f", value))[0]


class TreeModel:
    """Exported gradient-boosted trees, evaluated without XGBoost."""

    def __init__(self, spec: dict, sha256: str) -> None:
        if spec.get("format") != "urds.escalation_model/1":
            raise ValueError(f"unknown model format {spec.get('format')!r}")
        if spec.get("feature_names") != FEATURE_ORDER:
            raise ValueError("model feature order does not match FEATURE_ORDER")
        if spec.get("objective") != "binary:logistic":
            raise ValueError(f"unsupported objective {spec.get('objective')!r}")
        self.base_margin = float(spec["base_margin"])
        self.threshold = float(spec["threshold"])
        self.min_file_size = int(spec["min_file_size"])
        # Thresholds are float32 in XGBoost and arrive here as JSON decimals.
        # Read back as float64, "7.95" is slightly *above* float32(7.95), so a
        # feature of exactly 7.95 went left here and right in XGBoost - 17 of
        # 9,175 corpus rows decided differently, by up to 0.55 in probability,
        # until the export's parity check caught it. Round them once, here.
        self.trees = [{**tree, "cond": [_f32(float(c)) for c in tree["cond"]]}
                      for tree in spec["trees"]]
        self.sha256 = sha256
        self.source = spec.get("source", {})

    def margin(self, row: list[float]) -> float:
        x = [_f32(v) for v in row]
        total = self.base_margin
        for tree in self.trees:
            left, right = tree["left"], tree["right"]
            index, cond, default_left = tree["index"], tree["cond"], tree["default_left"]
            node = 0
            while left[node] != -1:
                value = x[index[node]]
                if value != value:  # NaN: XGBoost's learned default direction
                    node = left[node] if default_left[node] else right[node]
                elif value < cond[node]:
                    node = left[node]
                else:
                    node = right[node]
            total += cond[node]  # a leaf's value is stored in split_conditions
        return total

    def probability(self, row: list[float]) -> float:
        z = self.margin(row)
        if z >= 0:
            return 1.0 / (1.0 + math.exp(-z))
        e = math.exp(z)
        return e / (1.0 + e)


_lock = threading.Lock()
_loaded: tuple[Path, TreeModel | None, str] | None = None


def _load(path: Path) -> tuple[TreeModel | None, str]:
    global _loaded
    with _lock:
        if _loaded is not None and _loaded[0] == path:
            return _loaded[1], _loaded[2]
        try:
            raw = path.read_bytes()
            model = TreeModel(json.loads(raw), hashlib.sha256(raw).hexdigest())
            reason = f"loaded {path.name} ({len(model.trees)} trees)"
        except FileNotFoundError:
            model, reason = None, f"no model at {path}"
        except (ValueError, KeyError, TypeError) as exc:
            model, reason = None, f"model at {path} rejected: {exc}"
        if model is None:
            logger.warning("model escalation unavailable: %s", reason)
        _loaded = (path, model, reason)
        return model, reason


def reset() -> None:
    """Forget the loaded model. Tests use it; nothing else needs to."""
    global _loaded
    with _lock:
        _loaded = None


def _min_bytes(model: TreeModel) -> int:
    configured = _env_min_bytes()
    return configured if configured is not None else model.min_file_size


def _threshold(model: TreeModel) -> float:
    # `is not None`, not `or`: a configured threshold of 0.0 is a value, and
    # `0.0 or default` silently replaced it with the default.
    configured = _env_threshold()
    return configured if configured is not None else model.threshold


def status() -> dict:
    """What /health reports: whether escalation is on, and why if it is not."""
    if not _env_enabled():
        return {"enabled": False, "reason": "MODEL_ESCALATION is not set"}
    model, reason = _load(_env_model_path())
    if model is None:
        return {"enabled": False, "reason": reason}
    return {"enabled": True, "reason": reason, "threshold": _threshold(model),
            "min_file_size": _min_bytes(model),
            "model_sha256": model.sha256, "source": model.source}


def consider(verdict: dict, payload: dict) -> tuple[dict, dict | None]:
    """Return (verdict, record). The verdict is escalated only if it should be.

    `record` is None when escalation is off or not applicable, and otherwise
    says what the model was asked and what it answered - recorded on the event
    whether or not it escalated, so an auditor can see the model's view of a
    file the rule passed, not only of the files it changed.
    """
    if not _env_enabled():
        return verdict, None
    # Only files the rule passed and actually measured. A suspicious verdict is
    # never re-scored (the model cannot lower one), and an unreadable file has
    # no measurement for the model to read.
    if verdict.get("suspicious") or verdict.get("verdict") in {"unreadable", "deleted"}:
        return verdict, None
    model, reason = _load(_env_model_path())
    if model is None:
        return verdict, {"escalated": False, "available": False, "reason": reason}

    threshold = _threshold(model)
    floor = _min_bytes(model)
    size = int(payload.get("file_size") or 0)
    if size < floor:
        return verdict, {"escalated": False, "available": True, "scored": False,
                         "reason": f"{size} bytes is below the {floor}-byte floor of the "
                                   f"model's training data; not consulted"}
    probability = model.probability(vector(payload))
    record = {"escalated": probability >= threshold, "available": True, "scored": True,
              "probability": round(probability, 4), "threshold": threshold,
              "model_sha256": model.sha256[:16]}
    if not record["escalated"]:
        return verdict, record

    escalated = dict(verdict)
    escalated.update({
        "suspicious": True,
        "verdict": "suspected_encryption",
        "signal": SIGNAL,
        "reason": (f"behavioural model p={probability:.3f} >= {threshold:g}; the inline "
                   f"rule had returned {verdict.get('verdict')}: {verdict.get('reason')}"),
        "rule_verdict": verdict.get("verdict"),
    })
    return escalated, record
