"""Export the real-file behavioural model for in-process escalation.

Reads models/behavioral_model_real.pkl (scripts/train_behavioral_model_real.py)
and writes services/monitor/escalation_model.json, the format
services/monitor/escalation.py evaluates without XGBoost.

Nothing is written unless the plain-Python evaluator agrees with XGBoost's own
predict_proba on every row of the real-file corpus cache: maximum absolute
probability difference under 1e-5 and the same decision at the threshold on
every row. A disagreement is a bug in the export or the evaluator, and shipping
it would put a different model on the protection path from the one measured.

    .venv/Scripts/python.exe scripts/export_escalation_model.py
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
import tempfile
from pathlib import Path

import joblib
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "services" / "monitor"))
import escalation  # noqa: E402

SOURCE = REPO_ROOT / "models" / "behavioral_model_real.pkl"
SOURCE_METRICS = REPO_ROOT / "reports" / "behavioral_model_real_metrics.json"
CORPUS = REPO_ROOT / "data" / "real_file_corpus" / "featurised_rows.json"
OUT = REPO_ROOT / "services" / "monitor" / "escalation_model.json"


def main() -> int:
    model = joblib.load(SOURCE)
    metrics = json.loads(SOURCE_METRICS.read_text())
    if metrics["feature_names"] != escalation.FEATURE_ORDER:
        raise SystemExit("feature order in the trained model's metrics does not match the Monitor's")

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "model.json"
        model.get_booster().save_model(str(path))
        learner = json.loads(path.read_text())["learner"]

    objective = learner["objective"]["name"]
    base_score = float(learner["learner_model_param"]["base_score"].strip("[]"))
    trees = []
    for tree in learner["gradient_booster"]["model"]["trees"]:
        if any(t != 0 for t in tree.get("split_type", [])):
            raise SystemExit("categorical splits are not supported by the evaluator")
        trees.append({
            "left": tree["left_children"], "right": tree["right_children"],
            "index": tree["split_indices"], "cond": tree["split_conditions"],
            "default_left": [bool(v) for v in tree["default_left"]],
        })

    # The smallest *ordinary* file the model was trained on. Below it the corpus
    # holds only GnuPG output (which compresses first) and benign archives - no
    # empty, tiny or small plain files - so a score there is an extrapolation.
    rows_for_floor = json.loads(CORPUS.read_text())["rows"]
    min_file_size = min(r["size"] for r in rows_for_floor if r["family"] == "benign")

    spec = {
        "format": "urds.escalation_model/1",
        "min_file_size": min_file_size,
        "objective": objective,
        "feature_names": escalation.FEATURE_ORDER,
        # binary:logistic stores base_score as a probability; the margin offset
        # the trees add to is its logit.
        "base_margin": math.log(base_score / (1.0 - base_score)),
        "threshold": metrics["threshold"],
        "source": {
            "model": "models/behavioral_model_real.pkl",
            "model_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
            "metrics": "reports/behavioral_model_real_metrics.json",
            "trained_at": metrics["generated_at"],
            "test_recall": metrics["test"]["new_model"]["recall"],
            "test_fpr": metrics["test"]["new_model"]["fpr"],
        },
        "trees": trees,
    }

    # Parity, on every cached row, before anything is written.
    rows = json.loads(CORPUS.read_text())["rows"]
    X = np.asarray([r["x"] for r in rows], dtype=np.float32)
    reference = model.predict_proba(X)[:, 1]
    evaluator = escalation.TreeModel(spec, "parity-check")
    ours = np.asarray([evaluator.probability([float(v) for v in row]) for row in X])
    max_diff = float(np.max(np.abs(ours - reference)))
    flips = int(np.sum((ours >= spec["threshold"]) != (reference >= spec["threshold"])))
    print(f"parity over {len(rows)} rows: max |p_ours - p_xgboost| = {max_diff:.2e}, "
          f"decision flips at {spec['threshold']}: {flips}")
    if max_diff >= 1e-5 or flips:
        print("PARITY FAILED - nothing written")
        return 2

    spec["parity"] = {"rows": len(rows), "max_abs_diff": max_diff, "decision_flips": flips,
                      "corpus": "data/real_file_corpus/featurised_rows.json"}
    OUT.write_text(json.dumps(spec, separators=(",", ":")))
    print(f"wrote {OUT} ({OUT.stat().st_size:,} bytes, {len(trees)} trees)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
