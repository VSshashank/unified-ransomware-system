"""Re-analysis of the real-file corpus for the ICDSIS-2027 revision.

Nothing is retrained for the headline numbers: the cached feature rows and the
model behind Table II are loaded, the original split is reproduced and checked,
and the questions the reviewers asked are answered on it.

  1. every test-split attack row, including the two slices the main table left
     out (7-Zip AES archives, samples with almost no ciphertext)
  2. where 16,499 rows go
  3. every false negative and false positive of the deployed model
  4. the threshold trade-off
  5. a grouped cross-validated hyperparameter grid, on training groups only
"""
import argparse, json, os, sys, random, itertools
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--project", type=Path, required=True, help="checkout holding data/ and models/")
ap.add_argument("--out", type=Path, required=True)
a = ap.parse_args()

import joblib, numpy as np, xgboost as xgb
from scipy.stats import beta, binomtest
from sklearn.model_selection import GroupKFold

def cp(k, n):
    lo = 0.0 if k == 0 else float(beta.ppf(.025, k, n-k+1))
    hi = 1.0 if k == n else float(beta.ppf(.975, k+1, n-k))
    return [round(lo, 4), round(hi, 4)]

c = json.loads((a.project/"data/real_file_corpus/featurised_rows.json").read_text())
rows = c["rows"]
rng = random.Random(); v, s, g = c["rng_state"]; rng.setstate((v, tuple(s), g))
uniq = sorted({r["group"] for r in rows}); rng.shuffle(uniq); n = len(uniq)
part_of = {x: ("train" if i < int(n*.70) else "val" if i < int(n*.85) else "test") for i, x in enumerate(uniq)}
X = np.asarray([r["x"] for r in rows], np.float32); y = np.array([r["label"] for r in rows])
fam = np.array([r["family"] for r in rows]); part = np.array([part_of[r["group"]] for r in rows])
grp = np.array([r["group"] for r in rows]); size = np.array([r["size"] for r in rows])
ent = np.array([r["entropy"] for r in rows]); rule = np.array([int(r["rule"]) for r in rows])
PART = ["intermittent-25","header-preserving","head-4k","intermittent-10","intermittent-50","header-preserving-4k"]
enc = np.array([r.get("enc_bytes", 0) for r in rows])
low = np.isin(fam, PART) & (y == 1) & (enc < 2048) & (enc*2 < np.minimum(size, 1 << 20))
seven = fam == "7z-aes"
main = ~seven & ~low
out = {"rows": len(rows), "accounting": {}}
for p in ("train", "val", "test"):
    m = part == p
    out["accounting"][p] = {"benign": int((m&(y==0)).sum()), "attack_scored": int((m&(y==1)&main).sum()),
                            "7z_aes": int((m&seven).sum()), "low_ciphertext": int((m&low).sum())}
assert out["accounting"]["test"]["attack_scored"] == 1080 and out["accounting"]["test"]["benign"] == 1177

new = joblib.load(a.project/"models/behavioral_model_real.pkl"); old = joblib.load(a.project/"models/behavioral_model.pkl")
pn = new.predict_proba(X)[:, 1]; po = old.predict_proba(X)[:, 1]
det = {"entropy": (ent >= 7.5).astype(int), "rule": rule, "synthetic_model": (po >= .5).astype(int),
       "real_model": (pn >= .5).astype(int)}
det["rule_or_model"] = det["rule"] | det["real_model"]; det["rule_and_model"] = det["rule"] & det["real_model"]
te = part == "test"
def score(pred, mask):
    P = mask & (y == 1); N = mask & (y == 0)
    tp, fp = int(pred[P].sum()), int(pred[N].sum()); P, N = int(P.sum()), int(N.sum())
    return {"tp": tp, "fn": P-tp, "fp": fp, "tn": N-fp, "recall": round(tp/P, 4), "recall_ci": cp(tp, P),
            "fpr": round(fp/N, 4), "fpr_ci": cp(fp, N), "precision": round(tp/max(tp+fp, 1), 4),
            "f1": round(2*tp/(2*tp+fp+P-tp), 4)}
out["main_test"] = {k: score(v, te & main) for k, v in det.items()}
out["full_test"] = {k: score(v, te) for k, v in det.items()}
b = det["real_model"][te] == y[te]; r_ = rule[te] == y[te]
x1, x2 = int((b & ~r_).sum()), int((r_ & ~b).sum())
out["full_test_mcnemar_model_vs_rule"] = [x1, x2, float(binomtest(x1, x1+x2, .5).pvalue)]
out["by_family_full"] = {f: {"n": int((te&(fam==f)).sum()), "n_low_ciphertext": int((te&(fam==f)&low).sum()),
        **{k: int(v[te&(fam==f)].sum()) for k, v in det.items()}} for f in sorted(set(fam))}
idx = np.flatnonzero(te)
brief = lambda i: {"file": rows[i]["file"], "family": str(fam[i]), "size": int(size[i]), "entropy": round(float(ent[i]), 2),
                   "p": round(float(pn[i]), 3), "rule": int(rule[i])}
out["false_negatives_main"] = [brief(i) for i in idx if y[i] and main[i] and not det["real_model"][i]]
out["false_positives"] = [brief(i) for i in idx if not y[i] and det["real_model"][i]]
out["threshold_sweep"] = []
for t in (.05, .1, .2, .3, .4, .5, .6, .7, .8, .9, .95, .99):
    s_ = score((pn >= t).astype(int), te & main); f_ = score((pn >= t).astype(int), te)
    out["threshold_sweep"].append({"t": t, "recall": s_["recall"], "fpr": s_["fpr"], "fp": s_["fp"], "fn": s_["fn"], "recall_full": f_["recall"]})

p0 = new.get_xgb_params(); out["model_params"] = {k: v for k, v in p0.items() if v is not None}
cfg = json.loads(new.get_booster().save_config())["learner"]
out["resolved_config"] = {"objective": cfg["objective"], "tree": cfg["gradient_booster"].get("tree_train_param") or cfg["gradient_booster"]}

# Grid: grouped 5-fold on the 70% training split. Val and test are never read.
tr = np.flatnonzero((part == "train") & main)
folds = list(GroupKFold(5).split(tr, y[tr], grp[tr]))
base = dict(n_estimators=200, max_depth=4, learning_rate=.1, subsample=.8, colsample_bytree=.8, reg_lambda=1.0)
grid = [dict(base, max_depth=d, learning_rate=lr, reg_lambda=l, n_estimators=ne)
        for d, lr, l, ne in itertools.product((3, 4, 6, 8), (.05, .1, .2), (1.0, 5.0), (100, 200, 400))]
def cv(cfg_):
    f1, rec, fpr = [], [], []
    for a_, b_ in folds:
        m = xgb.XGBClassifier(**cfg_, eval_metric="logloss", n_jobs=1, random_state=42).fit(X[tr[a_]], y[tr[a_]])
        q = m.predict_proba(X[tr[b_]])[:, 1] >= .5; t = y[tr[b_]]
        tp, fp, fn, tn = (q&(t==1)).sum(), (q&(t==0)).sum(), (~q&(t==1)).sum(), (~q&(t==0)).sum()
        f1.append(2*tp/(2*tp+fp+fn)); rec.append(tp/(tp+fn)); fpr.append(fp/(fp+tn))
    return {**cfg_, "f1": round(float(np.mean(f1)), 4), "f1_sd": round(float(np.std(f1, ddof=1)), 4),
            "recall": round(float(np.mean(rec)), 4), "fpr": round(float(np.mean(fpr)), 4)}
with ThreadPoolExecutor(8) as ex: res = list(ex.map(cv, grid))
res.sort(key=lambda r: -r["f1"])
out["grid"] = {"n_configs": len(res), "folds": 5, "deployed": next(r for r in res if all(r[k] == base[k] for k in base)),
               "deployed_rank": 1+next(i for i, r in enumerate(res) if all(r[k] == base[k] for k in base)),
               "best": res[0], "worst": res[-1], "all": res}
# What would the CV winner have done on test? Reported, not deployed.
bcfg = {k: res[0][k] for k in base}
m = xgb.XGBClassifier(**bcfg, eval_metric="logloss", n_jobs=8, random_state=42).fit(X[tr], y[tr])
out["grid"]["best_on_test"] = score((m.predict_proba(X)[:, 1] >= .5).astype(int), te & main)
a.out.write_text(json.dumps(out, indent=1))
print(json.dumps({k: v for k, v in out.items() if k != "grid"}, indent=0)[:9500])
print({k: v for k, v in out["grid"].items() if k != "all"})
