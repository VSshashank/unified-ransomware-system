"""Retrain the behavioural model on real files - reviewer response R1/R2/R3.

`scripts/eval_live_model_real_files.py` showed that the deployed model, trained
on a procedurally generated corpus, catches 32% of real encrypted files and
flags 9.6% of real benign ones - worse than the inline rule on both axes. This
script keeps everything about the model the same (the 11 features in
`services/ml-engine/features.py`, the hyperparameters in
`src/train_behavioral_model.py`, the 0.5 threshold) and changes only the data.

Corpus
------
Benign: the same real OS / software / repository files the evaluation uses
(see `select_benign` there). Attack: ATTACK_ORIGINALS of those files, each
encrypted by six families - OpenSSL AES-256-CBC, ChaCha20 and AES-256-CTR,
GnuPG, and two AES-CTR on-disk patterns (intermittent, header-preserving).
Every file is featurised by the Monitor's own `extract_features` and the ML
Engine's own `features_to_vector`, so the training rows are exactly what the
serving path would send.

7z-aes is **excluded from training** and reported separately. A password-
protected 7z is a structurally valid archive with high entropy; the benign pool
holds almost no 7z files, so labelling these "ransomware" would teach the model
that 7z means ransomware - a corpus artefact, not a behaviour (LIMITATIONS §14).

Header-preserving files smaller than twice the kept header (512 bytes kept, so
under 1,024 bytes) are **excluded from training** for a different reason: more
than half of each such file is the original plaintext, byte for byte. A 540-byte
file has 28 encrypted bytes. Labelling it "ransomware" is a label the content
cannot support, and the model learned from it that small low-entropy files are
attacks: the hour-long benign soak with escalation on caught it suspending
python.exe over three small pip .pyc files (LIMITATIONS §24). They are reported
separately, like 7z-aes, as a slice no content detector can see.

Leakage control
---------------
The split is by *group*, and a group is the SHA-256 of an original file's
content: the benign original and all six of its encryptions share one group,
and two copies of the same file in different folders are the same group. No
group is on both sides of a split. A random row split would put a file's AES
version in training and its ChaCha20 version in test, and score memorisation.

Evaluations, all on held-out groups only
----------------------------------------
  1. Grouped 70/15/15 split. Entropy-only, the rule, the old model and the new
     model scored on the same test rows, with paired exact McNemar tests.
  2. Leave-one-family-out: train without one family, test on it. The question
     a reviewer will ask: does it catch an encryptor it has never seen?
  3. 7z-aes on test groups, reported, not trained on; likewise header-preserving
     files under 1,024 bytes.
  4. Recall by file size, because the old model's failure was size-shaped.

Outputs (only with URDS_WRITE_REPORTS=1):
  models/behavioral_model_real.pkl
  models/behavioral_model_real_metrics.json  (feature_names, for the ML Engine)
  reports/behavioral_model_real_metrics.json

The deployed model is not touched. To serve the new one:
  BEHAVIORAL_MODEL_PATH=models/behavioral_model_real.pkl

    URDS_WRITE_REPORTS=1 .venv/Scripts/python.exe scripts/train_behavioral_model_real.py
"""

from __future__ import annotations

import os as _os

# These scripts measure the inline rule as its own column. With MODEL_ESCALATION
# on, `suspicious` would already include the model and the baseline would
# measure the thing it is compared against.
_os.environ["MODEL_ESCALATION"] = "0"

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import xgboost as xgb
from scipy.stats import binomtest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_live_model_real_files as ev  # noqa: E402  same corpus, same feature path

REPO_ROOT = ev.REPO_ROOT
FEATURE_ORDER = ev._load("urds_ml_features_order",
                         REPO_ROOT / "services" / "ml-engine" / "features.py").FEATURE_ORDER
OLD_MODEL_PATH = ev.MODEL_PATH
NEW_MODEL_PATH = REPO_ROOT / "models" / "behavioral_model_real.pkl"
NEW_METRICS_MODELS = REPO_ROOT / "models" / "behavioral_model_real_metrics.json"
NEW_METRICS_REPORTS = REPO_ROOT / "reports" / "behavioral_model_real_metrics.json"

SEED = 20261211
ATTACK_ORIGINALS = 600
# The eval script's seven families plus its four further partial patterns.
ATTACK_FAMILIES = [*ev.FAMILIES, *ev.PARTIAL_PATTERNS]
PARTIAL_FAMILIES = ["intermittent-25", "header-preserving", *ev.PARTIAL_PATTERNS]
TRAIN_FAMILIES = [f for f in ATTACK_FAMILIES if f != "7z-aes"]
# A partial-encryption sample is "mostly plaintext" when under half of the bytes
# the Monitor reads are ciphertext and the ciphertext would not fill one
# measurable entropy block (detection.MIN_ENTROPY_BLOCK_BYTES). Neither the
# whole-file statistics nor the block profile can see it, so it is not trained
# on and is reported separately. For `header-preserving` this is exactly the
# earlier rule, files under 1,024 bytes.
MIN_VISIBLE_CIPHERTEXT = 2048

# Govdocs1 (Garfinkel et al., DFRWS 2009): real documents - PDF, Word, Excel,
# PowerPoint, HTML, images - which the OS/software pool lacks. Thread 000 is
# expected extracted here; if it is absent the corpus builds without it and the
# report says so. Files are only read, never opened by an application: the
# corpus is verbatim and its curators warn it contains some malware.
GOVDOCS_DIR = REPO_ROOT / "data" / "govdocs1" / "000"
GOVDOCS_ATTACK_ORIGINALS = 200

# Benign archives made from the same originals by 7-Zip. Added after the first
# real-file model flagged 4 of 5 *ordinary* 7z archives as ransomware: the
# benign pool had almost no high-entropy containers without a structural
# validator, so the model learned "unvalidated container + high entropy" as an
# attack signature, and its 1.8% test FPR said nothing about users' archives.
# Each archive shares its original's group, so no leakage is introduced.
BENIGN_ARCHIVE_KINDS = {"archive-7z": ("7z", ".7z"), "archive-xz": ("xz", ".xz"),
                        "archive-bzip2": ("bzip2", ".bz2")}


# Developer formats, added after the 2026-12-11 benign soak (rule OR model,
# one hour): the model raised 2,714 false alerts the rule had not, almost all on
# git's loose objects (zlib streams, no extension) and on .pyc files. The corpus
# held no git objects and only PER_EXTENSION_CAP .pyc files. These kinds were
# added *because* the soak found them, so a later soak is a check that the fix
# took, not an independent test of the model on unseen formats.
#
# A loose object is what `git clone` and `git add` write: a zlib stream of
# "blob <n>\0" + the file. Built from each attack original, sharing its group,
# so the object and its encryptions always land on the same side of the split.
GIT_EXE = Path(r"C:\Program Files\Git\cmd\git.exe")
PYC_SAMPLE = 600
DEV_BENIGN_KINDS = ("git-loose-object", "pyc")


def make_git_object(repo: Path, src: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    sha = ev.run([GIT_EXE, "-C", repo, "hash-object", "-w", "--no-filters", src]
                 ).stdout.decode().strip()
    obj = repo / ".git" / "objects" / sha[:2] / sha[2:]
    dst = out_dir / sha  # extensionless, as in a working clone
    shutil.copyfile(obj, dst)
    os.chmod(obj, 0o666)  # git writes objects read-only; Windows will not unlink those
    obj.unlink()
    return dst


def select_pyc(rng: random.Random, exclude: set[Path]) -> list[dict]:
    """Real compiled bytecode from the Python install and the venv."""
    roots = {k: v for k, v in ev.candidate_roots().items()
             if k in ("python-install", "venv-site-packages")}
    pool = []
    for name, root in roots.items():
        for path in root.rglob("*.pyc"):
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if ev.MIN_BYTES <= size <= ev.MAX_BENIGN_BYTES and path not in exclude:
                pool.append({"root": name, "path": path, "ext": ".pyc"})
    pool.sort(key=lambda item: str(item["path"]))
    return rng.sample(pool, min(PYC_SAMPLE, len(pool)))


def make_benign_archive(kind: str, src: Path, out_dir: Path) -> Path:
    archive_type, suffix = BENIGN_ARCHIVE_KINDS[kind]
    out_dir.mkdir(parents=True, exist_ok=True)
    plain_in = out_dir / "_in.bin"
    shutil.copyfile(src, plain_in)
    out = out_dir / f"_out{suffix}"
    ev.run([ev.SEVEN_ZIP, "a", f"-t{archive_type}", "-bso0", "-bsp0", str(out), str(plain_in)])
    plain_in.unlink()
    dst = out_dir / (src.name + suffix)
    out.replace(dst)
    return dst
THRESHOLD = 0.5
# Featurised rows, so a re-analysis does not repeat a 20-minute build. Under
# data/, which is gitignored: it holds feature vectors only, never file bytes.
CORPUS_CACHE = REPO_ROOT / "data" / "real_file_corpus" / "featurised_rows.json"


def make_model() -> xgb.XGBClassifier:
    # Identical to src/train_behavioral_model.py, so the only change is the data.
    return xgb.XGBClassifier(n_estimators=200, max_depth=4, learning_rate=0.1,
                             subsample=0.8, colsample_bytree=0.8, eval_metric="logloss",
                             n_jobs=-1, random_state=42)


def featurise(path: Path) -> tuple[list[float], dict] | None:
    features = ev.monitor_app.extract_features(str(path))
    if features.get("verdict") == "unreadable":
        return None
    meta = {"entropy": float(features["shannon_entropy"]), "size": int(features["file_size"]),
            "rule": bool(features["suspicious"])}
    return ev.features_to_vector(features), meta


def select_govdocs() -> list[dict]:
    if not GOVDOCS_DIR.is_dir():
        return []
    items = []
    for path in sorted(GOVDOCS_DIR.iterdir()):
        try:
            if path.is_file() and ev.MIN_BYTES <= path.stat().st_size <= ev.MAX_BENIGN_BYTES:
                items.append({"root": "govdocs1", "path": path, "ext": path.suffix.lower() or "<none>"})
        except OSError:
            continue
    return items


def build_corpus(workdir: Path, rng: random.Random) -> tuple[list[dict], dict]:
    benign = ev.select_benign(rng)
    govdocs = select_govdocs()
    benign_paths = {item["path"] for item in benign}
    benign += [item for item in govdocs if item["path"] not in benign_paths]
    rows: list[dict] = []
    checks = {"identical_to_original": 0, "roundtrip": {}, "build_failures": [],
              "benign_unreadable": 0}

    readable = []
    for item in benign:
        out = featurise(item["path"])
        if out is None:
            checks["benign_unreadable"] += 1
            continue
        vector, meta = out
        group = ev.sha256(item["path"])
        rows.append({"label": 0, "family": "benign", "group": group, "ext": item["ext"],
                     "file": ev.display_path(item), "x": vector, **meta})
        readable.append((item, group, meta["size"]))

    # Attack originals: one per content group, spread over extensions.
    seen_groups = set()
    by_ext = defaultdict(list)
    for item, group, size in readable:
        if group in seen_groups or not (ev.MIN_BYTES <= size <= ev.MAX_ATTACK_BYTES):
            continue
        seen_groups.add(group)
        by_ext[item["ext"]].append((item, group))
    exts = sorted(by_ext)
    rng.shuffle(exts)
    originals = []
    # The OS/software originals first, exactly as before; then Govdocs1
    # documents on top, so user documents are attacked as well as benign.
    gov_pool = {ext: [(it, g) for it, g in pool if it["root"] == "govdocs1"]
                for ext, pool in by_ext.items()}
    by_ext = {ext: [(it, g) for it, g in pool if it["root"] != "govdocs1"]
              for ext, pool in by_ext.items()}
    while len(originals) < ATTACK_ORIGINALS and any(by_ext.values()):
        for ext in exts:
            if by_ext.get(ext) and len(originals) < ATTACK_ORIGINALS:
                originals.append(by_ext[ext].pop(rng.randrange(len(by_ext[ext]))))
    gov_flat = [pair for ext in sorted(gov_pool) for pair in gov_pool[ext]]
    rng.shuffle(gov_flat)
    originals += gov_flat[:GOVDOCS_ATTACK_ORIGINALS]
    checks["govdocs1"] = {"files": len(govdocs),
                          "attack_originals": min(len(gov_flat), GOVDOCS_ATTACK_ORIGINALS)}

    gnupg_home = workdir / "gnupg"
    gnupg_home.mkdir(parents=True, exist_ok=True)
    ks = ev.keystream(max(item["path"].stat().st_size for item, _ in originals))
    print(f"  {len(rows)} benign rows; {len(originals)} originals x {len(ATTACK_FAMILIES)} families")

    checks["not_applicable"] = {}
    for family in ATTACK_FAMILIES:
        checked = False
        for index, (item, group) in enumerate(originals):
            # A pattern that would leave this file byte-identical - keep the
            # first 4 KiB of a file no longer than 4 KiB - does not apply to it.
            # Counted, not built: an unchanged file labelled "ransomware" is the
            # mislabelling the harness exists to refuse (246 of them on the
            # first build, 2026-12-11).
            if family in ev.PARTIAL_PATTERNS and not ev.partial_regions(
                    family, item["path"].stat().st_size):
                checks["not_applicable"][family] = checks["not_applicable"].get(family, 0) + 1
                continue
            out_dir = workdir / "attack" / family / f"{index:04d}"
            try:
                enc = ev.make_attack(family, item["path"], out_dir, gnupg_home, ks)
            except subprocess.CalledProcessError as exc:
                checks["build_failures"].append({"family": family, "file": ev.display_path(item),
                                                 "stderr": exc.stderr.decode(errors="replace")[:200]})
                continue
            if ev.sha256(enc) == group:
                checks["identical_to_original"] += 1
            if not checked:
                checks["roundtrip"][family] = ev.roundtrip_check(
                    family, item["path"], enc, workdir, gnupg_home, ks)
                checked = True
            out = featurise(enc)
            if out is not None:
                vector, meta = out
                rows.append({"label": 1, "family": family, "group": group, "ext": item["ext"],
                             "file": ev.display_path(item), "x": vector, **meta,
                             "enc_bytes": ev.encrypted_bytes_in_sample(family, meta["size"])})
            shutil.rmtree(out_dir, ignore_errors=True)  # keep disk use flat
        print(f"  {family:20s} built")

    for kind in BENIGN_ARCHIVE_KINDS:
        for index, (item, group) in enumerate(originals):
            out_dir = workdir / "benign_archive" / kind / f"{index:04d}"
            try:
                arc = make_benign_archive(kind, item["path"], out_dir)
            except subprocess.CalledProcessError as exc:
                checks["build_failures"].append({"family": kind, "file": ev.display_path(item),
                                                 "stderr": exc.stderr.decode(errors="replace")[:200]})
                continue
            out = featurise(arc)
            if out is not None:
                vector, meta = out
                rows.append({"label": 0, "family": kind, "group": group, "ext": arc.suffix.lower(),
                             "file": ev.display_path(item), "x": vector, **meta})
            shutil.rmtree(out_dir, ignore_errors=True)
        print(f"  {kind:20s} built")

    git_repo = workdir / "gitobj_repo"
    ev.run([GIT_EXE, "init", "-q", git_repo])
    for index, (item, group) in enumerate(originals):
        out_dir = workdir / "git_object" / f"{index:04d}"
        try:
            obj = make_git_object(git_repo, item["path"], out_dir)
        except (subprocess.CalledProcessError, OSError) as exc:
            checks["build_failures"].append({"family": "git-loose-object",
                                             "file": ev.display_path(item), "stderr": str(exc)[:200]})
            continue
        out = featurise(obj)
        if out is not None:
            vector, meta = out
            rows.append({"label": 0, "family": "git-loose-object", "group": group, "ext": "<none>",
                         "file": ev.display_path(item), "x": vector, **meta})
        shutil.rmtree(out_dir, ignore_errors=True)
    print(f"  {'git-loose-object':20s} built")

    already = {item["path"] for item in benign}
    pycs = select_pyc(rng, already)
    for item in pycs:
        out = featurise(item["path"])
        if out is None:
            checks["benign_unreadable"] += 1
            continue
        vector, meta = out
        rows.append({"label": 0, "family": "pyc", "group": ev.sha256(item["path"]), "ext": ".pyc",
                     "file": ev.display_path(item), "x": vector, **meta})
    print(f"  {'pyc':20s} {len(pycs)} sampled")

    built = Counter(r["family"] for r in rows)
    checks["built_per_family"] = {f: built.get(f, 0)
                                  for f in [*ATTACK_FAMILIES, *BENIGN_ARCHIVE_KINDS, *DEV_BENIGN_KINDS]}
    checks["originals"] = len(originals)
    checks["passed"] = (checks["identical_to_original"] == 0 and not checks["build_failures"]
                        and all(checks["roundtrip"].get(f) for f in ATTACK_FAMILIES)
                        and all(built.get(f, 0) + checks["not_applicable"].get(f, 0) == len(originals)
                                for f in [*ATTACK_FAMILIES, *BENIGN_ARCHIVE_KINDS, "git-loose-object"])
                        and built.get("pyc", 0) >= PYC_SAMPLE * 0.9)
    return rows, checks


def split_groups(groups: list[str], rng: random.Random) -> dict[str, str]:
    unique = sorted(set(groups))
    rng.shuffle(unique)
    n = len(unique)
    cut_train, cut_val = int(n * 0.70), int(n * 0.85)
    return {g: ("train" if i < cut_train else "val" if i < cut_val else "test")
            for i, g in enumerate(unique)}


def confusion(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((pred == 1) & (y == 1)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    pos, neg = tp + fn, fp + tn
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / pos if pos else None
    return {
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "recall": round(recall, 4) if recall is not None else None,
        "recall_ci95": ev.cp_interval(tp, pos),
        "fpr": round(fp / neg, 4) if neg else None,
        "fpr_ci95": ev.cp_interval(fp, neg),
        "precision": round(precision, 4) if precision is not None else None,
        "f1": round(2 * precision * recall / (precision + recall), 4)
              if precision and recall else None,
    }


def mcnemar(a: np.ndarray, b: np.ndarray, y: np.ndarray, name_a: str, name_b: str) -> dict:
    right_a, right_b = a == y, b == y
    only_a = int((right_a & ~right_b).sum()); only_b = int((right_b & ~right_a).sum())
    n = only_a + only_b
    return {f"only_{name_a}_correct": only_a, f"only_{name_b}_correct": only_b,
            "p_two_sided": float(binomtest(only_a, n, 0.5).pvalue) if n else None}


def size_bucket(size: int) -> str:
    return "<4K" if size < 4096 else "4K-40K" if size < 40960 else "40K-400K" if size < 409600 else ">=400K"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, default=None)
    parser.add_argument("--reuse-corpus", action="store_true",
                        help="load featurised rows from CORPUS_CACHE instead of rebuilding")
    args = parser.parse_args()

    rng = random.Random(SEED)
    if args.reuse_corpus and CORPUS_CACHE.is_file():
        cached = json.loads(CORPUS_CACHE.read_text())
        rows, checks = cached["rows"], cached["checks"]
        # The split draws from the RNG *after* the build; restoring its state
        # makes a reused corpus split exactly as a fresh build would.
        version, internal, gauss = cached["rng_state"]
        rng.setstate((version, tuple(internal), gauss))
        print(f"reusing {len(rows)} rows from {CORPUS_CACHE}")
    else:
        workdir = args.workdir or Path(tempfile.mkdtemp(prefix="urds_real_train_"))
        workdir.mkdir(parents=True, exist_ok=True)
        print("building corpus...")
        try:
            rows, checks = build_corpus(workdir, rng)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        CORPUS_CACHE.parent.mkdir(parents=True, exist_ok=True)
        CORPUS_CACHE.write_text(json.dumps({"seed": SEED, "rows": rows, "checks": checks,
                                            "rng_state": rng.getstate()}))
    print("harness:", json.dumps({k: v for k, v in checks.items() if k != "build_failures"}),
          "build_failures:", len(checks["build_failures"]))
    if not checks["passed"]:
        print("HARNESS FAILED - no model is trained on a corpus that did not build as specified")
        print(json.dumps(checks["build_failures"][:5], indent=1))
        return 2

    X = np.asarray([r["x"] for r in rows], dtype=np.float32)
    y = np.asarray([r["label"] for r in rows])
    family = np.asarray([r["family"] for r in rows])
    split_of = split_groups([r["group"] for r in rows], rng)
    part = np.asarray([split_of[r["group"]] for r in rows])

    # Leakage check: no group may appear in two parts. Asserted, not assumed.
    parts_per_group = defaultdict(set)
    for r, p in zip(rows, part):
        parts_per_group[r["group"]].add(p)
    leaked = sum(len(p) > 1 for p in parts_per_group.values())
    assert leaked == 0, f"{leaked} groups on both sides of the split"

    size = np.asarray([r["size"] for r in rows])
    enc_bytes = np.asarray([ev.encrypted_bytes_in_sample(r["family"], r["size"]) if r["label"] == 1
                            else 0 for r in rows])
    sampled = np.minimum(size, 1024 * 1024)
    mostly_plaintext = (np.isin(family, PARTIAL_FAMILIES) & (y == 1)
                        & (enc_bytes < MIN_VISIBLE_CIPHERTEXT) & (enc_bytes * 2 < sampled))
    trainable = (family != "7z-aes") & ~mostly_plaintext
    tr = (part == "train") & trainable
    va = (part == "val") & trainable
    te = (part == "test") & trainable

    model = make_model()
    model.fit(X[tr], y[tr], eval_set=[(X[va], y[va])], verbose=False)
    old = joblib.load(OLD_MODEL_PATH)

    def predict(m, mask):
        if not np.any(mask):
            return np.zeros(0, dtype=int)
        return (m.predict_proba(X[mask])[:, 1] >= THRESHOLD).astype(int)

    entropy = np.asarray([r["entropy"] for r in rows])
    rule = np.asarray([int(r["rule"]) for r in rows])
    size = np.asarray([r["size"] for r in rows])

    y_te = y[te]
    preds = {
        "entropy_only": (entropy[te] >= ev.ENTROPY_THRESHOLD).astype(int),
        "rule": rule[te],
        "old_model": predict(old, te),
        "new_model": predict(model, te),
    }
    # The live pipeline consults the model only on rule-flagged files, and the
    # rule's verdict is a floor, so today the deployed decision is `rule`. These
    # two say what a pipeline change would buy.
    preds["rule_or_new_model"] = preds["rule"] | preds["new_model"]
    preds["rule_and_new_model"] = preds["rule"] & preds["new_model"]
    test_results = {name: confusion(y_te, p) for name, p in preds.items()}

    test_index = np.flatnonzero(te)
    p_new_te = model.predict_proba(X[te])[:, 1]
    p_old_te = old.predict_proba(X[te])[:, 1]
    benign_fp_by_ext = {}
    for name in ("rule", "new_model", "entropy_only"):
        c = Counter(rows[i]["ext"] for i, flag in zip(test_index, preds[name])
                    if flag and rows[i]["label"] == 0)
        benign_fp_by_ext[name] = dict(c.most_common())
    # Does the model flag benign high-entropy containers? The 7z-aes result
    # means nothing until this is known.
    hi_container = [i for i in test_index if rows[i]["label"] == 0 and rows[i]["entropy"] >= 7.5
                    and X[i][FEATURE_ORDER.index("has_container_header")] >= 0.5]
    benign_high_entropy_containers = {
        "n": len(hi_container),
        "new_model_flagged": int(sum(model.predict_proba(X[hi_container])[:, 1] >= THRESHOLD))
        if hi_container else 0,
        "rule_flagged": int(sum(rows[i]["rule"] for i in hi_container)),
        "by_ext": dict(Counter(rows[i]["ext"] for i in hi_container).most_common()),
    }
    benign_archive_fpr = {}
    for kind in [*BENIGN_ARCHIVE_KINDS, *DEV_BENIGN_KINDS]:
        mask = family[te] == kind
        benign_archive_fpr[kind] = {"n": int(mask.sum())} | {
            name: round(float(p[mask].mean()), 4) for name, p in preds.items()}
    test_rows = [{"file": rows[i]["file"], "ext": rows[i]["ext"], "family": rows[i]["family"],
                  "label": rows[i]["label"], "size": rows[i]["size"],
                  "entropy": round(rows[i]["entropy"], 4), "rule": int(rows[i]["rule"]),
                  "p_new": round(float(pn), 4), "p_old": round(float(po), 4)}
                 for i, pn, po in zip(test_index, p_new_te, p_old_te)]
    paired = {
        "new_model_vs_rule": mcnemar(preds["new_model"], preds["rule"], y_te, "new_model", "rule"),
        "new_model_vs_old_model": mcnemar(preds["new_model"], preds["old_model"], y_te, "new_model", "old_model"),
        "new_model_vs_entropy_only": mcnemar(preds["new_model"], preds["entropy_only"], y_te, "new_model", "entropy_only"),
    }

    per_family = {}
    for f in TRAIN_FAMILIES:
        m = te & (family == f)
        per_family[f] = {name: round(float(p[(family[te] == f)].mean()), 4)
                         for name, p in preds.items()} | {"n": int(m.sum())}

    by_size = {}
    attack_te = te & (y == 1)
    for b in ["<4K", "4K-40K", "40K-400K", ">=400K"]:
        m = attack_te & (np.asarray([size_bucket(s) for s in size]) == b)
        if m.sum():
            by_size[b] = {"n": int(m.sum()),
                          "old_model_recall": round(float(predict(old, m).mean()), 4),
                          "new_model_recall": round(float(predict(model, m).mean()), 4),
                          "rule_recall": round(float(rule[m].mean()), 4)}

    sevenz = (part == "test") & (family == "7z-aes")
    sevenz_result = {"n": int(sevenz.sum()),
                     "new_model_recall": round(float(predict(model, sevenz).mean()), 4),
                     "rule_recall": round(float(rule[sevenz].mean()), 4),
                     "entropy_only_recall": round(float((entropy[sevenz] >= ev.ENTROPY_THRESHOLD).mean()), 4),
                     "note": "not trained on; a valid encrypted archive (LIMITATIONS §14)"}

    mp = (part == "test") & mostly_plaintext
    mostly_plaintext_result = {
        "n_total": int(mostly_plaintext.sum()), "n_test": int(mp.sum()),
        "new_model_recall": round(float(predict(model, mp).mean()), 4) if mp.any() else None,
        "rule_recall": round(float(rule[mp].mean()), 4) if mp.any() else None,
        "by_family": dict(Counter(family[mostly_plaintext]).most_common()),
        "note": (f"partial-encryption samples whose ciphertext is under {MIN_VISIBLE_CIPHERTEXT} "
                 "bytes and under half the sample; not trained on (LIMITATIONS §24)")}

    # Govdocs1: real user-style documents, scored on held-out groups only.
    is_gov = np.asarray([r["file"].startswith("govdocs1:") for r in rows])
    gov_benign = te & (y == 0) & is_gov
    gov_attack = te & (y == 1) & is_gov
    p_rule = rule.astype(int)
    govdocs_result = {
        "files_in_corpus": checks.get("govdocs1", {}),
        "test_benign_n": int(gov_benign.sum()),
        "test_benign_fpr": {"rule": round(float(p_rule[gov_benign].mean()), 4) if gov_benign.any() else None,
                            "new_model": round(float(predict(model, gov_benign).mean()), 4) if gov_benign.any() else None,
                            "old_model": round(float(predict(old, gov_benign).mean()), 4) if gov_benign.any() else None},
        "test_benign_fp_by_ext": dict(Counter(rows[i]["ext"] for i in np.flatnonzero(gov_benign)
                                              if model.predict_proba(X[i:i + 1])[0, 1] >= THRESHOLD).most_common()),
        "test_attack_n": int(gov_attack.sum()),
        "test_attack_recall": {"rule": round(float(p_rule[gov_attack].mean()), 4) if gov_attack.any() else None,
                               "new_model": round(float(predict(model, gov_attack).mean()), 4) if gov_attack.any() else None},
    }

    # Leave every partial pattern out at once: trained on whole-file encryption
    # only, how much partial encryption does it still catch?
    partial_set = [f for f in PARTIAL_FAMILIES if f in TRAIN_FAMILIES]
    m_full = make_model()
    m_full.fit(X[tr & ~np.isin(family, partial_set)], y[tr & ~np.isin(family, partial_set)], verbose=False)
    leave_all_partial_out = {f: round(float(predict(m_full, te & (family == f)).mean()), 4)
                             for f in partial_set}

    # Leave-one-family-out: the held-out family is absent from training entirely.
    lofo = {}
    benign_te = te & (y == 0)
    for f in TRAIN_FAMILIES:
        train_mask = tr & (family != f)
        m = make_model()
        m.fit(X[train_mask], y[train_mask], verbose=False)
        held = te & (family == f)
        lofo[f] = {"recall_on_unseen_family": round(float(predict(m, held).mean()), 4),
                   "n": int(held.sum()),
                   "fpr_on_test_benign": round(float(predict(m, benign_te).mean()), 4),
                   "rule_recall_same_files": round(float(rule[held].mean()), 4)}

    importance = dict(sorted(zip(FEATURE_ORDER, (round(float(v), 4) for v in model.feature_importances_)),
                             key=lambda kv: -kv[1]))
    counts = {p: {"benign": int(((part == p) & (y == 0)).sum()),
                  "attack": int(((part == p) & (y == 1) & trainable).sum())}
              for p in ("train", "val", "test")}

    metrics = {
        "_what_this_is": ("The behavioural XGBoost retrained on real files: OS, software and "
                          "repository files as benign, the same files encrypted by OpenSSL, GnuPG "
                          "and two AES-CTR patterns as attacks. Same features, hyperparameters and "
                          "threshold as the deployed model; only the data changed."),
        "_what_this_does_not_show": [
            "No live ransomware binary was run; attacks are real encryption of real files.",
            "Benign files are OS/software files, not user documents; office formats are thin.",
            "Leave-one-family-out holds out an encryptor, but all families are encryption of the "
            "same originals; a family that changes file structure differently is not represented.",
            "Per-file scores at rest; process attribution and timing are not exercised.",
        ],
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT,
                                 capture_output=True, text=True).stdout.strip(),
        "seed": SEED,
        "feature_names": FEATURE_ORDER,
        "threshold": THRESHOLD,
        "split": "70/15/15 by group; group = SHA-256 of the original file's content",
        "groups_on_both_sides": leaked,
        "counts": counts,
        "harness_self_check": checks,
        "test": test_results,
        "paired_on_test": paired,
        "test_recall_by_family": per_family,
        "test_attack_recall_by_size": by_size,
        "sevenzip_aes_test": sevenz_result,
        "partial_mostly_plaintext": mostly_plaintext_result,
        "govdocs1": govdocs_result,
        "leave_all_partial_out": leave_all_partial_out,
        "benign_high_entropy_containers_test": benign_high_entropy_containers,
        "test_false_positives_by_extension": benign_fp_by_ext,
        "test_benign_archive_false_positive_rate": benign_archive_fpr,
        "test_rows": test_rows,
        "leave_one_family_out": lofo,
        "feature_importance": importance,
        "old_model": {"path": "models/behavioral_model.pkl", "sha256": ev.sha256(OLD_MODEL_PATH)},
    }

    print("\ncounts:", counts)
    print(f"\n{'test set':20s}{'recall':>9s}{'FPR':>8s}{'precision':>11s}{'F1':>8s}")
    for name, r in test_results.items():
        print(f"{name:20s}{r['recall']:>9.4f}{r['fpr']:>8.4f}{(r['precision'] or 0):>11.4f}{(r['f1'] or 0):>8.4f}")
    print("\npaired:", json.dumps(paired))
    print("\nby family:", json.dumps(per_family, indent=1))
    print("\nby size:", json.dumps(by_size, indent=1))
    print("\n7z-aes:", sevenz_result)
    print("\npartial, mostly plaintext:", mostly_plaintext_result)
    print("\ngovdocs1:", json.dumps(govdocs_result, indent=1))
    print("\nleave all partial out:", leave_all_partial_out)
    print("\nbenign high-entropy containers (test):", benign_high_entropy_containers)
    print("\ntest FPs by extension:", json.dumps(benign_fp_by_ext))
    print("\nbenign archives FP rate (test):", json.dumps(benign_archive_fpr, indent=1))
    print("\nleave-one-family-out:", json.dumps(lofo, indent=1))
    print("\nimportance:", importance)

    if os.getenv("URDS_WRITE_REPORTS") == "1":
        joblib.dump(model, NEW_MODEL_PATH)
        metrics["model_sha256"] = ev.sha256(NEW_MODEL_PATH)
        payload = json.dumps(metrics, indent=2)
        NEW_METRICS_MODELS.write_text(payload)
        NEW_METRICS_REPORTS.write_text(payload)
        print(f"\nwrote {NEW_MODEL_PATH}, {NEW_METRICS_MODELS}, {NEW_METRICS_REPORTS}")
    else:
        print("\n(nothing written; set URDS_WRITE_REPORTS=1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
