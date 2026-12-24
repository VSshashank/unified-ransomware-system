"""CryptoLock's three primary indicators against URDS, on the same file pairs.

CryptoLock (Scaife et al., ICDCS 2016) judges a *change*: did the file's type
change, did it stop resembling itself, did its entropy rise. Its driver is not
public, so this is a per-file reimplementation of the three published primary
indicators, not of the product: no process scoreboard, no secondary indicators.
libmagic's `file` gives the type, as in the paper. sdhash is replaced by the
share of content-selected 16-byte windows the two versions have in common.

Fixed before the first run:
  type       MIME type from `file` differs
  similarity shared share of selected windows < 0.05
  entropy    H(after) - H(before) >= 0.1
  union      all three (the paper's "union indication"); also reported: any two

Pairs. Attack: every test-split original of the real-file corpus (checked
against its recorded SHA-256) with each of the eleven encryptions, nothing
excluded. Benign: the same originals replaced by a 7z, xz or bzip2 of
themselves, and consecutive committed versions of files in this repository
whose content was not in the model's training or validation split.
"""
import argparse
import hashlib
import json
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import joblib
import numpy as np
from scipy.stats import binomtest

ap = argparse.ArgumentParser()
ap.add_argument("--project", type=Path, required=True, help="checkout holding data/ and models/")
ap.add_argument("--out", type=Path, required=True)
a = ap.parse_args()

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_live_model_real_files as ev  # noqa: E402
import train_behavioral_model_real as tr  # noqa: E402

model = joblib.load(a.project / "models/behavioral_model_real.pkl")
model.set_params(n_jobs=1)
FILE = r"C:\Program Files\Git\usr\bin\file.exe"
SAMPLE = 1 << 20


def windows(b: bytes) -> set:
    if len(b) < 16:
        return set()
    x = np.frombuffer(b[:SAMPLE], np.uint8)
    p = np.zeros(len(x) - 7, np.uint64)
    for i in range(8):
        p |= x[i:len(x) - 7 + i].astype(np.uint64) << np.uint64(8 * i)
    with np.errstate(over="ignore"):
        h = (p[:-8] * np.uint64(0x9E3779B97F4A7C15)) ^ (p[8:] * np.uint64(0xC2B2AE3D27D4EB4F))
        h ^= h >> np.uint64(29)
    return set(h[h % np.uint64(16) == 0].tolist())


def entropy(b: bytes) -> float:
    c = np.bincount(np.frombuffer(b[:SAMPLE], np.uint8), minlength=256)
    c = c[c > 0] / c.sum()
    return float(-(c * np.log2(c)).sum())


def similarity(x: bytes, y: bytes) -> float:
    A, B = windows(x), windows(y)
    if not A or not B:
        return 1.0 if x == y else 0.0
    return len(A & B) / min(len(A), len(B))


def mimes(paths: list) -> list:
    out = []
    for i in range(0, len(paths), 100):
        part = paths[i:i + 100]
        got = subprocess.run([FILE, "-b", "--mime-type", *map(str, part)],
                             capture_output=True, text=True, check=True).stdout.splitlines()
        assert len(got) == len(part)
        out += got
    return out


def urds(path: Path) -> tuple[bool, bool]:
    f = ev.monitor_app.extract_features(str(path))
    v = np.asarray([ev.features_to_vector(f)], np.float32)
    return bool(f["suspicious"]), bool(model.predict_proba(v)[0, 1] >= .5)


# ---- the test split of the original corpus, resolved back to files on disk
cache = json.loads((a.project / "data/real_file_corpus/featurised_rows.json").read_text())
rows = cache["rows"]
rng = random.Random()
s = cache["rng_state"]
rng.setstate((s[0], tuple(s[1]), s[2]))
split = tr.split_groups([r["group"] for r in rows], rng)
roots = dict(ev.candidate_roots())
roots["venv-site-packages"] = a.project / ".venv/Lib/site-packages"
roots["repo"] = a.project
roots["govdocs1"] = a.project / "data/govdocs1/000"
orig = {r["group"]: r["file"] for r in rows
        if r["family"] == "openssl-aes256-cbc" and split[r["group"]] == "test"}
found, gone = [], []
for g, name in orig.items():
    root, rel = name.split(":", 1)
    p = Path(roots[root]) / rel
    (found if p.is_file() and ev.sha256(p) == g else gone).append((g, name, p))
print(len(found), "originals verified by hash;", len(gone), "changed or missing since the corpus was built")

work = Path(tempfile.mkdtemp(prefix="urds_pairs_"))
home = work / "g"
home.mkdir()
ks = ev.keystream(max(p.stat().st_size for _, _, p in found))


def attack(job):
    i, fam, p = job
    if fam in ev.PARTIAL_PATTERNS and not ev.partial_regions(fam, p.stat().st_size):
        return None
    return (fam, 1, p, ev.make_attack(fam, p, work / "a" / fam / str(i), home, ks))


def archive(job):
    i, kind, p = job
    return ("compress-in-place", 0, p, tr.make_benign_archive(kind, p, work / "b" / kind / str(i)))


ids = [(i, p) for i, (_, _, p) in enumerate(found)]
pairs = [attack((i, "gpg-symmetric", p)) for i, p in ids]  # one keyring, so one at a time
with ThreadPoolExecutor(8) as ex:
    pairs += [x for x in ex.map(attack, [(i, f, p) for f in tr.ATTACK_FAMILIES
                                         if f != "gpg-symmetric" for i, p in ids]) if x]
    pairs += list(ex.map(archive, [(i, k, p) for k in tr.BENIGN_ARCHIVE_KINDS for i, p in ids]))

# ---- real edits: consecutive blobs of one path in this repository's history
R = ev.REPO_ROOT
trained_on = {g for g, part in split.items() if part != "test"}
log = subprocess.run(["git", "log", "--all", "--no-merges", "--diff-filter=M", "--raw",
                      "--no-abbrev", "--format="], cwd=R, capture_output=True, text=True,
                     encoding="utf-8", check=True).stdout
edits = sorted({(line.split()[2], line.split()[3], line.split("\t")[1])
                for line in log.splitlines() if line.startswith(":")})
random.Random(1455).shuffle(edits)
n = 0
for old, new, path in edits:
    if n >= 400:
        break
    x, y = (subprocess.run(["git", "cat-file", "blob", h], cwd=R, capture_output=True,
                           check=True).stdout for h in (old, new))
    if min(len(x), len(y)) < 512 or hashlib.sha256(y).hexdigest() in trained_on:
        continue
    d = work / "e" / str(n)
    (d / "o").mkdir(parents=True)
    (d / "n").mkdir()
    b, c = d / "o" / Path(path).name, d / "n" / Path(path).name
    b.write_bytes(x)
    c.write_bytes(y)
    pairs.append(("committed-edit", 0, b, c))
    n += 1

# ---- score
D = ("type", "dissimilar", "entropy_up", "union", "two_of_three", "rule", "model", "rule_or_model")
res = []
for (kind, lab, b, c), t0, t1 in zip(pairs, mimes([p[2] for p in pairs]), mimes([p[3] for p in pairs])):
    x, y = b.read_bytes(), c.read_bytes()
    ind = (t0 != t1, similarity(x, y) < .05, entropy(y) - entropy(x) >= .1)
    r, m = urds(c)
    res.append({"kind": kind, "label": lab, **dict(zip(D, (*ind, all(ind), sum(ind) >= 2, r, m, r or m)))})


def tab(sel):
    return {"n": len(sel), **{d: sum(r[d] for r in sel) for d in D}}


out = {"originals": len(found), "originals_unavailable": [g[1] for g in gone],
       "by_kind": {k: tab([r for r in res if r["kind"] == k])
                   for k in dict.fromkeys(r["kind"] for r in res)}}
for lab, label in ((1, "attack"), (0, "benign")):
    sel = [r for r in res if r["label"] == lab]
    out[label] = tab(sel)
    out[label + "_ci95"] = {d: ev.cp_interval(out[label][d], len(sel)) for d in D}
for base in ("union", "two_of_three"):
    def ok(r, d):
        return r[d] == bool(r["label"])
    u = sum(ok(r, "model") and not ok(r, base) for r in res)
    v = sum(ok(r, base) and not ok(r, "model") for r in res)
    out[f"mcnemar_model_vs_{base}"] = [u, v, float(binomtest(u, u + v, .5).pvalue)]

# ---- cost per file: single thread, warm cache, a random 300 of the pairs
pick = random.Random(7).sample(pairs, 300)


def timed(f):
    t = []
    for p in pick:
        t0 = time.perf_counter()
        f(p)
        t.append((time.perf_counter() - t0) * 1000)
    return {"median_ms": round(statistics.median(t), 2), "p95_ms": round(float(np.percentile(t, 95)), 2)}


def pairwise(p):
    x, y = p[2].read_bytes(), p[3].read_bytes()
    similarity(x, y)
    entropy(x)
    entropy(y)


out["latency"] = {
    "entropy_only": timed(lambda p: entropy(p[3].read_bytes()[:SAMPLE])),
    "features_and_rule": timed(lambda p: ev.monitor_app.extract_features(str(p[3]))),
    "features_rule_xgboost": timed(lambda p: urds(p[3])),
    "pairwise_without_libmagic": timed(pairwise)}
shutil.rmtree(work, ignore_errors=True)
a.out.write_text(json.dumps(out, indent=1))
print(json.dumps(out))
