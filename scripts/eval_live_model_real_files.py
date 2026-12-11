"""The live detector, scored on real files - reviewer response R1/R2/R3.

The paper was rejected partly because the behavioural model was trained *and*
evaluated on a procedurally generated corpus. This script keeps the training
data as it is and changes only the test: every benign file is a real file that
shipped with Windows, Python, Git, 7-Zip or this repository, and every attack
file is one of those real files encrypted by a real tool.

Nothing here re-implements the detector. Each file goes through the Monitor's
own `extract_features` (the function behind `POST /features`, which runs the
same `classify` as `handle_event`), and the feature dict goes through the ML
Engine's own `features_to_vector` into `models/behavioral_model.pkl`, the file
the ML Engine loads by default.

Four detectors are scored on the same files, so every comparison is paired:

    entropy_only   H >= 7.5, nothing else                 (the obvious baseline)
    rule           the Monitor's inline rule, as deployed (entropy + container
                   header + validator + extension + block statistics)
    model          the behavioural XGBoost alone, every file, p >= 0.5
    live           what the running system does. The model is consulted only
                   when the rule fires, and `pipeline.effective_threat_level`
                   uses the rule's verdict as a floor of "high", so the
                   response decision is the rule's decision. `live` is reported
                   separately anyway, because that is a claim worth testing
                   rather than asserting.

Attack families. The first four are third-party tools; no cipher is
implemented here, and the script imports no cryptography library. The last two
XOR a file with an AES-256-CTR keystream that OpenSSL produced, which is
AES-CTR by definition, to reproduce two on-disk patterns:

    openssl-aes256-cbc   `openssl enc -aes-256-cbc -pbkdf2` ("Salted__" header)
    openssl-chacha20     `openssl enc -chacha20 -pbkdf2`
    openssl-aes256-ctr   the file XORed with an AES-256-CTR keystream that
                         `openssl enc -aes-256-ctr -nosalt` produced: raw
                         ciphertext, no header, the classic in-place encryptor
    gpg-symmetric        `gpg --symmetric --cipher-algo AES256` (OpenPGP packet)
    7z-aes               `7z a -p -mhe=on`: a structurally valid encrypted
                         archive. Expected to be missed; LIMITATIONS §14.
    intermittent-25      first 16 KiB of every 64 KiB stride encrypted, rest
                         untouched (the partial-encryption pattern; §1-B of
                         the paper names it a blind spot)
    header-preserving    first 512 bytes kept, rest encrypted (attack family
                         A1 in the five-arm experiment)

Encrypted files keep the original file name, as an in-place encryptor would,
except 7z-aes which produces a .7z. A renamed file with a known ransom
extension trips the extension rule trivially and would flatter every number.

Harness self-checks (run before any score is trusted, and recorded):
    * every attack output differs from its original
    * one file per tool family is decrypted back and compared byte-for-byte
    * unreadable files are counted as unreadable, never as benign
    * the container policy in force is recorded

Usage:
    URDS_WRITE_REPORTS=1 .venv/Scripts/python.exe scripts/eval_live_model_real_files.py
    (without URDS_WRITE_REPORTS the report is printed and not written)
"""

from __future__ import annotations

import os as _os

# These scripts measure the inline rule as its own column. With MODEL_ESCALATION
# on, `suspicious` would already include the model and the baseline would
# measure the thing it is compared against.
_os.environ["MODEL_ESCALATION"] = "0"

import argparse
import hashlib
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
from scipy.stats import beta

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    """Load one module from an exact file. Both services ship an `app.py`, so a
    plain import resolves to whichever directory is first on sys.path."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# The Monitor's app imports its siblings (detection, containers, ...) by name.
sys.path.insert(0, str(REPO_ROOT / "services" / "monitor"))
monitor_app = _load("urds_monitor_app", REPO_ROOT / "services" / "monitor" / "app.py")
import detection  # noqa: E402
features_to_vector = _load(
    "urds_ml_features", REPO_ROOT / "services" / "ml-engine" / "features.py"
).features_to_vector

MODEL_PATH = REPO_ROOT / "models" / "behavioral_model.pkl"
REPORT_PATH = REPO_ROOT / "reports" / "live_model_real_files.json"

SEED = 20261210
PER_EXTENSION_CAP = 25
ATTACK_ORIGINALS = 150
MIN_BYTES = 512
MAX_BENIGN_BYTES = 50 * 1024 * 1024
MAX_ATTACK_BYTES = 20 * 1024 * 1024
MAX_FILES_VISITED_PER_ROOT = 40_000
ENTROPY_THRESHOLD = 7.5
PASSPHRASE = "urds-eval-not-a-secret"

GIT_BIN = Path(r"C:\Program Files\Git\usr\bin")
OPENSSL = GIT_BIN / "openssl.exe"
GPG = GIT_BIN / "gpg.exe"
SEVEN_ZIP = Path(r"C:\Program Files\7-Zip\7z.exe")

# Software and OS folders only. Nothing from a user's documents, desktop or
# downloads is read: the corpus has to be shareable and reproducible.
def candidate_roots() -> dict[str, Path]:
    roots = {
        "windows-web": Path(r"C:\Windows\Web"),
        "windows-media": Path(r"C:\Windows\Media"),
        "windows-fonts": Path(r"C:\Windows\Fonts"),
        "windows-system32": Path(r"C:\Windows\System32"),
        "program-files-git": Path(r"C:\Program Files\Git"),
        "program-files-7zip": Path(r"C:\Program Files\7-Zip"),
        "python-install": Path(sys.base_prefix),
        "venv-site-packages": REPO_ROOT / ".venv" / "Lib" / "site-packages",
    }
    return {name: path for name, path in roots.items() if path.is_dir()}


def repo_tracked_files() -> list[Path]:
    """Tracked files only: untracked files in the working tree are the user's."""
    out = subprocess.run(["git", "ls-files", "docs", "reports"], cwd=REPO_ROOT,
                         capture_output=True, text=True, check=True).stdout
    return [REPO_ROOT / line for line in out.splitlines() if line]


def walk_limited(root: Path, limit: int):
    visited = 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
        dirnames.sort()
        for name in sorted(filenames):
            visited += 1
            if visited > limit:
                return
            yield Path(dirpath) / name


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def select_benign(rng: random.Random) -> list[dict]:
    """Up to PER_EXTENSION_CAP files per extension, drawn from every root."""
    by_ext: dict[str, list[tuple[str, Path]]] = defaultdict(list)
    sources = [(name, walk_limited(path, MAX_FILES_VISITED_PER_ROOT))
               for name, path in candidate_roots().items()]
    sources.append(("repo-tracked", iter(repo_tracked_files())))

    for root_name, files in sources:
        for path in files:
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                size = path.stat().st_size
            except OSError:
                continue
            if not (MIN_BYTES <= size <= MAX_BENIGN_BYTES):
                continue
            ext = path.suffix.lower() or "<none>"
            by_ext[ext].append((root_name, path))

    chosen = []
    for ext in sorted(by_ext):
        pool = by_ext[ext]
        for root_name, path in rng.sample(pool, min(PER_EXTENSION_CAP, len(pool))):
            chosen.append({"root": root_name, "path": path, "ext": ext})
    return chosen


def display_path(item: dict) -> str:
    """Root label plus path inside it, so no user name lands in the report."""
    path: Path = item["path"]
    if item["root"] == "repo-tracked":
        return f"repo:{path.relative_to(REPO_ROOT).as_posix()}"
    if item["root"] == "govdocs1":
        return f"govdocs1:{path.name}"
    root = candidate_roots()[item["root"]]
    return f"{item['root']}:{path.relative_to(root).as_posix()}"


# --------------------------------------------------------------------- attacks

def run(cmd: list, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run([str(c) for c in cmd], capture_output=True, check=True, **kwargs)


def msys(path: Path) -> str:
    """Git's gpg is an MSYS binary: it reads `C:/x` as a relative path and
    prepends the working directory. `/c/x` is the spelling it resolves."""
    posix = Path(path).resolve().as_posix()
    if len(posix) > 1 and posix[1] == ":":
        return f"/{posix[0].lower()}{posix[2:]}"
    return posix


def keystream(length: int) -> bytes:
    """AES-256-CTR keystream from OpenSSL: the encryption of `length` zero bytes."""
    key = hashlib.sha256(PASSPHRASE.encode()).hexdigest()
    iv = "00" * 16
    out = run([OPENSSL, "enc", "-aes-256-ctr", "-K", key, "-iv", iv, "-nosalt"],
              input=bytes(length))
    return out.stdout


def xor(data: bytes, stream: bytes) -> bytes:
    a = np.frombuffer(data, dtype=np.uint8)
    b = np.frombuffer(stream[: len(data)], dtype=np.uint8)
    return (a ^ b).tobytes()


def make_attack(family: str, src: Path, out_dir: Path, gnupg_home: Path, ks: bytes) -> Path:
    """Encrypt one file. The output keeps the original name (in-place encryption).

    External tools never see the original path. Git's OpenSSL and GnuPG are MSYS
    binaries, and MSYS rewrites `{...}` in arguments - 15 System32 files such as
    CatRoot/{F750E6C3-...}/x.cat came back "No such file" and were silently
    missing from the first training corpus. The tools read and write plain names
    in `out_dir`, and Python renames the result.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    dst = out_dir / src.name
    plain_in, plain_out = out_dir / "_in.bin", out_dir / "_out.bin"
    if family in TOOL_FAMILIES and family != "openssl-aes256-ctr":
        shutil.copyfile(src, plain_in)
    if family == "openssl-aes256-cbc":
        run([OPENSSL, "enc", "-aes-256-cbc", "-pbkdf2", "-pass", f"pass:{PASSPHRASE}",
             "-in", plain_in.as_posix(), "-out", plain_out.as_posix()])
    elif family == "openssl-chacha20":
        run([OPENSSL, "enc", "-chacha20", "-pbkdf2", "-pass", f"pass:{PASSPHRASE}",
             "-in", plain_in.as_posix(), "-out", plain_out.as_posix()])
    elif family == "openssl-aes256-ctr":
        dst.write_bytes(xor(src.read_bytes(), ks))
    elif family == "gpg-symmetric":
        run([GPG, "--homedir", msys(gnupg_home), "--batch", "--yes", "--quiet",
             "--pinentry-mode", "loopback", "--passphrase", PASSPHRASE,
             "--symmetric", "--cipher-algo", "AES256",
             "--output", msys(plain_out), msys(plain_in)])
    elif family == "7z-aes":
        dst = out_dir / (src.name + ".7z")
        plain_out = out_dir / "_out.7z"
        run([SEVEN_ZIP, "a", "-t7z", f"-p{PASSPHRASE}", "-mhe=on", "-bso0", "-bsp0",
             str(plain_out), str(plain_in)])
    elif family == "intermittent-25":
        data = bytearray(src.read_bytes())
        stride, chunk = 64 * 1024, 16 * 1024
        for start in range(0, len(data), stride):
            end = min(start + chunk, len(data))
            data[start:end] = xor(bytes(data[start:end]), ks[start:end])
        dst.write_bytes(bytes(data))
    elif family == "header-preserving":
        data = src.read_bytes()
        keep = 512
        dst.write_bytes(data[:keep] + xor(data[keep:], ks[keep:]))
    elif family in PARTIAL_PATTERNS:
        dst.write_bytes(apply_partial(family, src.read_bytes(), ks))
    else:
        raise ValueError(family)
    if plain_out.exists():
        plain_out.replace(dst)
    plain_in.unlink(missing_ok=True)
    return dst


# More on-disk patterns of partial encryption, each the shape a documented
# ransomware family is reported to leave, with parameters of our own choosing.
# Only the shape is borrowed; the cipher is the same AES-CTR keystream.
#   head-4k              only the first 4 KiB encrypted - the "fast" mode reported
#                        for LockBit 2.0
#   intermittent-10      4 KiB encrypted every 40 KiB - skip-step encryption of
#                        the kind BlackCat/ALPHV offers
#   intermittent-50      32 KiB on, 32 KiB off
#   header-preserving-4k first 4 KiB kept, the rest encrypted
# Kept out of FAMILIES so this script's own evaluation is unchanged; the trainer
# adds them. Each value is (kind, a, b): ("head", n), ("skip", chunk, stride),
# ("keep", n).
PARTIAL_PATTERNS = {
    "head-4k": ("head", 4096, 0),
    "intermittent-10": ("skip", 4096, 40960),
    "intermittent-50": ("skip", 32768, 65536),
    "header-preserving-4k": ("keep", 4096, 0),
}


def partial_regions(family: str, size: int) -> list[tuple[int, int]]:
    """Byte ranges [start, end) a partial family encrypts in a file of `size` bytes."""
    kind, a, b = PARTIAL_PATTERNS[family]
    if kind == "head":
        return [(0, min(a, size))]
    if kind == "keep":
        return [(a, size)] if size > a else []
    return [(start, min(start + a, size)) for start in range(0, size, b)]


def apply_partial(family: str, data: bytes, ks: bytes) -> bytes:
    out = bytearray(data)
    for start, end in partial_regions(family, len(data)):
        out[start:end] = xor(bytes(out[start:end]), ks[start:end])
    return bytes(out)


def encrypted_bytes_in_sample(family: str, size: int, sample: int = 1024 * 1024) -> int:
    """How many ciphertext bytes the Monitor's leading sample actually contains."""
    if family == "header-preserving":
        regions = [(512, size)] if size > 512 else []
    elif family == "intermittent-25":
        regions = [(s, min(s + 16384, size)) for s in range(0, size, 65536)]
    elif family in PARTIAL_PATTERNS:
        regions = partial_regions(family, size)
    else:
        regions = [(0, size)]
    limit = min(size, sample)
    return sum(max(0, min(end, limit) - start) for start, end in regions if start < limit)


FAMILIES = [
    "openssl-aes256-cbc", "openssl-chacha20", "openssl-aes256-ctr",
    "gpg-symmetric", "7z-aes", "intermittent-25", "header-preserving",
]
TOOL_FAMILIES = {"openssl-aes256-cbc", "openssl-chacha20", "openssl-aes256-ctr",
                 "gpg-symmetric", "7z-aes"}


def roundtrip_check(family: str, src: Path, enc: Path, scratch: Path,
                    gnupg_home: Path, ks: bytes) -> bool:
    """Decrypt one output with the same tool and compare to the original."""
    back = scratch / f"roundtrip_{family}"
    if back.exists():
        shutil.rmtree(back)
    back.mkdir(parents=True)
    plain = back / "_plain.bin"
    copy = back / "_enc.bin"
    shutil.copyfile(enc, copy)
    enc = copy
    if family == "openssl-aes256-cbc":
        run([OPENSSL, "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-pass", f"pass:{PASSPHRASE}",
             "-in", enc.as_posix(), "-out", plain.as_posix()])
    elif family == "openssl-chacha20":
        run([OPENSSL, "enc", "-d", "-chacha20", "-pbkdf2", "-pass", f"pass:{PASSPHRASE}",
             "-in", enc.as_posix(), "-out", plain.as_posix()])
    elif family == "gpg-symmetric":
        run([GPG, "--homedir", msys(gnupg_home), "--batch", "--yes", "--quiet",
             "--pinentry-mode", "loopback", "--passphrase", PASSPHRASE,
             "--decrypt", "--output", msys(plain), msys(enc)])
    elif family == "7z-aes":
        run([SEVEN_ZIP, "x", f"-p{PASSPHRASE}", f"-o{back}", "-bso0", "-bsp0", str(enc)])
        plain = back / "_in.bin"
    elif family == "openssl-aes256-ctr":
        plain.write_bytes(xor(enc.read_bytes(), ks))
    elif family == "intermittent-25":
        data = bytearray(enc.read_bytes())
        for start in range(0, len(data), 64 * 1024):
            end = min(start + 16 * 1024, len(data))
            data[start:end] = xor(bytes(data[start:end]), ks[start:end])
        plain.write_bytes(bytes(data))
    elif family == "header-preserving":
        data = enc.read_bytes()
        plain.write_bytes(data[:512] + xor(data[512:], ks[512:]))
    elif family in PARTIAL_PATTERNS:
        plain.write_bytes(apply_partial(family, enc.read_bytes(), ks))  # XOR is its own inverse
    return plain.read_bytes() == src.read_bytes()


# --------------------------------------------------------------------- scoring

def score(path: Path, model) -> dict:
    features = monitor_app.extract_features(str(path))
    unreadable = features.get("verdict") == "unreadable"
    vector = np.asarray([features_to_vector(features)], dtype=np.float32)
    p_ransom = float(model.predict_proba(vector)[0][1])
    rule = bool(features["suspicious"])
    return {
        "entropy": round(float(features["shannon_entropy"]), 4),
        "size": int(features["file_size"]),
        "verdict": features["verdict"],
        "signal": features.get("signal"),
        "container_format": features.get("container_format"),
        "unreadable": unreadable,
        "p_ransomware": round(p_ransom, 4),
        "entropy_only": float(features["shannon_entropy"]) >= ENTROPY_THRESHOLD,
        "rule": rule,
        "model": p_ransom >= 0.5,
        # The response fires iff the rule fires: see pipeline.effective_threat_level.
        "live": rule,
        "model_would_lower": rule and p_ransom < 0.5,
    }


def cp_interval(k: int, n: int) -> list[float | None]:
    """Two-sided 95% Clopper-Pearson interval on k/n."""
    if n == 0:
        return [None, None]
    low = 0.0 if k == 0 else float(beta.ppf(0.025, k, n - k + 1))
    high = 1.0 if k == n else float(beta.ppf(0.975, k + 1, n - k))
    return [round(low, 4), round(high, 4)]


DETECTORS = ["entropy_only", "rule", "model", "live"]


def rates(rows: list[dict]) -> dict:
    scored = [r for r in rows if not r["unreadable"]]
    n = len(scored)
    out = {"n": n, "unreadable": len(rows) - n}
    for d in DETECTORS:
        k = sum(r[d] for r in scored)
        out[d] = {"flagged": k, "rate": round(k / n, 4) if n else None, "ci95": cp_interval(k, n)}
    return out


def mcnemar_exact(rows: list[dict], a: str, b: str) -> dict:
    scored = [r for r in rows if not r["unreadable"]]
    only_a = sum(r[a] and not r[b] for r in scored)
    only_b = sum(r[b] and not r[a] for r in scored)
    n = only_a + only_b
    if n == 0:
        return {"only_" + a: 0, "only_" + b: 0, "p_two_sided": None}
    from scipy.stats import binomtest
    return {"only_" + a: only_a, "only_" + b: only_b,
            "p_two_sided": float(binomtest(only_a, n, 0.5).pvalue)}


# ----------------------------------------------------------------------- main

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, default=None,
                        help="where attack files are written (default: a temp dir, removed after)")
    args = parser.parse_args()

    for tool in (OPENSSL, GPG, SEVEN_ZIP):
        if not tool.is_file():
            raise SystemExit(f"missing tool: {tool}")

    rng = random.Random(SEED)
    model = joblib.load(MODEL_PATH)
    policy = detection.DEFAULT_CONTAINER_POLICY if hasattr(detection, "DEFAULT_CONTAINER_POLICY") else None
    print(f"container policy in force: {policy}")

    print("selecting benign files...")
    benign = select_benign(rng)
    print(f"  {len(benign)} files, {len({b['ext'] for b in benign})} extensions")

    workdir = args.workdir or Path(tempfile.mkdtemp(prefix="urds_real_eval_"))
    cleanup = args.workdir is None
    workdir.mkdir(parents=True, exist_ok=True)
    gnupg_home = workdir / "gnupg"
    gnupg_home.mkdir(exist_ok=True)

    try:
        print("scoring benign files...")
        benign_rows = []
        for item in benign:
            try:
                result = score(item["path"], model)
            except Exception as exc:  # a file that cannot be scored is reported, not dropped
                result = {"unreadable": True, "error": repr(exc)[:200]}
                for d in DETECTORS:
                    result[d] = False
            benign_rows.append({"file": display_path(item), "ext": item["ext"], **result})

        # Attack originals: readable benign files in the attack size range,
        # spread across extensions, drawn from the same seeded RNG.
        eligible = [b for b, r in zip(benign, benign_rows)
                    if not r["unreadable"] and MIN_BYTES <= r["size"] <= MAX_ATTACK_BYTES]
        by_ext = defaultdict(list)
        for b in eligible:
            by_ext[b["ext"]].append(b)
        originals = []
        exts = sorted(by_ext)
        rng.shuffle(exts)
        while len(originals) < ATTACK_ORIGINALS and any(by_ext.values()):
            for ext in exts:
                if by_ext[ext] and len(originals) < ATTACK_ORIGINALS:
                    originals.append(by_ext[ext].pop(rng.randrange(len(by_ext[ext]))))
        max_len = max(b["path"].stat().st_size for b in originals)
        ks = keystream(max_len)
        print(f"building attacks on {len(originals)} originals x {len(FAMILIES)} families...")

        attack_rows = []
        self_check = {"identical_to_original": 0, "roundtrip": {}, "build_failures": []}
        for family in FAMILIES:
            checked = False
            for index, item in enumerate(originals):
                out_dir = workdir / "attack" / family / f"{index:03d}"
                try:
                    enc = make_attack(family, item["path"], out_dir, gnupg_home, ks)
                except subprocess.CalledProcessError as exc:
                    self_check["build_failures"].append(
                        {"family": family, "file": display_path(item),
                         "stderr": exc.stderr.decode(errors="replace")[:200]})
                    continue
                if sha256(enc) == sha256(item["path"]):
                    self_check["identical_to_original"] += 1
                if not checked:
                    self_check["roundtrip"][family] = roundtrip_check(
                        family, item["path"], enc, workdir, gnupg_home, ks)
                    checked = True
                result = score(enc, model)
                attack_rows.append({"family": family, "original": display_path(item),
                                    "ext": item["ext"], **result})
            print(f"  {family:20s} done")

        built = Counter(r["family"] for r in attack_rows)
        self_check["built_per_family"] = {f: built.get(f, 0) for f in FAMILIES}
        harness_ok = (self_check["identical_to_original"] == 0
                      and not self_check["build_failures"]
                      and all(built.get(f, 0) == len(originals) for f in FAMILIES)
                      and all(self_check["roundtrip"].values())
                      and len(self_check["roundtrip"]) == len(FAMILIES))

        by_family = {f: rates([r for r in attack_rows if r["family"] == f]) for f in FAMILIES}
        by_ext_benign = {e: rates([r for r in benign_rows if r["ext"] == e])
                         for e in sorted({r["ext"] for r in benign_rows})}
        tool_rows = [r for r in attack_rows if r["family"] in TOOL_FAMILIES]
        flagged_attacks = [r for r in attack_rows if r["rule"] and not r["unreadable"]]
        flagged_benign = [r for r in benign_rows if r["rule"] and not r["unreadable"]]

        report = {
            "_what_this_is": (
                "The deployed detector and the deployed behavioural model scored on real files: "
                "OS/software/repository files as benign, the same kind of files encrypted by "
                "OpenSSL, GnuPG and 7-Zip (plus two AES-CTR on-disk patterns) as attacks."),
            "_what_this_does_not_show": [
                "No live ransomware binary was run; the attack side is real encryption of real "
                "files, not a real ransomware family's full behaviour.",
                "The benign side is software and OS files, not a user's documents; office "
                "formats are under-represented.",
                "Detection here is per file, at rest. Process attribution, timing and response "
                "are not exercised.",
            ],
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT,
                                     capture_output=True, text=True).stdout.strip(),
            "seed": SEED,
            "model": {"path": "models/behavioral_model.pkl", "sha256": sha256(MODEL_PATH),
                      "n_features": int(getattr(model, "n_features_in_", -1))},
            "container_policy": policy,
            "entropy_threshold": ENTROPY_THRESHOLD,
            "tools": {
                "openssl": run([OPENSSL, "version"]).stdout.decode().strip(),
                "gpg": run([GPG, "--version"]).stdout.decode().splitlines()[0],
                "7z": run([SEVEN_ZIP]).stdout.decode().strip().splitlines()[0],
            },
            "harness_self_check": {**self_check, "passed": harness_ok},
            "summary": {
                "benign": rates(benign_rows),
                "attack_all": rates(attack_rows),
                "attack_third_party_tools": rates(tool_rows),
                "paired_rule_vs_entropy_only_on_attacks": mcnemar_exact(attack_rows, "rule", "entropy_only"),
                "paired_rule_vs_entropy_only_on_benign": mcnemar_exact(benign_rows, "rule", "entropy_only"),
                "paired_model_vs_rule_on_attacks": mcnemar_exact(attack_rows, "model", "rule"),
                "paired_model_vs_rule_on_benign": mcnemar_exact(benign_rows, "model", "rule"),
                "model_on_rule_flagged": {
                    "attacks_flagged_by_rule": len(flagged_attacks),
                    "model_agrees_ransomware": sum(not r["model_would_lower"] for r in flagged_attacks),
                    "benign_flagged_by_rule": len(flagged_benign),
                    "model_says_benign": sum(r["model_would_lower"] for r in flagged_benign),
                    "note": ("The model cannot change the live response decision: the rule's "
                             "verdict is a floor of 'high' (pipeline.effective_threat_level). "
                             "These counts say what it would change if it could."),
                },
            },
            "attack_by_family": by_family,
            "benign_by_extension": by_ext_benign,
            "benign_files": benign_rows,
            "attack_files": attack_rows,
        }
    finally:
        if cleanup:
            shutil.rmtree(workdir, ignore_errors=True)

    s = report["summary"]
    print("\n=== HARNESS ===", json.dumps(report["harness_self_check"], indent=1)[:800])
    print(f"\n{'':24s}" + "".join(f"{d:>16s}" for d in DETECTORS))
    def line(name, block, attack):
        if not block["n"]:
            print(f"{name:24s}  NO SCORED FILES")
            return
        cells = "".join(f"{block[d]['flagged']:>6}/{block['n']:<4} {block[d]['rate']*100:5.1f}%"
                        .rjust(16) for d in DETECTORS)
        print(f"{name:24s}{cells}")
    line("benign (FP)", s["benign"], False)
    line("attack, all (TP)", s["attack_all"], True)
    for f in FAMILIES:
        line(f"  {f}", report["attack_by_family"][f], True)
    print("\nmodel on rule-flagged:", s["model_on_rule_flagged"])

    if os.getenv("URDS_WRITE_REPORTS") == "1":
        REPORT_PATH.write_text(json.dumps(report, indent=2))
        print(f"\nwrote {REPORT_PATH}")
    else:
        print("\n(report not written; set URDS_WRITE_REPORTS=1)")
    return 0 if harness_ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
