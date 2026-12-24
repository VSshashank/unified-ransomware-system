r"""False positives on twelve workloads that were never used in development.

The nine workloads in benign_soak.py found the false positives that were then
fixed, so repeating them confirms the fixes and says nothing about unseen work.
None of those nine is used here. The list was written before anything was run,
nothing in the detector was changed after, and every result is reported.

  default   run each workload in a temporary folder and score every file it
            leaves with the shipped rule and model. No rights needed. The agent
            never suspends without a flagged file, so zero flags means zero
            suspensions; a flag is not yet a suspension.
  --live N  Administrator. Hand the same workloads to benign_soak.py's harness
            for N minutes inside the protected path with URDSAgent running.
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PYEXT = shutil.which("python")  # the user's Python, which has the libraries below

PRE = "import sys,random,pathlib\nw=pathlib.Path(sys.argv[1]);r=random.Random(5)\n"

IMAGE = PRE + """
import numpy as np
from PIL import Image, ImageFilter
g = np.random.default_rng(3)
for i in range(8):
    a = (g.random((60, 80, 3)) * 255).astype('uint8')
    im = Image.fromarray(a).resize((1600, 1200)).filter(ImageFilter.GaussianBlur(2))
    im.save(w / f'photo_{i}EXT', OPTS)
"""

PLOTS = PRE + """
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as p
for i in range(6):
    p.figure(); p.plot([r.random() for _ in range(900)])
    for e in ('png', 'svg', 'pdf'): p.savefig(w / f'fig{i}.{e}')
    p.close()
"""

PARQUET = PRE + """
import numpy as np, pandas as pd
g = np.random.default_rng(4)
d = pd.DataFrame({'id': range(200000), 'v': g.normal(size=200000), 'c': g.choice(list('abcdef'), 200000)})
for c in ('snappy', 'zstd'):
    for i in range(4): d.sample(50000, random_state=i).to_parquet(w / f'part_{i}.{c}.parquet', compression=c)
"""

ARRAYS = PRE + """
import numpy as np
g = np.random.default_rng(6)
for i in range(6):
    a = g.normal(size=(500, 200)).astype('f4')
    np.save(w / f'a{i}.npy', a); np.savez_compressed(w / f'a{i}.npz', a)
"""

SQLITE = PRE + """
import sqlite3
c = sqlite3.connect(w / 'app.db'); c.execute('create table if not exists t(a,b,c)')
for k in range(30):
    with c: c.executemany('insert into t values(?,?,?)', [(i, r.random(), 'x' * r.randint(5, 60)) for i in range(2000)])
"""

LOGS = PRE + """
for i in range(20):
    (w / f'app_{i}.log').write_text(''.join(
        f'2026-12-{r.randint(1,24):02d} INFO req={r.getrandbits(48):x} ms={r.randint(1,900)}\\n' for _ in range(6000)))
"""

JAVA = PRE + """
d = w / 'src'; d.mkdir(exist_ok=True)
for i in range(60):
    body = ' '.join(f'public int m{j}(int x){{return x*{j}+{i};}}' for j in range(80))
    (d / f'C{i}.java').write_text(f'public class C{i} {{ {body} }}')
"""

NODE = """
const fs = require('fs'), z = require('zlib'), p = process.argv[1] + '/';
for (let i = 0; i < 20; i++) {
  let s = '';
  for (let j = 0; j < 4000; j++) s += `function f${i}_${j}(a){return a*${(j * 7919 + i) % 9973}}\\n`;
  fs.writeFileSync(p + `chunk${i}.js`, s);
  fs.writeFileSync(p + `chunk${i}.js.gz`, z.gzipSync(s));
  fs.writeFileSync(p + `chunk${i}.js.br`, z.brotliCompressSync(s));
}
"""


def py(code):
    return lambda w, t: [[PYEXT, "-c", code, str(w)]]


def image(ext, opts):
    return py(IMAGE.replace("EXT", ext).replace("OPTS", opts))


def prepared(code, w):
    subprocess.run([PYEXT, "-c", code, str(w)], check=True)


def rotate(tool):
    def build(w, t):
        prepared(LOGS, w)
        return [[t[tool], "-f", *map(str, sorted(w.glob("app_*.log")))]]
    return build


def javac(w, t):
    prepared(JAVA, w)
    return [[t["javac"], "-d", str(w / "classes"), *map(str, (w / "src").glob("*.java"))]]


def pszip(w, t):
    prepared(LOGS, w)
    return [["powershell", "-NoProfile", "-Command",
             f"Compress-Archive -Path '{w}\\app_*.log' -DestinationPath '{w}\\logs.zip' -Force"]]


WORK = [
    ("jpeg-export", "Pillow exports JPEG photographs", image(".jpg", "quality=88")),
    ("webp-export", "Pillow exports WebP images", image(".webp", "quality=88")),
    ("tiff-lzw-export", "Pillow exports LZW TIFF scans", image(".tif", "compression='tiff_lzw'")),
    ("plot-report", "Matplotlib writes PNG, SVG and PDF figures", py(PLOTS)),
    ("parquet-etl", "pandas writes Snappy and Zstandard Parquet", py(PARQUET)),
    ("numpy-arrays", "NumPy saves raw and compressed float arrays", py(ARRAYS)),
    ("sqlite-app", "SQLite application database under transactions", py(SQLITE)),
    ("web-build", "Node writes JavaScript with gzip and Brotli copies",
     lambda w, t: [[t["node"], "-e", NODE, str(w)]]),
    ("log-rotate-gzip", "GNU gzip rotates logs in place", rotate("gzip")),
    ("log-rotate-bzip2", "bzip2 rotates logs in place", rotate("bzip2")),
    ("java-compile", "javac compiles sixty classes", javac),
    ("powershell-zip", "Compress-Archive zips a log folder", pszip),
]
TOOLS = {k: shutil.which(k) for k in ("node", "javac")}
for name, exe in {"gzip": r"C:\Program Files\Git\usr\bin\gzip.exe",
                  "bzip2": r"C:\Program Files\Git\mingw64\bin\bzip2.exe"}.items():
    TOOLS[name] = exe if Path(exe).is_file() else None


def offline(out: Path, model_path: Path) -> int:
    import joblib
    import numpy as np

    import eval_live_model_real_files as ev

    model = joblib.load(model_path)
    model.set_params(n_jobs=1)
    report = []
    for key, what, build in WORK:
        with tempfile.TemporaryDirectory(prefix="urds_wl_", ignore_cleanup_errors=True) as tmp:
            w = Path(tmp).resolve()
            err = ""
            for cmd in build(w, TOOLS):
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                if r.returncode:
                    err = r.stderr[-300:]
            files = [f for f in w.rglob("*") if f.is_file()]
            rule, mod, top = Counter(), Counter(), {}
            for f in files:
                x = ev.monitor_app.extract_features(str(f))
                p = float(model.predict_proba(np.asarray([ev.features_to_vector(x)], np.float32))[0, 1])
                rule[f.suffix] += bool(x["suspicious"])
                mod[f.suffix] += p >= .5
                top[f.suffix] = max(top.get(f.suffix, 0), round(p, 3))
            report.append({"key": key, "what": what, "files": len(files), "error": err,
                           "by_ext": dict(Counter(f.suffix for f in files)),
                           "rule_flags": sum(rule.values()), "model_flags": sum(mod.values()),
                           "rule_by_ext": {k: int(v) for k, v in rule.items() if v},
                           "model_by_ext": {k: int(v) for k, v in mod.items() if v}, "max_p": top})
            print(json.dumps(report[-1]))
    totals = {k: int(sum(r[k] for r in report)) for k in ("files", "rule_flags", "model_flags")}
    totals["workloads"] = len(report)
    totals["workloads_without_rule_flags"] = sum(not r["rule_flags"] for r in report)
    print(totals)
    out.write_text(json.dumps({"design": __doc__, "totals": totals, "workloads": report}, indent=1, default=int))
    return 0


def live(minutes: float, out: Path) -> int:
    import benign_soak as bs

    def wrap(key, build):
        def make(w, t):
            d = w / key
            if d.exists():
                bs._force_rmtree(d)
            d.mkdir(parents=True)
            return build(d, t)
        return make

    bs.CORPUS = [bs.Workload(k, what, wrap(k, b)) for k, what, b in WORK]
    bs.find_tools = lambda: dict(TOOLS)
    bs.NOT_INSTALLED = {}
    return bs.main(["--minutes", str(minutes), "--write-report", "--report", str(out)])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", type=float)
    ap.add_argument("--model", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    sys.exit(live(a.live, a.out.resolve()) if a.live else offline(a.out, a.model))
