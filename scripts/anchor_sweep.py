"""The 28 tamper cases of tamper_sweep.py, scored with and without a witness.

Same shapes, same positions, same 40-block chains. Two commitment intervals: 1
(every block) and 8. For 8 the sweep also runs on a 44-block chain, where the
last four blocks fall after the last commitment, because a sweep whose chain
length is a multiple of the interval would hide the window. Also times appends.
"""
import json, os, statistics, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tamper_sweep as ts
from anchor import Anchor, Witness, verify_against_witness
from hash_chain import HashChainLedger

def build(tmp, n, interval):
    w = Witness(str(tmp / "w.jsonl")); db = tmp / "l.db"
    led = HashChainLedger(str(db), anchor=Anchor(w.commit, "h", interval))
    for i in range(n):
        led.add_block("file_event", {"file_path": f"C:/data/report_{i}.docx", "verdict": "benign", "entropy": 4.2})
    led.close(); return db, w

def sweep(n, interval):
    cases = []
    for klass, shapes in (("in_place", ts.IN_PLACE_SHAPES), ("structural", ts.STRUCTURAL_SHAPES)):
        for name, shape in shapes.items():
            for label, bid in ts.positions(n).items():
                if name == "append_forged_block" and label != "last": continue
                with tempfile.TemporaryDirectory() as d:
                    db, w = build(Path(d), n, interval)
                    led = HashChainLedger(str(db)); before = verify_against_witness(led, w.receipts("h"), w.public_key); led.close()
                    assert before["valid"]
                    shape(db, bid)
                    led = HashChainLedger(str(db)); r = verify_against_witness(led, w.receipts("h"), w.public_key); led.close()
                    cases.append({"shape": name, "position": label, "class": ts.classify(name, label, klass),
                                  "chain_alone_detects": not r["chain_valid"], "with_witness_detects": not r["valid"],
                                  "unanchored_tail_before": before["unanchored_tail"], "unanchored_tail_after": r["unanchored_tail"]})
    def tally(c): return {"n": len(c), "chain_alone": sum(x["chain_alone_detects"] for x in c), "with_witness": sum(x["with_witness_detects"] for x in c)}
    return {"chain_length": n, "interval": interval, "in_place": tally([c for c in cases if c["class"] == "in_place"]),
            "structural": tally([c for c in cases if c["class"] == "structural"]),
            "missed_with_witness": [f'{c["shape"]}@{c["position"]}' for c in cases if not c["with_witness_detects"]], "cases": cases}

def latency(interval, n=400):
    with tempfile.TemporaryDirectory() as d:
        w = Witness(str(Path(d) / "w.jsonl"))
        led = HashChainLedger(str(Path(d) / "l.db"), anchor=Anchor(w.commit, "h", interval) if interval else None)
        t = []
        for i in range(n):
            s = time.perf_counter(); led.add_block("file_event", {"n": i}); t.append((time.perf_counter() - s) * 1000)
        led.close()
    return {"median_ms": round(statistics.median(t), 2), "p95_ms": round(sorted(t)[int(.95 * n)], 2), "mean_ms": round(statistics.mean(t), 2)}

out = {"witness": "local process standing in for a second machine; network cost not included",
       "sweeps": [sweep(40, 1), sweep(40, 8), sweep(44, 8)],
       "append_latency": {"no_anchor": latency(0), "interval_8": latency(8), "interval_1": latency(1)}}
Path(ts.REPORTS / "anchor_sweep.json").write_text(json.dumps(out, indent=1))
for s in out["sweeps"]: print({k: v for k, v in s.items() if k != "cases"})
print(out["append_latency"])
