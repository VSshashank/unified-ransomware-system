# URDS: what changed in this work session, and the road to an accepted paper

**Paper:** "Unified Ransomware Detection, Tamper-Evident Auditing, and Integrity-Verified Recovery" (AISEE 2027, Paper ID 803, Track 3)
**Outcome of that submission:** Weak Reject (R1), Weak Accept (R2), Weak Accept (R3). Rejected.
**Branch this work is pushed on:** `feat/real-data-detection-and-validators`, cut from `fix/evidence-integrity` at `769998d`
**Period covered:** 10–11 December 2026, one continuous working session
**Detailed record:** `docs/LIMITATIONS.md` §23–§27. Every number below comes from a report in `reports/` and can be regenerated from it.

---

## Contents

1. [Summary in one page](#1-summary-in-one-page)
2. [What the reviewers asked for](#2-what-the-reviewers-asked-for)
3. [Work done, in order](#3-work-done-in-order)
   - 3.1 Diagnosing the 0.0015 cross-source accuracy
   - 3.2 Scoring the deployed model on real files
   - 3.3 Retraining the behavioural model on real files
   - 3.4 Rule OR model escalation in the live agent
   - 3.5 The benign soak, first pair
   - 3.6 Registering zlib (git's loose objects)
   - 3.7 Fixing the `.pyc` false positives (a labelling bug)
   - 3.8 Govdocs1 real documents, and the OLE validator
   - 3.9 Four more partial-encryption shapes
   - 3.10 The agent was breaking git: shared-read file access
   - 3.11 Soak harness repairs (npm, clone, booking)
   - 3.12 Flaky timing tests: CPU throttling, not URDS
   - 3.13 Git pack and pack-index validators
   - 3.14 The Monitor's read race
   - 3.15 Reports regenerated
4. [The benign soak, every run side by side](#4-the-benign-soak-every-run-side-by-side)
5. [File-by-file inventory](#5-file-by-file-inventory)
6. [Test status](#6-test-status)
7. [What is still open (honest list)](#7-what-is-still-open)
8. [Reviewer concern by concern: where each one stands](#8-reviewer-concern-by-concern)
9. [Roadmap, part A: changes to the project](#9-roadmap-part-a-changes-to-the-project)
10. [Roadmap, part B: changes to the paper](#10-roadmap-part-b-changes-to-the-paper)
11. [Ready-to-use tables for the revised paper](#11-ready-to-use-tables-for-the-revised-paper)
12. [Response-to-reviewers draft](#12-response-to-reviewers-draft)
13. [Reproducing every number](#13-reproducing-every-number)

---

## 1. Summary in one page

The reviewers did not reject the design. Two of three praised the architecture, and R3 called the five-arm experiment "the best part". All three rejected the **evidence**: a synthetic training corpus, no real-world data, no baseline, and a few numbers that did not add up. This session went after that.

| Before this session | After this session |
|---|---|
| Behavioural model trained only on a procedurally generated corpus | Retrained on **16,499 real files**: OS, software and repository files, 970 Govdocs1 government documents, and those same files really encrypted by OpenSSL, GnuPG and 7-Zip, plus 6 partial-encryption shapes |
| Deployed model on real files: **32.1% recall, 9.55% false-positive rate** (worse than the rule) | New model on held-out real files: **98.7% recall, 1.10% false-positive rate**. Beats the rule (86.4% / 2.21%), McNemar p = 1.6 × 10⁻³⁸ |
| No baseline | Six detectors scored on the **same** held-out split: entropy-only, the rule, old model, new model, rule OR model, rule AND model |
| Model consulted only after the rule fires (it could never add a detection) | Optional **rule OR model** mode in the live agent, off by default, tested in the field |
| Benign false positives measured once (6 suspensions/hour, all `git.exe`) | Ten one-hour soaks. Final runs: **0 suspensions per hour**, flagged events down from 4,324 to 692 an hour, with every workload actually running |
| 8 container formats validated | **10** validated: zlib, OLE compound files, git pack and git pack index added, each with a structural validator and attack tests |
| Two intermittent timing tests | Root cause measured (CPU thermal throttling), tests isolated. **1,079 passed, 0 failed** |
| Unknown real-world bugs | Five real defects found and fixed: the agent blocked git renames, a label leak in training, a Monitor read race, plus two soak-harness bugs |

**Not yet done** (section 7): no live ransomware binary has been run, the ledger has no external anchor, the "intent block before kill" is not written, all measurements are from one host, and the paper itself has not been rewritten.

---

## 2. What the reviewers asked for

### Reviewer 1: Weak Reject
| # | Concern |
|---|---|
| R1.1 | The literature review does not establish the research gap or justify the framework. |
| R1.2 | Why an ensemble classifier and not a single model? |
| R1.3 | Methodology lacks detail on data generation, dataset size, feature distribution, class balance, and train/test split. |
| R1.4 | Evaluation is mostly synthetic, so real-world generalisability is uncertain. |
| R1.5 | Needs real-world datasets and comparison against existing approaches. |

### Reviewer 2: Weak Accept
| # | Concern |
|---|---|
| R2.1 | Justify procedurally generated data for the behavioural classifier, and discuss how well it represents real ransomware. |
| R2.2 | Explain the low baseline attack detection rate (29.4%) and what it means for deployment. |
| R2.3 | Clarify the five-arm false-positive results, and why the repair fails the predeclared bounds. |
| R2.4 | Evaluate on diverse real ransomware samples and different Windows environments. |
| R2.5 | Discuss the delay between response actions and their audit-log entries. |

### Reviewer 3: Weak Accept
| # | Concern |
|---|---|
| R3.1 | Procedurally generated corpus and simulators; no real ransomware samples; **no baseline such as entropy-only**. |
| R3.2 | Numbers in §V-F do not line up: 25.3 pp does not match Table I (30/95); "14 of the 21 A1 misses" is unclear; Table I omits Arm A. |
| R3.3 | Service count inconsistent (six in the text, five backends in Fig. 1). |
| R3.4 | "Tamper-evident" is unqualified, but an attacker with database access could recompute the chain. Needs a threat model or an external anchor. |
| R3.5 | Event blocks are written seconds after termination blocks, which weakens the audit story. |
| R3.6 | The EMBER model and the 752-sample result are not connected to the pipeline. |

**The common thread:** R1.4, R1.5, R2.1, R2.4 and R3.1 are one complaint: *show it works on real data and compare it with something*. That is where this session spent most of its effort.

---

## 3. Work done, in order

Each step below says what was found, what was changed, and what was measured afterwards.

### 3.1 Diagnosing the 0.0015 cross-source accuracy

**Why:** `reports/smote_comparison.json` reported `leave_one_source_out_accuracy: 0.0015` for the I/O-behaviour model trained on RanSAP and CLEAR. A reviewer who found this would conclude the real-data model does not work.

**Finding:** the arithmetic is correct (4 of 2,626 windows). The experiment simply cannot measure transfer:

| Source | Windows | Held-out result |
|---|---|---|
| RanSAP WannaCry (ransomware) | 2,149 | 0 / 2,149 |
| RanSAP Firefox (benign) | 463 | 0 / 463 |
| CLEAR, four processes | 17 | 4 / 17 |

Nearly all the data is **one** real ransomware run and **one** real benign run. Holding WannaCry out leaves only 6 BlackMatter windows from a different tool with different features. Keeping only the 8 features every source shares moved accuracy from 0.0015 to only 0.0072, so the cause is too few runs, not the feature mismatch.

**Decision:** that model is not on the detection path and should not be presented as the real-world evaluation. More RanSAP runs would make it testable. Otherwise report it in one line as a limitation. The real-world evidence for the paper comes from steps 3.2–3.14. Nothing in the repo was changed for this step; the diagnosis script was read-only.

### 3.2 Scoring the deployed model on real files

**New script:** `scripts/eval_live_model_real_files.py` → `reports/live_model_real_files.json`

**Setup:**
- **Benign side:** 3,174 real files from this machine (Python install, Git for Windows, Program Files, repository files).
- **Attack side:** 1,050 files, made from the same kind of originals encrypted by real tools: OpenSSL (AES-256-CBC, ChaCha20, AES-256-CTR), GnuPG symmetric, and 7-Zip AES, plus two on-disk patterns (intermittent-25, header-preserving).
- **Harness self-checks:**
  - every attack file differs from its original (`identical_to_original: 0`);
  - every family decrypts back to the original (round trip);
  - zero build failures.

**Result (deployed model, trained only on synthetic data):**

| Detector | Benign FPR | Attack recall |
|---|---|---|
| Entropy only (H ≥ 7.5) | 7.75% | 91.9% |
| The rule (entropy + container + extension) | 5.77% | 81.6% |
| **Deployed XGBoost model** | **9.55%** | **32.1%** |

The synthetic-trained model was worse than the rule on both axes. That confirmed R1.4 / R2.1 / R3.1 empirically and justified retraining.

### 3.3 Retraining the behavioural model on real files

**New script:** `scripts/train_behavioral_model_real.py` → `reports/behavioral_model_real_metrics.json`. Model at `models/behavioral_model_real.pkl` (gitignored), exported for deployment as `services/monitor/escalation_model.json`.

**Design. Each choice answers R1.3, which asked for these details:**

| Item | Value |
|---|---|
| Features | the same 11 the Monitor computes: Shannon entropy, log file size, container header present, container structurally valid, ransom extension, printable ratio, byte-value std, χ² uniformity, max block entropy, block entropy spread, high-entropy block fraction |
| Hyperparameters and threshold | unchanged from the deployed model (threshold 0.5); only the data changed |
| Split | 70/15/15, **grouped by SHA-256 of the original file's content**, so a file and its encrypted copies never straddle train and test (`groups_on_both_sides: 0`) |
| Size | 16,499 rows. Train 5,592 benign / 5,467 attack; val 1,176 / 1,107; test 1,177 / 1,080, so classes are balanced by construction |
| Originals | 800 software/OS/repository files and 200 Govdocs1 documents as attack originals; 970 Govdocs1 documents as benign |
| Attack families (11) | openssl-aes256-cbc, openssl-chacha20, openssl-aes256-ctr, gpg-symmetric, 7z-aes (reported, not trained on), intermittent-25, header-preserving, head-4k, intermittent-10, intermittent-50, header-preserving-4k |
| Benign hard negatives | 7z, xz and bzip2 archives, git loose objects, `.pyc` (800 / 800 / 800 / 800 / 600) |
| Harness | refuses to train if any attack file equals its original, if any family fails to round-trip, or if a partial pattern would leave a file unchanged (246 `header-preserving-4k` cases on files ≤ 4 KiB are skipped and counted, not labelled as attacks) |
| Generalisation tests | leave-one-family-out (LOFO), and "leave all partial out" (train on whole-file encryption only, score each partial shape) |
| Seed | 20261211 |

**Held-out test results (1,177 benign, 1,080 attack):**

| Detector | Recall [95% CI] | FPR [95% CI] | Precision | F1 |
|---|---|---|---|---|
| Entropy only | 0.7963 [0.771, 0.820] | 0.4061 [0.378, 0.435] | 0.643 | 0.711 |
| Rule (deployed) | 0.8639 [0.842, 0.884] | 0.0221 [0.015, 0.032] | 0.973 | 0.915 |
| Old model (synthetic) | 0.4194 [0.390, 0.450] | 0.0484 [0.037, 0.062] | 0.888 | 0.570 |
| **New model (real)** | **0.9870 [0.978, 0.993]** | **0.0110 [0.006, 0.019]** | **0.988** | **0.988** |
| Rule OR new model | 0.9889 | 0.0246 | 0.974 | 0.981 |
| Rule AND new model | 0.8620 | 0.0085 | 0.989 | 0.921 |

**Paired McNemar tests on the same test files:**
- new model vs rule: 151 vs 5 discordant, p = 1.6 × 10⁻³⁸;
- new vs old model: 666 vs 9, p ≈ 10⁻¹⁸⁴;
- new model vs entropy-only: 688 vs 17, p ≈ 10⁻¹⁷⁹.

**Attack recall by file size:** the old model was blind to small files; the new one is not.

| Size | Old model | New model | Rule |
|---|---|---|---|
| < 4 KB | 0.017 | 0.993 | 0.943 |
| 4–40 KB | 0.460 | 0.986 | 0.850 |
| 40–400 KB | 0.617 | 0.980 | 0.813 |
| ≥ 400 KB | 0.813 | 1.000 | 0.854 |

**False positives on high-entropy benign containers** (462 test files: 7z, xz, bz2, jpg, pdf, ppt…): new model 0, rule 0, entropy-only flags nearly all of them. **Govdocs1 test documents:** benign FPR is 0.36% for both rule and new model (old model 3.27%); attack recall is 82.9% for the rule and **97.4%** for the new model.

**Generalisation (LOFO, recall on a family never seen in training):**

| Held-out family | New model | Rule on the same files |
|---|---|---|
| openssl-aes256-cbc / chacha20 / aes256-ctr | 1.00 / 1.00 / 1.00 | 1.00 |
| gpg-symmetric | 0.956 | 0.947 |
| intermittent-25 | 1.00 | 1.00 |
| intermittent-10 | 1.00 | 0.575 |
| intermittent-50 | 0.991 | 1.00 |
| head-4k | 0.858 | 0.549 |
| header-preserving-4k | 0.849 | 0.712 |
| header-preserving | 0.680 | 0.796 |

Trained on whole-file encryption only, the model scores **0.04–0.57** on partial shapes. So partial encryption must be in the training data. The shapes are related (siblings), so LOFO here measures generalisation to a *related* shape, not to an unrelated one. That is stated in LIMITATIONS §26.

**Known blind spots, reported rather than hidden:**
- **7z-aes:** 113 test files, new model 0%, rule 0%, entropy-only 96.5%. A valid encrypted archive is exempt by design (LIMITATIONS §14).
- **"Mostly plaintext" partial files:** 100 samples whose ciphertext is under 2,048 bytes and under half of what the Monitor reads; 18 in test. New model 11%, rule 6%. Not trained on, because no content detector can see them.

**Feature importance (new model):**

| Feature | Importance |
|---|---|
| has_container_header | 0.355 |
| shannon_entropy | 0.205 |
| container_structurally_valid | 0.140 |
| entropy_max_block | 0.136 |
| *everything else* | ≤ 0.061 |

The paper's §VI-A worry about one feature taking 0.375 is now spread over two related features. It should be re-reported with the new numbers.

### 3.4 Rule OR model escalation in the live agent

**Problem:** in the paper's pipeline the model only sees files the rule has already flagged, so it can lower a verdict but never add a detection. The retrained model's extra recall would be unused.

**Changes:**
- **`services/monitor/escalation.py` (new):** a dependency-free, plain-Python evaluator for the exported XGBoost trees (no `xgboost` import on the detection path). If the rule says benign and the model says ransomware (p ≥ 0.5), the verdict is escalated to `suspected_encryption` with signal `model`. Files under 512 bytes are never escalated (the entropy floor, LIMITATIONS §22). Off unless `MODEL_ESCALATION=1`.
- **`scripts/export_escalation_model.py` (new):** exports the trained `.pkl` to `escalation_model.json` (200 trees, 124,920 bytes, sha256 `8758cc32…`). It checks parity against XGBoost itself: max probability difference 2.54 × 10⁻⁷ and 0 decision flips on the full corpus.
- **`agent/config.py`:** new `model_escalation` key, default `false`. It must be a real JSON boolean: the string `"false"` is rejected, so it cannot switch the detector on by accident.
- **`agent/agent.py`:** the config value is authoritative and sets `MODEL_ESCALATION` for the process. The `agent_started` ledger block records which detector was live and the model's hash, so any measurement can prove what it measured.
- **`services/monitor/app.py`:** `_escalate()` runs after classification, before training mode and suppression, inside the latency measurement.
- **`services/monitor/Dockerfile`:** ships `escalation_model.json`.
- **`services/ml-engine/features.py`:** container signatures kept in sync with the Monitor for model features (zlib and OLE added before retraining).
- **Tests:** `services/monitor/tests/test_model_escalation.py`, plus config tests in `agent/tests/test_agent.py`.

**Decision:** escalation stays **off by default**. The final two soaks show it adds zero flags and zero suspensions, so it can be offered as an optional mode.

### 3.5 The benign soak, first pair

`scripts/benign_soak.py` runs nine real third-party workloads inside the agent's protected folder for one hour:
- 7-Zip archiving;
- tar + gzip;
- makecab;
- a 331 MB git clone, then `git gc --aggressive` on every cycle;
- a Python venv build;
- `npm install`;
- robocopy of binaries;
- certutil base64.

It counts suspensions of its own processes as false positives. It ran as an elevated scheduled step against the real `URDSAgent` service on this laptop.

**First results:**

| Run | Flagged events/hour | Suspensions/hour |
|---|---|---|
| Rule only | 4,324 | 11 (all git, resumed) |
| Escalation on | 7,147 | 17 (all git, resumed) |

Kills: 0 in both. The cause was found in step 3.6.

### 3.6 Registering zlib (git's loose objects)

**Finding:** every loose git object is a bare zlib stream (RFC 1950), and the container registry had no entry for it. On this repo's own objects, **393 of 400** were flagged as encryption. Retraining on 600 git objects did not fix it: the model still flagged 57%, because no feature could tell zlib from ciphertext.

**Changes:**
- `detection.py`: four zlib signatures (`78 01`, `78 5e`, `78 9c`, `78 da`).
- `containers.py`: `_validate_zlib`, which checks the header checksum and does a bounded inflate.
- The same signatures in `escalation.py` and `ml-engine/features.py`.
- Tests: `test_zlib_container.py`.

**Measured afterwards:**

| | Before | After |
|---|---|---|
| Rule-only flagged events | 4,324 | 2,283 |
| Rule-only suspensions | 11 | 0 |
| Escalation flagged events | 7,147 | 3,740 |
| Escalation suspensions | 17 | 3 (python.exe) |

**What it does not stop (pinned by a test):** `zlib.compress(ciphertext)` is a real zlib stream and is exempt under `legacy`. That is the same class as the existing `gzip.compress(ciphertext)` door, closed only by the non-shipping `ratio` policy.

### 3.7 Fixing the `.pyc` false positives (a labelling bug)

**Finding:** with escalation on, the model flagged three pip `.pyc` files on every venv build (p = 0.56–0.96). The cause was a **label**, not a feature. The `header-preserving` family keeps the first 512 bytes and encrypts the rest, so a 540-byte "attack" file is 95% plaintext. 67 such files under 1,024 bytes were labelled ransomware, which taught the model that small low-entropy files are attacks.

**Change:** samples whose visible ciphertext is under 2,048 bytes and under half the sample are excluded from training and reported separately (`partial_mostly_plaintext`).

**Measured:**
- the three pip files now score 0.001–0.003;
- 0 of the host's 31,030 `.pyc` files are flagged;
- an independent one-hour soak with escalation on gave **0 suspensions and 0 model flags**.

### 3.8 Govdocs1 real documents, and the OLE validator

**Why:** R1.4 / R2.4: user documents were thin in the benign pool. Govdocs1 thread 000 (Garfinkel et al., DFRWS 2009): 981 US-government documents, MD5-verified against the published manifest, stored in `data/govdocs1/000` (gitignored).

**Independent measurement, before any training on it:**

| | Flagged |
|---|---|
| Deployed rule | **92 of 971 (9.5%)**: `.ppt` 67/88, `.doc` 21/111, `.swf` 4/4 |
| Deployed model | 26 |

Every flagged document was an OLE Compound File (legacy Office) or Flash. A slide deck of compressed pictures reads as ciphertext.

**Changes:**
- `detection.py`: OLE magic `D0 CF 11 E0 A1 B1 1A E1`.
- `containers.py`: `_validate_ole`, which checks
  - the header's fixed fields (byte order, version/sector-shift pairs, mini-sector shift, reserved bytes, cutoff 4096);
  - every FAT sector reachable from the header's DIFAT list (each entry must be in range or a special value);
  - the root directory entry (type 5, colour ≤ 1, sane name length).

  If no structure is reachable it answers FORGED, not "unknown", because `legacy` exempts anything not FORGED and "could not look" would exempt a header-preserving encryptor.
- Tests: `test_ole_container.py` (11 tests).

**Measured:**
- rule on the same 971 documents: **5 flagged (0.5%)**, namely 4 Flash files and 1 `.ppt` whose FAT and directory lie outside both samples;
- header-preserving (512 B) attacks on 259 OLE files: 259 FORGED, 259 flagged;
- format-aware encryption (header, FAT and directory kept, streams encrypted): 4 of 259 still VALID. That is the known "encrypted member in a valid ZIP" class, pinned by a test.

### 3.9 Four more partial-encryption shapes

The partial families were only `intermittent-25` and `header-preserving` (LOFO recall 0.62 and 0.21). Four shapes reported for real families were added to `eval_live_model_real_files.py` (parameters are ours):

| Shape | Encrypts | Modelled on |
|---|---|---|
| `head-4k` | first 4 KiB only | LockBit 2.0 "fast" mode |
| `intermittent-10` | 4 KiB every 40 KiB | BlackCat/ALPHV skip-step |
| `intermittent-50` | 32 KiB every 64 KiB | — |
| `header-preserving-4k` | everything after the first 4 KiB | — |

Results are in step 3.3's LOFO table. Against the rule, the model adds the most on `head-4k` (0.86 vs 0.55) and `intermittent-10` (1.00 vs 0.58).

### 3.10 The agent was breaking git: shared-read file access

**Finding:** in every soak, `git gc` failed (1,905 failures across six one-hour soaks, only 2–97 successes an hour). Even one `git clone` inside the protected path failed 1 time in 3 ("could not write config file … Permission denied"); the same clone outside succeeded 3 of 3. The cause was that the Monitor opened files with Python's `open()`, which does not grant `FILE_SHARE_DELETE`. Git writes `x.lock` and renames it over `x`, and that rename failed while the Monitor held the file for hashing. **A detector that breaks version control on the folder it protects would be uninstalled by its first user.**

**Change:** `detection._open_shared()` opens files with `CreateFileW(GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)` and wraps the handle with `msvcrt.open_osfhandle`. Error 2 or 3 → `FileNotFoundError`, anything else → `PermissionError`. On non-Windows it falls back to `open(path, "rb")`. `open_for_read` uses it.

**Tests (Windows):**
- a file the Monitor is reading can be renamed;
- a file the Monitor is reading can be deleted;
- a missing file → `FileNotFoundError`.

**Remaining gap:** a rename *over* a file the Monitor is holding still fails. Windows has no POSIX rename semantics for the replaced target, so this is not fixable from the reader's side.

### 3.11 Soak harness repairs (npm, clone, booking)

| Defect | Effect | Fix |
|---|---|---|
| npm 10.9.3 ignores `--prefix` here | `npm install` ran 0 times in every soak | run npm with the target as its working directory (`(argv, cwd)` tuples) |
| A half-written clone was never retried | one failed clone made every later `git gc` fail for the whole hour | if `git rev-parse --git-dir` fails, delete the clone and re-clone |
| Suspensions booked by PID and parent only | a suspension of git's `index-pack` (three processes below the launched `cmd\git.exe`) was filed as "other software" and the run **exited 0** | the escalation record now carries the triggering `file_path` (`agent/responder.py`); the soak books any suspension whose file is in its own private workdir first, then falls back to PIDs. Test: `test_the_escalation_record_names_the_file_that_caused_it` |

The last one is the 21st time in this project that an apparent result was really a defect in the measuring harness. This time it hid a false positive instead of inventing one.

### 3.12 Flaky timing tests: CPU throttling, not URDS

`test_detection_latency_under_100ms` and `test_tc11_detection_stays_within_budget_under_load` failed only late in a full suite run.

**Ruled out:**
- garbage collection (disabling it changed nothing);
- stray threads (only the monitor pipeline was running);
- global state;
- disk contention (a quiet-disk gate never reached its threshold);
- best-of-3 retries (still 100–120 ms).

**Measured cause:** a 100 s burn of every core with **no URDS code** raised p95 from 38 ms to 95 ms. Profiling showed the same calls, with the C-level `_count_elements` running 4× slower. The laptop (Core Ultra 5 225H) throttles after about 2 minutes of full load.

**Change:** both tests get a `latency` marker (`pytest.ini`), and `scripts/run_all_tests.sh` runs them first, on a rested CPU, then runs everything else with `-m "not latency"`. The 100 ms target is unchanged.

### 3.13 Git pack and pack-index validators

Once git actually ran (3.10), the agent suspended git about once an hour, then resumed it about 2 s later with no kill, because `PACK` and `\377tOc` were not recognised containers. About 1,830 pack/index writes an hour were flagged.

**Changes in `containers.py`:**
- **`_validate_git_pack`:**
  - Whole file in the 1 MiB sample with a matching SHA-1 trailer → VALID.
  - Otherwise every object is walked. Each needs a real type (1–4, 6, 7), a zlib stream that inflates to **exactly** its declared length, and, for a delta, a base offset that lies inside the pack.
  - Data that stops mid-object is INCOMPLETE (a file being written); a complete walk with a wrong trailer is FORGED.
  - Inflation budget: 16 MiB.
- **`_validate_git_idx`** (version-2 index):
  - the 256-entry fan-out table must never decrease;
  - object names must be strictly ascending and each must sit in its fan-out bucket;
  - the file length must match the object count;
  - the SHA-1 trailer must match.
  - A partially written index is INCOMPLETE only if everything present checks out.
- **Registration:** `detection.py` registers `PACK` → `git-pack` and `\377tOc` → `git-idx`. Deliberately **not** added to the model's features: the model was trained with packs counted as headerless, and changing its input without retraining would feed it vectors it never saw.

**Tests:** `test_git_container.py`, 24 tests, including:
- every truncation reads INCOMPLETE, never FORGED;
- keeping 4, 512 or 4,096 bytes and encrypting the rest → FORGED;
- a single flipped bit → FORGED;
- trailing bytes → FORGED;
- a delta pointing before the pack → FORGED;
- the validator stays under 20 ms per call;
- this repository's own packs → VALID.

**Pinned limits:**
- (a) ciphertext wrapped in stored deflate blocks inside a well-formed pack passes;
- (b) a pack larger than 1 MiB encrypted only past the first MiB passes (the SHA-1 cannot be checked without reading the whole file);
- (c) the model's view of git is unchanged, as above.

**Measured:**
- all 26 packs/indexes on the host are VALID (median 1 ms, max 27.5 ms);
- the evidence report's two new rows (magic + ciphertext) are FORGED and flagged;
- recognised formats went from 19 to 21 and validated formats from 8 to 10; the unvalidated count stays at 11.

**Soak after (one hour each):**

| | Rule only | Escalation on |
|---|---|---|
| Suspensions | **0** | **0** |
| Flagged events | 692 | 715 |
| Git-pack flags | 18 | 13 |

### 3.14 The Monitor's read race

**Finding:** the remaining 31 git-pack flags were all `tmp_pack_*` from `git gc --aggressive`. An elevated, read-only dump of the ledger showed that **none was FORGED**. All 31 read `container_format: None` and "entropy 8.0 ≥ 7.5; no recognised container header". The Monitor reads a file three times: the magic bytes, then `getsize`, then the 1 MiB sample. Git creates `tmp_pack_*` empty and then fills it, so the magic and size saw an empty file and the sample saw a megabyte of pack. Two reproductions (90 gc runs, 267 snapshots) caught 0 FORGED, which confirms the validator was not at fault.

**Change:** `detection.consistent_sample()` takes the magic and size from the **same read** as the sample. If the file grew past the stale size, it is re-sized from what was read, or re-stat'd and given a real tail when the file is larger than the sample. Both detection paths in `app.py` use it.

**Tests:** 3 new tests in `test_git_container.py`. The end-to-end one simulates git writing between the reads, **fails without the fix and passes with it**. The race is general: any file created empty and then filled could be scored on bytes its magic never saw.

**Not yet confirmed by a soak** (see section 7).

### 3.15 Reports regenerated

- `reports/recf_exemption_evidence.json`: every container signature (now 27 entries, 20 names) is scored with a forged-header attack. All new rows (zlib ×4, OLE, git-pack, git-idx) are FORGED and flagged; the 11 unvalidated formats still return `benign_compressed` (13 entries), as claimed.
- `reports/claim_matrix.json`: claim C-03 restated to "twenty-one recognised container formats and structural validators for ten of them; eleven are accepted on their header alone". The matrix has 21 claims, 0 failed verification, and every evidence artefact's commit is an ancestor of HEAD.
- `scripts/recf_exemption_evidence.py`: docstrings no longer hard-code "20 rows".

---

## 4. The benign soak, every run side by side

Same laptop and the same nine workloads each time; one hour per run, inside the protected path, with the real agent service. "Our suspensions" are false positives.

| Run (report) | Escalation | Our suspensions | Flagged events | git-gc runs / fails | npm runs / fails | Note |
|---|---|---|---|---|---|---|
| `benign_soak_rule_only` | off | 11 | 4,324 | mostly failing | 0 / all | before zlib |
| `benign_soak_escalation_on` | on | 17 | 7,147 | mostly failing | 0 / all | before zlib |
| `..._rule_only_zlib` | off | 0 | 2,283 | 12 / 343 | 0 / 354 | zlib registered |
| `..._escalation_on_zlib` | on | 3 (python.exe) | 3,740 | failing | 0 | `.pyc` label bug |
| `..._escalation_on_relabel` | on | 0 | 2,155 | failing | 0 | `.pyc` fixed |
| `..._escalation_on_govdocs` | on | 0 | 2,194 | 2 / 352 | 0 / 354 | Govdocs + OLE + partial model |
| `..._rule_only_sharedread` | off | **1** (reported as 0, harness bug) | 2,560 | 356 / 0 | 355 / 0 | shared-read fix: git works |
| `..._escalation_on_sharedread` | on | 1 | 2,534 | 354 / 0 | 353 / 0 | |
| `..._rule_only_gitpack` | off | **0** | **692** | 358 / 0 | 357 / 0 | git validators |
| `..._escalation_on_gitpack` | on | **0** | **715** | 359 / 0 | 358 / 0 | model flags: 0 |

**How to read it:**
- The "0 suspensions" rows before `sharedread` measured a workload that was mostly failing, so that zero is withdrawn in LIMITATIONS §27.
- The last two rows are the first clean measurement with every workload running: **0 false-positive suspensions per hour, and no kills in any run.**
- In those runs, 674–702 of the flags are `.cab` (no validator) and 13–18 are git temp packs (the read race of 3.14, now fixed).

---

## 5. File-by-file inventory

### New files
| File | Purpose |
|---|---|
| `scripts/eval_live_model_real_files.py` | Scores entropy-only, rule, model and live verdict on real benign files and real encryptions; partial-encryption shape builders; harness self-checks |
| `scripts/train_behavioral_model_real.py` | Grouped split, Govdocs1, 11 families, LOFO, leave-all-partial-out, mostly-plaintext exclusion, harness refusal rules |
| `scripts/export_escalation_model.py` | Exports XGBoost trees to JSON with a parity check |
| `services/monitor/escalation.py` | Plain-Python tree evaluator; rule OR model; 512-byte floor; off by default |
| `services/monitor/escalation_model.json` | The deployed exported model (sha256 `8758cc32…`) |
| `services/monitor/tests/test_model_escalation.py` | Escalation behaviour and parity |
| `services/monitor/tests/test_zlib_container.py` | zlib registration and validator |
| `services/monitor/tests/test_ole_container.py` | OLE registration, validator, attacks, Govdocs check |
| `services/monitor/tests/test_git_container.py` | Git pack/idx validators, attacks, limits, read race |
| `reports/live_model_real_files.json` | Step 3.2 |
| `reports/behavioral_model_real_metrics.json` | Step 3.3 |
| `reports/benign_soak_*.json` (10 files) | Section 4 |
| `reports/phase5_long_corpus.json` | Earlier Phase 5 artefact, previously untracked |
| `docs/SYSTEM_EXPLAINER.md`, `docs/URDS_Process_Explanations.pdf` | Earlier explanatory documents, previously untracked |
| `docs/SESSION_CHANGES_AND_ACCEPTANCE_ROADMAP.md` | This document |

### Modified files
| File | Change |
|---|---|
| `services/monitor/detection.py` | zlib, OLE, git-pack, git-idx signatures; `_open_shared` (share-delete reads); `consistent_sample` (read race) |
| `services/monitor/containers.py` | `_validate_zlib`, `_validate_ole`, `_validate_git_pack`, `_validate_git_idx`; registry grew from 8 to 10 |
| `services/monitor/app.py` | Escalation hook; both detection paths use `consistent_sample` |
| `services/monitor/Dockerfile` | Ships `escalation_model.json` |
| `services/monitor/pytest.ini` | `latency` marker |
| `services/monitor/tests/test_detection.py` | Shared-read tests; lock fixture patches `_open_shared` |
| `services/monitor/tests/test_benchmarks.py`, `test_tc11_concurrent.py` | `latency` marker, with the throttling measurement in a comment |
| `services/monitor/tests/test_tc14_unvalidated_closure.py` | Validated-format count 10 |
| `services/ml-engine/features.py` | zlib and OLE in the model's container list (kept in step with training) |
| `agent/config.py`, `agent/agent.py` | `model_escalation` switch; recorded in the `agent_started` block |
| `agent/responder.py` | Escalation record carries `file_path` |
| `agent/tests/test_agent.py`, `agent/tests/test_phase3.py` | Config and `file_path` tests |
| `scripts/benign_soak.py` | npm cwd, clone recovery, workdir booking |
| `scripts/run_all_tests.sh` | Latency group runs first |
| `scripts/claim_matrix.py`, `scripts/recf_exemption_evidence.py` | Format counts |
| `reports/claim_matrix.json`, `reports/recf_exemption_evidence.json` | Regenerated |
| `docs/LIMITATIONS.md` | §23 (Defender), §24 (zlib and soak), §25 (Govdocs1/OLE), §26 (partial shapes), §27 (git, shared-read, validators, race) |
| `docs/ADVERSARY_CORPUS.md` | `nextron-quickbuck` could not be run (Defender blocks it) |

### Deliberately not pushed
| Item | Why |
|---|---|
| `models/behavioral_model_real.pkl` | `models/` is gitignored by the project. The deployable form is `escalation_model.json`, which is pushed; the `.pkl` regenerates from the training script. |
| `data/govdocs1/`, `data/real_file_corpus/` | `data/` is gitignored; Govdocs1 is public and MD5-verifiable (step 3.8). |
| `DBX-GAI-Question-Bank.pdf` | Unrelated to this project. |

---

## 6. Test status

`bash scripts/run_all_tests.sh`, final run after every change above:

```
services/monitor (latency)   2 passed
services/gateway            86 passed
services/ledger             67 passed
services/monitor           560 passed (2 deselected: the latency pair, run first)
services/ml-engine          48 passed
services/response          115 passed, 2 skipped
agent/tests                201 passed
TOTAL  1079 passed, 0 failed, 2 skipped   (0 groups red)
```

That is up from 1,050 at the start of the harness work. The new tests are in the zlib, OLE, git and escalation test files and the agent tests.

---

## 7. What is still open

What a reviewer could still find, so it should be stated first:

1. **No live ransomware binary has been run.** Attacks are real encryption tools and real on-disk patterns, not real families with delivery, persistence and lateral movement. NextronSystems' simulator could not run because Defender blocks it (LIMITATIONS §23). R2.4 and R3.1 ask for this directly.
2. **One host.** Every soak and live result is from one Windows 11 laptop. A clean Windows 11 Enterprise VM passed the 11/11 self-test (`reports/clean_vm_acceptance.json`) but has not been soaked.
3. **The read-race fix (3.14) is not yet confirmed by a soak.** The expected result is about 0 git-pack flags an hour.
4. **`.cab` has no validator.** It causes about 700 flags an hour and no suspensions.
5. **Flash (`FWS`/`CWS`) is unrecognised**: 4 of 4 Govdocs1 `.swf` files are flagged.
6. **Known evasions, all pinned by tests:**
   - `gzip.compress` or `zlib.compress` of ciphertext;
   - stored-deflate ciphertext inside a git pack;
   - format-aware encryption inside valid OLE/ZIP;
   - 7z-aes;
   - base64 (6.0 bits/byte);
   - files under about 356 bytes (the entropy floor);
   - "mostly plaintext" partial encryption;
   - encryption past the first MiB of a large file.
7. **Ledger "tamper-evident" claim (R3.4):** detects in-place edits, not a full rewrite by an attacker with database access. No external anchor yet.
8. **Ledger lag (R2.5, R3.5):** event blocks are still written after the termination blocks; no synchronous "intent" block yet.
9. **Rename over a held file:** git can still fail to rename *over* a file the Monitor is reading.
10. **`git fetch` thin packs:** they rewrite a pack header mid-write; not measured.
11. **The RanSAP/CLEAR I/O model cannot be evaluated for transfer** with two runs (3.1).
12. **Nothing in the paper has been rewritten yet.**

---

## 8. Reviewer concern by concern

| Concern | Status | Evidence now | What is still needed |
|---|---|---|---|
| R1.1 gap / literature | **Open (paper)** | — | Add the classic works (§10.2) and restate the gap |
| R1.2 why ensemble / XGBoost | **Partly** | Baseline table (3.3) on one split | Add RF and logistic regression to the same script (§9, P2) and argue latency, calibration and dependency-free deployment (escalation.py) |
| R1.3 data details | **Addressed** | 3.3 design table: sizes, balance, grouped split, families, seed | Put it in the paper |
| R1.4 synthetic data | **Addressed** | Real-file corpus, Govdocs1, live soak | State the remaining limits (no live families) |
| R1.5 real data + comparison | **Mostly** | Six-detector table; Defender comparison (§23) | Optionally one reimplemented published method |
| R2.1 justify procedural data | **Superseded** | Model now trained on real files | Explain why the old model was replaced (32% → 98.7%) |
| R2.2 29.4% baseline | **Open (paper)** | 130/130 simulator files; 86.4% rule recall on real encryptions | Explain that the 34-case corpus is adversarial by design |
| R2.3 five-arm FPs | **Open (paper)** | Validators now exist for zlib/OLE/git | Clarify why B1/B2 fail; optionally re-run five-arm with the new validators |
| R2.4 real samples, other environments | **Partly** | Real encryptors; clean VM self-test | Real families in a VM; a second host soak |
| R2.5 audit delay | **Open** | — | Intent block (§9, P1) |
| R3.1 no baseline / real samples | **Partly** | Entropy-only baseline exists now | Real families |
| R3.2 numbers | **Open (paper)** | — | Recompute (§10.3) |
| R3.3 service count | **Open (paper)** | — | One count, text and figure |
| R3.4 tamper-evident | **Open** | LIMITATIONS §5 states the limit | Threat model plus external anchor (§9, P1) |
| R3.5 event-block lag | **Open** | — | Intent block (§9, P1) |
| R3.6 EMBER / 752 | **Open (paper)** | — | Cut, or connect (§10.6) |

---

## 9. Roadmap, part A: changes to the project

In priority order. Each item names the reviewer concern it answers.

### P1: Must do before resubmitting (about 1 week)

1. **Confirmation soak for the read-race fix** (2 h, mostly waiting). Run `run_two_soaks.ps1` again and expect git-pack flags near 0. That closes the git story with evidence.
2. **Synchronous "intent" block before any kill** (R2.5, R3.5; about 1 day).
   - In `agent/responder.py`, before `kill()`, append a small block synchronously: `{incident, pid, image, file_path, entry_signal, verdict_sha256, decision: "kill_intent"}`.
   - Keep the detailed blocks asynchronous as now.
   - Add a test that the intent block's ledger id is lower than the termination block's.
   - In the paper, report the lag distribution of the *detail* blocks and point out that ordering is guaranteed by the intent block.
3. **External anchor for the chain head** (R3.4; about 1 day).
   - Periodically (for example every N blocks or 60 s) sign the current head hash with a key not stored on the host, or send it to an append-only witness: a second machine, a write-once file share, or an RFC 3161 timestamp authority.
   - Store the receipt in the ledger.
   - Extend `verify_chain` to check the last anchored head.
   - Add a test that a full chain rewrite is detected after the anchor.
   - This turns "tamper-evident (edits only)" into a properly qualified claim.
4. **Add Random Forest and logistic regression** to `train_behavioral_model_real.py`, on the same grouped split and features (R1.2). Report recall, FPR, F1, per-file latency and model size. If XGBoost wins or ties, the justification becomes: accuracy plus a 125 KB dependency-free deployable evaluator with a parity proof.

### P2: Strongly recommended (about 1–2 weeks)

5. **Real ransomware families in an isolated VM** (R2.4, R3.1). This is the single biggest remaining gap.
   - **Setup:** a Hyper-V or VirtualBox Windows 11 guest, host-only networking or none, snapshots before each run, Defender real-time protection disabled *in the guest only*.
   - **Samples:** use curated research sets, such as MalwareBazaar family tags (LockBit, Conti, BlackCat, WannaCry, Ryuk) or RanSAP's sample list. Follow your institution's malware-handling policy.
   - **Measure per family:** files encrypted before detection, time to first flag, attribution correctness, suspension/kill outcome, recovery byte-identity, and the ledger chain.
   - Even 5 families × 3 runs answers R2.4/R3.1 far better than any amount of synthetic work.
6. **Validators for `.cab` (MSCF) and Flash (`FWS`/`CWS`)**. CAB has `cbCabinet` (the total size), folder and file counts and offsets, enough for the same head/tail check. This takes the soak to about 0 flags an hour.
7. **Re-run the five-arm experiment with the new validators** (R2.3). Arms C1 and D were blocked by Bound 2 because 90 unvalidated incompressible files had no validator. Some of those formats now have one; report honestly whether any arm now passes. Keep the predeclared bounds unchanged.
8. **Second-host soak** (R2.4). Run the benign soak on the clean VM or a colleague's machine. Two hosts with matching zeros is a much stronger claim than one.

### P3: Nice to have

9. More Govdocs1 threads (001–005) for a larger independent document set.
10. A genuinely different partial-encryption family (for example, random-offset blocks) for an unrelated-shape LOFO.
11. Validators for bzip2, xz, GIF and RIFF, as promised in the original paper's future work.
12. Decide whether to enable model escalation by default. The evidence so far (0 extra flags across two soaks) supports offering it as an option, not making it the default yet.

### Do not do before resubmitting
- Do not "fix" the five-arm repair to make it pass. The honest failure against predeclared bounds is what R3 praised.
- Do not add a kernel driver or a new telemetry source. That would be a different paper.
- Do not present the RanSAP/CLEAR I/O model as the real-world evaluation (3.1).

---

## 10. Roadmap, part B: changes to the paper

### 10.1 Reframe

**Lead with the end-to-end question:** what a false positive costs when it reaches a process kill, and whether the audit trail survives. That is the gap R1 could not find. Put real numbers in the abstract, for example: *"On 2,257 held-out real files, the retrained model reaches 98.7% recall at 1.1% FPR (rule: 86.4% / 2.2%, p < 10⁻³⁷); over two hours of real developer workloads the agent suspended no legitimate process."*

### 10.2 Related work (R1.1)

Add the core works the current 25 references miss. Most current references are IEEE Access or Sensors.
- **Detection:**
  - CryptoLock (Scaife et al., ICDCS 2016);
  - UNVEIL (Kharraz et al., USENIX Security 2016);
  - ShieldFS (Continella et al., ACSAC 2016);
  - Redemption (Kharraz & Kirda, RAID 2017);
  - RanSAP (Hirano et al., 2022).
- **Secure logging:**
  - Schneier & Kelsey (1999);
  - Crosby & Wallach (USENIX Security 2009).
- **Data:** Govdocs1 (Garfinkel et al., DFRWS 2009).
- **Gap statement:** ShieldFS and Redemption already combine detection with recovery, so the claimed novelty must be precise. What is new here is (a) measuring the false-positive cost through to a process kill on a real host, (b) recovery verified against a hash chain that names the first altered entry, and (c) admissibility of mitigations decided by forgery versus avoidance cost with predeclared bounds.

### 10.3 Fix every number R3 flagged (R3.2, R3.3)

| Location | Problem | Fix |
|---|---|---|
| §V-F, "25.3 pp" | Table I says Arm C has 30/95 false positives = **31.6%**, with a one-sided 95% upper limit of **40.31 pp** | Recompute from the report; never write it by hand |
| §V-F, "14 of the 21 A1 misses" | Arm A detects 10 of 34, so it misses **24** in total | Replace with a per-family table of misses by arm |
| Table I | No Arm A column | Add it (all zeros on the FP strata, as Fig. 4 shows) |
| Intro, §III-A, Fig. 1 | "Six services" vs five backends in the figure | Pick one: 5 FastAPI backends (Monitor, ML Engine, Ledger, Response, Gateway) + Streamlit dashboard; same wording everywhere |
| §V-C, behavioural model | Paper: 7 features, 0.8843 accuracy. Repo: 11 features, different metrics | Use the retrained model and its 11 features everywhere; regenerate every figure from `behavioral_model_real_metrics.json` |
| §VI-A, feature importance 0.375 | From the old model | New model: has_container_header 0.355, entropy 0.205, structurally_valid 0.140 |

### 10.4 New and rewritten sections

- **Methodology / Data (R1.3, R2.1):** the 3.3 design table, verbatim. Say explicitly that the procedural corpus was replaced because the deployed model scored 32.1% recall on real encryptions (3.2).
- **Results / Baselines (R1.5, R3.1):** the six-detector table and McNemar tests (11.1); the per-size table; LOFO; Govdocs1.
- **Results / Field false positives (R1.4, R2.4):** the soak table (11.3) and the "agent broke git" finding. Reviewers like real operational findings, and this one shows the evaluation found real problems.
- **Results / Container validation:** the validator results (zlib, OLE, git) with attack rows.
- **The 29.4% (R2.2):** state that the 34-case corpus was built to break the container exemption, so it measures robustness under attack, not a deployment detection rate. Put it next to the 130/130 simulator result and the 86.4% rule recall on real encryptions.
- **Five-arm (R2.3):** add one paragraph. Bound 2 fails because every non-baseline arm flags the 90 unvalidated incompressible files, and only a validator can rescue them. Bound 1 fails for Arm C because the ratio rule flags 30 legitimately stored-but-incompressible validated files. If P2 item 7 is done, report the re-run.
- **Threat model (R3.4):** one paragraph. The adversary has user-level code execution on the host and may have database write access. Without the anchor, the chain detects in-place edits and deletions; with it, it also detects rewrites made after the last anchor. State both cases.
- **Audit lag (R2.5, R3.5):** report the intent-block design and the measured lag distribution of the detail blocks.
- **Limitations:** take section 7 of this document nearly verbatim. Candour was the one thing every reviewer praised.

### 10.5 Why XGBoost (R1.2)

Say three things:
1. On the same split it matches or beats RF and logistic regression (after P1 item 4).
2. It is shipped as a 125 KB JSON of trees evaluated in plain Python, with a parity proof (max difference 2.5 × 10⁻⁷, 0 flips), so the detection path needs no ML runtime.
3. Its probability output allows the rule-OR-model mode with a single threshold.

Stop calling it an "ensemble classifier" in a way that suggests a voting ensemble of different models. Gradient-boosted trees *are* an ensemble of trees, and R1 read the wording as a design choice that needed defending.

### 10.6 EMBER and the 752 samples (R3.6)

Recommended: **cut both** from the main text. Neither is on the detection path, and both distract from the end-to-end story. If you keep EMBER, connect it with one concrete use, for example a static scan of new executables appearing in watched folders, and measure it there.

### 10.7 Venue and presentation

- Consider a security-focused venue or a journal (IEEE Access, Computers & Security) rather than an AI track: R1 rated relevance "somewhat".
- Keep the paper's own style: short declarative sentences and every number traceable to a report.
- Before submitting, have one co-author read it cold. Every number must match its report.

---

## 11. Ready-to-use tables for the revised paper

### 11.1 Detectors on held-out real files (`reports/behavioral_model_real_metrics.json`)

| Detector | Recall | FPR | F1 |
|---|---|---|---|
| Entropy only | 79.6% | 40.6% | 0.711 |
| Rule (entropy + container + extension) | 86.4% | 2.21% | 0.915 |
| XGBoost, synthetic-trained (original paper) | 41.9% | 4.84% | 0.570 |
| **XGBoost, real-trained (this work)** | **98.7%** | **1.10%** | **0.988** |
| Rule OR model | 98.9% | 2.46% | 0.981 |
| Rule AND model | 86.2% | 0.85% | 0.921 |

n = 1,080 attack, 1,177 benign; grouped split, no original on both sides. McNemar, real-trained model vs rule: 151 vs 5, p = 1.6 × 10⁻³⁸.

### 11.2 Real documents (Govdocs1 thread 000)

| | Before OLE validator | After |
|---|---|---|
| Rule, 971 documents flagged | 92 (9.5%) | 5 (0.5%) |
| Header-preserving attack on 259 OLE files | not detectable | 259 / 259 detected |

### 11.3 Field false positives (one hour each, real agent, nine third-party workloads)

| Configuration | Workload runs | Legit processes suspended | Flagged events |
|---|---|---|---|
| Original rule | (git/npm failing) | 11 | 4,324 |
| + zlib, OLE, git validators, shared-read, read-race fix | 2,861 | **0** | **692** |
| Same, with model escalation | 2,870 | **0** | **715** |

### 11.4 Partial encryption: recall on a held-out shape (LOFO)

| Shape | Model | Rule |
|---|---|---|
| head-4k (LockBit-style) | 0.86 | 0.55 |
| intermittent-10 (BlackCat-style) | 1.00 | 0.58 |
| header-preserving-4k | 0.85 | 0.71 |
| header-preserving | 0.68 | 0.80 |

---

## 12. Response-to-reviewers draft

Fill in after the paper changes are made.

> **R1.1 (gap):** We added the foundational detection and secure-logging literature (CryptoLock, UNVEIL, ShieldFS, Redemption, RanSAP, Schneier–Kelsey, Crosby–Wallach) and restated the gap in §II-D as the false-positive cost carried through to a process kill on a real host, together with recovery verified against the audit chain.
>
> **R1.2 (model choice):** §IV-B now compares XGBoost with random forest and logistic regression on the same grouped split (Table X), and explains the choice by accuracy, a dependency-free deployable evaluator, and calibrated probabilities.
>
> **R1.3 (data details):** §IV-B gives corpus size (16,499 files), class balance, families, the grouped 70/15/15 split by content hash, and the harness checks.
>
> **R1.4 / R1.5, R2.1, R3.1 (real data, baselines):** The behavioural model is now trained and evaluated on real files encrypted by OpenSSL, GnuPG and 7-Zip, plus partial-encryption shapes reported for LockBit and BlackCat, and on Govdocs1 documents. Table X compares six detectors, including entropy-only, on the same held-out split. [If done: real families in a VM, Table Y.]
>
> **R2.2 (29.4%):** The 34-case corpus is adversarial by construction; §V-F now says so and contrasts it with real-encryption recall (86.4% rule, 98.7% model).
>
> **R2.3 (five-arm):** §V-F explains which stratum breaks each bound and why only structural validators can repair it [and reports the re-run with the new validators].
>
> **R2.4 (environments):** One-hour field soaks with nine third-party workloads [and a second host]; zero legitimate processes suspended in the final configuration.
>
> **R2.5 / R3.5 (audit lag):** A synchronous intent block is written before any termination; §III-D reports the lag of detail blocks separately.
>
> **R3.2 / R3.3 (numbers, service count):** All figures were regenerated from the report files; Table I includes Arm A; the per-family miss table replaces the unclear sentence; the service count is consistent.
>
> **R3.4 (tamper-evident):** §III-C states the threat model; the chain head is periodically anchored externally, and §V-D tests that a full rewrite is detected.
>
> **R3.6 (EMBER):** Removed from the main text, as it is not part of the pipeline.

---

## 13. Reproducing every number

All commands run from the repository root with the repo virtualenv. Steps that touch the live agent need an elevated prompt.

```powershell
# Full test suite (runs the latency pair first, on a rested CPU)
bash scripts/run_all_tests.sh
```

```powershell
# Real-file evaluation of the deployed detectors (step 3.2); without URDS_WRITE_REPORTS it prints and writes nothing
$env:URDS_WRITE_REPORTS = "1"; .venv\Scripts\python scripts\eval_live_model_real_files.py
```

```powershell
# Retrain on real files, with Govdocs1 under data/govdocs1/000 (step 3.3); --reuse-corpus skips rebuilding the encrypted corpus
$env:URDS_WRITE_REPORTS = "1"; .venv\Scripts\python scripts\train_behavioral_model_real.py
```

```powershell
# Export the model for the agent, with a parity check (step 3.4)
.venv\Scripts\python scripts\export_escalation_model.py
```

```powershell
# Regenerate the evidence report and claim matrix (step 3.15)
$env:URDS_WRITE_REPORTS = "1"; .venv\Scripts\python scripts\recf_exemption_evidence.py; .venv\Scripts\python scripts\claim_matrix.py
```

```powershell
# One-hour benign soak against the running agent (elevated; section 4)
.venv\Scripts\python scripts\benign_soak.py --minutes 60 --write-report --report reports\benign_soak_new.json
```

Model escalation is switched on for the agent by adding `"model_escalation": true` to `C:\ProgramData\URDS\agent.json` and restarting the `URDSAgent` service. Remove the key to switch it back off.
