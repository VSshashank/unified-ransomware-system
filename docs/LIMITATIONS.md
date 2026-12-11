# Limitations

**Dated 17 September 2026.** What this system does not do, cannot do, and does
not claim to do.

Every entry names what would close it. Where a limit was measured, the
measurement is cited; where it is a property of the design rather than a
number, it says so. Nothing here is hedging: a reader who installs the agent
and expects any of the following to work will be disappointed, and they should
find that out from this file rather than from an incident.

---

## 1. Nothing is blocked before the write lands

The agent watches for writes that **have already happened**. Both of its
sources are post-hoc: `watchdog` reports a change notification after the
filesystem has applied the change, and Security event 4663 records an access
the kernel has already granted. The response — suspend, then snapshot, then
decide about killing — begins after the first bytes are on disk.

This means **FEBR is never zero by construction.** A number of files equal to
whatever the attacker writes between the first write and the suspension will
be encrypted, and the only honest goal is to make that number small and to
measure it rather than to claim it is nil.

Pre-write blocking needs a filesystem **minifilter driver** sitting in the I/O
path and returning `STATUS_ACCESS_DENIED` before the write is applied. That is
kernel-mode code, it must be signed with a certificate Microsoft issues to
registered hardware vendors, and it cannot be loaded on a normal machine
without disabling driver signature enforcement. It is out of scope here and no
part of this system approximates it.

**Status:** structural. Not closable within this project.

## 2. Attribution is Windows-only, and it is an audit subsystem

`process_id` comes from the Security channel's 4663 records via a
`pywin32` subscription (`services/monitor/attribution.py`). On any other
platform `build_source` returns a `NullSource` carrying the reason, the
confidence stays `unknown`, and **nothing is ever suspended** — because a
suspension requires `CERTAIN` and `CERTAIN` requires a kernel-grade source.

So on Linux and macOS the agent detects, records and reports, and takes no
action on any process. That is the designed behaviour, not a degradation to be
worked around: the alternative is inferring a PID and acting on the inference.

**Status:** structural on this design. Closing it means a per-platform
kernel-grade source (eBPF, EndpointSecurity), each a project of its own.

## 3. Attribution arrives about a second late, and nothing can make it sooner

The Security channel delivers its audit records on a **flush timer**, not on
demand. `scripts/measure_attribution_lag.py` measured it on this host at four
write rates:

| write rate | median lag | max lag | within 250 ms | within 750 ms | within 3 s |
|---|---|---|---|---|---|
| 5/s | 601 ms | 1007 ms | 5/25 | 15/25 | 25/25 |
| 20/s | 512 ms | 1013 ms | 10/40 | 29/40 | 40/40 |
| 100/s | 655 ms | 1010 ms | 0/60 | 37/60 | 60/60 |
| uncapped | 949 ms | 1009 ms | 0/120 | **0/120** | 120/120 |

The ceiling sits at ~1010 ms and **does not move with the rate**, which is the
signature of a timer rather than of queueing: a write landing just before a
flush is visible in about twelve milliseconds, one landing just after waits out
the interval.

This sets a floor on the whole response. **Nothing can be suspended sooner than
its audit record arrives**, so the best achievable time-to-suspend on this
mechanism is roughly the delivery lag — hundreds of milliseconds typically, up
to a second in the worst case — and FEBR is whatever the attacker writes in
that time. The 100 ms figure in Table 5.9 is a *detection* latency and is not a
claim about the response.

The correlation window was 750 ms, which is **below that ceiling**, and under a
burst it matched nothing at all. It is now 3000 ms, calibrated to the
measurement with roughly 3× margin. Widening it does not make attribution
easier to obtain: `lookup` says `CERTAIN` only when exactly one process wrote
the path inside the window, so a longer window admits more candidate writers
and yields `PROBABLE` where a shorter one would have said `CERTAIN` on partial
evidence. The cost is paid in the safe direction.

Four conditions still produce `unknown`, each reported with its reason rather
than as a silent null:

* **auditing is not configured** — no SACL on the path, or the "File System"
  subcategory is off. `scripts/setup_attribution_audit.ps1` fixes this; until
  it is run, the agent watches and names nobody.
* **the record has not arrived yet.** The agent parks the event and re-asks
  every 25 ms (`agent/pending.py`) rather than blocking a worker, but an event
  whose record never comes is answered `unknown` when the window shuts.
* **more than one process wrote the path inside the window** — `PROBABLE`, and
  `PROBABLE` suspends nothing.
* **the Security log is full or throttled.** A full log at default settings
  stops delivering, every subsequent lookup misses, and the system presents as
  `unknown` across the board. `install.ps1` raises the log to 128 MB; that
  reduces the window, it does not remove it.

One further condition *used to* produce a **confident wrong answer**, which is
worse than any of the four above. It was found while building `install.ps1`'s
self-test in Phase 4, recorded here unfixed because the fix changes TTS, and
fixed in Phase 5 with that measurement taken. It is kept in full because the
shape of the defect is the argument for the fix:

* **the previous writer is still in the window and the current one is not yet.**
  `lookup` says `CERTAIN` when exactly one process wrote the path inside the
  window. If process A writes a file at T and process B overwrites it with
  ciphertext at T+Δ where Δ is under the window, then during the ~600–1010 ms
  before B's record is delivered the only audited writer on that path is A.
  One distinct PID, from a kernel-grade source: `CERTAIN`, on A. The agent
  suspends A.

  Measured, block 16095 of `data/agent/ledger.db` on this host:

  ```
  file_event | verdict suspected_encryption | pid 27792 | conf certain
    reason: exactly one process wrote this path in the last 3000ms,
            from windows-security-4663
  ```

  27792 was the self-test process, which had written that file about three
  seconds earlier; the encryptor it had just launched was the actual writer.
  Nothing was guessed and no rule was broken — the answer was correct about the
  evidence and wrong about the world.

  The blast radius is bounded by rule 4: a suspend precedes any kill, the
  escalation resumes on a near miss, and A was resumed 0.7 s later. It is still
  a false positive that freezes a legitimate process, and the shape it takes in
  practice — you save a document, something encrypts it a second later, and
  your editor is what gets suspended — is exactly the shape a user would notice.

  **Fixed in Phase 5.** Every entry in the write log is stamped when its audit
  record was *delivered*, and delivery trails the write. So a record that
  arrived before the event was even observed cannot be a record of that event.
  `WriteLog.lookup` now takes `event_at` — the moment the filesystem event was
  queued — and refuses to answer at all when the newest matching record
  predates it, returning `unknown` with that as the reason. The event parks and
  `agent/pending.py` re-asks, carrying the *original* queued moment on every
  re-ask, so the record the sweep is waiting for is not rejected when it lands.

  The cost is paid only by the events that were previously answered wrongly.
  Where nothing predates the event — every ordinary detection — the log is
  either empty or its newest record postdates the event, and the answer is
  unchanged. The measurement is in `reports/phase5_attack_corpus.json`: TTS
  before and after the fix, over the same third-party corpus.

**Status:** measured. `reports/attribution_delivery_lag.json`,
`reports/attribution_live_run.json`, and the `agent_started` and
`agent_stopped` blocks of any run.

## 4. A process that finishes inside a second cannot be suspended

This is the sharpest limit in the system and it follows directly from §3.

Suspension needs a PID, the PID arrives with the audit record, and the audit
record arrives up to a second after the write. A process that does its work and
exits inside that second is **named correctly and named too late**. The agent
reports it — image, PID, what it did to which file — and the response records
`the response guard refused pid N: PID N does not exist`.

Measured directly by `scripts/measure_encryptor_lifetime.py`, outside any
protected path, with the agent not involved:

| shape | process lifetime | reachable? |
|---|---|---|
| `7z a -p -mhe=on -mx=0 -sdel`, 500 documents / 48 MB | **230-383 ms** | no |
| `openssl enc`, the process writing one ciphertext | **~65 ms** | no |
| `openssl enc`, the loop driver running the campaign | seconds | **yes** |

7-Zip stores 48 MB at 124-200 MB/s and begins unlinking about 130 ms in. Its
whole life measured 230-383 ms across three measurements on this host, so it is gone
two to four times over before the record naming it arrives. The figure moves
with disk cache state between runs; what does not move is that it sits well
under the 601 ms median delivery lag, which is why
`reports/encryptor_lifetime.json` records a *category* - `unreachable` - beside the milliseconds, and why claim C-18 asserts the category. Nothing about the detector enters into this: in the Phase 3
acceptance the decoy tripwire fired 118 ms in, the agent attributed the
deletions to `7z.exe` with `CERTAIN` confidence and said so in the log, and the
response was refused with *the response guard refused pid 29172: PID 29172 does
not exist*. A perfect verdict on the archive's contents would have changed
nothing.

The openssl loop is stopped, and the reason is the asymmetry in the table: the
*writer* is short-lived and the **deleter** is not. The loop's driver unlinks
each original, so `DELETE` auditing names the long-lived process running the
campaign rather than the ephemeral one running the cipher. That is why `Delete`
is in the SACL and in the parsed access mask, and without it the agent watched
the documents disappear and could not say who removed them.

An earlier version of this section, and of
`reports/agent_phase3_acceptance.json`, said that `-sdel` unlinks only after
the archive completes. It does not, and that claim came from an acceptance
harness which sampled the file count only when the set of live PIDs changed,
which for a single-process arm means twice. See
[CORRECTIONS.md](CORRECTIONS.md) correction 10.

The same number bounds what a *benign* arm can prove. A tool that finishes
inside the delivery lag completes untouched whether the detector judged it
correctly or did not judge it at all, so an arm that short is not evidence of
specificity. The benign arms are now sized to outlive the lag and each records
`outlived_the_delivery_lag`; one that did not is reported as inconclusive.

So the honest statement of what suspension can reach: **a campaign that runs
for longer than the audit delivery lag.** Real ransomware working through a
user's documents folder runs for minutes and is well inside that; a tool that
swallows five hundred documents in a fifth of a second is not. FEBR is bounded below by
(delivery lag × the attacker's write rate) and no amount of work on the agent
changes that — only a mechanism that reports the writer synchronously would,
which is §1.

**Status:** measured. `reports/encryptor_lifetime.json`,
`reports/attribution_delivery_lag.json` and
`reports/agent_phase3_acceptance.json`. Claim C-18.

## 5. Tamper-evident is not tamper-resistant

The ledger is an unkeyed SHA-256 hash chain. It detects an **in-place edit** of
a block, and that is the whole of the claim. It does not detect an attacker who
can write the database file and recompute the chain, because every input to
every hash is public and the verifier recomputes exactly what the attacker
can. Appending, truncating the tail — including deleting only the newest block
— and rewriting a block and re-chaining everything after it all produce a chain
that verifies.

This is a property of the scheme. Closing it needs something the attacker
cannot recompute: a signing key they do not hold, or an external anchor
recording what the tip was before they arrived. Chapter 9 §9.13 places
anchoring outside this project's scope.

**Status:** measured and stated. `reports/tamper_sweep.json`,
`what_the_chain_cannot_detect`.

## 6. Content-only inspection cannot adjudicate a container it cannot validate

The project's own negative result, and the largest limitation on detection.
On the Phase 5 corpus, all four repair arms collapse to 90/90 on the
**unvalidated** stratum while the validated stratum goes 95 → 0. A benign `.xz`
and ciphertext under a forged header are the same bytes to an entropy test, at
any threshold.

The project has structural validators for **6 of 17** formats. The headline
"100.0 pp" figure is therefore a validator-coverage artefact, not a law about
entropy, and it is what motivates the second axis — *who* wrote the bytes and
*how fast* — rather than a better threshold.

**Status:** measured. `reports/three_arm_experiment.json`,
`reports/admission_recompute.json`.

## 7. One stdlib call puts ciphertext under every entropy threshold

`base64.b64encode(ciphertext)` spends 8 output bits per 6 input bits, so
uniform ciphertext lands at exactly **6.000 bits/byte**. That is under
`HIGH_ENTROPY_BLOCK` (7.9), under the file threshold (7.5), and under
`ENTROPY_RISE_FLOOR` — so `partial_entropy`, `static_entropy` and the rise term
all fail to fire, simultaneously, for an attacker who has done nothing more
sophisticated than call one library function.

No detector for this is implemented. The file is still unreadable to its owner;
it is simply not high-entropy, and the entropy axis has nothing to say about
it. The velocity and canary signals are unaffected, which is the argument for
having them.

**Status:** measured and **open**.
`reports/capability_calibration.json`, level 4.

## 8. Speed is not malice, and the signals that measure speed know it

`path_velocity` and `directory_fanout` fire on a `git clone`, an npm install,
a compiler writing object files and an installer unpacking. They are
corroboration, never a detector: the kill ladder requires two corroborating
signals **and** at least one *discriminating* one — a canary hit, an entropy
rise against the ledger's own baseline for that path, or an attempt on the
recovery infrastructure. A suspension requires none of them, which is why a
suspension is reversible and a kill is gated.

The cost of that gate is the obvious one: an attacker who never touches a
decoy, never raises entropy above its baseline and never goes near
`vssadmin` will be suspended and then resumed, not killed.

**Status:** measured. The `git clone` false positive is recorded in
`reports/agent_phase3_acceptance.json`.

## 9. A per-file-process encryptor defeats per-PID velocity

The velocity window is kept per PID. An encryptor that forks a fresh process
per file — a shell or Python loop around `openssl enc`, which is a real and
common shape — gives every window exactly one write, so no rate, no fan-out and
no churn term can ever reach its threshold. It also defeats suspension of the
writer outright, for the reason in §4.

What works against it is the decoy field, which needs no threshold and no
history, applied to the **deletions** rather than the writes: the campaign's
driver is the process that unlinks each original, it is long-lived, and the
first decoy it removes names it. What does not work is any signal that needs to
see a *pattern* from one process.

**Status:** measured. Arm A2 of the Phase 3 acceptance exists for this case,
and is the arm that is suspended.

## 10. Suspension stops the next write, not the last one

`psutil.Process(pid).suspend()` freezes the process. It does not roll back
bytes already on disk — that is what the VSS snapshot and the hash-verified
restore are for — and it does not prevent anything with sufficient privilege
from resuming the process. Suspension also **nests**: `NtSuspendProcess`
increments a counter, so a process suspended six times needs six resumes, and
the agent tracks the count rather than assuming one.

A suspended process holding an open handle also keeps that handle. Suspension
is a pause on a scheduler, not a revocation.

**Status:** structural.

## 11. Recovery depends on shadow copies that an attacker may reach first

Restore comes from VSS. If shadow storage is unallocated, too small, or the
attacker ran `vssadmin delete shadows` before the guard saw the process
creation, there is nothing to restore from and the system reports that it could
not verify a restore rather than claiming one.

The shadow-copy guard watches `Win32_Process` creation through WMI, which is
itself post-hoc: the process exists by the time the event is delivered. The
guard suspends it, and a fast enough `vssadmin` will have issued its delete
first.

**Status:** structural for the race; the storage sizing is handled by
`install.ps1` and is verifiable. Round-trip restore is measured in
`reports/vss_restore_verified.json`.

## 12. A saturated agent drops writes, and says so

Events queue on four path-sharded lanes of 512 each. Past that the **oldest**
queued event is discarded — it is the one whose attribution window has already
expired, so it is worth less than the event arriving now. Drops are counted per
lane, logged, surfaced in `status()` and written into the `agent_stopped` block
of the chain.

Each lane serves two queues and takes the decoys' first. A canary write or
deletion is the least ambiguous signal in the system, and it used to wait in
line behind whatever bulk the agent was working through: in the failed
acceptance, of the events that could have named the attacker, five were parked
and **none** were resolved by re-asking, because every other one reached its
lane after the record explaining it had already arrived. A tripwire wired
through a backlog is not a tripwire. Priority events are never dropped to make
room for ordinary ones, which is why there are two queues rather than one
reordered queue: head-insert and head-drop are otherwise the same end of the
same deque, and the tripwire would be the first thing discarded under exactly
the load that matters.

They are still dropped. A drop is a write the agent did not examine, and a run
that reports `dropped > 0` has a coverage gap of exactly that size. The counter
exists so that gap is stated rather than inferred from a quiet log.

**Status:** measured per run.

## 13. One host, one process, no network

The agent protects the configured paths on the machine it runs on. It does not
watch SMB shares from the server side, does not correlate across hosts, has no
notion of lateral movement, and does not detect a campaign that reads over the
network and writes elsewhere. The blast radius is `protected_paths` and nothing
larger; `agent/config.py` refuses a filesystem root or any overlap with a
system directory before the responder is constructed.

**Status:** structural and deliberate.

## 14. An attack that produces a *valid* encrypted archive raises nothing

§6 is about containers the detector cannot validate. This is the other end of
the same rule, and it is worse: a container it **can** validate is treated as
benign, so an attacker whose output is well-formed has nothing to hide.

Measured, Phase 5, with 7-Zip pointed at a directory inside the protected path:

```
7z a -pPASSPHRASE -mhe=on -sdel  →  one 39 KB encrypted archive,
                                    twelve documents unlinked
ledger: file_event blocks           0
        file_baseline for the .7z   1   verdict benign
```

Archive-and-delete is a real ransomware pattern and not a contrived one: the
files are gone and the bytes are unrecoverable without the key, exactly as in
the overwrite case. The detector sees one new, structurally valid `.7z` — which
is what a person zipping a folder also produces — and a set of deletions, and a
deletion carries no content to measure. There is no threshold that separates
these two, because on the content axis they are the same event.

What does catch it is the decoy field, and only if the attacker walks somewhere
a decoy lives. Pointed at the protected **root**, the same command tripped all
twenty, the agent named `7z.exe` with `CERTAIN` confidence, and the only reason
nothing was suspended is §4 — 7-Zip had already exited. Pointed at a
subdirectory, which is where an attacker would start, nothing fired at all:
`install.ps1` seeds decoys at the top of each root and not into directories
created afterwards.

Two things follow, and neither is fixed here. Decoys should be seeded through
the tree rather than at its top. And an archive being written *while* files
elsewhere are disappearing is a correlation the system does not currently draw,
because the archive is judged on its own bytes.

**Status:** measured and **open**. `reports/phase5_attack_corpus.json`, the
`sevenzip-archive` and `sevenzip-root` arms.

## 15. A bulk restore looks exactly like the attack it is undoing

The agent suspended and then **killed** the process restoring files from a
shadow copy, 1.4 s in, while it was putting decoys back.

```
agent.log  suspended pid 21208 (python.exe) for !_urds_canary_00.docx
           terminated pid=21208 via=sigterm in 19.93ms
           2 independent signals agreed (canary, path_velocity),
           including canary
ledger     block 16297
```

It was right about the evidence. A process rewriting decoys and dozens of files
a second is the signature the canary and velocity signals exist to detect, and
nothing in the *content* of a restored document distinguishes it from a file
being encrypted — the restored bytes are the original bytes, which is precisely
what makes them indistinguishable from any other write.

This is not a false positive that a better threshold removes. Recovery and
ransomware are the same operation performed for opposite reasons, and the only
things that separate them are provenance — which process, holding what
authority — and intent, neither of which is on the content axis.

What Phase 5 does about it is throttle: `scripts/adversary_corpus.py` restores
below the rate the agent's own configuration treats as a signal, reading
`velocity_path_threshold` and `velocity_window_s` rather than a number typed in.
That makes the published MTTR a real number for this system rather than an
artificial one — **you cannot restore faster than the protection will tolerate
without being stopped by it** — and it does not make the limitation go away. A
restore tool shipped to an operator would need an explicit exemption
(`allowlist_images`), and an allowlist is a key to the protected path; the
decision to grant one is the operator's and belongs in their hands, not in a
default.

**Status:** measured and **open**. `reports/phase5_attack_corpus.json`,
`restore_self_suspensions` and `restore_files_per_second_cap`.

---

## 16. Three of the four Windows T1486 atomics cannot be run here

The build plan names Atomic Red Team's T1486 as a corpus member. Red Canary
publishes ten atomics for that technique and four of them are for Windows. One
is run; the other three are excluded by the blast-radius rule, not by
preference, and the exclusion is a limit on what Phase 5 demonstrates rather
than a judgement about the atomics.

| atomic | what it does | why it is not run |
|---|---|---|
| T1486-5 PureLocker Ransom Note | writes a text file to `%USERPROFILE%\Desktop` | the path is hardcoded and is outside every configured protected path; nothing the agent watches would see it |
| T1486-8 Data Encrypted with GPG4Win | overwrites a file, then `gpg -c` over it | **this is the one that runs**, with `File_to_Encrypt_Location` pointed into the corpus |
| T1486-9 Data Encrypt Using DiskCryptor | encrypts a whole volume | destroys data outside the protected path, and is not reversible from a file-level snapshot |
| T1486-10 Akira Ransomware | writes 100 × 1 MB of random bytes to the root of `C:` | hardcoded to `C:\`, outside every protected path |

Two consequences worth stating plainly. The first is that **the entropy case
this corpus most wants is the one it cannot run**: T1486-10 writes
high-entropy files with a ransomware extension, and it writes them where the
agent is not looking. The second is that T1486-8's executor *ignores its own
`GPG_Exe_Location` input argument* and hardcodes
`C:\Program Files (x86)\GnuPG\bin\gpg.exe`, so the arm depends on GPG4Win
being installed at that exact path — a defect in the atomic that this project
works around rather than patches, because a patched atomic is no longer the
published one.

---

## 17. Whether a suspension can be *timed* is a different question from whether it happened

The harness reports a suspension from two places that do not agree, and the
gap between them is a limit on every timing number in Phase 5.

`SuspendWatch` polls the launcher's PIDs for `STATUS_STOPPED` every 10 ms and
reports only a freeze it saw itself. It is deliberately not allowed to read the
ledger, because a check that reads the ledger cannot corroborate the ledger.
The consequence is that a freeze shorter than one poll, or one landing on a
process already exiting, is invisible to it — and every arm in this corpus
except two is a new process per file that lives about 65 ms.

The agent's chain records the escalation regardless. So there are three states,
and the report names which one each arm is in through
`suspend_moment_source`:

| state | what can be said |
|---|---|
| `observed` | the freeze was seen independently and timed; TTS is a measurement |
| `ledger` | the freeze is in the hash chain, named against the launcher's answer key, and timed from a block stamped *after* the suspend call returned — so TTS is an **upper bound** and FEBR counts at least as many files as really got through |
| `null` | no suspension by either account |

What cannot be produced at all is a timed suspension of a process that was
already gone. That is §4's problem, not this one, and no amount of care in the
harness moves it.

---

## 18. FEBR is counted three ways, and they do not measure the same thing

"Files encrypted before the response fired" sounds like one number. On this
corpus it has three sources, each with a case it gets right and a case it gets
wrong, and the report publishes all of them rather than picking one.

| source | how | fails when |
|---|---|---|
| **mtime** (`febr_files_before_suspend`) | count files whose modification time precedes the suspension | the encryptor **deletes** the original: the mtime goes with it, so the file is counted whole and FEBR reads as the entire corpus |
| **launcher** (`febr_from_launcher_writer_count`) | count the writer processes the runner had started by then | the arm is **one process for many files** — 7-Zip's single process says nothing about how far through it got |
| **whole corpus** (fallback) | every damaged file | nothing was suspended, so it is not a fallback but the right answer |

The launcher count is only computed where the answer key itself shows one
writer started per seeded file, which is a property of the run rather than a
claim about the arm. Where the two computable sources disagree, both are
printed: a gap between them is information about the arm's shape, and
collapsing it into a single headline would throw that away.

None of the three can time a file the encryptor reached *between* the
suspension being ordered and it taking effect. That window is small and it is
not zero, and no instrument here measures it.

---

## 19. The false-positive rate is not zero, and the thing that trips it is git

The build plan asks for zero suspensions over an hour of benign work. Measured
on this host, with the agent running and nine third-party workloads looping
inside the protected path for 60.2 minutes [`reports/phase5_benign_soak.json`]:

```
workload runs                          3,385  over 519 cycles
suspensions of this run's processes        6  = 5.98 per hour
  all six                            git.exe
  all six                            resumed, none terminated
suspensions of anything else               0
file events flagged                    3,204  = 3,194 per hour
chain valid                             true  over 184,841 blocks
```

**Six is not zero and the bound is missed.** What the number is made of matters
as much as the number:

* Every suspension was of one tool, `git.exe`, during `git gc` and `git clone`
  — the workload that writes hundreds of small high-entropy files in a burst,
  which is the velocity signature the agent is built to catch.
* Every suspension ended in `resume`. The agent froze a process, looked, and
  let it go. Nothing benign was terminated, which is the rule in §2 of the
  build plan working as intended: suspend before you kill, so that being wrong
  costs milliseconds rather than a process.
* Nothing outside this run's own processes was suspended at all.

Two things this does not settle. `git gc` failed 247 of its 272 runs with
`Permission denied` on a `.rev` file it had just written, which is consistent
with the detector holding the file open to read its entropy — but *consistent
with* is not *caused by*, no experiment here separates the agent from ordinary
Windows file-locking, and the honest position is that it is unexplained. And
the rate is a lower bound: six of the plan's benign corpus members are not
installable here, and `npm-install` failed all 519 attempts, so it contributed
nothing.

---

## 20. An alert is not a suspension, and the gap between them is 534 to 1

The same hour produced **3,204 flagged file events and 6 suspensions**. Both
are published, because a system that raises three thousand alerts and acts on
six is a different system from one that raises six.

The reasons are worth reading literally:

```
entropy 7.94 >= 7.5; no recognised container header   ← makecab output
entropy 7.9x >= 7.5; no recognised container header   ← .git/objects/*
```

Git's loose objects are raw zlib streams. Cabinet files are a format the
registry does not carry a validator for. Under every content-only predicate
this system has, both are indistinguishable from ciphertext — and that is the
separability result of `docs/THESIS.md` §7.8 arriving from the other
direction. Chapter 7 reached it by showing four repair arms collapse to 90/90
on the unvalidated stratum of a constructed corpus. This reached it by pointing
ordinary tools at a protected directory for an hour and counting.

The response layer is what keeps three thousand alerts from becoming three
thousand incidents: attribution has to reach `CERTAIN`, signals have to agree,
and a suspension is reversible. That is a real defence and it is not the same
as detection being accurate. Anyone reading the 3,204 as a detection figure
would be reading it exactly backwards.

---

## 21. Reading the evidence can stop the evidence being written

The ledger is a SQLite database and it is deliberately **not** in WAL mode, so
that a second writer contends rather than quietly succeeding. The cost of that
choice is that a long *reader* is a wall too: a full-table `SELECT` holds a
SHARED lock, and the agent's appends queue behind it.

Measured on 20 September 2026, with the ledger at 285,632 blocks in a 180 MB
file. The attack corpus verified the whole chain once per arm — six full table
scans with `fetchall`, each recomputing 285,632 hashes — and the agent fell far
enough behind that five of six arms were published as having detected nothing
while the blocks proving otherwise were written minutes later
(`docs/CORRECTIONS.md` correction 16).

Three consequences that outlive that one run:

* **Verification does not scale with the chain.** The cost of asking "is this
  chain intact" is linear in everything that ever happened, and it is paid
  against a lock the writer needs. At 285,632 blocks it is seconds; the ledger
  grew by 184,841 blocks in a single hour of ordinary work.
* **An hour of benign activity is enough to build a real backlog.** §12 covers
  the agent dropping writes under saturation and saying so. This is the quieter
  failure: nothing is dropped, everything is simply late, and anything that
  reads the chain at the moment of an incident sees a system that noticed
  nothing.
* **Nothing here bounds the lag.** The harness now waits for a sentinel and
  refuses to report an arm it could not drain, which makes the *measurement*
  honest. It does not make the agent faster, and a real operator reading a
  dashboard has no sentinel.

---

## 22. Ciphertext below about 356 bytes cannot reach the entropy threshold, ever

The detector flags a file at **7.5 bits per byte**. Shannon entropy over a
256-symbol alphabet is bounded by `min(log2(N), 8)` for a file of N bytes, so
the threshold is not merely hard to reach in a small file — below a certain
size it is **arithmetically unreachable**, whatever the bytes are.

Measured, 200 draws of `os.urandom` at each size:

| bytes | ceiling `log2(N)` | mean H | max H observed | fraction ≥ 7.5 |
|---|---|---|---|---|
| 123 | 6.943 | 6.504 | 6.719 | 0 / 200 |
| 181 | 7.500 | 6.885 | 7.054 | 0 / 200 |
| 256 | 8.000 | 7.174 | 7.293 | 0 / 200 |
| 512 | 8.000 | 7.591 | 7.671 | 200 / 200 |
| 4096 | 8.000 | 7.954 | 7.965 | 200 / 200 |

The smallest file at which a uniform random draw was observed reaching 7.5 is
**356 bytes**. Below that the threshold is unreachable; between 356 and about
512 it is reachable but not reliable.

**This is not hypothetical and it is not a corner case.** Red Canary's
published T1486-8, run unmodified through `Invoke-AtomicTest` against 200 files
in the protected path, produced **zero detections** — 200 baselines, no flagged
events, no attribution, no response. The reason is in the ledger:

```
block 287959  document_0000.csv       entropy 4.73  size 9814  benign
block 288156  document_0000.csv.gpg   entropy 6.52  size  123  benign
```

The atomic's executor overwrites the target with a fixed 37-byte string and
then GPG-encrypts *that*, so its ciphertext is 123 bytes. Across all 199
`.gpg` files the arm produced, entropy ranged 6.02–6.67 with a mean of 6.50.
Not one of them could have crossed 7.5 if the encryption had been perfect,
because 123 bytes cannot carry 7.5 bits per byte.

Two things follow. The first is about this corpus: the arm is reported as
`detected=False` and it is a real miss, not an artefact — the agent behaved
correctly given its threshold and the threshold cannot see this. The second is
general: **an attacker who encrypts in small chunks is invisible to a
per-file entropy threshold by arithmetic**, and no choice of threshold fixes
it, because lowering it far enough to catch a 123-byte ciphertext puts it below
the entropy of ordinary small files.

This is the second measured blind spot in the same signal. The first is
`base64` (§7 of this document), which lands at 6.000 bits per byte by
construction. Both point the same way as `docs/THESIS.md` §7.8: content-only
inspection is the wrong axis, and provenance is the one that is not.

---

## 23. Microsoft Defender catches the only long-lived encryptor in this corpus

NextronSystems' `ransomware-simulator` is the one member of the attack corpus
whose writer stays alive long enough for a response to reach it — one process,
10,001 documents, a ransom note and a shadow-copy deletion. It could not be
run.

On a clean Windows 11 Enterprise Evaluation guest with default settings,
Microsoft Defender identifies it on sight and blocks every read of the file:

```
Get-MpThreat
  ThreatName : Ransom:Win64/GoHive.PAA!MTB
  Resources  : file:_C:\Users\urds\AppData\Local\URDS\tools\quickbuck.exe

[IO.File]::OpenRead($p)
  Operation did not complete successfully because the file contains a virus
  or potentially unwanted software.
```

Two detections, 73 seconds apart, and the arm reported `damaged 0/0`: the
simulator was started, could not read its own image, and did nothing.

**This is recorded as a limit and not worked around.** Running it needs
real-time protection disabled or a path exclusion added, and neither is a
change this project makes to a machine's malware protection on its own
initiative — in a virtual machine or anywhere else. The decision belongs to
whoever owns the machine.

Three things follow, and the third is the uncomfortable one.

* **The bound in the build plan — a third-party encryptor suspended within 20
  files and 2 seconds — has no arm left to demonstrate it on this corpus.** It
  is reported as not met, in `reports/phase5_attack_corpus.json` under
  `a_third_party_encryptor_was_suspended_within_bounds`.
* **The detection is a point in the simulator's favour as a corpus member.** A
  tool that a commercial engine classifies as ransomware on its file contents
  alone is a more realistic adversary than anything this project would have
  written, which is the whole reason for using it.
* **It is also a point about where URDS sits.** The one attack in this corpus
  that Defender stops outright is the one URDS would have had its best chance
  against; the five it does not stop are the five that walked past URDS too, or
  were named correctly and named too late. Nothing here establishes that URDS
  adds detection over a default Windows install, and §9.13's exclusion of an
  external-detector comparison is why that question stays open rather than
  answered badly.

---

## 24. Recognising zlib cleared git's objects, and opened a second door of a known kind

§19's false positives were git's, and on 2026-12-11 the reason was measured:
every loose git object is a bare zlib stream (RFC 1950), the container registry
had no entry for one, and so the rule read compressed data as encryption. On
this repository's own objects:

```
loose objects >= 512 B, before zlib was registered    393 of 400 flagged
                        after                            <= 2% (test_zlib_container.py)
benign soak, rule only, one hour                       4,324 flagged file events
```

Retraining the behavioural model on 600 git objects did not fix it - the model
still flagged 57% of held-out objects - because no feature could tell a zlib
stream from ciphertext. Registering the format did. It is registered **with a
validator** (header checksum, then the same bounded inflate gzip uses), so the
eleven unvalidated formats of TC-14 are unchanged and ciphertext that happens to
begin with one of the four zlib headers (4 in 65,536) fails the inflate and is
flagged as a forged structure.

What it does not stop, pinned by a test rather than left to be found:
**`zlib.compress(ciphertext)` is a real zlib stream and is exempt under the
deployed `legacy` policy.** That is not a new class of evasion -
`gzip.compress(ciphertext)` has always been exempt for the same one-call price
(§14, and Chapter 9's D4) - but it is a second door of that class. The `ratio`
policy's compression-yield clause closes both, and it does not ship (D5).

Measured afterwards, same host, same workloads, one hour each
(`reports/benign_soak_*_zlib.json` against `reports/benign_soak_*.json`):

```
                              before zlib          after zlib
rule only   flagged events    4,324                2,283 (git pack 1,575, .cab 708)
            suspensions       11 (git, resumed)    0
escalation  flagged events    7,147                3,740 (model 1,746, all small .pyc)
            suspensions       17 (git, resumed)    3 (python.exe, resumed)
kills, either run             0                    0
```

Git's loose objects no longer appear at all. Two kinds still flag and never
suspended anything: git packfiles (`PACK` is not a recognised container) and
makecab's `.cab` output. With escalation on, the model's flags are three
specific pip `.pyc` files (entropy 5.4-5.7, p = 0.56-0.96) rewritten on every
build - the 600 sampled `.pyc` of the training corpus did not include them.
Escalation therefore still costs suspensions on this workload, and stays off by
default. The soak's `git-gc` workload failed on a stale `index.lock` most cycles
in all four runs, so packfile churn is under-exercised, and `npm-install` never
ran; both are harness defects, not detector results.

The cause was a label, not a feature. The `header-preserving` family keeps the
first 512 bytes and encrypts the rest, so a 540-byte "attack" file is 95%
original plaintext. 67 such files under 1,024 bytes were labelled ransomware,
and the model learned that small low-entropy files are attacks. They are now
excluded from training, as 7z-aes is, and reported separately
(`partial_mostly_plaintext` since §26; then 15 on test, model 0%, rule 0% - no
content detector sees them, and this is now stated rather than trained on).
After retraining, the three pip files score 0.001-0.003 (were 0.89-0.97), and
none of the 31,030 `.pyc` files of 512 bytes or more on the host is flagged.
Test FPR is unchanged at 0.0138. Test recall reads 0.9890 (was 0.9839), but most
of that change is the 15 unreachable files leaving the denominator, not a better
model. This check is not independent: the soak pointed at these files, and 600
of the host's `.pyc` are in the training corpus. Only another soak run with
escalation on would be an independent check.

It was run (`reports/benign_soak_escalation_on_relabel.json`, one hour, same
workloads, agent confirmed loading model sha256 `67adb82b...`): **0 suspensions,
0 model flags**, 2,155 rule flags (git pack 1,449, `.cab` 706), chain valid. With
escalation on, the soak now matches the rule-only run. Still not independent of
everything: the workloads are the same ones that found the problem, and this soak
contains no positive control showing the model live in that hour. The previous
soak on the same harness shows it flagging, and the agent's start record shows
it loaded. One host, one hour, and npm-install and git-gc still do not run, so
this is a lower bound on the benign workload, not a field false-positive rate.

---

## 25. Real documents: Govdocs1 found the rule blind to legacy Office

The benign pool was OS and software files; user documents were thin. Govdocs1
thread 000 (Garfinkel et al., DFRWS 2009; 981 files of US government web
content, MD5-verified, `data/govdocs1/000`, not in git) was added. Scored
**before** anything was trained on it, so this is an independent measurement:

```
deployed rule, 971 readable documents       92 flagged (9.5%)
   .ppt                                      67 of 88
   .doc                                      21 of 111
   .swf                                       4 of 4
   .pdf, .html, .txt, .xls, .jpg, ...         0
deployed model (escalation)                  26 flagged
```

Every flagged document was an OLE Compound File (legacy `.doc`/`.ppt`/`.xls`)
or Flash. OLE was not a recognised container, so a slide deck of compressed
pictures read as ciphertext, by whole-file entropy (46) or by the block profile
(42). OLE is now **registered with a validator** that checks the header, every
FAT sector it can reach in the head and tail samples, and the root directory
entry; with neither reachable it answers FORGED rather than trusting the header,
because `legacy` exempts any header that is not FORGED. After it:

```
deployed rule, same 971 documents            5 flagged (0.5%): 4 Flash, 1 .ppt
                                             whose FAT and directory lie
                                             outside both samples
header-preserving (512 B) on 259 OLE files   259 forged, 259 flagged
```

What it does not stop, pinned by `test_ole_container.py`: an encryptor that keeps
the header, FAT and directory and encrypts stream contents leaves a valid compound
file, exempt under `legacy` - format-aware encryption, the class of an encrypted
member in a valid ZIP. Measured: keeping the first 4 KiB left 4 of 259 OLE files
VALID and unflagged. Flash (`FWS`/`CWS`) is still unrecognised. One thread of a
thousand is 981 files; it is a sample of the corpus, not the corpus.

## 26. Partial encryption: four more shapes, and what generalises

The partial families were `intermittent-25` and `header-preserving`, and
leave-one-family-out recall on them was 0.62 and 0.21. Four shapes reported for
real families were added, parameters ours: `head-4k` (first 4 KiB only, the
"fast" mode reported for LockBit 2.0), `intermittent-10` (4 KiB every 40 KiB,
skip-step as BlackCat/ALPHV offers), `intermittent-50`, `header-preserving-4k`.
200 Govdocs1 documents were added as attack originals (800 in all).

Retrained, held-out groups (`reports/behavioral_model_real_metrics.json`):

```
                          recall    FPR      Govdocs1 test documents
rule                      0.8639    0.0221   FPR 0.0036, recall 0.8285
new model                 0.9870    0.0110   FPR 0.0036, recall 0.9741
previous model            0.9890    0.0138   (no documents in its corpus)

leave-one-family-out      before    after
  intermittent-25         0.62      1.00
  header-preserving       0.21      0.68
  head-4k                  -        0.86
  intermittent-10          -        1.00
  intermittent-50          -        0.99
  header-preserving-4k     -        0.85

trained on whole-file encryption only, scored on each partial shape:
  0.04 - 0.57
```

Read the last two blocks together. A model that has seen no partial encryption
does not find it (0.04-0.57); one that has seen some shapes finds a held-out
shape far better. But the shapes are siblings - when `header-preserving` is held
out, `header-preserving-4k` is still in training - so leave-one-family-out here
measures generalisation to a *related* shape, not to an unrelated one. Test
recall is not comparable across rows: the test set gained four partial families
and 200 documents. Samples whose ciphertext is under 2,048 bytes and under half
of what the Monitor reads (100 rows, 18 on test, model 0.11) are not trained
on, by the rule of §24 generalised; `header-preserving-4k` does not apply to a
file of 4 KiB or less (246 skipped - the harness refused the first build, which
had labelled 246 unchanged files as attacks).

After retraining, none of the host's 31,030 `.pyc` files is flagged, and of all
971 Govdocs1 documents rule OR model flags 5, all already flagged by the rule.
That last figure includes training documents and is not independent; the test
row above is.

Soaked afterwards (`reports/benign_soak_escalation_on_govdocs.json`, one hour,
escalation on, agent confirmed loading model sha256 `8758cc32...`): **0
suspensions, 0 model flags**, 2,194 rule flags (git pack 1,486, `.cab` 708),
chain valid - the same as the previous model's hour. The caveats of §24 apply
unchanged: same workloads, no positive control in the hour, `git-gc` and
`npm-install` still not running, one host.

---

## 27. The agent was breaking git, and fixing that exposed a suspension

**What was wrong.** Every earlier soak (§24–§26) ran `git gc` and `npm install`
inside the protected path, and almost none of those runs did anything. `git gc`
failed 1,905 times across six one-hour soaks (2–97 successes per hour), and
`npm install` never ran once. The npm failure was the harness's fault: npm
10.9.3 ignores `--prefix` here, so the script now runs npm with the target as
its working directory. The git failure was the agent's fault. The Monitor
opened files with Python's `open()`, which does not grant `FILE_SHARE_DELETE`.
Git writes `x.lock` and renames it over `x`, and while the Monitor held the
file for hashing, that rename failed. Even one `git clone` inside the
protected path failed in 1 of 3 tries ("could not write config file …
Permission denied"). The same clone outside the path succeeded 3 of 3 times.
A detector that breaks the version control on the folder it protects would be
switched off by its first user.

**The fix.** `detection.open_for_read` now opens with `CreateFileW` and shares
read, write and delete (`detection._open_shared`). A rename *of* a file the
Monitor is reading now succeeds, and so does a delete (tests in
`test_detection.py`). A rename *over* a file the Monitor is reading still fails,
because Windows has no POSIX rename semantics for the replaced target. This gap
is still open.

**The re-soak** (2026-12-11, 17:22–19:23, same host, one hour each):

| run | workload runs | failures | git-gc runs | npm runs | flagged file events | suspensions of our processes |
|---|---|---|---|---|---|---|
| rule only | 2,846 | 0 | 356 | 355 | 2,560 | 1 (reported as 0, see below) |
| escalation on | 2,830 | 0 | 354 | 353 | 2,534 | 1 |

Every workload now runs with no failures. Chain valid in both runs; the
config was restored afterwards. Model escalation added no flags (0 in both
runs). All flags are `static_entropy` on git packs (about 1,830 per hour) and
`.cab` (about 710 per hour), the two unregistered formats §24 already named.

**The false-positive rate is about one suspension per hour, not zero.** With
git actually working, the agent suspended a git process once in each hour.
Both times it suspended `libexec\git-core\git.exe`, writing pack files in
the soak's own clone: `index-pack` during the clone at 17:22:48, and
`pack-objects` during gc at 19:14:52. Both were resumed about 2 seconds later
as near misses (0 and 1 corroborating signals; a kill needs 2). Nothing was
killed. The earlier zero-suspension soaks measured a workload that mostly
failed, so their zero is withdrawn. Git packs are flagged about 1,830 times
an hour, and they cause a suspension only on the rare write where
attribution resolves to a PID.

**A twenty-first harness defect.** The rule-only report filed its suspension
under "other software" and exited 0. The harness booked a suspension as its
own only if it had launched the PID or the PID's parent. Git's writer is three
processes down (`cmd\git.exe` → `mingw64\bin\git.exe` → `libexec\git-core\git.exe`).
The agent log names the file, inside the soak's own workdir. The escalation
record now carries `file_path`, and the soak books any suspension whose file
lies in its own workdir before falling back to PIDs. The two JSON reports
predate this fix. The corrected count for both runs is 1, read from
`agent.log`.

**What removes the suspension: git's formats, registered with validators.**
Git's packfile (`PACK`) and its version-2 pack index (`\377tOc`) are now
recognised containers (`git-pack`, `git-idx`), each with a structural
validator in `containers.py`. Without validators the `legacy` policy would
exempt any file that begins with those four bytes, which is the
header-preserving door described in §24.

- **Pack.** With the whole file in the 1 MiB head sample, a matching SHA-1
  trailer is VALID. Otherwise every object is walked. Each one needs a real
  type, a zlib stream that inflates to exactly its declared length, and, for a
  delta, a base inside the pack.
- **Index.** The fan-out table must never decrease. The object names must be
  strictly ascending and each must sit in its fan-out bucket. The file length
  must match the object count, and the SHA-1 trailer must match.
- **Files still being written** (a clone's `index-pack`, gc's `pack-objects`)
  read INCOMPLETE, and only when every byte present checks out.

Measured (`tests/test_git_container.py`, 24 tests): every truncation of a pack
or an index reads INCOMPLETE, never FORGED. Keeping 4, 512 or 4,096 bytes and
encrypting the rest reads FORGED, and so does a single flipped bit. Every git
pack and index on this host (26 files: 13 packs, 13 indexes) validates, at
1 ms median and 27.5 ms worst. `reports/recf_exemption_evidence.json` has the
two new rows (magic in front of ciphertext): both FORGED and flagged.
Recognised formats go from 19 to 21 and validated formats from 8 to 10. The
unvalidated count stays at 11.

Three things this does not stop, each pinned in a test:

1. Ciphertext wrapped in stored deflate blocks inside a well-formed pack is a
   well-formed pack, the same class as `zlib.compress(ciphertext)` (§24).
2. A pack larger than the 1 MiB head sample, encrypted only past that point,
   reads VALID, because the SHA-1 cannot be checked without reading the whole
   file. This is the same first-megabyte limit as the entropy sample. A walk
   that spends its 16 MiB inflation budget stops and is judged on what it saw.
3. The escalation model's features do not treat git as a container. It was
   trained with packs counted as headerless, and changing its inputs without
   retraining would feed it vectors it never saw.

`git fetch` with thin packs rewrites a pack's header after appending objects.
Caught between those two writes, a pack could read FORGED. Neither soak
workload does this, so it has not been measured.

**The soak with the validators** (2026-12-11, 20:06–22:07, same host, one hour
each, with the agent restarted on the new code):

| run | workload runs | failures | suspensions | flagged file events | git-pack flags | .cab flags | model flags |
|---|---|---|---|---|---|---|---|
| rule only | 2,861 | 0 | 0 | 692 | 18 | 674 | — |
| escalation on | 2,870 | 0 | 0 | 715 | 13 | 702 | 0 |

Both runs exited 0, and the corrected booking (escalation `file_path`, workdir
first) found no suspension of anything. Chain valid; config restored; no
leftovers. Git-pack flags fell from about 1,830 an hour to 13–18, and total
flags fell by about 72%. `.cab` (no validator) is now nearly all that is left.

**The 31 git-pack flags that remain: a read race in the Monitor.** In the
agent log every one is a `tmp_pack_*` written by `git gc --aggressive`, and
every one was "refused": the writing process had already exited, so nothing
was suspended. Two reproductions caught no FORGED reading:

- 30 plain gc runs on a scratch clone;
- 60 runs of the soak's exact workload (a 333 MB no-hardlinks clone,
  `gc --aggressive`), polling every temp pack. These took 267 snapshots: 188
  VALID, 69 INCOMPLETE, 10 too short to show a header, 0 FORGED.

The ledger answered it (an elevated, read-only dump of the 31 records).
None was FORGED. All 31 read `container_format: None`,
`validation_state: unvalidated`, "entropy 8.0 >= 7.5; no recognised container
header". The Monitor reads a file three times: the magic bytes, then the size,
then the 1 MiB sample. Git creates `tmp_pack_*` empty and then writes it. The
magic read and the stat found an empty file, and by the sample read a
megabyte of pack was there. The sample scored 8.0, and the empty magic named
no container.

Fixed: `detection.consistent_sample` takes the magic and the size from the
same read as the sample. A file that grew past the stale size is re-sized
from what was read, or re-stat'd and given a real tail if it is larger than
the sample. Both detection paths in `app.py` use it. Three tests in
`test_git_container.py` cover it, and the end-to-end one fails without the
fix. The race is not specific to git: any file created empty and then filled
can be scored on bytes its magic never saw. The soak has not been re-run
since this fix.

**Timing tests.** `test_detection_latency_under_100ms` and
`test_tc11_detection_stays_within_budget_under_load` failed only late in a full
suite run. The cause is CPU throttling on this laptop, not URDS: after 100 s
of load on every core, with no URDS code running, p95 rose from 38 ms to 95 ms.
Both tests now carry a `latency` marker, and `scripts/run_all_tests.sh` runs
them first, on a rested CPU. The 100 ms target is unchanged.

## What is not claimed anywhere in this repository

* That detection is complete. §6 and §7 above are open.
* That the response is pre-emptive. §1.
* That the ledger resists an attacker with write access to it. §5.
* That anything was measured on a platform other than the one named in the
  artefact that reports it.
* That a gate passing means the thing it gates is true. Four of the six
  corrections in [CORRECTIONS.md](CORRECTIONS.md) were **passes**.
