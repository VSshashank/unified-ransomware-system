# SYSTEM EXPLAINER — what happens, in order, when URDS runs

**Unified Ransomware Detection & Recovery System (URDS).**
Written against branch `main` at commit `92219fa`, read in a working session on
**9 September 2026**. Every mechanism below was read out of the file it is cited
from in that session; every number came from a file in `reports/` or from a
command run in that session and shown here.

Companion documents, and how this one differs from each:

| Document | Answers |
|---|---|
| [`FLOW.md`](FLOW.md) | *what each file does* — a file-by-file map |
| [`APPROACH.md`](APPROACH.md) | *why each decision was made* |
| **this file** | *what happens, in what order, when the system runs*, with the code that does it |

---

## 0. How to read this, and what to distrust

### 0.1 The eight headings

Every numbered step carries the same eight headings, in the same order:
**What happens**, **Why it happens**, **Technology**, **Where in the code**,
**Data in / data out**, **Failure mode**, **Configuration**, **How it is
proven**. Where a heading does not apply it says `n/a` and why, rather than
being dropped.

Citations are `path :: symbol`, with `:LINE` where the claim is about a specific
guard or branch. Line numbers were read, not estimated, and are re-verified in
§N at the end of this document.

### 0.2 The vocabulary this system invented

Ten terms carry meaning that is local to this codebase. Each is defined again at
first use; they are collected here so a reader can come back to them.

| Term | Meaning |
|---|---|
| **signal** | The name of *which* detection rule fired, carried on every verdict alongside the verdict itself. Five exist: `entropy_rise`, `structural_mismatch`, `partial_entropy`, `static_entropy`, `ransom_extension`. `suspected_encryption` is the *conclusion*; the signal is the *reason*. Defined at **C12**. |
| **avoidance cost** | What an attacker must spend to *not trigger* a given signal, on a four-point ordinal ladder. Defined at **D4**. |
| **forgery cost** | What an attacker must spend to make a given *suppression rule* fire on a file they control, on the same ladder. Defined at **D5**. |
| **attenuated** | The outcome when a suppression rule matched but was outranked: the alert **stands**, and both costs are recorded on the event so the operator can see their rule was consulted and lost. Defined at **D6**. |
| **cancelled** | The outcome when a suppression rule matched and outranked the signal: the alert is removed. The decision is still chained. Defined at **D6**. |
| **deferred** | A verdict name, not a third truth value. The container's own validator ran and could not finish, under a policy that refuses to read that as proof. `suspicious` stays `True`. Defined at **C12.5**. |
| **validation_state** | The container validator's answer *by name* — `valid` / `forged` / `incomplete` / `unvalidated` / `unreadable`. Strictly more information than the tri-state. Defined at **C9**. |
| **tri-state** | `validation_state` projected to `True` / `False` / `None` for the classifier. `None` collapses three distinct situations. Defined at **C10**. |
| **fan-out gate** | The three-way branch at the end of `handle_event()` that decides which of three work items (if any) is handed to the worker thread. Defined at **E2**. |
| **first_sighting** | The boolean `_record()` returns: `True` when this path had never been seen before in this monitor run. It gates exactly one ledger write per path. Defined at **E1**. |

### 0.3 Three things this document corrects

**The README is no longer stale in the way you may have been told.** Earlier
guidance said `README.md` calls the four backend services "stubs". On `main` it
does the opposite: `README.md:7` reads *"All six services are implemented.
Nothing in `services/` is a stub any more."* The README is accurate about
service status. It is a Weeks 1–16 document and does not describe the Phase 5–8
governance layer at all, which is a gap of scope, not of accuracy.

**`FLOW.md` and `MITIGATION_INVENTORY.md` carry line numbers that no longer
resolve, and two substantive claims that are now wrong.** Both are catalogued in
§N.2. The most important: `FLOW.md:339` states the admissibility comparison is
`>=`; the code at `services/monitor/admissibility.py:159` is `>`. **The code
governs.**

**The behavioural model's corpus is synthetic, not "real files AES-encrypted".**
`FLOW.md:517` still carries the older claim. `src/train_behavioral_model.py:16-31`
retracts it explicitly and by name. See **K3**.

### 0.4 Steps added to the specified table of contents

Five steps happen in the code that the commissioning table of contents did not
list. They are numbered decimally and flagged here, per instruction:

- **C4.5** — two silent event drops before classification (`isfile`, `getsize`).
- **C12.5** — the `deferred` verdict, the fifth verdict name.
- **H4.5** — `/response/trigger`'s explicit `skipped` branch when no PID was attributed.
- **I9.5** — the `recovery_completed` and `recovery_failed` aggregate ledger blocks.
- **K7.5** — `src/eda_datasets.py` and `src/train_io_behavior_model.py`, two `src/` modules Part K does not list.

One listed step is **partly not implemented**: the dashboard has no chain-verification
panel. See **J3**.

---

# Part A — Bring-up and topology

## A1 — `docker compose up`

### What happens
Six services build from six directories and start on one user-defined bridge
network called `ransomware_net`. Five are FastAPI/uvicorn processes; the sixth
is Streamlit. Compose builds all six, then starts them in dependency order:
`monitor`, `ml_engine` and `ledger` have no `depends_on` and start immediately;
`response` waits for `ledger`; `gateway` waits for all four backends;
`dashboard` waits for `gateway`.

### Why it happens
The dependency edges are not about build order — they exist so a container does
not begin serving requests it will fail. The gateway's `/health` fans out to all
four backends (`services/gateway/main.py :: health() :151`), so a gateway that
started before them would report `degraded` on its first probe and take itself
out of the dashboard's dependency chain.

### Technology
Docker Compose file format `3.8`, bridge driver. `condition: service_healthy`
rather than the default `service_started`: the default only waits for the
container process to exist, which for a Python service means "uvicorn has been
exec'd", not "the app can answer". `service_healthy` waits for the container's
own healthcheck to pass.

### Where in the code
`docker-compose.yml`, whole file. The dependency edges:

```yaml
# docker-compose.yml:117-119
    depends_on:
      ledger:
        condition: service_healthy
```

```yaml
# docker-compose.yml:154-162
    depends_on:
      monitor:
        condition: service_healthy
      ml_engine:
        condition: service_healthy
      ledger:
        condition: service_healthy
      response:
        condition: service_healthy
```

### Data in / data out
In: `.env` (or the shell environment) supplying every `${VAR:-default}` in the
file; six build contexts under `services/`. Out: six running containers, one
bridge network, four host-side port bindings on `127.0.0.1` and two on all
interfaces (**A3**), and five bind-mounted host directories (**A5**).

### Failure mode
A service whose healthcheck never passes leaves every service that depends on it
in `Created` and never started. Compose reports `dependency failed to start:
container <name> is unhealthy` and exits non-zero. There is no timeout override
in this file, so Compose uses its own default. `restart: unless-stopped` is set
on every service, so a container that starts and later crashes is restarted; a
container that never becomes healthy is not.

### Configuration
Every environment key in `docker-compose.yml` uses `${VAR:-default}`, so an
absent `.env` still starts a working stack on the committed defaults. The full
table is at **L6**.

### How it is proven
`services/gateway/tests/test_compose_contract.py` (77 lines) parses
`docker-compose.yml` and asserts the topology directly, rather than trusting the
prose. It ran green in this session as part of the gateway suite's 86 passes
(**L1**).

---

## A2 — The health-check design

### What happens
Every one of the six services defines a `healthcheck` that runs *inside* its own
container: a `python -c` one-liner opening its own `/health` URL over
`localhost` with a 2-second timeout. Probes run every 10 s, time out at 3 s,
retry 5 times, and are suppressed for a `start_period` of 10 s (20 s for the
dashboard, which has the slowest cold start).

### Why it happens
Two different consumers need two different answers, and this is the one Compose
can act on. Without a container-local healthcheck, `depends_on: condition:
service_healthy` has nothing to wait for, and the ordering in **A1** degrades to
"the process was exec'd".

### Technology
`CMD` exec form with `urllib.request` rather than `curl` — the service images
are Python-slim based and do not ship `curl`. The dashboard probes
`/_stcore/health`, Streamlit's own liveness route, because Streamlit does not
serve the project's `/health`.

### Where in the code
`docker-compose.yml:34-39` (monitor), `:66-71` (ml_engine), `:94-99` (ledger),
`:123-128` (response), `:166-171` (gateway), `:188-193` (dashboard). The pattern:

```yaml
# docker-compose.yml:34-39
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8001/health', timeout=2)"]
      interval: 10s
      timeout: 3s
      retries: 5
      start_period: 10s
```

The application side of each: `services/monitor/app.py :: health() :674`,
`services/ml-engine/app.py :: health() :178`,
`services/ledger/main.py :: health() :87`,
`services/response/app.py :: health() :129`,
`services/gateway/main.py :: health() :148`.

### Data in / data out
In: nothing — the probe carries no body. Out: the exit status of the `python -c`
process. Compose reads only that; the JSON body is discarded. The *bodies*
matter to the gateway and the dashboard, not to Compose:

- monitor → `{status: str, service: str, monitoring: bool, entropy_threshold: float}`
- ml_engine → `{status: str, service: str, ember_model_loaded: bool, behavioral_model_loaded: bool}`
- ledger → `{status: str, service: str, blocks: int}`
- response → `{status: str, service: str}`
- gateway → `{status: str, services: {name: <that service's body>}}`

### Failure mode
Five consecutive failures move the container to `unhealthy`. Dependents never
start (**A1**). The ledger's health route is the only one that can answer
*unhealthy on purpose*: `services/ledger/main.py:88-94` wraps `count_blocks()`
and returns **503** with `{"status": "unhealthy", ..., "error": str(exc)}` when
the chain cannot be read — a ledger that cannot read its own chain is not
healthy, and saying `200` would be a lie the whole audit story rests on.

The gateway's `/health` is different again: it returns **503** with
`status: "degraded"` if *any* backend is unreachable or answers ≥400
(`services/gateway/main.py:155-160`). That means the gateway's own container
healthcheck fails whenever a backend is down, so the dashboard follows it down.
That is a deliberate chain, and it is also the loudest failure surface in the
stack.

### Configuration
No environment variable changes healthcheck behaviour; the intervals are literal
in `docker-compose.yml`.

### How it is proven
`services/gateway/tests/test_compose_contract.py` asserts every service defines
a healthcheck and that the `depends_on` conditions are `service_healthy`.
Contract shapes for each `/health` body are asserted per service — e.g.
`services/monitor/tests/test_api.py :: test_health_reports_service_and_threshold :55`.

---

## A3 — The port-binding policy

### What happens
Gateway `8000` and dashboard `8501` publish on **all** interfaces. Monitor
`8001`, ledger `8003` and response `8004` publish on `127.0.0.1` only.
`ml_engine` publishes an **ephemeral** host port on `127.0.0.1` (**A4**).

### Why it happens
The four backend services carry **no authentication of their own**. The comment
block at the top of the file states the consequence in one sentence, and it is
the whole answer:

```yaml
# docker-compose.yml:3-10
# Port publication: the four backend services bind to 127.0.0.1 only. They carry
# no authentication of their own - POST :8003/ledger/log with no token appends to
# the audit trail, and :8004/response/isolate is reachable the same way - so
# publishing them on 0.0.0.0 exposed every one of those routes to the LAN.
# Loopback keeps the host-side tooling working (scripts/si_demo.py and
# scripts/verify_vss.py talk to :8003 and :8004 directly) while removing remote
# reach. Gateway :8000 and dashboard :8501 stay published: they are the intended
# front doors, and the gateway is the only service that authenticates.
```

The trade is explicit: host-side tooling (`scripts/si_demo.py`,
`scripts/verify_vss.py`) still reaches `:8003` and `:8004` directly, which is
what makes the SI demo runnable; remote reach is gone.

### Technology
Docker's `HOST_IP:HOST_PORT:CONTAINER_PORT` publish syntax. Loopback binding is
enforced by the Docker proxy and the `iptables` rules Docker installs, not by
the application. Inside the compose network every service is still reachable by
name on its container port — that is how `monitor` talks to `ml_engine:8002`.

### Where in the code
`docker-compose.yml:15-16, 55-56, 81-82, 104-105, 133-134, 176-177`.

### Data in / data out
n/a — this step publishes sockets; it does not move a payload.

### Failure mode
The gap this leaves is stated in `APPROACH.md:545-552`: **there is no TLS
between services**, against Table 3.1's TLS 1.3 row. Network placement stands in
for transport security. Anything that reaches the Docker host's loopback — any
local process, any other container that can route there — can append to the
ledger and request host isolation with no credential at all. That is acceptable
for a single-host prototype and is recorded as a real gap, not a misreading.

### Configuration
The host IP prefixes are literal in `docker-compose.yml`; there is no variable.
Changing them is a file edit, deliberately.

### How it is proven
`services/gateway/tests/test_compose_contract.py` reads the published port
strings out of the compose file and asserts the loopback prefix on the four
backends and its absence on gateway and dashboard.

---

## A4 — `ml_engine` has no `container_name` and no fixed host port

### What happens
`ml_engine` is the only service with neither `container_name` nor a fixed host
port. It publishes `"127.0.0.1::8002"` — an *ephemeral* host port on loopback,
assigned per replica. `docker compose up -d --scale ml_engine=3` therefore works.

### Why it happens
The reasoning, and the documented contradiction, are in the file:

```yaml
# docker-compose.yml:41-52
  # No container_name, and no fixed host port. Listing 3.21 documents
  #   docker compose up -d --scale ml_engine=3
  # as a supported command, and both of those settings block it: Docker requires
  # a unique name per container, and three replicas cannot all bind host 8002.
  # Listing 3.20's own compose file sets both, so the document contradicts
  # itself - the deployment it specifies cannot run the command it specifies.
  #
  # An ephemeral host mapping keeps a loopback port available per replica for
  # host-side tooling (`docker compose port ml_engine 8002` reports it) while
  # letting the count vary. Nothing needs the fixed 8002: the gateway and the
  # monitor both reach this service as http://ml_engine:8002 over the compose
  # network, where Docker's embedded DNS returns every replica's address.
```

**This is the documented self-contradiction in the specification**: Listing 3.20
prescribes a compose file that sets both settings; Listing 3.21 prescribes a
command those settings forbid. The implementation follows 3.21 and records why.

### Technology
Docker's embedded DNS. `http://ml_engine:8002` resolves to every replica's
container IP and the client picks one, so scaling is transparent to
`services/monitor/pipeline.py :: predict() :170` and to the gateway's `/predict`
route without either knowing a replica count.

### Where in the code
`docker-compose.yml:53-76`. Consumers: `services/monitor/pipeline.py:22`
(`ML_URL` default `http://ml_engine:8002`) and
`services/gateway/routers/proxy.py:10`.

### Data in / data out
In: `--scale ml_engine=N`. Out: N containers named `<project>-ml_engine-1..N`,
each with its own ephemeral loopback port. `docker compose port ml_engine 8002`
reports one.

### Failure mode
Scaling gains you nothing under load, because nothing in this system distributes
work across replicas deliberately — DNS round-robin is whatever the resolver
returns, and each service opens its own client.
`deploy.resources.limits` caps each replica at 2 CPUs and 2 GB
(`docker-compose.yml:72-76`); Compose honours resource limits but ignores
`deploy.replicas` outside Swarm, which is why `--scale` is the documented
mechanism and not a `replicas:` key.

### Configuration
`MODEL_PATH` (default `/models/xgboost_model.pkl`) and `LOG_LEVEL`. Every
replica mounts the same `./models` directory, so all replicas load identical
artefacts.

### How it is proven
`services/gateway/tests/test_compose_contract.py` asserts `ml_engine` has no
`container_name` and no fixed host port — the test exists precisely because
adding either back would silently break the documented `--scale` command.

---

## A5 — Volumes, and what must survive a restart

### What happens
Five host directories are bind-mounted into containers:

| Host path | Container | Mount | Consequence if not persisted |
|---|---|---|---|
| `./data/ledger` | ledger | `/app/data` | **The audit trail is destroyed.** The chain restarts from `GENESIS_HASH` with zero blocks. Every prior detection, suppression decision and response action is gone, and — worse — verification of the new chain returns `valid: true`, because an empty chain is internally consistent. |
| `./models` | ml_engine | `/models` | Both models return **503** with the training command (**F2**). The Monitor's fan-out loses its ML hop; `pipeline.run()`'s `stages` list omits `ml_predicted` and the ledger entry records `prediction` from the Monitor's own verdict instead. |
| `./watched_files` | monitor `/watch`, response `/watch` | the watch tree | Nothing to detect and nothing to restore *to*. Both containers mount the same host directory, which is what lets recovery write a file back to the exact path the monitor watches. |
| `./data/snapshots` | response | `/app/snapshots` | The directory-backed snapshot stand-in (**I7**) has no snapshots, so every `POST /response/recover` returns **404** `SNAPSHOT_UNAVAILABLE`. |
| `./logs` | monitor, ml_engine, ledger, response | `/app/logs` | Log files are lost on restart. No functional consequence — nothing reads them back. |

### Why it happens
Only one of these is load-bearing for a *claim*: `./data/ledger`. The comment
says so:

```yaml
# docker-compose.yml:84-86
      # The hash chain must outlive the container - a wiped ledger is a wiped
      # audit trail.
      - ./data/ledger:/app/data
```

### Technology
Docker bind mounts, not named volumes. Bind mounts were chosen so the artefacts
are inspectable from the host without `docker cp` — `scripts/si_demo.py` edits
`data/ledger/ledger.db` **directly through SQLite** to simulate an attacker with
disk access, which a named volume would make awkward. That same choice is what
forced `journal_mode=DELETE` (**G5**).

### Where in the code
`docker-compose.yml:17-19, 57-59, 83-87, 106-110`.

### Data in / data out
n/a — filesystem mapping, not a payload boundary.

### Failure mode
`./watched_files` mounted from a Windows host arrives inside the Linux VM as
`9p` or `virtiofs`, where inotify watches are **accepted and never fire**. That
is silent, and it is exactly what **C1** exists to detect and route around.

### Configuration
`LEDGER_DB_PATH` (default `/app/data/ledger.db`), `MODEL_PATH`,
`RECOVERY_SNAPSHOT_ROOT` (default `/app/snapshots`), `WATCH_PATH` (default
`/watch`).

### How it is proven
The persistence *requirement* is proven negatively rather than by a test: no
test in the repo restarts a container. What is proven is the consequence —
`services/ledger/tests/test_hash_chain.py :: test_empty_chain_is_valid :30`
asserts that an empty chain verifies as valid, which is why a wiped ledger is
dangerous rather than merely empty.

---

## A6 — Gateway startup: `lifespan()` → `verify_jwt_secret_configuration()`

### What happens
Before uvicorn serves a single request, the gateway's lifespan context runs one
check: is `JWT_SECRET` still the committed default? If it is *and* `URDS_ENV` is
one of `production`, `prod` or `staging`, the function raises `RuntimeError` and
the process does not start. In any other environment it logs a loud multi-line
warning and continues.

### Why it happens
The default secret is in the repository. A token signed with it can be forged by
anyone holding a clone. Warning about that in production and serving anyway is
the failure mode this refuses: a warning in a log nobody reads is
indistinguishable from no check at all.

### Technology
FastAPI's `lifespan` async context manager (the replacement for the deprecated
`@app.on_event("startup")`). Raising inside it aborts application startup
outright — uvicorn exits non-zero rather than binding the port.

### Where in the code
`services/gateway/main.py :: lifespan() :30-34` and
`services/gateway/auth.py :: verify_jwt_secret_configuration() :83-108`:

```python
# services/gateway/auth.py:83-94
def verify_jwt_secret_configuration() -> None:
    """Called at gateway startup. Loud in development, fatal outside it."""
    if JWT_SECRET != DEFAULT_JWT_SECRET:
        return

    environment = (os.getenv("URDS_ENV") or "development").strip().lower()
    if environment in PROTECTED_ENVIRONMENTS:
        raise RuntimeError(
            f"JWT_SECRET is still the committed default while URDS_ENV={environment!r}. "
            # ...
        )
```

`PROTECTED_ENVIRONMENTS` is `frozenset({"production", "prod", "staging"})` at
`services/gateway/auth.py:24`.

### Data in / data out
In: the process environment — `JWT_SECRET` and `URDS_ENV`. Out: either a running
app, or a `RuntimeError` and a non-zero exit. Nothing is returned to a caller;
there is no caller yet.

### Failure mode
**This is the failure mode.** Note the asymmetry that makes it safe:
`JWT_SECRET` is read at *import* (`services/gateway/auth.py:26`) while
`URDS_ENV` is read at *call* time (`:88`). Setting `URDS_ENV=production` in an
already-running process therefore cannot retroactively kill it, and setting a
real `JWT_SECRET` after import has no effect — both of which are the
conservative direction.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `JWT_SECRET` | `dev-only-change-me` | Anything else disables this check entirely (early return at `:85`). |
| `URDS_ENV` | `development` | `production` / `prod` / `staging` turn the warning into a refusal to boot. |

### How it is proven
Four tests, all in `services/gateway/tests/test_authz.py`:
`test_default_secret_refuses_to_start_in_production:330`,
`test_default_secret_only_warns_in_development:337`,
`test_an_overridden_secret_is_accepted_in_production:345`, and
`test_app_startup_runs_the_secret_check:353` — the last asserts the lifespan
actually calls it, so the check cannot be silently disconnected.
---

# Part B — The gateway request path

Every route in this part runs the same prefix: middleware assigns a request ID,
`get_current_user` authenticates, `require_role` authorises where the route asks
for it, `enforce_rate_limit` meters, then `proxy_request` forwards. Read B1–B6
in that order; they are one pipeline, not six independent features.

## B1 — `request_context` middleware and `X-Request-ID`

### What happens
An HTTP middleware runs before every route. It reads an inbound `X-Request-ID`
header, or mints `req_<12 hex>` when there is none, stores it on
`request.state.request_id`, and copies it onto the response headers. Every error
envelope the gateway produces reads the same value back out of request state.

### Why it happens
An error envelope with no correlator cannot be joined to anything. The gateway
proxies to four services and writes `auth_failure` blocks to a fifth; the
request ID is the only field common to the client's error body, the gateway's
log line, and — for a 401/403 — the ledger block written at **B4**.

### Technology
Starlette's `@app.middleware("http")` decorator, which wraps the whole ASGI call
chain. It is deliberately the *outermost* layer, so a request rejected by
authentication still gets an ID.

### Where in the code
`services/gateway/main.py :: request_context() :60-65`:

```python
# services/gateway/main.py:60-65
@app.middleware("http")
async def request_context(request: Request, call_next):
    request.state.request_id = request.headers.get("X-Request-ID", f"req_{uuid4().hex[:12]}")
    response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.request_id
    return response
```

The consumer is `services/gateway/main.py :: build_error() :48-57`, which reads
it with a `getattr` fallback so an error raised before the middleware ran still
produces a well-formed envelope.

### Data in / data out
In: optional request header `X-Request-ID: str`. Out: the same header on the
response, plus `error.request_id: str` inside every error envelope:

```json
{"error": {"code": "...", "message": "...", "timestamp": "...Z", "request_id": "req_..."},
 "details": {}}
```

### Failure mode
The header is caller-controlled and **not validated** — an arbitrary-length,
arbitrary-content string is echoed back and written into ledger `event_data` at
**B4**. Nothing sanitises it. It is a log-injection and chain-noise surface, and
it is not currently bounded.

### Configuration
n/a — no environment variable affects this middleware.

### How it is proven
`services/gateway/tests/test_gateway.py` asserts the error envelope's four
fields (`code`, `message`, `timestamp`, `request_id`) on every error path, in
both directions against `docs/openapi/gateway.yaml`.

---

## B2 — `get_current_user`: JWT decode and signature verification → 401

### What happens
FastAPI's `HTTPBearer(auto_error=False)` extracts the `Authorization` header.
`get_current_user` rejects a missing credential or a non-`bearer` scheme with
**401**, then `decode_token` verifies the signature and the `exp`/`iat` claims
and parses the payload into a `TokenPayload` model. Any `JWTError` or validation
failure is also **401**.

### Why it happens
This is the only authentication boundary in the system. The four backends have
none (**A3**), so a request that gets past here reaches an unauthenticated
service.

### Technology
`python-jose` (`from jose import JWTError, jwt`), HS256 symmetric signing by
default. `auto_error=False` on the bearer scheme is deliberate: with
`auto_error=True` Starlette raises its own 403 for a missing header, which would
report an *authorisation* failure for what is an *authentication* failure. The
explicit branch produces 401.

### Where in the code
`services/gateway/auth.py :: get_current_user() :137-143` and
`:: decode_token() :126-134`:

```python
# services/gateway/auth.py:137-143
async def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> TokenPayload:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Missing bearer token", "details": {}},
        )
    return decode_token(credentials.credentials)
```

### Data in / data out
In: `Authorization: Bearer <jwt>`. Out: `TokenPayload`
(`services/gateway/models.py:20-25`):

| Claim | Type | Note |
|---|---|---|
| `sub` | `str` | required; the rate-limit bucket key (**B5**) |
| `role` | `str` | defaults to `"free"` when absent — never higher |
| `tier` | `str \| None` | optional; preferred over `role` by `resolve_tier()` |
| `exp` | `int` | required; enforced by `jose` |
| `iat` | `int` | required |

Minting is `create_access_token()` at `services/gateway/auth.py:111-123`, with a
`ACCESS_TOKEN_EXPIRE_MINUTES` (default 120) lifetime.

### Failure mode
**401 `UNAUTHORIZED`**, in the project error envelope, with the `jose` reason in
`details.reason`. Every 401 also triggers **B4**. Note that `role` defaults to
`"free"` in the model rather than raising, so a token minted without a role
claim authenticates and then fails authorisation — the least-privileged
direction.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `JWT_SECRET` | `dev-only-change-me` | The HS256 key. Read at import (`:26`). |
| `JWT_ALGORITHM` | `HS256` | Passed to both `encode` and `decode`. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `120` | Lifetime of tokens this gateway mints. |

### How it is proven
`services/gateway/tests/test_authz.py :: test_missing_token_is_still_401_not_403 :150`
is the one that names the distinction; the whole 401/403 split is asserted
across `test_authz.py`'s 33 tests.

---

## B3 — `require_role(*allowed)`: a dependency **factory** → 403

### What happens
`require_role` is not a dependency. It is a function that *returns* a
dependency, closing over the set of allowed roles. The returned coroutine
depends on `get_current_user` in turn, reads `user.role`, lowercases it, and
raises **403** if it is not in the allowed set.

### Why it happens
FastAPI dependencies are resolved by signature, so a dependency cannot take
arguments from the route that uses it. A factory is the only way to write
`Depends(require_role("admin", "enterprise"))` on one route and
`Depends(require_role("admin"))` on another while sharing one implementation.

The second reason is the separation the docstring states: `get_current_user`
decides *whether the caller is anyone at all* (401); `require_role` decides
*whether that someone may do this* (403). A route needing only a valid token
depends on `get_current_user` alone — which is exactly what every GET route
does.

### Technology
Python closures over a `frozenset`, plus FastAPI's `Depends` resolution. The
`frozenset` is built once at import, when the router module is loaded, not per
request.

### Where in the code
`services/gateway/auth.py :: require_role() :146-168`:

```python
# services/gateway/auth.py:146-168
def require_role(*allowed: str):
    """Dependency factory: 403 unless the token's role is one of `allowed`.
    # ...
    allowed_roles = frozenset(role.lower() for role in allowed)

    async def dependency(user: TokenPayload = Depends(get_current_user)) -> TokenPayload:
        if (user.role or FREE_ROLE).lower() not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "FORBIDDEN",
                    "message": "This role is not permitted to perform this action",
                    "details": {"role": user.role, "required_roles": sorted(allowed_roles)},
                },
            )
        return user

    return dependency
```

Where it is applied, and what "403" therefore means per route:

| Route | Guard | Location |
|---|---|---|
| all four `/response/*` | `require_role("admin")` **at the router** | `services/gateway/routers/response.py:15` |
| `/monitor/stop` | `require_role("admin")` | `services/gateway/routers/monitor.py:22` |
| `/monitor/start` | `require_role("admin", "enterprise")` | `services/gateway/routers/monitor.py:15` |
| `/predict` | `require_role("admin", "enterprise")` | `services/gateway/routers/ml.py:17` |
| `/ledger/log` | `require_role("admin", "enterprise")` | `services/gateway/routers/ledger.py:15` |
| `/analyze` | `require_role("admin", "enterprise")` | `services/gateway/main.py:207` |
| every GET | none beyond `get_current_user` | the four router modules |

Two of those placements carry reasons worth repeating. Response actions are
admin-only **at the router**, so a new route added to that file inherits the
guard rather than needing to remember it (`routers/response.py:10-16`).
`/monitor/stop` is admin-only where `/monitor/start` is not, because "stopping
the monitor blinds detection for the whole host, which is the same order of
consequence as a response action" (`routers/monitor.py:20-21`).

### Data in / data out
In: the `TokenPayload` from **B2**. Out: the same `TokenPayload` on success (so
a route can depend on it and receive the user), or a 403 envelope naming both
`details.role` and `details.required_roles`.

### Failure mode
**403 `FORBIDDEN`.** It means *this identity is real and not permitted* — it
never means "no token". A 403 also triggers **B4**.

### Configuration
n/a — the role sets are literal at each call site. This is deliberate: making
them configurable would let a deployment grant response actions to `free` with
an environment variable.

### How it is proven
`services/gateway/tests/test_authz.py:54` (`free` reaches no response action),
`:69` (`admin` reaches every one), `:74` (`enterprise` reaches none),
`:80`/`:86`/`:91` (the `/monitor/stop` split), `:105`/`:122` (operator writes),
and `:133` (`test_every_get_route_is_open_to_any_authenticated_role`), which is
the test that stops the guards drifting onto reads.

---

## B4 — `audit_access_denial()`: the `auth_failure` ledger block

### What happens
The gateway's `StarletteHTTPException` handler checks the status code. On
**401 or 403** it awaits `audit_access_denial()`, which POSTs an `auth_failure`
block to the ledger recording the code, HTTP status, path, method, request ID,
client host and timestamp. Then it returns the error envelope as normal.

### Why it happens
TC-10. A rejected request that vanishes without record is exactly what an
attacker probing for a working token wants. The block goes into the same
tamper-evident chain as everything else, so credential probing is visible after
the fact.

### Technology
`httpx.AsyncClient` via `call_downstream` (**B6**), so the write inherits that
function's 5-second timeout. It is `await`ed rather than fire-and-forget: the
response is not returned until the write has been attempted or has failed.

### Where in the code
`services/gateway/main.py :: audit_access_denial() :81-116`, dispatched from
`:: http_exception_handler() :133-134`:

```python
# services/gateway/main.py:133-134
    if exc.status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN):
        await audit_access_denial(request, exc.status_code, code)
```

The bare `except` is the point of the function:

```python
# services/gateway/main.py:115-116
    except Exception:  # noqa: BLE001 - auditing must never mask the original refusal
        logger.warning("could not write auth_failure to the ledger for %s", request.url.path, exc_info=True)
```

**Why a bare `except` and not a typed one.** `call_downstream` raises
`HTTPException(503)` on any `httpx.HTTPError` — and an `HTTPException` raised
*inside an exception handler* propagates as an unhandled server error, turning a
clean 401 into a **500**. Catching only `httpx.HTTPError` would not catch it,
because `call_downstream` has already converted it. So the catch has to be
total: a dead ledger must not escalate a refusal that was correct.

### Data in / data out
In: the `Request` and the status code. Out, into `POST /ledger/log`:

```json
{"event_type": "auth_failure",
 "event_data": {"code": "UNAUTHORIZED", "http_status": 401, "path": "/response/terminate",
                "method": "POST", "request_id": "req_...", "client": "172.18.0.1",
                "timestamp": "2026-09-09T...Z"}}
```

`client` is `request.client.host` or `None`. Nothing here carries file content —
the ledger stores metadata only (`services/ledger/models.py:3-4`).

### Failure mode
Swallowed and logged at WARNING. The caller still receives their 401 or 403.
**This is a deliberate audit-trail gap**: an unreachable ledger loses the record
of the probe entirely, and there is no retry and no queue.

A second gap is named in the function's own docstring and is *not* fixed:

```python
# services/gateway/main.py:92-95
    Note for operations: this endpoint is unauthenticated by nature, so a caller
    spamming bad tokens appends to an append-only chain. Bounding that - a
    per-client suppression window - is worth doing before this faces a hostile
    network, and is deliberately not attempted here.
```

An unauthenticated attacker can grow the chain without limit. That is an
availability and storage problem the current design accepts.

### Configuration
`LEDGER_URL` (default `http://localhost:8003` in
`services/gateway/routers/proxy.py:11`; `http://ledger:8003` in compose).

### How it is proven
`services/gateway/tests/test_authz.py :: test_tc10_missing_token_creates_an_audit_entry :259`,
`:: test_tc10_forbidden_role_is_audited_too :279`,
`:: test_tc10_every_rejection_shape_is_audited :299`,
`:: test_tc10_a_successful_request_writes_no_auth_failure :305`, and — the one
that proves the bare `except` —
`:: test_tc10_a_dead_ledger_does_not_turn_a_401_into_a_500 :311`.

---

## B5 — `enforce_rate_limit`: token bucket by tier → 429

### What happens
A per-`(sub, tier)` token bucket. On each request the bucket refills by
`requests_per_minute / 60` tokens per elapsed second, capped at `burst`; if
fewer than one token remains the request is refused with **429**; otherwise one
token is spent and the resolved tier is stashed on `request.state`.

### Why it happens
Three tiers exist in the contract and each carries a different cost to serve —
`/predict` spends real inference budget, `/ledger/log` appends permanently. A
bucket rather than a fixed window lets a client burst up to `burst` and then
settle to the sustained rate, which is the shape a dashboard polling at 1 Hz
plus an occasional batch actually has.

### Technology
Hand-rolled token bucket over `time.monotonic()`, held in a module-level dict.
`monotonic` rather than `time()` so a clock adjustment cannot hand out free
tokens.

### Where in the code
`services/gateway/rate_limit.py`, whole file (57 lines):

```python
# services/gateway/rate_limit.py:9-20
RATE_LIMITS = {
    "free": {"requests_per_minute": 60, "burst": 100},
    "premium": {"requests_per_minute": 300, "burst": 500},
    "enterprise": {"requests_per_minute": 1000, "burst": 2000},
}

ROLE_TO_TIER = {
    "admin": "enterprise",
    "enterprise": "enterprise",
    "premium": "premium",
    "free": "free",
}
```

```python
# services/gateway/rate_limit.py:25-29
def resolve_tier(user: TokenPayload | None) -> str:
    if user is None:
        return "free"
    claimed = (user.tier or user.role or "free").lower()
    return ROLE_TO_TIER.get(claimed, claimed if claimed in RATE_LIMITS else "free")
```

`resolve_tier` prefers the **tier** claim over the role, then maps a role name
through `ROLE_TO_TIER`, then accepts a raw tier name if it is a known tier, and
otherwise falls back to `free`. That precedence is why **B7**'s bootstrap check
examines the tier as well as the role — a `free` role carrying
`tier: "enterprise"` gets a 1000 rpm budget.

### Data in / data out
In: `TokenPayload`. Out: `None` on success, with the side effects
`_buckets[f"{sub}:{tier}"]` updated and `request.state.rate_limit_tier` set. On
refusal, a 429 envelope carrying `details.tier`, `details.requests_per_minute`
and `details.burst`.

### Failure mode
**429 `RATE_LIMIT_EXCEEDED`.** Two real limits worth naming:

1. `_buckets` is a module-level dict that **nothing ever evicts from**
   (`services/gateway/rate_limit.py:22`). One entry per distinct
   `(sub, tier)` pair, retained for the process lifetime. `reset_rate_limits()`
   at `:32` exists for tests, not for operations.
2. The bucket is **per gateway process**. Two gateway replicas would each grant
   the full budget.

### Configuration
n/a — the tiers and their numbers are literal. There is no environment override,
deliberately: a deployment cannot quietly raise its own limits.

### How it is proven
`services/gateway/tests/test_gateway.py` covers the 429 path and the envelope;
`services/gateway/tests/test_benchmarks.py` measures the API p95 with the
limiter in the path — `reports/gateway_benchmarks.json` records **mean 1.908 ms,
p95 2.528 ms over 1000 samples** against a 200 ms target, and rejected requests
at **mean 1.532 ms, p95 1.842 ms** over 200 samples.

---

## B6 — `proxy_request()` / `call_downstream()`: httpx, 5 s, and the 503

### What happens
`call_downstream` opens a fresh `httpx.AsyncClient` with a **5.0 second**
timeout and issues one request. `proxy_request` wraps it: it lifts the inbound
query string into `params`, calls `call_downstream`, decodes the JSON body
(falling back to `{"message": <text>}` when the body is not JSON), and — if the
downstream status is ≥400 — raises `HTTPException` carrying the downstream's
status code and its body nested inside `details`.

### Why it happens
The query string forwarding is the load-bearing half. `/ledger/blocks` takes
`offset`, `limit`, `event_type`, `file_path` and `newest_first`, and recovery's
`last_known_hash()` depends on all of them reaching the ledger. Dropping the
query string would silently turn a filtered lookup into an unfiltered one.

### Technology
`httpx.AsyncClient` as an async context manager, so a client is created and
closed per call. That is not free — but it is what makes the gateway's failure
behaviour simple: there is no shared pool whose state can outlive a downstream
restart. Contrast the Monitor's worker thread, which holds **one** long-lived
`httpx.Client` for the process lifetime (`services/monitor/app.py :: _drain() :598`),
because there the call rate is high and the failure is already best-effort.

### Where in the code
`services/gateway/routers/proxy.py`, whole file (49 lines):

```python
# services/gateway/routers/proxy.py:22-30
async def call_downstream(method: str, base_url: str, path: str, json_body: Any | None = None, params: dict[str, Any] | None = None) -> httpx.Response:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            return await client.request(method, f"{base_url}{path}", json=json_body, params=params)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "DOWNSTREAM_UNAVAILABLE", "message": f"Downstream service unavailable: {base_url}", "details": {"error": str(exc)}},
        ) from exc
```

```python
# services/gateway/routers/proxy.py:33-49
async def proxy_request(request: Request, method: str, base_url: str, path: str, json_body: Any | None = None) -> JSONResponse:
    params = dict(request.query_params)
    response = await call_downstream(method, base_url, path, json_body=json_body, params=params)
    try:
        payload = response.json()
    except ValueError:
        payload = {"message": response.text}
    if response.status_code >= 400:
        raise HTTPException(
            status_code=response.status_code,
            detail={
                "code": "DOWNSTREAM_ERROR",
                "message": f"Downstream service returned HTTP {response.status_code}",
                "details": payload if isinstance(payload, dict) else {"response": payload},
            },
        )
    return JSONResponse(status_code=response.status_code, content=payload)
```

### Data in / data out
In: the client's `Request` (for its query string), a method, a base URL, a path,
and optionally a JSON body. Out: a `JSONResponse` carrying the downstream body
verbatim with the downstream status code.

**Two distinct 5xx paths, and the distinction matters:**

| Situation | Status | `error.code` |
|---|---|---|
| downstream unreachable / timed out / connection error | **503** | `DOWNSTREAM_UNAVAILABLE` |
| downstream answered ≥400 | **the downstream's own code** | `DOWNSTREAM_ERROR` |

So a ledger 503 surfaces as a gateway 503 with code `DOWNSTREAM_ERROR`, while a
ledger that is *not listening* surfaces as 503 `DOWNSTREAM_UNAVAILABLE`. A
monitor 404 (`FILE_NOT_FOUND`) surfaces as a gateway **404**, not a 503.

### Failure mode
The 5-second timeout is the only bound. Nothing retries, and nothing
circuit-breaks: a downstream that is slow rather than down costs every request
its full 5 seconds. Against the gateway's own p95 of 2.528 ms, one slow
downstream is a 2000× outlier the p95 will not show.

### Configuration
| Variable | Default (code) | Default (compose) |
|---|---|---|
| `MONITOR_URL` | `http://localhost:8001` | `http://monitor:8001` |
| `ML_URL` | `http://localhost:8002` | `http://ml_engine:8002` |
| `LEDGER_URL` | `http://localhost:8003` | `http://ledger:8003` |
| `RESPONSE_URL` | `http://localhost:8004` | `http://response:8004` |

The `localhost` defaults are for running a service outside Compose; the compose
file overrides all four (`docker-compose.yml:136-139`). The 5.0 s timeout is a
literal at `services/gateway/routers/proxy.py:24` — there is no variable.

### How it is proven
`services/gateway/tests/test_gateway.py` (270 lines) asserts the contract in
both directions against `docs/openapi/gateway.yaml`: every route the code
defines appears in the spec, and every route the spec defines exists in the code.
The query-string forwarding specifically is what
`services/gateway/routers/ledger.py:32-33` comments on and what TC-25 exercises
end-to-end (`services/gateway/tests/test_tc25_full_traverse.py`, 303 lines).

---

## B7 — `POST /auth/token`: what it does **not** verify

> **Development-only affordance. This must not ship.** The code says so in a
> banner comment; this section repeats it because it is the single largest
> security hole in the system.

### What happens
The route accepts an optional body of `{sub, role, tier}` — all three defaulting
to the least-privileged values — and returns a signed JWT. It **verifies no
identity whatsoever**. Two guards limit the blast radius: the whole endpoint is
switchable off, and any request for a role *or* tier above `free` must present a
shared secret in an `X-Bootstrap-Secret` header.

### Why it happens
Local development and the demo scripts need a token, and there is no identity
provider. The alternative — a hardcoded token in each script — would be worse,
because it could not be revoked or switched off.

### Technology
`secrets.compare_digest` for the bootstrap comparison, on **bytes**, not `str`.
That detail is load-bearing:

```python
# services/gateway/auth.py:66-80
def bootstrap_secret_matches(presented: str | None) -> bool:
    """Constant-time compare that fails closed when no secret is configured.

    An unset secret must not be matchable by an absent header - that would make
    "no secret configured" mean "admin for everyone", which is the bug this
    whole check exists to close.

    Compared as bytes, not str: Starlette decodes headers as latin-1, and
    secrets.compare_digest raises TypeError on a non-ASCII str, which would turn
    an odd header into a 500 instead of a clean 403.
    """
    expected = bootstrap_secret()
    if not expected:
        return False
    return secrets.compare_digest((presented or "").encode("utf-8"), expected.encode("utf-8"))
```

Two failure-closed properties in nine lines: an unset secret matches nothing,
and a non-ASCII header is a clean 403 rather than a 500.

### Where in the code
`services/gateway/main.py :: issue_dev_token() :163-202`. The banner:

```python
# services/gateway/main.py:165-178
    # =====================================================================
    # PHASE 4 PLACEHOLDER - THIS IS NOT AUTHENTICATION.
    #
    # This endpoint verifies no identity whatsoever. It exists so local
    # development and the demo scripts can obtain a token without an
    # identity provider standing behind them. It must be replaced with real
    # identity management before this gateway is exposed to anyone.
    #
    # Two guards keep the blast radius small in the meantime:
    #   * ALLOW_DEV_TOKENS=false switches the endpoint off entirely.
    #   * Anything above the "free" floor requires the shared bootstrap
    #     secret in the X-Bootstrap-Secret header. An empty POST yields a
    #     free token, which can read but cannot act.
    # =====================================================================
```

The tier check, and why it checks tier as well as role:

```python
# services/gateway/auth.py:56-63
def requires_bootstrap_secret(role: str | None, tier: str | None) -> bool:
    """Whether this token request asks for more than the free floor.

    Tier is checked as well as role, and not as an afterthought: `resolve_tier`
    prefers the tier claim over the role, so a "free" role carrying tier
    "enterprise" is granted a 1000 rpm budget instead of 60.
    """
    return (role or FREE_ROLE).lower() != FREE_ROLE or (tier or FREE_ROLE).lower() != FREE_ROLE
```

The defaults are the least-privileged role, and that is a fix, not an accident:

```python
# services/gateway/models.py:6-12
class TokenRequest(BaseModel):
    # Defaults are the least-privileged role. They used to be admin/enterprise,
    # which made an empty POST to /auth/token a full-privilege token dispenser.
    # Anything above "free" now needs the bootstrap secret - see main.py.
    sub: str = "user_id_123"
    role: str = "free"
    tier: str = "free"
```

### Data in / data out
In: optional `{sub: str, role: str, tier: str}`, optional header
`X-Bootstrap-Secret: str`. Out: `{access_token: str, token_type: "bearer"}`.
The route carries `security: []` in `docs/openapi/gateway.yaml:33` — the
contract declares it unauthenticated.

### Failure mode
Two 403s, with different codes:

| Condition | Status | `error.code` |
|---|---|---|
| `ALLOW_DEV_TOKENS` is not truthy | **403** | `DEV_TOKENS_DISABLED` |
| role or tier above `free` without a matching secret | **403** | `FORBIDDEN` |

`dev_tokens_allowed()` reads the environment **per call**
(`services/gateway/auth.py:43-49`), not at import, so switching it off does not
need a restart.

**Why this must not ship**, stated plainly: `JWT_SECRET` defaults to a value in
the repository, and `DEV_TOKEN_BOOTSTRAP_SECRET` defaults to
`dev-bootstrap-change-me`, also in the repository (`docker-compose.yml:140, 152`).
On the committed defaults, anyone with a clone can mint an `admin` token and
reach `/response/terminate`. **A6** is what stops that combination in
production — it refuses to boot — but only if `URDS_ENV` is set correctly. The
belt-and-braces is `ALLOW_DEV_TOKENS=false`, which removes the route's ability
to issue anything at all.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `ALLOW_DEV_TOKENS` | `true` | `false` (or any non-truthy value) makes every request 403 `DEV_TOKENS_DISABLED`. Read per call. |
| `DEV_TOKEN_BOOTSTRAP_SECRET` | `dev-bootstrap-change-me` (compose) / **unset** (code) | Required in `X-Bootstrap-Secret` for anything above `free`. **Unset means nothing matches** — the endpoint can then only issue `free` tokens. |

Note the asymmetry: the *code* default is unset (`services/gateway/auth.py:53`
returns `""`), which fails closed. The *compose* default supplies a committed
value, which fails open. A deployment that drops the compose environment block
gets the safer behaviour.

### How it is proven
Nine tests in `services/gateway/tests/test_authz.py`: `:158` (empty POST issues
a free token), `:167` (that free token cannot terminate), `:174` (admin without
the secret is 403), `:181` (with it, succeeds), `:193` (wrong secret), `:203`
(**unset secret cannot be matched by an empty header** — the fail-closed case),
`:214` (non-ASCII header is a clean 403, not a 500), `:229` (an elevated *tier*
also needs the secret), and `:236` (the endpoint switches off entirely).

---

## B8 — `POST /analyze`: the composite route

### What happens
One authenticated request drives three downstream hops in sequence:
`POST monitor:8001/features` → `POST ml_engine:8002/predict` →
`POST ledger:8003/ledger/log`. The client receives the **prediction** body. Any
one hop answering ≥400 aborts the whole route with a **503** carrying a distinct
error code naming which hop failed.

### Why it happens
This is the specification's Figure 3.3 flow, kept reachable on demand. The
automatic pipeline in **Part E** deliberately does *not* run for benign events
(`APPROACH.md:604-611`); `/analyze` is how you get that behaviour anyway, for
any file, regardless of verdict.

### Technology
`call_downstream` (**B6**) three times, sequentially — not concurrently, because
each hop consumes the previous hop's output. Guards are three FastAPI
dependencies on the route decorator.

### Where in the code
`services/gateway/main.py :: analyze_file() :205-241`:

```python
# services/gateway/main.py:205-215
@app.post(
    "/analyze",
    dependencies=[Depends(get_current_user), Depends(require_role("admin", "enterprise")), Depends(enforce_rate_limit)],
)
async def analyze_file(payload: AnalyzeRequest, request: Request) -> JSONResponse:
    monitor_resp = await call_downstream("POST", MONITOR_URL, "/features", json_body={"path": payload.file_path})
    if monitor_resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "FEATURE_EXTRACTION_FAILED", "message": "Monitor service failed to extract features", "details": monitor_resp.json()},
        )
```

The three error codes, one per hop:

| Hop | Code on ≥400 | Line |
|---|---|---|
| `monitor:8001/features` | `FEATURE_EXTRACTION_FAILED` | `services/gateway/main.py:214` |
| `ml_engine:8002/predict` | `PREDICTION_FAILED` | `:222` |
| `ledger:8003/ledger/log` | `LEDGER_LOG_FAILED` | `:239` |

### Data in / data out
In: `{file_path: str}` (`services/gateway/models.py :: AnalyzeRequest :53-54`).

Out: the ML engine's prediction body, unchanged — `{prediction, confidence,
model_version, model, timestamp, threat_level, features_importance,
features_used, features_ignored, inference_time_ms}` (**F7**).

The ledger block it writes on the way is `event_type: "analysis"`, and its
`event_data` is the **fullest** of any block type in the system — it embeds the
entire feature dict and the entire prediction:

```python
# services/gateway/main.py:226-234
    ledger_payload = {
        "event_type": "analysis",
        "event_data": {
            "file_path": payload.file_path,
            "features": features,
            "result": prediction,
            "request_id": request.state.request_id,
        },
    }
```

### Failure mode
**Fail-fast, not best-effort — and this is the sharpest contrast with Part E.**
A ledger that is briefly down turns `/analyze` into a 503 *after* the ML call has
already been made and paid for. Compare `services/monitor/pipeline.py :: run() :206`,
where each hop is independent and a dead ledger costs only a missing entry in
`stages`.

The reason for the difference is the caller. `/analyze` has a synchronous client
waiting for an answer, and an answer that silently omitted the audit write would
be a worse lie than a 503. The Monitor's pipeline has no caller; its job is to
do as much of the chain as it can.

**Contrast with the automatic pipeline (Part E), explicitly:**

| | `POST /analyze` (**B8**) | the fan-out (**E2**, **F1**, **G**, **H**) |
|---|---|---|
| trigger | a client request | a watchdog filesystem event |
| runs for | any file, any verdict | only a **suspicious** event with no admitted suppression |
| hops | `/features` → `/predict` → `/ledger/log` | `/predict` → `/ledger/log` → `/response/trigger` |
| first hop | monitor `/features` (never on the event thread) | features built inline in `handle_event` |
| on hop failure | **503**, whole route aborts | hop omitted from `stages`, chain continues |
| response hop | **never** | when `threat_level ∈ {high, critical}` |
| ledger `event_type` | `analysis` | `file_event`, then `response_action` |
| auth | admin or enterprise | none — internal |

Same three services, different trigger, and — importantly — a **different ledger
event type**, so an auditor can tell a human-initiated analysis from an automatic
detection by the block's `event_type` alone.

### Configuration
`MONITOR_URL`, `ML_URL`, `LEDGER_URL` (see **B6**).

### How it is proven
`services/gateway/tests/test_gateway.py` covers the route's contract and the
three distinct failure codes; `reports/gateway_benchmarks.json` records
`POST /analyze` at **mean 2.202 ms, p95 3.473 ms** over 200 samples — with the
note `"downstream services stubbed; this is gateway overhead only"`, which is
the honest scope of that number.
---

# Part C — The detection path (the sub-100 ms budget)

**Everything in this part happens inside
`services/monitor/app.py :: handle_event() :357`, and the latency target is
measured over exactly that function** — from the event arriving to a verdict
existing, `perf_counter()` at `:363` to `perf_counter()` at `:535`. The
docstring says so:

```python
# services/monitor/app.py:357-363
def handle_event(path: str, event_type: str) -> dict | None:
    """Classify one filesystem event and record it.

    Detection latency is measured over exactly this function: from the event
    arriving to a verdict existing. Target is under 100ms.
    """
    started = perf_counter()
```

**The target is <100 ms. The measured values, with their scopes:**

| Measurement | Value | Source |
|---|---|---|
| Table 5.9 headline, Week 20 | **23.992 ms** p95 | `reports/phase5_baseline.json` → `table_5_9.detection_latency_ms.measured` |
| AS benchmark, 40 samples | mean **10.493 ms**, p95 **25.764 ms**, max 27.167 ms | `reports/as_benchmarks.json` → `detection_latency_ms` |
| Phase 6, default policy (Arm A), 140 samples interleaved | median **3.093 ms**, IQR 0.388 ms, p95 **5.393 ms** | `reports/three_arm_experiment.json` → `latency_ms.A` |
| **Under 16-way concurrency, 1200 events** | median **61.279 ms**, p95 **94.650 ms**, **p99 110.550 ms**, max 131.560 ms | `reports/load_test.json` → `concurrent_detection` |

The last row is the honest one. **The budget holds at p95 and is missed at p99
under load** — 36 of 1200 events exceeded 100 ms. `reports/claim_matrix.json`
records that as claim C-13 in exactly those words. The single-threaded figures
above it are not wrong; they are measurements of a quieter thing.

> **Note on the four figures.** `docs/APPROACH.md:919` quotes the Phase 6
> detection-path latency as "4.192 ms median, 6.486 ms IQR, 13.661 ms p95 (140
> samples)". The current `reports/three_arm_experiment.json` reports 3.093 /
> 0.388 / 5.393 for the same arm and sample count. The report is the artefact;
> the prose in APPROACH.md predates the last regeneration. Recorded in §N.2.

**What is on the hot path, and what was deliberately moved off it.** Everything
in Part C is on it. Everything in Parts F, G and H is not — the fan-out is
handed to a worker thread at **E3**. Three specific things were moved or never
added:

- the ML call, the ledger write and the response trigger (**E3**);
- the baseline ledger write, which is queued rather than inline even though it
  concerns a benign file (`services/monitor/app.py:556-562`);
- `extract_features()`, and with it the whole PE parser — it is called **only**
  by `POST /features`, never on the event thread
  (`services/monitor/app.py :: extract_features() :294`).

The inner-content read is a fourth: it is taken only when the policy that
consults it is active, because it costs a bounded inflate for a value nobody
else reads (`services/monitor/app.py :: _inner_content() :76-85`).

---

## C1 — The watchdog observer: `filesystem_for()` / `build_observer()`

### What happens
When `POST /monitor/start` arrives, the service reads `/proc/mounts`, finds the
longest mountpoint prefixing the watch path, and reads that mount's filesystem
type. If the type is in a known set of filesystems that carry no change
notifications into this container, it builds a `PollingObserver`; otherwise a
native `Observer`. Both the chosen backend and a human-readable reason are
stored and reported on `GET /monitor/status`.

### Why it happens
Because the native backend fails **silently** on those filesystems. Watches are
accepted; no event ever arrives. The comment records the measurement:

```python
# services/monitor/app.py:95-104
# Filesystems that carry no change notifications into this container. A bind
# mount from a Windows host is the one that matters here: Docker Desktop passes
# D:\ through to the Linux VM as virtiofs/9p, and inotify watches on it are
# accepted and then never fire. Verified on Windows 11 build 26200 - a host-side
# write produced zero events while the identical write made inside the container
# produced ten. Silence is indistinguishable from "nothing happened", so the
# detector reported healthy and saw nothing at all.
NON_INOTIFY_FILESYSTEMS = frozenset(
    {"9p", "virtiofs", "drvfs", "fuse.grpcfs", "osxfs", "cifs", "smb3", "smbfs", "nfs", "nfs4", "vboxsf"}
)
```

Ten filesystem types, covering Docker Desktop on Windows and macOS, SMB, NFS and
VirtualBox shared folders.

### Technology
`watchdog`. Its native backend is `inotify` on Linux and
`ReadDirectoryChangesW` on Windows; `PollingObserver` stats the tree on an
interval instead. Polling is **not** the default because it costs a directory
stat per interval; it is selected only where the native backend cannot work.

`/proc/mounts` rather than `statfs`: the mount table gives the filesystem *type
name* directly, and a `9p` mount and an `ext4` mount both look like ordinary
directories to `os.stat`.

### Where in the code
`services/monitor/app.py :: filesystem_for() :155-177` and
`:: build_observer() :180-199`:

```python
# services/monitor/app.py:187-199
    if OBSERVER_MODE == "polling":
        return PollingObserver(timeout=POLLING_INTERVAL_SECONDS), "polling", "MONITOR_OBSERVER=polling"
    if OBSERVER_MODE == "native":
        return Observer(), "native", "MONITOR_OBSERVER=native"

    fstype = filesystem_for(path)
    if fstype in NON_INOTIFY_FILESYSTEMS:
        return (
            PollingObserver(timeout=POLLING_INTERVAL_SECONDS),
            "polling",
            f"{path} is on '{fstype}', which delivers no inotify events to this container",
        )
    return Observer(), "native", f"{path} is on '{fstype or 'unknown'}'"
```

The longest-prefix rule at `:174-176` is what makes `/watch` inside `/` resolve
to the bind mount rather than the root filesystem.

### Data in / data out
In: the watch path, plus `/proc/mounts` if it exists. Out: a 3-tuple
`(observer, backend_name: str, reason: str)`. The last two are stored in
`_observer_backend` / `_observer_reason` (`:151-152`) and surfaced on
`GET /monitor/status` as `observer_backend` and `observer_reason`
(`services/monitor/app.py:774-775`).

### Failure mode
`/proc/mounts` missing or unreadable returns `""` and falls through to the
native backend (`:164-165`) — which is correct on Windows and macOS hosts, where
there is no `/proc` and the native backend works.

The residual: a filesystem type not in the frozen set that also silently drops
events would not be detected. The mitigation is that the choice is *reported*
rather than assumed:

```python
# services/monitor/app.py:771-773
        # Which backend is watching, and why. A native watch on a mount that
        # carries no notifications looks identical to a quiet filesystem from
        # the outside, so the choice is reported rather than left to be guessed.
```

Polling's own cost: `MONITOR_POLLING_INTERVAL` defaults to 1.0 s, so a change
can wait up to a second before `handle_event` even starts. **That second is not
inside the measured detection latency** — the timer starts when the event
arrives, not when the write happened. That is a real gap between the measured
number and the wall-clock experience on a `9p` mount, and it is worth stating
because nothing else in the reports states it.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `MONITOR_OBSERVER` | `auto` | `native` or `polling` overrides the detection entirely. |
| `MONITOR_POLLING_INTERVAL` | `1.0` | Seconds between polling passes. |
| `WATCH_PATH` | `/watch` (compose) | Not read by the Monitor itself — it is passed in the `POST /monitor/start` body. |

### How it is proven
`services/monitor/tests/test_api.py` covers `/monitor/start` and the status
contract including `observer_backend`. The measurement in the comment (zero
events vs ten) is a recorded observation, not a test — there is no test that can
assert inotify silence on a filesystem the CI runner does not have.

---

## C2 — `MonitorHandler`: four callbacks, one function

### What happens
Four watchdog callbacks, each guarded on `event.is_directory`, each calling
`handle_event` with a different event-type string.

### Why it happens
One classification path is the whole point: a rename and a modification must
produce the same measurements, the same verdict shape and the same audit record,
differing only in the `event_type` string.

Two things this used to get wrong, both named in `FLOW.md:170-172`:
`on_modified` mislabelled its events as `"created"`, and **`on_moved` did not
exist at all** — so a file renamed into a ransom extension produced no event.

### Technology
`watchdog.events.FileSystemEventHandler` subclassing. Note `on_moved` takes
`event.dest_path`, not `src_path`: the interesting file is where it landed.

### Where in the code
`services/monitor/app.py :: MonitorHandler :652-667`:

```python
# services/monitor/app.py:652-667
class MonitorHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            handle_event(event.src_path, "created")

    def on_modified(self, event):
        if not event.is_directory:
            handle_event(event.src_path, "modified")

    def on_moved(self, event):
        if not event.is_directory:
            handle_event(event.dest_path, "renamed")

    def on_deleted(self, event):
        if not event.is_directory:
            handle_event(event.src_path, "deleted")
```

### Data in / data out
In: a `FileSystemEvent` with `src_path`, `dest_path` and `is_directory`. Out:
`handle_event(path: str, event_type: str)` where `event_type` is one of
`"created"`, `"modified"`, `"renamed"`, `"deleted"`. Directories are dropped
here and nowhere else.

### Failure mode
An exception escaping `handle_event` propagates into the watchdog emitter
thread. Watchdog logs it and the thread continues, so one bad file does not stop
the watch — but the event is lost with no record.

The other limit is duplication: a single logical save often produces several
`on_modified` events (create, write, flush). Each is classified independently.
That is not deduplicated, and it is why `EVENTS` is a bounded deque (**E1**) and
why the baseline write is gated on `first_sighting` (**E4**).

### Configuration
`recursive` in the `POST /monitor/start` body (default `True`) decides whether
subdirectories are watched (`services/monitor/app.py:705`).

### How it is proven
`services/monitor/tests/test_api.py` and
`services/monitor/tests/test_tc01_simulator.py` drive real files through a live
observer. `services/monitor/tests/test_tc13_simulator_families.py` runs all
thirteen simulated families past a live observer — `reports/simulator_families.json`
records **13 of 13 families detected, all within 2 s**, slowest 0.013 s, fastest
0.001 s, and `all_restore_round_trips: true`.

---

## C3 — `matches_patterns()`: the `file_patterns` filter

### What happens
The **first** thing `handle_event` does after starting its timer is ask whether
this path is one the caller asked to watch. An empty pattern list means
everything. A non-empty list is matched with `fnmatch` against both the file's
basename and its whole path.

### Why it happens
Two reasons, and the second is the interesting one:

```python
# services/monitor/app.py:365-369
    # The caller asked for a subset of files. Applied here rather than at the
    # watchdog layer so it covers deletions and renames too, and so the filtered
    # file never reaches the event buffer or the counters.
    if not matches_patterns(path, _file_patterns):
        return None
```

Applying it at the watchdog layer would filter only the callbacks watchdog
offers a filter for. Applying it here covers all four event types uniformly, and
guarantees a filtered file never touches `EVENTS`, `_SEEN_FILES`, or the
counters `/monitor/status` reports.

### Technology
`fnmatch.fnmatch`, not `fnmatchcase`. The reason is platform correctness:

```python
# services/monitor/app.py:214-218
    Patterns are matched against the file name (`*.pdf`, the shape Listing 3.1
    uses) and against the whole path, so a caller who writes a directory-bearing
    pattern gets what they meant rather than silence. `fnmatch` rather than
    `fnmatchcase`: it normalises case per platform, so `*.PDF` matches `a.pdf`
    on Windows, where the filesystem itself does not distinguish them.
```

### Where in the code
`services/monitor/app.py :: matches_patterns() :208-223`, called at `:368`:

```python
# services/monitor/app.py:220-223
    if not patterns:
        return True
    name = os.path.basename(path)
    return any(fnmatch(name, pattern) or fnmatch(path, pattern) for pattern in patterns)
```

`_file_patterns` is module state set by `POST /monitor/start` (`:711`) and
cleared by `/monitor/stop` (`:749`).

### Data in / data out
In: `path: str`, `patterns: list[str]`. Out: `bool`. On `False`, `handle_event`
returns `None` and **nothing else happens** — no event, no counter, no record.

### Failure mode
**This is an evidence-cancelling path with no record and no adjudication.** It
is row M-10 in `docs/MITIGATION_INVENTORY.md` and it is operator-controlled: a
narrow `file_patterns` list is a blind spot the system will not tell you about,
because a filtered file produces no trace of having been filtered. The
mitigation is visibility, not prevention — `GET /monitor/status` echoes the
patterns actually in force:

```python
# services/monitor/app.py:765-767
        # Echoed so a caller can see the filter that is actually in force. An
        # empty list means every file is processed.
        "file_patterns": _file_patterns,
```

### Configuration
`file_patterns` in the `POST /monitor/start` body. Default: `[]`, meaning
everything. There is no environment variable.

### How it is proven
`services/monitor/tests/test_api.py` asserts the status contract echoes the
patterns; the filter behaviour is asserted in the same suite.

---

## C4 — The `deleted` short-circuit, and `ENTROPY_HISTORY.forget()`

### What happens
A `deleted` event never reaches the classifier. It calls
`ENTROPY_HISTORY.forget(path)` and then constructs a fixed event with
`entropy: 0.0`, `file_size: 0`, `magic_bytes: "UNKNOWN"`, `file_hash: None`,
`suspicious: False`, `verdict: "deleted"`, records it, and returns.

### Why it happens
Two reasons, both in the comment, and the second is a real attack surface:

```python
# services/monitor/app.py:371-374
    if event_type == "deleted":
        # Readings describe content that no longer exists. Keeping them would
        # also let a new file at the same path inherit a baseline it never had.
        ENTROPY_HISTORY.forget(path)
```

Retaining the history would let a file created fresh at a deleted path be
compared against the *previous* file's entropy floor — producing a rise that
describes two different files.

### Technology
An early `return` before any file I/O. There is nothing to read: the file is
gone, and `open()` would raise `FileNotFoundError`, which `open_for_read` does
not retry (**C6**).

### Where in the code
`services/monitor/app.py:371-392`. `forget()` itself is
`services/monitor/detection.py :: EntropyHistory.forget() :572-575`:

```python
# services/monitor/detection.py:572-575
    def forget(self, file_path: str) -> None:
        """Drop a path's history. A deleted file's readings describe nothing."""
        with self._lock:
            self._readings.pop(file_path, None)
```

`_PathHistory` holds both the bounded window **and** the never-evicted minimum
(`services/monitor/detection.py:469-486`), so `pop` drops the floor too — which
is what makes this both correct and dangerous.

### Data in / data out
In: `path: str`, `event_type == "deleted"`. Out: an event dict with the fixed
fields above plus `event_id`, `timestamp`, `detection_latency_ms`, and
`process_id: os.getpid()`.

> **An inconsistency worth naming.** The `deleted` branch sets
> `"process_id": os.getpid()` (`services/monitor/app.py:387`), while the normal
> path sets `"process_id": None` (`:532`) with a five-line comment explaining
> that reporting the Monitor's own PID would be *worse than admitting the gap*,
> because the Response service runs in a different PID namespace. The two
> branches disagree. The `deleted` branch never fans out — `suspicious` is
> hard-coded `False` — so nothing acts on that PID today, and it is a latent
> inconsistency rather than a live bug. See **H2**.

### Failure mode
**This is the failure mode**, and it is recorded as row M-12 in
`docs/MITIGATION_INVENTORY.md` with a note that it deserves a second look:

> M-12 … **cancel, forward in time.** Destroys the differential-entropy baseline
> for that path, so a file recreated there starts with no history and the
> `entropy_rise` signal cannot fire on it.

*Delete then recreate* is a write pattern an encryptor can choose. Doing so
disables the one signal that a spoofed header cannot defeat (**C11**), and
`reports/capability_calibration.json` prices that evasion at **low**, not the
declared **moderate**: *"delete the original first, which clears the history …
and the differential signal has nothing to rise from."* The path is defensible
on its own terms and it is a hole; both are true.

### Configuration
n/a — the short-circuit is unconditional.

### How it is proven
`services/monitor/tests/test_detection.py :: test_history_forgets_a_deleted_path :71`
and `:: test_forgetting_a_path_drops_its_floor_too :122`;
`services/monitor/tests/test_baseline.py :: test_a_deleted_file_records_no_baseline :168`.

---

## C4.5 — Two silent drops before classification *(addition — not in the specified list)*

### What happens
Between the `deleted` short-circuit and the first read, two guards can end the
event with no record at all:

```python
# services/monitor/app.py:394-401
    if not os.path.isfile(path):
        return None

    magic = read_magic(path)
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
```

### Why it happens
`isfile` catches a path that vanished between the watchdog event and this call —
a real race on a busy tree, and common with editors that write to a temporary
file and rename. `getsize` failing after `read_magic` succeeded means the file
went away mid-event.

### Technology
`os.path.isfile` (which is itself a swallowed `stat`) and a bare `OSError`
catch.

### Where in the code
`services/monitor/app.py:394-395` and `:398-401`.

### Data in / data out
In: `path: str`. Out: `None` — no event dict, so no `_record`, no counters, no
`/monitor/events` row.

### Failure mode
**These are the failure mode**, and they are rows M-13 and M-14 in
`docs/MITIGATION_INVENTORY.md`: *"cancel — no event"*. Neither logs. An attacker
who can win the race between the watchdog notification and this `stat` gets a
completely silent event. In practice the window is sub-millisecond and the
attacker must also delete their own output, so the exploit is self-defeating;
but the audit gap is real and is unrecorded.

### Configuration
n/a.

### How it is proven
Not directly asserted by any test. The behaviour is exercised incidentally
wherever a test drives a path that does not exist. This is a genuine
coverage gap and is listed as such in §N.3.

---

## C5 — `read_magic()`: the first 16 bytes, 20 signatures, and `ftyp`

### What happens
The first read of the event. Sixteen bytes are read from the front of the file.
`identify_container()` walks a tuple of 20 `(signature, name)` pairs and returns
the first name whose signature prefixes those bytes; failing that, it checks
bytes 4–8 for `ftyp` and returns `iso-bmff`; failing that, `None`.

### Why it happens
High entropy that a declared compressed or media container explains is
compression, not encryption. The container name is the input to that judgement
(**C12**, **C13**). Sixteen bytes is enough for every signature in the table —
the longest is `\x89PNG\r\n\x1a\n` at eight — plus the `ftyp` check at offset 4.

### Technology
Prefix matching against a literal tuple, not `libmagic`/`python-magic`. Three
reasons that matter here: `libmagic` is a C dependency the container would have
to ship; its answers are strings that change between versions, which would make
the `_VALIDATORS` dispatch (**C10**) unstable; and it identifies far more than
the twenty formats this system has a use for.

### Where in the code
`services/monitor/detection.py :: read_magic() :424-429`,
`:: identify_container() :438-450`, and the registry at `:128-153`:

```python
# services/monitor/detection.py:126-153 (abridged)
# Formats that are high entropy *by design*. A hit here is the difference
# between "someone zipped their photos" and "someone encrypted them".
_CONTAINER_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"PK\x07\x08", "zip"),
    (b"\x1f\x8b", "gzip"),
    # ... 15 more ...
    (b"RIFF", "riff"),  # wav/avi/webp
)

# ISO base media (mp4/mov/m4a) puts its brand at offset 4, not 0.
_FTYP_OFFSET = 4
_FTYP_MAGIC = b"ftyp"
```

```python
# services/monitor/detection.py:438-450
def identify_container(magic: bytes) -> str | None:
    """Name the compressed/media container a header declares, if any."""
    if not magic:
        return None

    for signature, name in _CONTAINER_SIGNATURES:
        if magic.startswith(signature):
            return name

    if magic[_FTYP_OFFSET : _FTYP_OFFSET + len(_FTYP_MAGIC)] == _FTYP_MAGIC:
        return "iso-bmff"

    return None
```

**The arithmetic, verified against
`reports/recf_exemption_evidence.json` → `registry`:** 20 signature entries
resolving to **16 unique format names** (ZIP has three entries, GIF two, MP3
two). Plus `iso-bmff`, reached through the `ftyp` branch and not present in the
tuple, that is **17 recognised formats**. Six have validators (**C10**), so
**11 do not**.

### Data in / data out
In: `file_path: str`. Out: `bytes` of length ≤16, or `b""` on any `OSError` or
`ValueError`. Then `identify_container(magic) -> str | None`.

The event carries only the first four bytes, as hex:
`"magic_bytes": magic[:4].hex().upper() if magic else "UNKNOWN"`
(`services/monitor/app.py:489`) — the shape `docs/openapi/gateway.yaml` declares.

### Failure mode
An empty read is ambiguous: a locked file and an empty file both yield `b""`.
That ambiguity is resolved at **C6** by `looks_unreadable`, and getting it wrong
is the single worst failure a detector can have — scoring a locked, actively
encrypting file as entropy 0.0 and calling it benign.

A second, deliberate limit: **four bytes is all a header costs an attacker.**
Writing `Rar!\x1a\x07` over ciphertext buys the container exemption for free,
because `rar` is one of the 11 formats with no validator.
`reports/capability_calibration.json` prices that at **negligible** and records
the construction: `b"Rar!\x1a\x07" + ciphertext`. That is the entire reason
**C9** and **C10** exist.

### Configuration
`MAGIC_BYTES_READ = 16` at `services/monitor/detection.py:47` — a literal, not
an environment variable.

### How it is proven
`services/monitor/tests/test_detection.py :: test_known_containers_are_identified :229`
(parametrised over the signature table),
`:: test_non_container_headers_are_not_identified :234`,
`:: test_get_magic_bytes_returns_four_byte_hex :238`, and
`:: test_get_magic_bytes_on_missing_file_is_unknown :244`.
`reports/recf_exemption_evidence.json` reproduces the registry arithmetic over
all 20 entries independently.

---

## C6 — `open_for_read()`: retry only `PermissionError`, bounded by *time*

### What happens
Every read in the detection path goes through one opener. It retries **only**
`PermissionError`, with exponential backoff starting at 5 ms, until a wall-clock
budget of 40 ms is exhausted. Directories are excluded explicitly. A `retry=False`
caller skips the wait entirely.

### Why it happens
Three separate decisions, each with a measurement behind it.

**Why only `PermissionError`:** *"a file that does not exist will not start
existing, but a locked one almost always frees within milliseconds"*
(`services/monitor/detection.py:171-172`). Retrying `FileNotFoundError` would
spend 40 ms per deleted file.

**Why a time budget rather than an attempt count** — this is the load-bearing
one:

```python
# services/monitor/detection.py:117-123
# The wait is bounded by a time budget rather than an attempt count, because the
# attempt count is the thing a caller cannot reason about: three attempts at
# 50ms of backoff is 150ms per open, and handle_event opens the same file twice,
# which put a locked file at 303ms against the 100ms detection target (measured,
# Windows 11 build 26200). A budget caps the worst case at a number that visibly
# fits inside that target.
READ_RETRY_BUDGET_SECONDS = float(os.getenv("READ_RETRY_BUDGET_SECONDS", "0.04"))
```

**Why directories are excluded explicitly:**

```python
# services/monitor/detection.py:175-179
    Python's `open` goes through the CRT on Windows, which sets errno but not
    winerror, so a sharing violation and a directory are both PermissionError
    with errno 13 and cannot be told apart from the exception. A directory will
    never become readable, so it is excluded explicitly rather than waiting out
    the full budget for it.
```

**Why `retry=False` exists:** `read_magic` has already paid the budget. If it
came back empty on a file with bytes in it, the remaining reads would each wait
the same budget to reach the same empty result — so they are told not to
(`services/monitor/app.py:403, 412`).

### Technology
`time.monotonic()` deadline plus doubling `time.sleep`. Monotonic so a clock
adjustment cannot extend or collapse the budget.

### Where in the code
`services/monitor/detection.py :: open_for_read() :169-198`:

```python
# services/monitor/detection.py:185-198
    deadline = time.monotonic() + (READ_RETRY_BUDGET_SECONDS if retry else 0.0)
    delay = READ_RETRY_BACKOFF_SECONDS

    while True:
        try:
            return open(file_path, "rb")
        except PermissionError:
            if os.path.isdir(file_path):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(delay, remaining))
            delay *= 2
```

`min(delay, remaining)` means the last sleep never overruns the budget.

The context, for why Windows and not Linux:

```python
# services/monitor/detection.py:109-115
# Windows holds files open with deny-share far more often than POSIX does: the
# encrypting process itself, Defender scanning the newly written bytes, and the
# search indexer all take a handle at exactly the moment the watchdog event
# fires. The lock clears in milliseconds, so a short retry recovers the read
# rather than losing the event - measured on Windows 11, an unretried read of a
# file under active write fails with PermissionError roughly once per few
# hundred events.
```

### Data in / data out
In: `file_path: str`, `retry: bool`. Out: an open binary file object, or a
raised `PermissionError` / `OSError`. Every caller
(`read_sample`, `read_tail`, `read_magic`, `sha256_file`) catches
`(OSError, ValueError)` and degrades to `b""` or `None`.

### Failure mode
A file locked for longer than 40 ms yields `b""`, `looks_unreadable` returns
`True`, and `classify` returns the `unreadable` verdict — **not benign**
(**C12**). That is the correct posture: no measurement was taken, so none is
reported.

The residual cost is real: 40 ms out of a 100 ms budget, spent once per event
rather than once per read.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `READ_RETRY_BUDGET_SECONDS` | `0.04` | Total wall-clock ceiling for lock retries per read. |
| `READ_RETRY_BACKOFF_SECONDS` | `0.005` | First backoff; doubles each attempt, clamped to the remaining budget. |

### How it is proven
`services/monitor/tests/test_detection.py :: test_lock_retry_stays_inside_the_detection_budget :314`
(against an `always_locked` fixture),
`:: test_a_file_already_known_to_be_locked_is_not_waited_for_again :333`,
`:: test_the_read_helpers_honour_the_no_retry_flag :346`,
`:: test_a_directory_is_not_retried :362`, and
`:: test_looks_unreadable_separates_a_locked_file_from_an_empty_one :295`.

---

## C7 — `sample_file()` + `measure()`: one read, every measurement

### What happens
`sample_file` reads the leading 1 MB. If the file fits inside that, the same
buffer is returned as both head and tail and **no second read happens**;
otherwise a second seek reads the trailing 64 KB. `measure` then makes **one
pass** over the head buffer, building a `Counter` per 4 KB block, summing those
into a whole-file histogram, and deriving Shannon entropy, three byte statistics
and four block-profile scalars from it.

### Why it happens
Because the alternative was measured and cost double:

```python
# services/monitor/detection.py:363-374
def measure(data: bytes) -> tuple[float, dict]:
    """Entropy, byte statistics and the block profile from one pass over the buffer.

    All three are a function of the same byte histograms, so counting once and
    deriving them together is what keeps the per-event cost flat. Building the
    histogram twice put detection latency at 62ms p95 where sharing it holds
    ~30ms (measured over 40 files, 4KB-2MB, on Windows 11 build 26200) - still
    inside the 100ms target either way, but the target is not the reason to pay
    double. The block profile was added under the same discipline: it is derived
    from the per-block histograms that the whole-file histogram is summed from,
    not from a second walk.
    """
```

The tail read exists for a different reason — ZIP's central directory, PNG's
`IEND`, JPEG's `EOI` and PDF's `%%EOF` all live at the *end* of a file, and
`read_sample` only ever sees the front (**C9**).

### Technology
`collections.Counter` per block, merged with `Counter.update`. A dictionary
merge per block, rather than a second walk over the bytes.

### Where in the code
`services/monitor/detection.py :: sample_file() :247-259`,
`:: read_tail() :226-244`, `:: _profile() :298-318`, `:: measure() :363-378`:

```python
# services/monitor/detection.py:256-259
    head = read_sample(file_path, retry=retry)
    if size <= len(head):
        return head, head
    return head, read_tail(file_path, size, retry=retry)
```

```python
# services/monitor/detection.py:308-318
    totals: Counter = Counter()
    blocks: list[float] = []

    for start in range(0, len(data), block):
        chunk = data[start : start + block]
        counts = Counter(chunk)
        totals.update(counts)
        if len(chunk) >= MIN_ENTROPY_BLOCK_BYTES:
            blocks.append(_entropy_from(counts, len(chunk)))

    return totals, len(data), blocks
```

Called from the event path at `services/monitor/app.py:412-413`.

### Data in / data out
In: `file_path: str`, `size: int`, `retry: bool`. Out from `sample_file`:
`(head: bytes, tail: bytes)` where `tail` is a genuine **suffix** — which is
what `container_status`'s offset arithmetic requires (**C9**).

Out from `measure`: `(entropy: float, statistics: dict)` where `statistics` is
exactly seven keys:

| Key | Type | Meaning |
|---|---|---|
| `printable_ratio` | `float` | fraction of bytes in `[32, 127)` |
| `byte_value_std` | `float` | standard deviation of byte values |
| `chi_square_uniformity` | `float` | χ² against uniform, divided by total |
| `entropy_max_block` | `float` | highest 4 KB-block entropy |
| `entropy_block_spread` | `float` | max block minus min block |
| `high_entropy_block_fraction` | `float` | fraction of blocks ≥ 7.9 |
| `entropy_blocks` | `int` | how many blocks were measurable |

The same seven keys come back from `statistics_of()` on the `/features` path
(`services/monitor/detection.py:392-403`), and that identity is deliberate:

```python
# services/monitor/detection.py:398-401
    Returns exactly the same keys `measure` puts in its second slot. It has to:
    `/features` reaches the feature dict through here and `handle_event` reaches
    it through `measure`, and a consumer that got different columns depending on
    which door it came in by would be scoring two different models.
```

### Failure mode
Any read error yields `b""` (`services/monitor/detection.py:222-223, 243-244`)
and every derived value is 0.0. Paired with `looks_unreadable` (**C6**) that
becomes the `unreadable` verdict rather than a benign one.

A trailing block shorter than `MIN_ENTROPY_BLOCK_BYTES` (2048) is counted into
the whole-file histogram but **left out of the block profile**
(`services/monitor/detection.py:315`), because a short sample cannot fill 256
bins and would drag `entropy_block_spread` down on every file.

**The bounded read is itself a limit.** Entropy is measured over the first
megabyte. A 500 MB file whose first megabyte is untouched and whose remainder is
ciphertext measures as benign. Nothing in the reports quantifies that; it is a
consequence of `ENTROPY_SAMPLE_BYTES` and is stated here because no other
document states it.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `ENTROPY_BLOCK_BYTES` | `4096` | Block size for the profile. |
| *(literal)* `ENTROPY_SAMPLE_BYTES` | 1 MB, `detection.py:45` | Leading read size. |
| *(literal)* `CONTAINER_TAIL_BYTES` | 64 KB, `containers.py:75` | Trailing read size. |
| *(literal)* `MIN_ENTROPY_BLOCK_BYTES` | 2048, `detection.py:62` | Shortest block that enters the profile. |

`CONTAINER_TAIL_BYTES` is 64 KB because *"a ZIP's end-of-central-directory
record may be followed by a comment of up to 65535 bytes, which is the longest
any validator here has to reach back through"* (`containers.py:72-75`).

### How it is proven
`services/monitor/tests/test_detection.py` covers entropy over both file and
buffer paths; `services/monitor/tests/test_benchmarks.py :: test_detection_latency_under_100ms :83`
measures the whole function.

---

## C8 — Shannon entropy: the formula, the ceiling, and the threshold

### What happens
Entropy in **bits per byte** over the sampled prefix, from the byte histogram:

$$H = -\sum_{v=0}^{255} p_v \log_2 p_v \qquad p_v = \frac{\text{count}(v)}{\text{total}}$$

rounded to two decimal places. A file is "encrypted-looking" when
`entropy >= ENTROPY_THRESHOLD`, default **7.5**.

### Why it happens
"Bits per byte" is the average information content of one byte, given the
distribution of the bytes actually present. **8.0 is the ceiling** because there
are 256 possible byte values and $\log_2 256 = 8$: a perfectly uniform
distribution over all 256 values gives exactly 8.0, and no distribution can
exceed it.

**Why 7.5.** The comment gives the operating points:

```python
# services/monitor/detection.py:38-41
# Entropy at or above this is "encrypted-looking". 7.5 bits/byte is the usual
# operating point: plain text sits ~4.5, office documents ~6, and both ciphertext
# and compressed data land above 7.9.
DEFAULT_ENTROPY_THRESHOLD = 7.5
```

7.5 sits in the empty band between "structured content" and "random-looking
content", not next to either.

### Technology
`math.log2` over a `Counter`, in pure Python. Not `scipy.stats.entropy` — the
Monitor container does not ship SciPy, and the histogram is already built.

### Where in the code
`services/monitor/detection.py :: _entropy_from() :277-285`:

```python
# services/monitor/detection.py:277-285
def _entropy_from(counts: Counter, total: int) -> float:
    if not total:
        return 0.0

    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return round(entropy, 2)
```

The threshold is read from the environment once at
`services/monitor/app.py:73` and passed into `classify` at `services/monitor/app.py:438`.

### Data in / data out
In: a byte histogram and a total. Out: `float`, two decimals, in `[0.0, 8.0]`.

### Failure mode
**This is the limitation the rest of Part C exists for.** Compressed archives
sit in exactly the same place as ciphertext. `reports/three_arm_experiment.json`
and `docs/PHASE6_COMPLETION_REPORT.md:158-161` give the sharpest single example:
`bzip2_text` — a bzip2 archive of ordinary prose — measures **7.87 bits/byte**.
On entropy alone it is indistinguishable from encrypted data.

The consequences, both measured:

- **Treat every high-entropy file as an attack** (Arm B, the exemption removed):
  **185 of 275** benign files flag — a **67.3%** false-positive rate against a 5%
  budget (`reports/three_arm_experiment.json` → `d3`). Unusable.
- **Trust the container header** (Arm A, the default): **0 of 275** benign files
  flag, and **10 of 34** attack cases are caught, with entire families at 0/3
  (`reports/three_arm_experiment.json` → `per_arm`).

Neither is acceptable alone. **That gap is the entire reason C9 and C10 exist**,
and the reason a governance layer (**Part D**) is needed rather than a threshold
tweak.

A second, sharper limitation is measured and **open**:
`reports/capability_calibration.json` records that
`base64.b64encode(ciphertext)` lands at **exactly 6.000 bits/byte** — under
`ENTROPY_THRESHOLD` (7.5), under `HIGH_ENTROPY_BLOCK` (7.9), and under
`ENTROPY_RISE_FLOOR` (7.0). *"One standard-library call defeats all three
entropy signals at once."* base32 lands at 5.0 and ascii85 at 6.41. This is
claim C-11 in `reports/claim_matrix.json`. **Nothing in `services/monitor/`
detects it** — grepping the Monitor for `base64` returns nothing.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `ENTROPY_THRESHOLD` | `7.5` | Bits/byte at or above which a file looks encrypted. Read at `services/monitor/app.py:73`; also set in `docker-compose.yml:30`. |

### How it is proven
Five tests fix the formula against known values:
`services/monitor/tests/test_detection.py :: test_entropy_of_empty_data_is_zero :179`,
`:: test_entropy_of_single_repeated_byte_is_zero :183`,
`:: test_entropy_of_uniform_byte_distribution_is_eight :187`,
`:: test_entropy_of_two_equally_likely_symbols_is_one :192`,
`:: test_english_text_entropy_sits_well_below_the_threshold :196`,
`:: test_random_bytes_entropy_sits_above_the_threshold :201`. The threshold's
configurability: `:: test_threshold_is_configurable :436`.
---

## C9 — `container_status()`: the five named outcomes

### What happens
Given the head sample, the tail sample, the declared container name and the real
file size, one function dispatches to a per-format validator and returns one of
five names. **`validation_state`** is this answer, and it is what the ledger
records.

| Outcome | What it means operationally |
|---|---|
| `valid` | The leading structure parses **and** the terminal structure is present. This is the format, complete. |
| `forged` | The leading structure does not parse. A header was pasted over something else. |
| `incomplete` | The leading structure parses, the terminal structure is absent. The format, **still being written** — an archiver appending to a 500 MB ZIP has no central directory yet. |
| `unvalidated` | **No validator exists for this format.** 11 of the 17 recognised formats take this branch. |
| `unreadable` | A validator exists but there were no bytes to judge. |

### Why it happens
Three outcomes, not two, and the reason is the false-positive class it avoids:

```python
# services/monitor/containers.py:22-37
Three outcomes, not two
-----------------------
A file that is still being written also fails a structural check, and it fails
it for an innocent reason: an archiver appending to a 500MB ZIP has no central
directory yet, and a video export has no `moov` yet. Calling that forged would
invent a false-positive class that did not exist before - and it would fire on
every large legitimate write, which is worse than the hole it closes.

So every validator here separates two questions:

    does the *leading* structure parse?   -> is this the format at all
    is the *terminal* structure present?  -> is it finished

    head ok, tail ok      VALID        the format, complete
    head ok, tail absent  INCOMPLETE   the format, still being written
    head bad              FORGED       a header pasted over something else
```

And the reason the whole module exists — a measured evasion:

```python
# services/monitor/containers.py:3-9
The false-positive mitigation in detection.py trusts a file's first four bytes:
high entropy that a declared ZIP, PNG or JPEG header explains is compression,
not encryption. Four bytes cost an attacker nothing. The `spoofer` family in
scripts/ransomware_simulator.py writes exactly those four bytes over its
ciphertext, and reports/simulator_families.json records the result - 0 of 8
files flagged, verdict `benign_compressed`, reason "entropy 7.99 explained by
zip container". The mitigation was turned into the evasion.
```

### Technology
Hand-written, bounded structural parsers — one per format — rather than a
library. Every walk stops after `MAX_WALK_RECORDS` (64) records or
`MAX_WALK_BYTES` (256 KB), and nothing inflates more than 64 KB, **because this
runs inside the sub-100 ms budget** (`services/monitor/containers.py:61-63`).

What each validator actually checks — and why each is expensive to forge:

| Format | Head check | Tail check | What costs the attacker |
|---|---|---|---|
| `zip` | local file header: compression method in the 23 APPNOTE-assigned values, version ≤100, name length 1–4096, member name is printable | EOCD found, its declared comment length reaches exactly EOF, central directory offset in bounds and carrying `PK\x01\x02` | *"random bytes land outside this set 99.97% of the time"* (`containers.py:101`) |
| `gzip` | CM byte is 8 (deflate), reserved FLG bits zero, **then a bounded inflate that must produce output** | none — see below | the inflate: *"to pass it an encryptor has to emit a real deflate stream"* (`containers.py:189-190`) |
| `png` | magic, `IHDR` first with declared length 13, **CRC-32 over the header matches**, non-zero width and height | `IEND` is the last 12 bytes | the CRC: *"four bytes computed over a header the encryptor does not control"* (`containers.py:222-224`) |
| `jpeg` | walk the marker chain from SOI to SOS, every length field consistent | `EOI` within 64 bytes of the end | *"random bytes have to guess their way to a 0xDA marker through length fields they do not control"* (`containers.py:255-256`) |
| `pdf` | `%PDF-` **and** a real indirect object `\d+\s+\d+\s+obj` in the first 64 KB | `startxref` present and `%%EOF` within 64 bytes of the end | *"random bytes produce that pattern about once in 70,000 sampled files"* (`containers.py:309`) |
| `iso-bmff` | `ftyp` at offset 4, then a box chain whose declared sizes tile the file exactly | tiling reaches EOF, or a streaming box type overruns | *"random bytes reach a four-character type from this set about once in 10^9 files"* (`containers.py:328-329`) |

### Where in the code
`services/monitor/containers.py :: container_status() :393-419`:

```python
# services/monitor/containers.py:404-419
    validator = _VALIDATORS.get(container or "")
    if validator is None:
        return UNVALIDATED
    if not head:
        # No bytes to judge. A locked or empty file is not a forged one, and
        # answering FORGED here would flag every file the reader lost a race with.
        return UNREADABLE
    if size is None:
        size = max(len(head), len(tail))

    try:
        return validator(head, tail, size)
    except (struct.error, ValueError, IndexError, zlib.error):
        # A structure that cannot be parsed at all has failed, and failing is
        # the answer - not an exception escaping onto the detection path.
        return FORGED
```

The exception handler is a deliberate **fail-closed**: a parse error is `FORGED`,
not an escape onto the detection path. It is row M-21 in
`docs/MITIGATION_INVENTORY.md`, listed there as one of the five rows that are
*not* evidence-cancelling.

The five names are constants at `services/monitor/containers.py:82-86`; the
dispatch table is at `:378-385`.

### Data in / data out
In: `head: bytes`, `tail: bytes`, `container: str | None`, `size: int | None`.
Out: `str`, one of the five names.

It reaches the event as `"validation_state"` (`services/monitor/app.py:517`)
and travels into every ledger block that can hold an adjudication
(`services/monitor/pipeline.py:161, 253, 299`).

### Failure mode
Three known limits, stated in the module docstring rather than discovered:

```python
# services/monitor/containers.py:51-59
Known limits, stated rather than hidden:

  * A ZIP whose central directory sits between the sampled head and the sampled
    tail is checked for bounds but not for signature - reaching it would mean a
    third read on the detection path.
  * GZIP has no terminal check here. Its CRC-32 trailer can only be verified by
    inflating the whole member, so a truncated GZIP reads as VALID.
  * A JPEG truncated *before* its start-of-scan marker - the first few hundred
    bytes of a write - reads as FORGED rather than INCOMPLETE.
```

The third is a genuine false-positive source on a slow JPEG write.

### Configuration
No environment variable. `MAX_WALK_RECORDS`, `MAX_WALK_BYTES` and
`CONTAINER_TAIL_BYTES` are literals at `containers.py:79, 80, 75`.

### How it is proven
`reports/as_benchmarks.json` → `forged_container_detection_rate`: **48 of 48**
forged files detected across `.gz`, `.jpg`, `.mp4`, `.pdf`, `.png`, `.zip` —
rate 1.0. Asserted by
`services/monitor/tests/test_benchmarks.py :: test_forged_container_detection_rate :225`.
`services/monitor/tests/test_tc16_incomplete_deferred.py` (167 lines) covers the
`INCOMPLETE` branch and `test_tc17_pasted_header.py` (127 lines) the `FORGED`
one.

---

## C10 — `validate_container()`: the tri-state, and what `None` hides

### What happens
`tristate()` projects the five names onto three values for the classifier:
`valid → True`, `forged → False`, **everything else → `None`**.

### Why it happens
`classify` was written before structural validation existed, and `None` is the
value that preserves its original behaviour. A caller who cannot supply the
tri-state is not silently opted into a stricter rule
(`services/monitor/detection.py:776-780`).

**But `None` collapses three distinct situations, and the classifier cannot tell
them apart:**

1. **no validator exists for this format** — 11 of 17;
2. **the validator ran and could not finish** — the file is mid-write;
3. **there were no bytes to read**.

That collapse is row M-06/M-07/M-08 in `docs/MITIGATION_INVENTORY.md` and it is
"§9.3 finding 1". `docs/MITIGATION_INVENTORY.md:100-116` states the consequence:
*"'I could not check' and 'I checked and it passed' produce the same
`benign_compressed`, the same `suspicious: False`, the same `signal: None`."*

This is exactly why `validation_state` exists alongside the tri-state and why
both travel:

```python
# services/monitor/containers.py:429-433
    Exposed separately from `validate_container` so a caller that needs both the
    name and the tri-state pays for one validation rather than two. The name is
    what the ledger records: it is the difference between "this format has no
    validator" and "the validator ran and could not finish", and after the fact
    the tri-state's None cannot tell those apart.
```

### Technology
A three-line projection. No cleverness — the point is that the lossy step is
visible and named.

### Where in the code
`services/monitor/containers.py :: tristate() :422-439` and
`:: validate_container() :442-446`:

```python
# services/monitor/containers.py:435-439
    if status == VALID:
        return True
    if status == FORGED:
        return False
    return None
```

Called at `services/monitor/app.py:421` (event path) and `:309`
(`/features` path).

### Data in / data out
In: `status: str`. Out: `bool | None`.

**The six formats that have validators**
(`services/monitor/containers.py :: _VALIDATORS :378-385`, exposed as
`VALIDATED_FORMATS` at `:390`):

> `zip`, `gzip`, `png`, `jpeg`, `pdf`, `iso-bmff`

**The eleven that do not** (verified independently in
`reports/recf_exemption_evidence.json` → `registry.unvalidated_formats_in_signature_table`):

> `7z`, `bzip2`, `flac`, `gif`, `lz4`, `mp3`, `ogg`, `rar`, `riff`, `xz`, `zstd`

Note the asymmetry: six validators, but only **five** of them correspond to a
name in the signature tuple. `iso-bmff` is reached through the `ftyp` branch
(`services/monitor/detection.py:447`), not the tuple — which is why the registry
report keeps it in `validators_defined` and out of the signature-table lists.

### Failure mode
**The 11 unvalidated formats are the residual, and it is stated plainly in
`APPROACH.md:574-581`:**

> **A header from any other format still buys the exemption on four bytes.** A
> `Rar!` or `BZh` prefix over ciphertext is not distinguishable from the real
> thing by anything in the current feature vector … That is the residual, and it
> is a smaller one than "any four bytes at all", which is what it replaced.

`reports/recf_exemption_evidence.json` → `finding_1` reproduces the arithmetic:
of the 20 signature entries, **13 unvalidated entries return
`benign_compressed`, and 0 return suspicious**.

The reason it cannot simply be fixed is **C13**: making `None` stop meaning
"pass" flags **90 of 90** files in the `unvalidated × incompressible` stratum.

### Configuration
n/a — the validator table is code. `CONTAINER_EXEMPTION_POLICY` changes how the
tri-state is *read*, not what it is (**C13**).

### How it is proven
`services/monitor/tests/test_tc14_unvalidated_closure.py` (146 lines) is the
Table 9.7 acceptance row for exactly this.
`reports/recf_exemption_evidence.json` reproduces the count over all 20 entries.
The tri-state's downstream meaning is asserted at
`services/ml-engine/tests/test_feature_contract.py :: test_structural_validity_maps_to_three_distinct_values :111`
and `:: test_an_absent_structural_check_is_unknown_and_not_forged :118`.

---

## C11 — `EntropyHistory.observe()`: differential entropy

### What happens
Each readable event records its entropy against the path and gets back the
**rise over the lowest substantive reading ever taken on that path in this
monitor run** — or `None` when there is no baseline yet.

### Why it happens
One reading cannot tell an archive from ciphertext. A *sequence* can:

```python
# services/monitor/detection.py:492-495
    One reading says how random a file looks. A sequence says whether it *became*
    that way, which is the difference between an archive someone created and a
    document someone encrypted. Ransomware overwrites existing files, so the
    signature is a large rise on a path that already existed.
```

**"Rise over the lowest substantive reading" — and why not the previous one.**
The baseline is a *floor*, kept separately from the bounded window and never
evicted from it. Two attacks forced that design, in sequence:

```python
# services/monitor/detection.py:497-510
    The baseline is a floor, not a recent value
    -------------------------------------------
    Taking the previous reading lets a multi-pass encryptor walk the entropy up
    in steps too small for any single delta to be a rise, which is what the
    `staged` family does. Taking the minimum of a bounded window fixes that, and
    was what this class did - but a window is still a thing an attacker can
    empty. With ENTROPY_HISTORY_WINDOW at 5, five writes at any entropy below the
    rise floor push the original 4.65 reading out of the deque, and the sixth
    write can be ciphertext: the rise is measured against the warm-up writes
    instead of against the document, comes out under ENTROPY_RISE_THRESHOLD, and
    a ZIP magic over the top then collects the container exemption as well. Both
    of Table 5.7's built mitigations, defeated by six writes. That is the
    `grinder` family in scripts/ransomware_simulator.py, and it is why the
    minimum is now kept separately from the window and never evicted from it.
```

**Why readings under 1 KB never become a baseline:**

```python
# services/monitor/detection.py:98-102
# A reading only becomes a baseline once the file has real content in it.
# Watchdog reports a creation the moment the file exists, usually at zero bytes,
# and every file that has ever been written therefore "rose" from 0.0. Without
# this floor, creating any archive would look like encrypting one.
MIN_BASELINE_BYTES = int(os.getenv("MIN_BASELINE_BYTES", "1024"))
```

**Why this is the one signal a spoofed header cannot defeat.** A magic byte is a
claim about the present. A rise is a claim about the past, and the attacker
cannot retroactively make a document have always been random. `classify` checks
it **first** for exactly that reason (**C12**), and the reason string says so:
*"the {container} header does not explain a rise this large"*
(`services/monitor/detection.py:857`).

### Technology
An `OrderedDict` used as an LRU, keyed by path, holding a `_PathHistory` of a
bounded `deque` plus a separate `minimum` float. Bounded in both directions:
`ENTROPY_HISTORY_WINDOW` readings per path (5), `ENTROPY_HISTORY_PATHS` paths
overall (4096), evicted oldest-first. It takes its own `threading.Lock` because
watchdog threads share one instance.

### Where in the code
`services/monitor/detection.py :: EntropyHistory.observe() :540-564`:

```python
# services/monitor/detection.py:547-564
        substantive = size >= self._min_baseline_bytes and entropy > 0.0

        with self._lock:
            history = self._readings.get(file_path)
            baseline = history.minimum if history is not None else None

            if substantive:
                if history is None:
                    self._readings[file_path] = _PathHistory(self._window, entropy)
                else:
                    history.record(entropy)
                self._readings.move_to_end(file_path)
                while len(self._readings) > self._max_paths:
                    self._readings.popitem(last=False)

        if baseline is None:
            return None
        return round(entropy - baseline, 2)
```

The ordering is subtle and load-bearing: `baseline` is read **before** this
reading is recorded, so a file cannot be compared against itself.

`_PathHistory.record()` at `:483-486` lowers the minimum on **every** substantive
reading, including ones below the rise floor — because those are exactly the
writes an attacker uses to flush the window (`detection.py:512-515`).

Called at `services/monitor/app.py:432`.

### Data in / data out
In: `file_path: str`, `entropy: float`, `size: int`. Out: `float | None`.

**`None` means "no evidence", which is not the same as 0.0**
(`detection.py:544-545`). It reaches the event as `"entropy_delta"`
(`services/monitor/app.py:524`) and the ledger as `entropy_delta`
(`services/monitor/pipeline.py:238`).

### Failure mode
Three, all acknowledged:

**A false-positive source that grows with path age**, stated by the class itself:

```python
# services/monitor/detection.py:517-522
    The cost of this is a detector that grows more sensitive on a long-lived
    path: a file that legitimately spends time at low entropy and later holds
    compressed content will read as a rise. That is a real false-positive
    source, and it is bounded the same way everything else here is - the minimum
    lives inside the per-path record, so the 4096-path eviction and `forget()`
    on delete both drop it, and a monitor restart clears it entirely.
```

**Three ways to have no baseline at all**, each of which disables the signal:
a first sighting; a monitor restart (the history is purely in-memory); a delete
(**C4**). `reports/capability_calibration.json` measures the cheapest of these —
write to an unobserved path — at **low**, against a **moderate** declared cost,
with the note that `EntropyHistory.observe` returns `None` on a first sighting
so the rise branch is unreachable.

**Eviction at 4096 paths.** On a tree with more than 4096 files, the
least-recently-touched paths silently lose their floors.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `ENTROPY_RISE_THRESHOLD` | `2.0` | Bits/byte of rise required. *"Ordinary editing moves entropy by tenths"* (`detection.py:85-89`). |
| `ENTROPY_RISE_FLOOR` | `7.0` | Where the rise must **land**. Deliberately below 7.5, so a rise catches encryption that lands under the static cut-off. |
| `MIN_BASELINE_BYTES` | `1024` | Smallest file whose reading can become a baseline. |
| `ENTROPY_HISTORY_WINDOW` | `5` | Readings kept per path. |
| `ENTROPY_HISTORY_PATHS` | `4096` | Paths kept overall, LRU-evicted. |

### How it is proven
Eleven tests in `services/monitor/tests/test_detection.py`, of which the three
that pin the attack-driven design are
`:: test_differential_entropy_compares_against_the_lowest_reading_not_the_last :46`,
`:: test_the_baseline_floor_survives_writes_that_would_flush_the_window :85`
(the `grinder` fix) and
`:: test_readings_below_the_rise_floor_still_lower_the_baseline :107`.
Empirically: `reports/simulator_families.json` shows `entropy_rise` as the
firing signal for **7 of the 13** simulated families, including `grinder`,
`staged`, `headerspoof` and `silent`.

---

## C12 — `classify()`: the verdict, and why the branches are in that order

### What happens
One pure function takes everything measured so far and returns a verdict dict.
Beyond `suspicious` and a human-readable `reason`, it returns a **`signal`** —
the name of *which* rule fired.

**`signal` is the vocabulary this system introduces.** `verdict` says what was
concluded; `signal` says what concluded it. Three different rules all conclude
`suspected_encryption`, and they differ by an order of magnitude in what it
costs an attacker to evade them (**D3**, **D4**).

**The branch order, exactly as written:**

| # | Branch | Line | Signal | Verdict |
|---|---|---|---|---|
| 0 | `not readable` | `:831` | `ransom_extension` or `None` | `suspicious_extension` / `unreadable` |
| 1 | **entropy rise** ≥2.0 landing ≥7.0 | `:851` | `entropy_rise` | `suspected_encryption` |
| 2 | **structural mismatch** — container declared, `container_valid is False`, and high entropy *or* partial | `:865` | `structural_mismatch` | `suspected_encryption` |
| 3 | **partial entropy** — below threshold, block profile says part is ciphertext, not explained | `:890` | `partial_entropy` | `suspected_encryption` (or `deferred`, **C12.5**) |
| 4 | **benign compressed** — high entropy the container **explains** | `:914` | `None` | `benign_compressed` |
| 5 | **static entropy** — high entropy **unexplained** | `:919` | `static_entropy` | `suspected_encryption` (or `deferred`) |
| 6 | ransom extension on a low-entropy file | `:925` | `ransom_extension` | `suspicious_extension` |
| 7 | fall through | `:933` | `None` | `benign` |

### Why it happens

**Why *that* order.**

**`not readable` first** because there is nothing to score. It returns a third
outcome, not a benign one:

```python
# services/monitor/detection.py:770-774
    `readable=False` means the bytes could not be obtained at all. That is a
    third outcome, not a benign one: no measurement was taken, so none is
    reported. Saying "benign" here would be a claim the evidence does not
    support, and on Windows locked files are common enough that folding them
    into "benign" hides real encryption.
```

**`entropy_rise` before everything else**, because it is the only signal that
survives both a spoofed header and a *genuine* container:

```python
# services/monitor/detection.py:845-850
    # Differential entropy, checked before everything else because it is the
    # signal that survives a spoofed header *and* a forged structure: an
    # encryptor can write "PK\x03\x04" over its ciphertext and can even emit a
    # real archive around it, but it cannot make the file look like it was
    # always that random. A rise this size on a path already measured means the
    # content was replaced, not edited.
```

Put it after the container exemption and a legitimate-looking archive around
ciphertext would be cleared before the rise was ever consulted.

**`structural_mismatch` before the exemption**, because a header whose format is
not behind it is *evidence*, not an explanation
(`services/monitor/detection.py:860-864`). This is the branch that closed
`spoofer` — 0 of 8 before it existed, detected now.

**`partial_entropy` before the high-entropy branches**, because it is the branch
for files whose *average* is below the threshold. It cannot run after a rule
that requires `high_entropy`.

**`benign_compressed` before `static_entropy`**, because the exemption is what
turns "high entropy" into "not an alert". They read the same `explains` value —
computed once at `:911` and used by both — so the two branches cannot disagree.

#### The two guards the code calls out as measured findings

**Guard 1 — the container exemption reads `None` as a pass.** In the current
code this lives in `container_explains_entropy`'s legacy arm rather than as the
literal expression `container_valid is not False` that
`docs/MITIGATION_INVENTORY.md:95` cites:

```python
# services/monitor/detection.py:685-704
    if not container:
        return False, "no recognised container header"
    if container_valid is False:
        return False, f"the {container} structure is not there behind the header"
    if policy == CONTAINER_POLICY_OFF:
        return False, "the container exemption is disabled"
    if policy == CONTAINER_POLICY_LEGACY:
        if container_valid is True:
            return True, f"a structurally valid {container} container"
        # The decision is unchanged - legacy exempts on the header, which is
        # what Arm A measured - but the sentence has to be true. A truncated ZIP
        # was being recorded as a format with no validator, which is a different
        # gap from the one it is, and both are exempted here for the same wrong
        # reason: the header alone.
        if status == CONTAINER_INCOMPLETE:
            return True, (
                f"a {container} header whose structure is incomplete (the validator "
                "ran and could not finish; legacy exempts on the header anyway)"
            )
        return True, f"a {container} header (this format has no structural validator)"
```

Under `legacy`, `True` and `None` both return `explains=True`. **"No validator
for this format" and "I checked and it passed" produce the same benign verdict**
— and **11 of the 17 registry formats take that branch**. What changed in Phase 6
is only the *sentence*: the reason string now names which of the two cases it
was, so the verdict says which clause produced it.

**Guard 2 — a structurally valid container disables the intermittent-encryption
check entirely:**

```python
# services/monitor/detection.py:885-890
    partial_explained = container_valid is True and policy != CONTAINER_POLICY_OFF
    if partial_explained and policy in _RATIO_POLICIES and compression is not None:
        partial_explained = compression.get("compressed") is not False
        if not partial_explained and policy == CONTAINER_POLICY_INNER:
            partial_explained = (inner_content or {}).get("explains") is True
    if not high_entropy and partial and not partial_explained:
```

The gate is necessary — *"a real PDF with an embedded JPEG, and every .docx, has
this profile by design"* (`detection.py:877-879`) — and it is also a measured
hole. `APPROACH.md:692-700` records what building the file (rather than reading
the branches) found:

> A ZIP_STORED archive whose member is 40 alternating 4 KB blocks — half
> ciphertext, half prose — measures 6.84 bits/byte with half its blocks at
> ciphertext entropy. `partial_entropy` exists for exactly this and is not
> reached, because its guard is `container_valid is not True` and the container
> is genuinely valid. `classify` returns plain `benign`, reason *"entropy 6.84
> below threshold 7.5"*. Half the file is unrecoverable and nothing fires.

That case is attack family A4 in the three-arm experiment: **Arm A catches 0 of
3** (`reports/three_arm_experiment.json` → `per_arm.A.attack.by_family`).

### Technology
A pure function with no I/O — every input is passed in. That is what lets the
three-arm experiment score the same file under five policies from **one reading**
each, which is what makes an arm difference attributable to the policy rather
than to two reads of a disk.

### Where in the code
`services/monitor/detection.py :: classify() :746-933`. The verdict constructor
`verdict_of()` at `:813-829` fixes the shape.

### Data in / data out
In (12 parameters): `file_path`, `entropy`, `magic`, `threshold`, `readable`,
`entropy_delta`, `container_valid`, `statistics`, `compression`,
`inner_content`, `policy`, `container_status`.

Out — the eleven fields every verdict carries:

| Field | Type | Note |
|---|---|---|
| `suspicious` | `bool` | the only field the fan-out gate reads |
| `verdict` | `str` | one of `suspected_encryption`, `benign_compressed`, `benign`, `suspicious_extension`, `unreadable`, `deferred` |
| `reason` | `str` | human-readable, and it names the clause that decided |
| `signal` | `str \| None` | one of the five, or `None` |
| `entropy` | `float \| None` | **`None` when unreadable**, not 0.0 |
| `container_format` | `str \| None` | `None` when unreadable |
| `container_valid` | `bool \| None` | the tri-state |
| `validation_state` | `str \| None` | the five-way name |
| `policy` | `str` | which exemption policy read the tri-state |
| `ransom_extension` | `bool` | |
| `entropy_delta` | `float \| None` | |

The last two of those first eleven are on the event because the model's top two
features are decided here (`services/monitor/app.py:519-522`), and
`validation_state` + `policy` are there because *"a decision cannot be
re-derived, because the rule that made it is an environment variable that is not
written down anywhere"* (`services/monitor/app.py:511-516`).

### Failure mode
No I/O, so nothing raises. The failure modes are the *verdicts* the branch order
produces, and the two guards above are where they concentrate.

One shape worth naming explicitly: a **ransom extension overrides the container
exemption** (`detection.py:914`, `and not ransom_ext`), so a file called
`photo.png.locked` with a valid PNG structure is still suspicious.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `ENTROPY_THRESHOLD` | `7.5` | `high_entropy` cut-off. |
| `ENTROPY_RISE_THRESHOLD` / `ENTROPY_RISE_FLOOR` | `2.0` / `7.0` | Branch 1. |
| `MIN_PROFILE_BLOCKS` / `PARTIAL_BLOCK_FRACTION` / `PARTIAL_BLOCK_SPREAD` | `4` / `0.15` / `2.0` | Branch 3, all three must hold. |
| `HIGH_ENTROPY_BLOCK` | `7.9` | What counts as a ciphertext block. Higher than the file threshold on purpose (`detection.py:65-68`). |
| `CONTAINER_EXEMPTION_POLICY` | `legacy` | Branches 3, 4 and 5 (**C13**). |

### How it is proven
`services/monitor/tests/test_detection.py` (468 lines) covers every branch
individually. `reports/simulator_families.json` shows the signals firing in the
field across 13 families: `static_entropy` ×3, `entropy_rise` ×7,
`partial_entropy` ×2, `structural_mismatch` ×1 — **all five reachable signals
except `ransom_extension` observed in one sweep**.
`reports/as_benchmarks.json` records a **true-positive rate of 1.0** (30 of 30)
and a **false-positive rate of 0.0** (0 of 40, of which 32 were high-entropy).

---

## C12.5 — The `deferred` verdict *(addition — not in the specified list)*

### What happens
A sixth verdict name exists. When the container's own validator returned
`INCOMPLETE` **and** the active policy is one that refuses to read that as
proof, the `suspected_encryption` verdict is renamed `deferred`.

### Why it happens
It is §7.1's *"explicit deferred state"*. The comment is precise about what it
is not:

```python
# services/monitor/detection.py:646-652
# §7.1's "explicit deferred state", and the verdict name services/dashboard
# already renders (GOVERNANCE_OUTCOMES, "no verdict was reached on this event").
# It is not a third truth value: `suspicious` stays True and the signal is
# unchanged, so the alert stands and admissibility ranks it exactly as before.
# What changes is that the record says the validator did not finish, instead of
# claiming a conclusion the evidence does not carry.
DEFERRED = "deferred"
```

And why it is gated on `INCOMPLETE` specifically, not on the whole `None`:

```python
# services/monitor/detection.py:805-811
    # Did the validator run and fail to finish, under a policy that refuses to
    # read that as proof? Then a flag here is a deferral. Gated on INCOMPLETE
    # specifically: UNVALIDATED is a different answer - no validator exists for
    # this format - and naming both `deferred` would hide the coverage gap the
    # repair is about behind a word that sounds like a temporary condition.
    deferring = container_status == CONTAINER_INCOMPLETE and policy in _DEFERRING_POLICIES
    encryption_verdict = DEFERRED if deferring else "suspected_encryption"
```

### Technology
A string substitution on the verdict name. Nothing else changes.

### Where in the code
`services/monitor/detection.py:652` (the constant), `:640-644`
(`_DEFERRING_POLICIES` — `strict`, `ratio`, `inner`, and **not** `legacy`),
`:810-811` (the gate), applied at `:892` and `:923`.

### Data in / data out
In: `container_status`, `policy`. Out: `verdict == "deferred"` with
`suspicious == True` and the signal unchanged.

### Failure mode
**Under the default policy this never fires.** `legacy` is not in
`_DEFERRING_POLICIES`, and the comment says why: under legacy an `INCOMPLETE`
container is *exempted*, which is *"the silent benign cancellation
NOVELTY_PROOF_PLAN.md §9 row 3 forbids and Arm A of the Phase 6 experiment
measured. That behaviour is left exactly as it was measured."*
(`detection.py:636-639`).

So the dashboard's `deferred` chip (**J4**) is reachable on the deployed
configuration only through the `unreadable` verdict, not through this branch.

### Configuration
`CONTAINER_EXEMPTION_POLICY` — anything other than `legacy` or `off`.

### How it is proven
`services/monitor/tests/test_tc16_incomplete_deferred.py` (167 lines).
`reports/pipeline_governance.json` → `dashboard.outcome_read_back` shows
`"deferred": "deferred"` read back correctly by the dashboard's own function.

---

## C13 — `CONTAINER_EXEMPTION_POLICY`: five arms, and why `legacy` is the default

### What happens
One environment variable selects among five settings of the container
exemption. `container_explains_entropy()` is the single place that reads it.

| Setting | Arm | The exemption applies when… |
|---|---|---|
| `legacy` **(default)** | **A** | a container is declared and the structure did not fail — so `None` and `True` are the same answer |
| `strict-unvalidated` | C1 | a validator actually **ran and passed** |
| `strict-unvalidated+ratio` | **C** | …and the container **compressed** something |
| `strict-unvalidated+ratio+inner` | D | …or what it carries is itself a recognised, non-forged container |
| `off` | B | never — the null control |

### Why it happens
**Why it is a policy and not a rewrite:**

```
# docs/APPROACH.md:767-775
`CONTAINER_EXEMPTION_POLICY` has five settings, and the experiment's arms are
settings of it rather than versions of the code. That is not a convenience — it
is what makes the comparison honest. Three branches of an `if` maintained in
parallel drift, and an arm that drifts is an arm that is measuring something
other than the thing named in the report.
```

**Why `legacy` is the default — and this is the whole point of Phase 6:**

```python
# services/monitor/detection.py:654-663
# Off by default, per section 9.4.2 and P6.1: the repair does not ship until the
# measured false-positive cost has been put through D5. An unrecognised value is
# not silently coerced - that would turn a typo in a deployment into a policy
# change nobody chose - so it raises where it is read, at import.
DEFAULT_CONTAINER_POLICY = os.getenv("CONTAINER_EXEMPTION_POLICY", CONTAINER_POLICY_LEGACY)
if DEFAULT_CONTAINER_POLICY not in CONTAINER_POLICIES:
    raise ValueError(
        "CONTAINER_EXEMPTION_POLICY=%r is not one of %s"
        % (DEFAULT_CONTAINER_POLICY, ", ".join(CONTAINER_POLICIES))
    )
```

#### What D5 firing against the repair means

`docs/PHASE6_COMPLETION_REPORT.md` §4 is the authority. The measured numbers,
from `reports/benign_tradeoff.json` and `reports/three_arm_experiment.json`:

**The repair works on attacks.** Arm C flags every family:

| Family | A | B | C1 | **C** | D |
|---|---|---|---|---|---|
| A1 header over ciphertext (21) | 7 | 21 | 21 | **21** | 21 |
| A2 standard-library container (3) | 0 | 3 | **0** | **3** | 3 |
| A3 incomplete container (2) | 1 | 2 | 2 | **2** | 2 |
| A4 intermittent in valid container (3) | 0 | 3 | **0** | **3** | 3 |
| A7 forged inner content (3) | 0 | 3 | 0 | **3** | **1** |

**And it cannot ship.** Benign false positives, out of 275 frozen files:

| Stratum | A | B | C1 | **C** | D |
|---|---|---|---|---|---|
| unvalidated × compressible (30) | 0 | 0 | 0 | 0 | 0 |
| **unvalidated × incompressible (90)** | **0** | **90** | **90** | **90** | **90** |
| validated × compressible (60) | 0 | 0 | 0 | 0 | 0 |
| validated × incompressible (95) | 0 | 95 | 0 | **30** | 0 |
| **all 275** | **0** | **185** | **90** | **120** | **90** |

**D5 fires at 100 pp against a 15.0 pp tolerance** —
`reports/benign_tradeoff.json` → `d5`:

> D5 fires. Arm C raises 90 false positives on 90 files in this stratum — 100.0
> pp against a tolerance of 15.0 pp, which it exceeds by a factor of 6.7. The
> repair does NOT ship by default.

And **Bound 1 fails at 25.323 pp against 2.00 pp** on validated formats — a
one-sided 95% Clopper-Pearson upper limit on 30 of 155
(`reports/benign_tradeoff.json` → `bound_1`).

**Why no threshold moves it.** `docs/PHASE6_COMPLETION_REPORT.md:151-156`: the
`unvalidated × incompressible` row is *identical* across B, C1, C **and** D.
Eleven formats have no validator, §9.13 forbids writing one, and so *"no
structural validator ran on it"* is the only sentence the detector can produce
about a bzip2, an xz, a GIF or a WAV. The moment it stops treating that as a
pass, every genuine file in those formats flags.

**Two results that came out in the project's favour, and should be stated:**
D3 does **not** fire — Arm B (the exemption deleted) flags 67.3% of benign
files, so deleting the exemption is not available and *something* has to decide
when it applies. That is the case **for** a governance layer. And D4 fires and
Arm C answers it, through the compression-yield clause, which validates nothing
and so leaves §9.13 untouched.

**One qualification the coverage figure needs**, carried in the report's own
`what_this_row_does_not_cover` field (`docs/APPROACH.md:874-879`):

> The container exemption still never reaches `adjudicate()`, so it makes no
> decisions, cancels evidence on every event it touches, and leaves no record —
> while the coverage figure reads 100%.

### Technology
Module-level environment read plus a membership check, raising at **import**.
That placement is deliberate: a typo fails the container's startup, loudly,
rather than silently selecting `legacy`.

### Where in the code
`services/monitor/detection.py:616-663` (constants and validation),
`:: container_explains_entropy() :666-743` (the single decision point).

### Data in / data out
In: `container: str | None`, `container_valid: bool | None`, `policy: str`,
`compression: dict | None`, `inner: dict | None`, `status: str | None`.
Out: `(explains: bool, why: str)`.

**`why` names the clause that decided, either way** — which is what lets an
experiment attribute a flip to a specific clause rather than to "the repair"
(`detection.py:676-679`).

The compression clause fails **open**:

```python
# services/monitor/detection.py:680-683
    The compression clause fails *open*: `compressed is None` means the archive
    did not declare enough to measure, and a policy that flags on missing
    evidence flags on ZIP64 and on truncated reads. Only a measured "compressed
    nothing" withdraws the exemption.
```

### Failure mode
An unrecognised value raises `ValueError` at import — the Monitor container does
not start. That is intended.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `CONTAINER_EXEMPTION_POLICY` | `legacy` | One of the five strings above. Anything else raises at import. |

### How it is proven
`reports/three_arm_experiment.json` — 34 attack cases in 7 families and 275
frozen benign files, scored under all five arms from **one reading each**, with
every benign file hash-checked against the frozen manifest first (the harness
refuses to run against a corpus that is not the corpus that was frozen).
`reports/benign_tradeoff.json` — the predeclared paired analysis: exact
one-sided McNemar on discordant pairs, Clopper-Pearson one-sided 95% with the
**upper limit** as the thing judged. The latency cost of the repair is nil:
all five arms sit within 0.02 ms of each other on median
(`reports/three_arm_experiment.json` → `latency_ms`), measured with arms
interleaved and the order rotating per repetition.

---

## C14 — `sha256_file()`: the full-file hash

### What happens
The full file, in 1 MB chunks, through SHA-256. Skipped entirely when the file
was unreadable.

### Why it happens
This is the field recovery's integrity check reads back (**I8**, **I9**). Not
optional metadata:

```python
# services/monitor/pipeline.py:8-10
Every ledger event carries `file_hash` in `event_data`. SI's recovery integrity
check reads that field back to decide whether a restored file matches what was
last seen, so it is not optional metadata.
```

**Why it is skipped when unreadable:**

```python
# services/monitor/app.py:447-449
    # Hashing a file we could not read only pays the retry cost again to reach
    # the same None, and it is on the sub-100ms detection path.
    file_hash = sha256_file(path) if readable else None
```

**Why SHA-256 and not MD5**, against the specification, from `APPROACH.md:596-603`:

> **`FileEvent.hash_md5` is `file_hash`, and holds SHA-256.** §3.5.1 names the
> field `hash_md5`. MD5 has practical collision attacks and is unsuitable for the
> one job this field has … The field is renamed rather than left as `hash_md5`
> holding a SHA-256 digest, because a name that lies about its contents is worse
> than a name that differs from the spec.

### Technology
`hashlib.sha256` with `iter(lambda: handle.read(HASH_CHUNK_BYTES), b"")` — the
whole file, chunked, so memory is bounded at 1 MB regardless of file size.

**Note the asymmetry with entropy.** Entropy reads only the first megabyte
(**C7**); the hash reads everything. That is correct in both directions: entropy
is a statistic that converges, while a hash of a prefix would not identify the
file.

### Where in the code
`services/monitor/detection.py :: sha256_file() :453-462`:

```python
# services/monitor/detection.py:453-462
def sha256_file(file_path: str, retry: bool = True) -> str | None:
    """SHA-256 of a file. This is the `file_hash` the ledger event carries."""
    digest = hashlib.sha256()
    try:
        with open_for_read(file_path, retry=retry) as handle:
            for chunk in iter(lambda: handle.read(HASH_CHUNK_BYTES), b""):
                digest.update(chunk)
    except (OSError, ValueError):
        return None
    return digest.hexdigest()
```

Called at `services/monitor/app.py:449`.

### Data in / data out
In: `file_path: str`, `retry: bool`. Out: `str` — 64 lowercase hex characters —
or `None`.

It reaches: the event as `file_hash` (`services/monitor/app.py:490`); the whitelist hash rule as
the thing matched (**D1**); and four ledger block types — `file_event`,
`file_baseline`, `suppression_decision` and `response_action`.

### Failure mode
`None` on any read error. Downstream that propagates cleanly: the whitelist hash
rule cannot match (`suppression.py:156` requires a truthy hash), the baseline
write is gated on `file_hash` being present (`services/monitor/app.py:551`), and recovery reports
*unverified* rather than failing.

**The cost is real and unbounded by the sample cap.** This is a full read of the
file, on the detection path, inside the 100 ms budget. A 2 GB file is a 2 GB
read here. Nothing measures that case: `reports/as_benchmarks.json` covers 40
files and `reports/load_test.json` uses synthetic files on a local disk. It is
the largest unmeasured latency risk in Part C.

### Configuration
`HASH_CHUNK_BYTES = 1024 * 1024` at `services/monitor/detection.py:46` — a
literal.

### How it is proven
`reports/attack_chain_results.json` records `file_hash_is_sha256: true` and
`ledger_hash_is_64_chars: true` against the running stack.
`services/response/recovery/tests/test_recovery.py :: test_sha256_matches_hashlib :127`
pins the recovery-side implementation against `hashlib`.

---

## C15 — Byte statistics: printable ratio, standard deviation, chi-square

### What happens
Three scalars derived from the same histogram as entropy, in the same pass:

```python
# services/monitor/detection.py:406-421
def _statistics_from(counts: Counter, total: int) -> dict:
    if not total:
        return {"printable_ratio": 0.0, "byte_value_std": 0.0, "chi_square_uniformity": 0.0}

    printable = sum(count for value, count in counts.items() if 32 <= value < 127) / total
    mean = sum(value * count for value, count in counts.items()) / total
    variance = sum(count * (value - mean) ** 2 for value, count in counts.items()) / total
    expected = total / 256
    chi_square = sum((counts.get(value, 0) - expected) ** 2 for value in range(256)) / expected

    return {
        "printable_ratio": round(printable, 4),
        "byte_value_std": round(math.sqrt(variance), 4),
        # Normalised so file size does not dominate the statistic.
        "chi_square_uniformity": round(chi_square / total, 4),
    }
```

- **printable ratio** — fraction of bytes in `[32, 127)`.
- **byte-value standard deviation** — treating byte values as numbers.
- **chi-square uniformity** — χ² against a uniform distribution over 256 bins,
  divided by `total` so file size does not dominate.

### Why it happens
Because the ML engine needs measured inputs, not estimates:

```python
# services/monitor/detection.py:381-388
def byte_statistics(file_path: str, retry: bool = True) -> dict:
    """Byte-distribution stats the ML engine's behavioural model consumes.

    Measured here because the Monitor has already read the file. Without them
    the ML service has to estimate all three from entropy alone, which is much
    weaker on the cases that matter - header-spoofed ciphertext and partially
    encrypted files both sit in the middle of that estimate.
    """
```

`chi_square_uniformity` is the **second-highest-importance feature** in the
deployed behavioural model, at **0.1914** — behind only
`container_structurally_valid` at 0.3750 and ahead of `ransom_extension` at
0.1100 and `shannon_entropy` at 0.0778 (`reports/behavioral_model_metrics.json`
→ `feature_importance`).

#### Why uniform random bytes are ~37% printable ASCII

**95 of the 256 byte values are printable ASCII** — the range `[32, 127)` is
`127 − 32 = 95` values. Uniform random bytes therefore land in that range
$95/256 = 0.371$ of the time. The comment states it twice, in two files, because
getting it wrong inverts the feature:

```python
# services/monitor/detection.py:395-396
    Note that uniform random bytes are ~37% printable ASCII (95 of the 256 byte
    values), so a *low* printable ratio means text, not ciphertext.
```

```python
# services/ml-engine/features.py:160-162
    Note 0.371, not ~0: 95 of the 256 byte values are printable ASCII, so a
    third of a ciphertext's bytes land in that range. Assuming ciphertext is
    "unprintable" inverts the feature and the classifier with it.
```

**What assuming otherwise would do to the classifier.** The intuition "ciphertext
is unprintable" gives ciphertext a printable ratio near 0 and English text near
1. The truth is ciphertext at **0.371** and English text at **1.000** — so the
*direction* is the same but the magnitude is wrong by a factor of three, and
anything in between (a binary document, a compressed archive) is placed on the
wrong side. Worse, a caller that omits the statistic gets it interpolated from
entropy by `features_to_vector` (**F5**); if that interpolation used 0.0 as the
ciphertext end, every unmeasured high-entropy file would be scored with a
printable ratio that no real file of any kind produces.

### Technology
Pure arithmetic over the shared `Counter`. Note the χ² sum iterates
`range(256)` explicitly rather than the counter's keys — so byte values that
never occur contribute their full `expected²/expected` penalty, which is the
whole point of a uniformity test.

### Where in the code
`services/monitor/detection.py :: _statistics_from() :406-421`, reached from
`measure()` at `:376` and from `statistics_of()` at `:392-403`.

### Data in / data out
In: `Counter`, `total: int`. Out: three `float` keys, merged with the four
block-profile scalars by `measure()` at `:377`.

They travel: onto the event via `**statistics` (`services/monitor/app.py:525`);
into the ML features dict (`:548`); and — measured rather than interpolated —
from the dashboard (`services/dashboard/app.py:232-243`).

### Failure mode
An empty buffer returns three zeros — and **zeros are a real value here**, not a
sentinel. A zero `printable_ratio` is what an all-`\x00` file legitimately has.
The distinguisher is `looks_unreadable` upstream, not these values.

### Configuration
n/a — no environment variable affects them.

### How it is proven
`services/ml-engine/tests/test_feature_contract.py :: test_every_scored_key_is_actually_read :224`
and `:: test_block_scalars_are_read_from_the_payload_when_sent :133`.
`reports/behavioral_model_metrics.json` records the fitted importances, and the
same file's `feature_names` list is asserted to match `features.py` exactly by
`:: test_the_recorded_feature_names_match_features_py_exactly :92`.
---

# Part D — Governance: when a suppression may cancel a detection

This is the part a reader is least likely to have seen before, so it gets the
space.

**The problem.** Table 5.7 of the specification asks for false-positive
suppression, and `services/monitor/suppression.py` builds it: a whitelist and a
training mode. Both are, by construction, **holes in the detector**. A
suppression mechanism is indistinguishable from a bug unless something bounds
it.

**The bound, in one sentence:**

```python
# services/monitor/admissibility.py:14-19
    Every detection signal has an **avoidance cost** - what an attacker must
    spend to not trigger it. Every suppression has a **forgery cost** - what an
    attacker must spend to make it fire on a file they control.

    A suppression may cancel a detection only when forging the suppression
    costs **strictly more** than avoiding the detection.
```

**Why a general rule rather than case-by-case.** Two correct rules had already
been written by hand — a content hash holds where a path rule gives way; a
learned entropy ceiling yields to an entropy rise. Both were right. Both were
special cases someone had to *think of*:

```python
# services/monitor/admissibility.py:44-47
Read against the table below, the two rules found by hand are the two rows they
have to be, and the two that were missed - a training-mode ceiling cancelling a
structural mismatch, and a training-mode ceiling cancelling intermittent
encryption - are refused without anyone having to think of them first.
```

**The separation of concerns**, which the next eight steps follow:
`suppression.py` answers *does this rule describe this file* (**D1**, **D2**).
`admissibility.py` answers *is that rule allowed to cancel this particular
detection* (**D3**–**D8**). Nothing else decides.

---

## D1 — `Whitelist.match()`: hash rule and path rule

### What happens
The whitelist holds two kinds of entry: content SHA-256 hashes and path glob
patterns. `match()` checks the hash **first**; if it matches, it returns
`{"rule": "hash", "value": <hash>}` and stops. Otherwise it walks the path
patterns and returns `{"rule": "path", "value": <pattern>}` on the first hit, or
`None`.

### Why it happens
**Why it returns the rule rather than a bool:**

```python
# services/monitor/suppression.py:141-146
        """The rule that describes this event, or None.

        Returns the matching rule rather than a bare bool so the suppression can
        be recorded on the event and audited later. An alert that vanishes
        without saying which rule removed it is not a mitigation, it is a bug
        that has not been noticed yet.
```

**Why hash is reported ahead of path** — and this is the question the whole
document is meant to leave a reader able to answer:

```python
# services/monitor/suppression.py:156-159
        if file_hash and file_hash.lower() in hashes:
            # Content-exact, and reported first: the bytes are an approved file's
            # bytes, so there is nothing weaker that should shadow it.
            return {"rule": "hash", "value": file_hash.lower()}
```

A hash rule is a statement about **content**. A path rule is a statement about
**location**. If a file's bytes hash to a value the operator approved, that file
*is* the approved file — nothing about where it sits can weaken that. If a path
rule matched first, an approved-content file sitting in an approved directory
would be reported under the weaker of the two rules, and **D6** would then price
it at the weaker rule's forgery cost. Reporting order is therefore not
cosmetic — it decides the outcome.

### Technology
A `set` of lowercased hashes for O(1) content lookup; `fnmatch` over normalised
paths for globs. `_normalise()` runs `os.path.normcase` then `PurePath(...).as_posix()`
so Windows and POSIX paths compare the same way (`suppression.py:92-94`).

Loading is fail-closed:

```python
# services/monitor/suppression.py:118-122
        except (OSError, ValueError):
            # A missing or unparseable whitelist must not stop the Monitor from
            # starting, and must not silently become a permissive one either -
            # an empty whitelist suppresses nothing.
            return cls()
```

### Where in the code
`services/monitor/suppression.py :: Whitelist.match() :140-168`, called from
`services/monitor/app.py:467`.

Runtime management is `PUT /monitor/whitelist`, which **replaces** rather than
appends:

```python
# services/monitor/app.py:798-803
    """Replace the whitelist wholesale.

    Replace rather than append: a mitigation an operator cannot fully see the
    current state of is one they cannot reason about, and PUT makes the request
    body the whole truth.
    """
```

### Data in / data out
In: `file_path: str`, `file_hash: str | None`, `verdict: dict`. Out:
`{"rule": "hash" | "path", "value": str}` or `None`.

Configuration shape: `{"paths": ["/watch/backups/*.zip"], "hashes": ["ab12..."]}`.

`verdict` is still taken as a parameter even though `match` no longer reads it —
the docstring says why (`:149-150`): the ranking that used to live here moved to
`admissibility`, and the parameter stays because a hash rule needs to be
reported ahead of a path rule regardless.

### Failure mode
`file_hash` is `None` for an unreadable file (**C14**), so **the hash rule cannot
match on a locked file** and a path rule would be used instead — with a lower
forgery cost, and therefore a different adjudication. That is the correct
direction (weaker evidence, weaker rule) and it is not documented anywhere else.

An unreadable or missing whitelist file yields an **empty** whitelist, which
suppresses nothing. Row M-18 in `docs/MITIGATION_INVENTORY.md`, listed there as
one of the five rows that are *not* evidence-cancelling.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `WHITELIST_PATH` | `""` | Path to a JSON file. Empty means start with an empty whitelist (`services/monitor/app.py:122-123`). |

### How it is proven
`services/monitor/tests/test_suppression.py`: `:70` (path rule matches), `:76`
(path rule ignores a file outside it), `:81` (hash rule matches exact content),
`:88` (**a path rule does not hide a file that was encrypted in place**), `:123`
(**a hash rule survives replacement evidence because the bytes cannot have
changed**), `:130` (hash stops matching once content changes), `:137`–`:150`
(config round-trip and the fail-closed load), `:412` (Windows paths match
case-insensitively).

---

## D2 — `TrainingMode`: the learned ceiling, the dwell, and two refusals

### What happens
An operator opens a training window. During it, every classified event is folded
into a baseline keyed by **(extension, structural class)**, recording the
directories that shape was seen in and the highest entropy any file of that
shape reached. On `finish()` — or when the window expires — candidates that have
been under observation for at least `TRAINING_DWELL_SECONDS` are frozen into
**ceilings**. After that, `match()` returns a rule for any file at or below the
ceiling for its shape, in a directory that shape was learned in.

### Why it happens
**Why keyed by structural class and not just extension:**

```python
# services/monitor/suppression.py:177-185
def _structure_of(verdict: dict) -> str:
    """The structural class a learned ceiling is keyed by.

    An extension is a claim about a file; the structure is what the file
    actually is. Keeping them apart means a ceiling learned from real ZIP
    archives named `.docx` cannot be spent on a `.docx` that is raw ciphertext,
    and vice versa - which is the difference between learning "this workload
    produces high-entropy archives" and learning "ignore anything called .docx".
    """
```

The three classes are `"plain"` (no container), `"forged"`, and
`f"container:{name}"` (`:186-191`).

**Why the dwell requirement exists** — it is a fix for a measured defect the
module's own earlier docstring claimed was impossible:

```python
# services/monitor/suppression.py:67-84
# This is the fix for a defect the module's own docstring promised was not
# possible. `observe` refused an event carrying a differential-entropy rise, but
# a *created* file has no baseline, so `entropy_delta` is None and there is no
# rise to refuse - which meant anyone who could write a file into the watched
# tree during a training window could write one at 7.99 bits/byte and lift the
# ceiling for that extension to 7.99. Measured: real encryption at 7.98
# suppressed after a single poison write. The mechanism advertised as unable to
# "teach the detector to ignore that workload being encrypted" did exactly that.
#
# A dwell requirement prices it. A reading only becomes a ceiling once its path
# has been under observation for this long, so a file written to move the
# ceiling and then used has to survive the window rather than being created for
# the purpose. It does not make poisoning impossible - an attacker patient
# ...
TRAINING_DWELL_SECONDS = float(os.getenv("TRAINING_DWELL_SECONDS", "30"))
```

**The two outright refusals**, and why each is a *matching* question rather than
a ranking one:

```python
# services/monitor/suppression.py:37-41
  * A content hash is exact. If the bytes hash to an approved value the file
    *is* the approved file, and there is nothing to adjudicate.
  * A ransom extension was never learned, so no training baseline describes it.
  * A file whose declared container is structurally forged is not the file any
    baseline learned either, whatever its extension says.
```

A ransom extension and a FORGED container are refused because **no baseline
describes them** — not because they outrank anything. The ranking is **D6**'s
job, and it happens after.

### Technology
Three state machines' worth of dicts under one lock, with a `LEARNING` →
`ACTIVE` promotion and a `MAX_CANDIDATE_PATHS` bound (64 per shape) that keeps
the **highest** readings, since those are the only ones that can become a
ceiling (`:404-414`).

The window expires on its own, deliberately: *"Expires on its own so a forgotten
training mode does not become a permanently degraded detector"*
(`services/monitor/app.py:245-248`), capped at 86,400 seconds.

### Where in the code
`services/monitor/suppression.py :: TrainingMode :194-448`.
`observe()` at `:365-402`, `match()` at `:418-448`,
`_eligible_ceilings()` at `:297-309`.

```python
# services/monitor/suppression.py:379-387
        if self.state != self.LEARNING or entropy is None:
            return False
        if verdict.get("ransom_extension") or _rose(verdict):
            return False
        if verdict.get("container_valid") is False:
            return False

        directory, extension = _split(file_path)
        key = (extension, _structure_of(verdict))
```

```python
# services/monitor/suppression.py:424-440
        if self.state != self.ACTIVE or entropy is None:
            return None
        if verdict.get("ransom_extension"):
            return None
        if verdict.get("container_valid") is False:
            return None

        directory, extension = _split(file_path)
        key = (extension, _structure_of(verdict))
        with self._lock:
            ceiling = self._ceilings.get(key)
            directories = set(self._directories.get(key, ()))

        if ceiling is None or directory not in directories:
            return None
        if entropy > ceiling:
            return None
```

`observe()` is called on **every** event, before the suspicion check
(`services/monitor/app.py:462`); `match()` only for suspicious ones (`:468`).

### Data in / data out
In (`observe`): `file_path`, `entropy: float | None`, `verdict: dict`. Out:
`bool` — whether it was recorded.

In (`match`): the same. Out:
`{"rule": "training_mode", "value": "<ext> (<structure>) in <dir> at or below <n> bits/byte"}`
or `None`.

`GET /monitor/training-mode` reports the state, the observed-event count, and
what the baseline *would* be if it froze now — because *"a ceiling that only
appears at `finish` would leave an operator watching a training window with
nothing to look at"* (`:324-326`).

### Failure mode
`finish()` on a window that learned nothing returns to `IDLE`, not `ACTIVE`, and
says so:

```python
# services/monitor/suppression.py:268-275
        """End learning. Becomes active only if something was actually learned.

        A baseline of nothing would suppress nothing, so this is not a failure
        mode so much as a state worth reporting honestly: a training window that
        saw no events has not learned that everything is suspicious, it has
        learned nothing. A window whose every candidate was too fresh to have
        dwelled is the same state, and reports the same way.
        """
```

**The residual, stated by the class itself** (`:230-235`): none of the three
guards makes poisoning impossible — an attacker patient enough to write early
and wait still succeeds. What makes it survivable is the fourth bound, which is
not here:

> admissibility.py prices a training-mode ceiling LOW, so whatever it is
> poisoned to, it can only ever cancel a static-entropy verdict on a file with
> no measurement history. It cannot cancel an entropy rise, a forged container,
> or intermittent encryption.

`reports/capability_calibration.json` measures the poisoning attack at **low**,
agreeing with the declared cost — *"the dwell and structural-class requirements
raise the price but do not change who supplies the samples."*

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `TRAINING_DWELL_SECONDS` | `30` | How long a path must be observed before its reading can raise a ceiling. |
| `TRAINING_MAX_CANDIDATES` | `64` | Candidate paths retained per (extension, structure). |
| *(body)* `duration_seconds` | `300.0`, max `86400` | Window length on `POST /monitor/training-mode/start`. |

### How it is proven
Twenty tests in `services/monitor/tests/test_suppression.py`. The four that pin
the defect and its fix: `:286` (an attack running during training is refused
from the baseline), `:299` (**a file created during training cannot raise a
ceiling immediately**), `:320` (a file that has dwelled does), `:335` (**a
ceiling learned from real archives does not cover raw ciphertext**). The two
refusals: `:219` and `:245`. The two cases the general rule caught that
hand-written rules had missed: `:245` (forged container) and `:262`
(intermittent encryption).

---

## D3 — The `signal` field: why the verdict alone is not enough

### What happens
Every verdict carries a `signal` naming which of five detections fired. It is
carried on the event (`services/monitor/app.py:502`), into `adjudicate`
(`admissibility.py:144`), and into the ledger (`pipeline.py:154, 245`).

### Why it happens
**Three of the five signals produce the identical verdict string
`suspected_encryption`** — `entropy_rise`, `structural_mismatch`,
`partial_entropy` (and `static_entropy` makes four). On the verdict alone they
are the same event. On cost they are not:

```python
# services/monitor/app.py:498-501
        # Which of the four detections fired. `verdict` says what was concluded;
        # this says what concluded it, and it is what admissibility ranks
        # against - the three rules that collapse to "suspected_encryption"
        # differ by an order of magnitude in what it costs to evade them.
```

Concretely, from **D4**'s table: avoiding `static_entropy` costs **negligible**
(write four bytes); avoiding `structural_mismatch` costs **moderate** (ship an
encoder that emits a real archive). Both conclude `suspected_encryption`. A
suppression rule priced **low** must be allowed to cancel the first and refused
the second — and there is no way to make that distinction from the verdict
string.

### Technology
A plain string field, threaded through five call sites. The value comes from
`classify`'s `verdict_of()` helper, which is the only constructor
(`services/monitor/detection.py:813-829`), so a branch cannot forget to set it.

### Where in the code
Produced: `services/monitor/detection.py :: classify() :746-933` — one per
branch. Consumed: `services/monitor/admissibility.py :: adjudicate() :144`.

The five values and the branch that sets each:

| Signal | Set at | Verdict it accompanies |
|---|---|---|
| `entropy_rise` | `detection.py:858` | `suspected_encryption` |
| `structural_mismatch` | `:871` | `suspected_encryption` |
| `partial_entropy` | `:905` | `suspected_encryption` / `deferred` |
| `static_entropy` | `:923` | `suspected_encryption` / `deferred` |
| `ransom_extension` | `:842`, `:930` | `suspicious_extension` |
| `None` | `:842`, `:916`, `:933` | `unreadable`, `benign_compressed`, `benign` |

### Data in / data out
In: nothing — it is produced, not consumed, by `classify`. Out: `str | None`.

### Failure mode
A `None` signal on a **suspicious** verdict would price at `NEGLIGIBLE`
(`admissibility.py:117-118`), letting anything cancel it. That combination is
unreachable in the current branch table: every branch that sets
`suspicious=True` also sets a signal. The `admissibility.py:156-158` comment
relies on exactly that:

```python
# services/monitor/admissibility.py:154-158
    # cells the strict rule *does* move are moved by the P5.4 measured costs
    # (policy D), which are not deployed here. The one reachable difference the
    # change could make is a rule not in FORGERY_COST meeting a verdict with no
    # signal, and `app.handle_event` only adjudicates suspicious verdicts, which
    # always carry one.
```

That is an invariant maintained by inspection, not by an assertion. Adding a
suspicious branch without a signal would silently open the gate.

### Configuration
n/a.

### How it is proven
`services/monitor/tests/test_tc18_admission_matrix.py :: test_tc18_every_live_cell_is_covered :99`
asserts every live (rule × signal) cell is present in the recomputed matrix, and
`:: test_tc18_adjudicate_matches_the_recorded_cell :124` runs the real
`adjudicate` against each. `reports/simulator_families.json` observes four of
the five signals firing across 13 families.

---

## D4 — `AVOIDANCE_COST`: per signal, on a four-point ordinal ladder

### What happens
A dict from signal name to an integer level. Four levels, and they are **an
ordinal scale, not a currency**:

```python
# services/monitor/admissibility.py:58-64
# An ordinal scale, not a currency. The numbers only ever get compared to each
# other, and the gaps between them carry no meaning - what matters is which
# kinds of work an attacker has to do, in order.
NEGLIGIBLE = 0  # bytes the attacker chooses freely: a filename, a magic number
LOW = 1  # a location the attacker can already write to
MODERATE = 2  # well-formed output the attacker must actually produce
HIGH = 3  # a secret or a preimage the attacker cannot produce at all
```

The rungs are **kinds of work**: choosing bytes, choosing a location, producing
well-formed output, holding a secret.

### Why it happens
**Why cost ordering and not severity ordering** — the design's central move:

```python
# services/monitor/admissibility.py:27-42
Why this ordering and not a severity ordering
---------------------------------------------
Severity says how bad the outcome is. Cost says how easy the mechanism is to
turn around and use. Those come apart, and it is the second that decides whether
a suppression is safe:

  * A known ransomware extension is the *loudest* signal here and the cheapest
    to avoid - the attacker simply does not rename the file. It ranks lowest.
  * A SHA-256 whitelist entry is the most permissive suppression in the system
    and the most expensive to forge - it needs a preimage. It ranks highest, and
    it is right that it outranks everything, because a file whose bytes hash to
    an approved value *is* the approved file.
  * The static entropy threshold was, until structural validation existed,
    avoidable for four bytes. That is why NEGLIGIBLE and not LOW: writing
    "PK\\x03\\x04" over a payload is free, and the exemption it bought was
    therefore worth exactly nothing against an attacker who read the source.
```

#### The table, with each entry's justification from its own docstring

```python
# services/monitor/admissibility.py:69-89
# What it costs an attacker to *avoid* each detection signal, keyed by the
# `signal` field detection.classify puts on every verdict.
AVOIDANCE_COST: dict[str, int] = {
    # Do not append ".locked". Costs nothing at all.
    "ransom_extension": NEGLIGIBLE,
    # Write any recognised container magic over the payload - four bytes, and
    # the exemption in classify() used to be worth exactly that.
    "static_entropy": NEGLIGIBLE,
    # Emit a file that is genuinely the format it declares: real ZIP framing,
    # a correct PNG CRC, a JPEG marker chain. An encryptor that does this has to
    # ship an encoder and leave real structure in the output.
    "structural_mismatch": MODERATE,
    # Never let any 4KB block reach ciphertext entropy - which rules out using a
    # stream cipher on any region of the file. Intermittent encryption exists to
    # go *faster*; this takes that back.
    "partial_entropy": MODERATE,
    # Ensure the path was never observed at lower entropy. Either write to a
    # path the monitor has never seen - which gives up the original filename -
    # or flush the floor, which detection.EntropyHistory no longer permits.
    "entropy_rise": MODERATE,
}
```

**Why `static_entropy` is `NEGLIGIBLE`.** The attacker writes four bytes of
container magic. Nothing else changes — not the ciphertext, not the size, not
the extension. `reports/capability_calibration.json` builds the file:
`b"Rar!\x1a\x07" + ciphertext`, `rar` being one of the 11 unvalidated formats,
and measures it at **negligible**, agreeing with the declared table.

**Why `entropy_rise` is `MODERATE`.** To avoid it the attacker must ensure the
path was never observed at lower entropy. Both routes cost something real:
writing to a *new* path gives up the original filename, which is the thing
ransomware exists to hold hostage; and flushing the floor no longer works, since
`EntropyHistory` keeps the minimum outside the window (**C11**).

**Where the measurement disagrees with the table.**
`reports/capability_calibration.json` → `summary.disagree_with_the_declared_cost_table`
records five disagreements, three of them on the avoidance side:

| Signal | Declared | Measured | The attack that made the difference |
|---|---|---|---|
| `structural_mismatch` | moderate | **negligible** | `gzip.compress(ciphertext)` — one standard-library call, a structurally perfect gzip member |
| `entropy_rise` | moderate | **low** | write to a path the Monitor has not measured, or delete the original first |
| `partial_entropy` | moderate | **negligible** | `base64.b64encode(ciphertext)` — lands at exactly 6.000 bits/byte, under all three entropy thresholds |

**None of these was applied.** `admissibility.py` is unchanged, deliberately —
and **D7** explains why applying them would be the wrong repair.

### Technology
A module-level dict of `str → int`. Nothing computed, nothing learned. The
values are a modelling choice, and `APPROACH.md:648-650` says so: *"The scale is
a modelling choice, not a measurement."*

### Where in the code
`services/monitor/admissibility.py:71-89`, read by `avoidance_cost()` at
`:116-119`.

### Data in / data out
In: `signal: str | None`. Out: `int` in `{0,1,2,3}`. `None` maps to
`NEGLIGIBLE` (`:117-118`) — a benign verdict has nothing to protect.

### Failure mode
An unrecognised signal maps to `UNKNOWN_AVOIDANCE = HIGH` (**D8**), so a new
detection added without a cost entry keeps its alert.

### Configuration
n/a — deliberately. Making the cost table an environment variable would let a
deployment quietly grant a path whitelist the power to cancel an entropy rise.

### How it is proven
`services/monitor/tests/test_tc18_admission_matrix.py :: test_tc18_the_report_was_computed_against_the_table_that_is_deployed :85`
asserts the recomputed matrix was computed against the costs actually in the
module — so the report cannot drift from the code.
`reports/capability_calibration.json` derives each level **twice, in opposite
decision orders**, from the operational facts of an attack that was built and
run: **10 of 10 levels carry an empirical source trail, 10 of 10 reproduced,
0 unresolved.**

---

## D5 — `FORGERY_COST`: per suppression rule

### What happens
The mirror table: from suppression rule name to a level on the same ladder.

```python
# services/monitor/admissibility.py:91-106
# What it costs an attacker to make each suppression fire on a file they control,
# keyed by the `rule` field suppression.Whitelist / TrainingMode return.
FORGERY_COST: dict[str, int] = {
    # Produce a file whose SHA-256 already appears in the operator's approved
    # set. That is a preimage, and it is not available.
    "hash": HIGH,
    # Write into a directory the operator approved. An attacker who is running
    # on the machine at all can usually do this.
    "path": LOW,
    # Get a file counted into the learned baseline for an extension. Cheap by
    # construction - the baseline is learned from writes, and the attacker can
    # write. suppression.TrainingMode raises the price with a dwell requirement
    # and a structural-class requirement, but not to the point where it should
    # be allowed to cancel evidence that costs MODERATE to avoid.
    "training_mode": LOW,
}
```

### Why it happens
**Why `hash` is `HIGH`.** To make the hash rule fire on a file they control, the
attacker must produce ciphertext whose SHA-256 already appears in the operator's
approved set. **That is a second-preimage attack on SHA-256**, which has no
known method better than brute force at 2^256.
`reports/capability_calibration.json` records it as the one strategy where the
attack is *not run*:

> `construction`: "not available: this is a SHA-256 preimage" …
> "A second-preimage attack on SHA-256 has no known method better than brute
> force at 2^256. The attempt below is the negative control - an attacker-controlled
> file is offered against a populated hash whitelist and does not match."

That negative control is what makes HIGH a measurement rather than an assertion.

**Why `training_mode` is `LOW`.** The baseline is learned *from writes*, and the
attacker can write. `TrainingMode` raises the price with a dwell requirement and
a structural-class key (**D2**), *"but not to the point where it should be
allowed to cancel evidence that costs MODERATE to avoid."* The calibration
agrees: measured **low**, declared **low**, and the note is exact — *"the dwell
and structural-class requirements raise the price but do not change who supplies
the samples."*

**Why `path` is `LOW`.** *"An attacker who is running on the machine at all can
usually do this."* Measured **low**, agreeing.

**The forgery side of the table was right.** `APPROACH.md:713-714`: *"The
forgery side of the table was right: both rules measured LOW, as declared. What
moved is the avoidance side."*

### Technology
The same module-level dict pattern, read by `forgery_cost()` at `:122-125`.

### Where in the code
`services/monitor/admissibility.py:93-106`.

**One rule is conspicuously absent: the container exemption.** It has no entry,
because it never reaches `adjudicate()` — the exemption is applied inside
`classify` and produces a *benign* verdict, and `handle_event` only adjudicates
**suspicious** verdicts (`services/monitor/app.py:464`). That is rows M-05 and
M-06 in `docs/MITIGATION_INVENTORY.md`, and it is the largest ungoverned path in
the system. `reports/capability_calibration.json` measures its forgery cost at
**negligible** anyway, so the table would rank it below everything.

### Data in / data out
In: `rule: str | None`. Out: `int`. `None` maps to `UNKNOWN_FORGERY = NEGLIGIBLE`
(`:123-124`).

### Failure mode
An unrecognised rule maps to `NEGLIGIBLE` (**D8**), so a new suppression
suppresses nothing until someone prices it.

### Configuration
n/a — same reasoning as **D4**.

### How it is proven
`reports/capability_calibration.json` builds and runs the cheapest attack against
each of the three rules; `docs/ADMISSION_RECOMPUTE.md` tabulates
declared-vs-measured for all nine entries and records `changed: no` for all three
forgery rows.

---

## D6 — `adjudicate()`: one comparison, `cancelled` or `attenuated`

### What happens
One function, one comparison. Given a verdict and a matched suppression (or
`None`), it returns the record that goes on the event and into the ledger.

```python
# services/monitor/admissibility.py:141-177
    if suppression is None:
        return None

    signal = verdict.get("signal")
    forging = forgery_cost(suppression.get("rule"))
    avoiding = avoidance_cost(signal)
    # ...
    admitted = forging > avoiding

    return {
        **suppression,
        "admitted": admitted,
        "outcome": "cancelled" if admitted else "attenuated",
        "signal": signal,
        "forgery_cost": COST_NAMES[forging],
        "avoidance_cost": COST_NAMES[avoiding],
        "reason": (
            f"forging the {suppression.get('rule')} rule costs {COST_NAMES[forging]}; "
            f"avoiding the {signal or 'benign'} signal costs {COST_NAMES[avoiding]}"
            + (
                " - the suppression is strictly more expensive, so it applies"
                if admitted
                else " - the suppression is cheaper than the evidence, so the alert stands"
            )
        ),
    }
```

### Why it happens
**`admitted` is the only field the detector acts on.** Everything else exists so
the decision can be audited without reading this file (`:137-139`).

**Why an outranked suppression is *attenuated* rather than discarded** — the
reason this vocabulary exists at all:

```python
# services/monitor/admissibility.py:21-25
Where it does not, the suppression is not discarded - it is *attenuated*: the
alert stands, and both costs are recorded on the event and into the ledger, so
an operator can see that a rule they wrote was consulted, was outranked, and by
how much. A suppression that vanishes without saying so is indistinguishable
from a detector that never fired.
```

That is the same principle `suppression.py:141-146` states about returning the
rule rather than a bool, applied one layer up.

#### The full deployed matrix

Fifteen live cells (three rules × five signals), from `admissibility.py`'s
declared costs under the deployed `>` rule. Reproduced independently as policy B
in `reports/admission_recompute.json`:

| suppression \ signal | `ransom_extension` (neg.) | `static_entropy` (neg.) | `structural_mismatch` (mod.) | `partial_entropy` (mod.) | `entropy_rise` (mod.) |
|---|---|---|---|---|---|
| **`hash`** (high) | **cancelled** | **cancelled** | **cancelled** | **cancelled** | **cancelled** |
| **`path`** (low) | **cancelled** | **cancelled** | attenuated | attenuated | attenuated |
| **`training_mode`** (low) | **cancelled** | **cancelled** | attenuated | attenuated | attenuated |

**This table answers the question the reader is meant to leave able to answer.**
A whitelist **hash** cancels an alert where a whitelist **path** does not,
because forging a hash rule costs `HIGH` (a SHA-256 preimage) while forging a
path rule costs `LOW` (write into an approved directory) — and the comparison at
`services/monitor/admissibility.py:159` is `forging > avoiding`. Against a
`structural_mismatch` signal, whose avoidance cost is `MODERATE`, `HIGH > MODERATE`
admits and `LOW > MODERATE` does not. The code that decides is that one line.

### Technology
A single integer comparison and a dict merge. `{**suppression, ...}` preserves
the rule's own `rule` and `value` keys, so the returned record is a superset of
what `match()` returned.

### Where in the code
`services/monitor/admissibility.py :: adjudicate() :128-177`, called once, at
`services/monitor/app.py:465-469`:

```python
# services/monitor/app.py:463-469
    decision = None
    if verdict["suspicious"]:
        decision = adjudicate(
            verdict,
            WHITELIST.match(path, file_hash, verdict)
            or TRAINING_MODE.match(path, verdict["entropy"], verdict),
        )
```

Note the `or`: **the whitelist is consulted first**, and training mode only when
the whitelist matched nothing. So a file covered by both is adjudicated on the
whitelist's rule.

### Data in / data out
In: `verdict: dict` (for its `signal`), `suppression: dict | None`.
Out: `None`, or a dict of **eight** fields:

| Field | Type | Meaning |
|---|---|---|
| `rule` | `str` | from the suppression, unchanged |
| `value` | `str` | from the suppression, unchanged |
| `admitted` | `bool` | **the only field the detector acts on** |
| `outcome` | `str` | `"cancelled"` or `"attenuated"` |
| `signal` | `str \| None` | what was being ranked against |
| `forgery_cost` | `str` | name, not number |
| `avoidance_cost` | `str` | name, not number |
| `reason` | `str` | the full sentence, both costs, and which way it went |

Costs are reported as **names**, not integers, so a consumer never has to know
the ladder's arity to read the record.

The record travels three ways: onto the event as `admissibility`
(`services/monitor/app.py:508`); into `suppression_decision` blocks when cancelled
(`pipeline.py:155`); and into `file_event` **and** `response_action` blocks when
attenuated (`pipeline.py:246, 293`) — and on to the Response service as a
request field (`pipeline.py:201`) and into recovery (`recovery.py:98`).

The narrower `suppressed_by` field keeps its original shape — *the rule that
removed the alert, or null* — so the older field does not change meaning
(`services/monitor/app.py:470-477`).

### Failure mode
`adjudicate` is called **only for suspicious verdicts**
(`services/monitor/app.py:464`). A
suppression rule that matches a verdict the detector already called benign is
never adjudicated and never recorded — row M-05. Combined with M-06, that is why
the container exemption sits outside the governance layer entirely.

### Configuration
n/a.

### How it is proven
`services/monitor/tests/test_tc18_admission_matrix.py` (200 lines) is the Table
9.7 acceptance row: `:124` runs the real `adjudicate` against every recorded
cell, `:142` asserts the recorded flips are exactly what the matrix implies.
`services/monitor/tests/test_suppression.py :: test_an_outranked_path_rule_is_recorded_rather_than_dropped :104`
and `:: test_a_hash_rule_outranks_every_detection :272` cover the two outcomes
end to end.

---

## D7 — Strict versus non-strict: `>` vs `>=`

### What happens
The comparison is **strict**: `admitted = forging > avoiding`
(`services/monitor/admissibility.py:159`). An equal-cost tie does **not** admit.

### Why it happens
The governing method document requires it. `admissibility.py:147-149`:

```python
# services/monitor/admissibility.py:147-149
    # Strict, per NOVELTY_PROOF_PLAN.md §5.3: "equal capability does not
    # demonstrate that the mitigation is harder to forge". A tie is not
    # evidence, so a tie no longer admits.
```

#### What changed and what did not

**Against the deployed table, the change is a no-op.** All fifteen live cells
decide the same way under `>` as under `>=`. `reports/admission_recompute.json`
computes six policies and attributes each flip to whichever change caused it:

| Policy | Comparison | Costs | Flips vs A | Status |
|---|---|---|---|---|
| **A** | `>=` | declared | — (baseline) | the behaviour before P6.8 |
| **B** | `>` | declared | **0** | **DEPLOYED** |
| C | `>=` | measured | 6 | not deployed |
| D | `>` | measured | 4 | not deployed |
| E | `>=` | plan's 5-level ladder | 2 | not deployed |
| F | `>` | plan's ladder | 4 | **the policy the plan mandates**, not deployed |

**Zero flips for policy B** is the whole finding — *"which is exactly why it was
safe to adopt and why adopting it settles nothing on its own"*
(`docs/ADMISSION_RECOMPUTE.md:41-44`).

**What *would* change, and which way.** Policy C — applying the P5.4 measured
costs — flips **six cells from `attenuated` to `cancelled`**: `path` and
`training_mode` against `structural_mismatch`, `partial_entropy` and
`entropy_rise`. That is the **wrong** direction: it would let a path whitelist
cancel a structural-mismatch alert, which the deployed policy correctly refuses.

**Why that is a defect in the model, not in the measurement** —
`APPROACH.md:702-725`, and it is the most interesting result in the phase:

> One number is doing two jobs:
> - **avoidance cost** — what an attacker who *wants* to evade the signal spends;
> - **evidential weight** — what the signal is worth *when it fires*.
>
> For `structural_mismatch` they point opposite ways. A file that trips it is one
> whose author did **not** spend the single standard-library call that would have
> avoided it. The signal is cheap to evade and, precisely because of that, strong
> evidence when it does fire.

Per decision rule D1 nothing is retro-fitted to make this go away.
`admissibility.py` is untouched and every cost is unchanged; the refinement is
*proposed* as `cost-policy-v2` in `docs/PHASE5_PREDECLARED_BOUNDS.md`.

**D1 depends on which ladder you ask on.** The plan's §5.2 ladder has five
levels, not four, and *"the two ladders are not comparable rung for rung"*
(`docs/ADMISSION_RECOMPUTE.md:57-61`). On the plan's ladder under the plan's
strict rule (policy F), four cells move the **other** way — `path` and
`training_mode` against `ransom_extension` and `static_entropy` flip from
`cancelled` to `attenuated`. **Policy F is not deployed.**

### Technology
`docs/ADMISSION_RECOMPUTE.md` is **generated**, not hand-written:

```
# docs/ADMISSION_RECOMPUTE.md:3-5
**Item P5.5 (AS). Chapter 9 §9.4.1. Generated by `scripts/admission_recompute.py`
— do not edit by hand; the tables below are computed, and a hand-copied table
drifts the first time a cost moves.**
```

Declared costs are read out of `services/monitor/admissibility.py` at generation
time; measured costs and plan levels are read out of
`reports/capability_calibration.json` rather than restated, because *"the
measured level for `partial_entropy` moved once the locked tooling search was
actually run for it, and a hard-coded copy would have kept computing this matrix
against a number the calibration no longer holds"* (`:50-56`).

### Where in the code
`services/monitor/admissibility.py:159`.

### Data in / data out
n/a — this step is a single operator. Its effect is described in **D6**'s table.

### Failure mode
The one reachable difference `>` could make, per `admissibility.py:156-158`, is
a rule not in `FORGERY_COST` meeting a verdict with **no signal** — and
`handle_event` only adjudicates suspicious verdicts, which always carry one. So
the change is a no-op on the deployed configuration by construction, not by
luck. **That reasoning is an invariant maintained by inspection** (see **D3**).

### Configuration
n/a.

### How it is proven
`services/monitor/tests/test_tc18_admission_matrix.py :: test_tc18_the_strict_rule_alone_flips_nothing_on_the_declared_table :161`
and `:: test_tc18_d1_fires_on_the_plan_ladder_and_not_on_the_code_ladder :171` —
the second asserts the ladder dependency directly.
`:: test_tc18_the_deployed_policy_is_the_one_the_report_labels_deployed :67`
stops the report and the code disagreeing about which policy ships.

---

## D8 — The fail-closed defaults

### What happens
Two constants govern what happens when the tables do not have an entry:

```python
# services/monitor/admissibility.py:108-113
# An unrecognised signal is treated as the most expensive thing to avoid, and an
# unrecognised suppression as the cheapest thing to forge. Both defaults fail
# closed: a new detection added without a cost entry keeps its alert, and a new
# suppression added without one suppresses nothing until someone prices it.
UNKNOWN_AVOIDANCE = HIGH
UNKNOWN_FORGERY = NEGLIGIBLE
```

### Why it happens
The two protect against opposite mistakes, and both are the *safe* mistake.

**`UNKNOWN_AVOIDANCE = HIGH` protects a new detection.** Someone adds a sixth
signal to `classify` and forgets `AVOIDANCE_COST`. Its avoidance cost is `HIGH`;
no suppression can exceed `HIGH` (the ladder tops out there and the comparison
is strict, so even a `hash` rule at `HIGH` fails `HIGH > HIGH`). **The new
detection cannot be cancelled by anything.** It keeps its alert until someone
prices it.

**`UNKNOWN_FORGERY = NEGLIGIBLE` protects against a new suppression.** Someone
adds a fourth suppression rule and forgets `FORGERY_COST`. Its forgery cost is
`NEGLIGIBLE = 0`; nothing is below it, so `0 > avoiding` is false for every
signal. **The new suppression cancels nothing** until someone prices it.

Both defaults, in one direction: **when in doubt, the alert stands.**

### Technology
Two `dict.get(key, default)` calls.

### Where in the code
`services/monitor/admissibility.py:112-113`, used at `:119` and `:125`:

```python
# services/monitor/admissibility.py:116-125
def avoidance_cost(signal: str | None) -> int:
    if signal is None:
        return NEGLIGIBLE
    return AVOIDANCE_COST.get(signal, UNKNOWN_AVOIDANCE)


def forgery_cost(rule: str | None) -> int:
    if rule is None:
        return UNKNOWN_FORGERY
    return FORGERY_COST.get(rule, UNKNOWN_FORGERY)
```

### Data in / data out
In: a key that is not in the table. Out: `HIGH` (3) or `NEGLIGIBLE` (0).

### Failure mode
**Note the two `None` branches are the reverse of the two unknown branches**, and
that is correct: `signal is None` returns `NEGLIGIBLE` because a benign verdict
has nothing worth protecting, and `rule is None` returns `NEGLIGIBLE` because no
rule matched — but `adjudicate` returns `None` before ever reaching that call
when the suppression is `None` (`:141-142`), so `forgery_cost(None)` is
unreachable from the live path. Both are defensive rather than load-bearing.

The residual, and it is stated in **D5**: a mitigation that never reaches
`adjudicate()` at all is not protected by either default. The container
exemption is exactly that.

### Configuration
n/a.

### How it is proven
Not asserted directly by a named test — the invariant is that no key is ever
missing, which `test_tc18_every_live_cell_is_covered:99` enforces from the other
side by requiring every live cell to be present. That is a real coverage gap and
is listed in §N.3.
---

# Part E — The fan-out gate and the worker thread

## E1 — `_record()`: the bounded deque, and `first_sighting`

### What happens
Every event that reaches the end of classification is appended to a bounded
`deque` under a lock, and the path is added to a set. The function returns
**`first_sighting`** — `True` when this path had not been seen before in this
monitor run.

### Why it happens
**Why bounded:**

```python
# services/monitor/app.py:108-110
# Bounded on purpose: the old list grew without limit for the lifetime of the
# process, which is a slow leak on a busy watch path.
EVENTS: deque = deque(maxlen=MAX_EVENTS)
```

**Why the first-sighting test is taken under the same lock that records:**

```python
# services/monitor/app.py:583-594
def _record(event: dict) -> bool:
    """Buffer the event. True when this path had not been seen before.

    The answer is taken under the same lock that records it, because the
    "first sighting" test drives a ledger write and two watchdog threads
    reaching that test for the same new path would otherwise both pass it.
    """
    with _LOCK:
        EVENTS.append(event)
        first = event["file_path"] not in _SEEN_FILES
        _SEEN_FILES.add(event["file_path"])
    return first
```

Watchdog delivers events on multiple threads. A check-then-act split across the
lock boundary would let two threads both observe "not seen" for the same new
path and both queue a baseline write (**E4**) — duplicating a ledger entry that
is supposed to be exactly one per path per run.

### Technology
`collections.deque(maxlen=N)` — O(1) append with automatic eviction of the
oldest — plus a plain `set` and one `threading.Lock` shared by the readers
(`/monitor/status`, `/monitor/events`) and the worker's write-back
(`_run_detection`, `_run_governance`, `_run_baseline`).

### Where in the code
`services/monitor/app.py :: _record() :583-594`. State at `:110-112`. Called at
`:391` (deleted path) and `:537` (normal path). Readers at `:757-759` and
`:786-787`.

### Data in / data out
In: the event dict. Out: `bool`.

`GET /monitor/events?limit=N` returns `{"events": [...], "total": int}` **newest
first** — `list(EVENTS)[-limit:]` then `reversed` (`:787-788`). Note `total` is
the length of the returned page, not the buffer.

### Failure mode
**Two unbounded-growth findings, both measured, neither fixed.**

`_SEEN_FILES` is a plain set and nothing removes from it, so its size is the
number of distinct paths the monitor has *ever* seen.
`reports/load_test.json` → `seen_files_set` measures the constant:
**214.3 bytes per path**, 4,286,258 bytes for 20,000 probed entries. The
report's own conclusion is the honest one:

> On a build server or a large source tree that is unbounded in practice as well
> as in principle. … this is a slow leak with a small constant, not an imminent
> failure.

`APPROACH.md:958-961` gives the field figure: **one hour of monitoring left
71,797 path strings resident, never trimmed.**

The second is `_work` (**E3**). Both stay under the 500 MB target and neither is
fixed, because §9.4.1 forbade writing repairs in Phase 5.

The buffer bound has its own consequence: at `MAX_EVENTS=500`, a burst of more
than 500 events evicts the oldest before an operator or the dashboard can read
them. `EVENTS` is not the audit trail — the ledger is — but a *cancelled* alert
that was never chained (**E5** fixed this) would have been visible only here.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `MAX_EVENTS` | `500` | `deque` bound. `_SEEN_FILES` is **not** bounded by it. |

### How it is proven
`services/monitor/tests/test_baseline.py :: test_a_second_sighting_of_the_same_path_records_nothing :80`
proves the gating; `services/monitor/tests/test_tc11_concurrent.py` (131 lines)
covers concurrent access. The growth is measured, not asserted:
`reports/load_test.json` → `seen_files_set.is_bounded: false`.

---

## E2 — The three-way fan-out gate

### What happens
At the end of `handle_event`, after the event has been recorded, **three
independent branches** decide what — if anything — is handed to the worker
thread. This is the single most important control-flow decision in the system.

```python
# services/monitor/app.py:539-578
    if verdict["suspicious"] and suppression is None and PIPELINE_ENABLED:
        features = {
            "shannon_entropy": entropy,
            "file_size": size,
            "magic_bytes": event["magic_bytes"],
            "modification_rate": round(min(1.0, entropy / 8.0), 2),
            "container_format": verdict["container_format"],
            "container_valid": container_valid,
            "ransom_extension": verdict["ransom_extension"],
            **statistics,
        }
        _work.put(("detection", event, features, verdict))
    elif BASELINE_LOGGING_ENABLED and PIPELINE_ENABLED and first_sighting and file_hash and not verdict["suspicious"]:
        # ... (comment elided, quoted at E4)
        _work.put(("baseline", event))

    if (
        PIPELINE_ENABLED
        and decision is not None
        and decision.get("admitted")
        and verdict["suspicious"]
    ):
        # ... (comment elided, quoted below)
        _work.put(("governance", event))
```

#### The three branches, with their exact conditions

| # | Work item | Exact condition | What it drives |
|---|---|---|---|
| 1 | `("detection", event, features, verdict)` | `verdict["suspicious"]` **and** `suppression is None` **and** `PIPELINE_ENABLED` | ML → ledger → response (**F**, **G**, **H**) |
| 2 | `("baseline", event)` | *(the `elif` of branch 1)* **and** `BASELINE_LOGGING_ENABLED` **and** `PIPELINE_ENABLED` **and** `first_sighting` **and** `file_hash` **and** `not verdict["suspicious"]` | one `file_baseline` block (**E4**) |
| 3 | `("governance", event)` | `PIPELINE_ENABLED` **and** `decision is not None` **and** `decision["admitted"]` **and** `verdict["suspicious"]` | one `suppression_decision` block (**E5**) |

Branches 1 and 2 are an `if`/`elif` — **mutually exclusive**. Branch 3 is a
**separate `if`**, and that structure is what makes the whole governance story
work: branch 3 fires exactly when branch 1 does *not*, because
`suppression is not None` precisely when `decision["admitted"]` is true
(`services/monitor/app.py:473-477`).

**A file event therefore takes exactly one of four routes:**

| Situation | Branch 1 | Branch 2 | Branch 3 | Reaches the ledger as |
|---|---|---|---|---|
| benign, first sighting, readable | — | ✓ | — | `file_baseline` |
| benign, seen before | — | — | — | **nothing** |
| suspicious, no rule matched **or** rule attenuated | ✓ | — | — | `file_event` (+ `response_action`) |
| suspicious, rule **cancelled** it | — | — | ✓ | `suppression_decision` |

### Why it happens
**Why the cancelled branch is separate rather than folded into the pipeline:**

```python
# services/monitor/app.py:571-577
        # The cancelled branch. `suppression is not None` above, so the event
        # never enters the pipeline and never reaches the chain - which is
        # exactly the audit gap P5.1 recorded as M-16 and Table 9.8 row 7
        # measured at 50%. The decision is chained on its own path: no
        # prediction, no response, because the alert was cancelled and acting on
        # it would defeat the operator's rule. What is preserved is the record
        # that a detection existed and which rule removed it.
```

The gate on branch 1 *must* keep `suppression is None` — a cancelled alert must
not fire a response, or the operator's rule would be pointless. What changed in
Phase 6 is that the **decision** no longer travels only on that path.

**Why the features dict is built here and not in `pipeline.run`.** Every value
is already in hand from the single read at **C7**; rebuilding it downstream would
mean re-reading the file, on a thread that no longer has the 100 ms budget but
does have a file that may since have changed.

### Technology
Plain conditionals plus `queue.Queue.put`. The tuple's first element is a tag
that `_drain` dispatches on (**E3**).

### Where in the code
`services/monitor/app.py:539-578`. The `suppression` value it reads is computed
at `:473-477`:

```python
# services/monitor/app.py:470-477
    # `suppressed_by` keeps its original shape - the rule that removed the alert,
    # or null. The full adjudication, including the rules that were outranked,
    # goes in its own field so the older one does not change meaning.
    suppression = (
        {"rule": decision["rule"], "value": decision["value"]}
        if decision and decision["admitted"]
        else None
    )
```

### Data in / data out
In: `verdict`, `decision`, `suppression`, `first_sighting`, `file_hash`,
`entropy`, `size`, `statistics`, `event`.

Out: zero, one or two `_work` items. The **detection** item's features dict is
exactly eleven keys — seven from `statistics` plus `shannon_entropy`,
`file_size`, `magic_bytes`, `modification_rate`, `container_format`,
`container_valid`, `ransom_extension`. That is fourteen; the ML model reads
eleven columns from them (**F5**).

Note what the fan-out features dict does **not** carry: `pe_imports_count` and
`api_calls`. Those come only from `extract_features()` on the `/features` path,
because the PE parser is not on the hot path. The ML engine does not score them
anyway (**F6**).

### Failure mode
`PIPELINE_ENABLED=false` disables **all three** branches. Nothing reaches the
ledger from the Monitor at all — no detections, no baselines, no governance
decisions. That is the setting unit tests run under, and it is a complete audit
blackout if left on in a deployment.

`first_sighting and file_hash` on branch 2 means a benign file that was
**unreadable** on its first sighting never gets a baseline, and — because
`_SEEN_FILES` has now recorded the path — never will in that monitor run. The
subsequent readable event is not a first sighting. That is a real hole in
recovery's reference data (**I8**), and it is not documented anywhere else.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `PIPELINE_ENABLED` | `true` | `false`/`0`/`no` disables all three branches. |
| `BASELINE_LOGGING_ENABLED` | `true` | `false`/`0`/`no` disables branch 2 only. |

### How it is proven
`services/monitor/tests/test_baseline.py` covers all four routes by name:
`:68` (first benign sighting records one baseline), `:80` (second sighting
records nothing), `:95` (suspicious first sighting records no baseline), `:108`
(**a whitelisted file still records no baseline**), `:128`
(**a cancelled alert queues its decision for the ledger**), `:151`
(**an attenuated alert still fans out**), `:178` (baseline logging switches off).
`reports/pipeline_governance.json` → `gates` measures both governance branches
against the real `handle_event` and the real `pipeline`: *cancelled decision
reaches the ledger* **PASS**, *attenuated decision reaches the ledger* **PASS**.

---

## E3 — `_QUEUE` / `_drain()` / `_ensure_worker()`

### What happens
`_work` is a `queue.Queue`. One daemon thread named `monitor-pipeline` runs
`_drain`, which blocks on `get()`, dispatches on the tuple's first element, and
loops. The watchdog thread returns the moment it has called `put()`.

### Why it happens
Stated in the module docstring:

```python
# services/monitor/app.py:10-14
Watchdog delivers filesystem events on its own thread. Classification happens
inline there - it is a couple of reads and a counter, and the detection-latency
target is measured from the moment the event arrives to the moment the verdict
exists. The downstream fan-out (ML, ledger, response) is handed to a worker
thread so a slow ledger cannot stall the watcher.
```

Three HTTP calls at up to `DOWNSTREAM_TIMEOUT` (3.0 s) each is 9 seconds of
worst case. Inline, that is 90× the detection budget, and — worse — it would
block the watchdog thread from delivering the *next* event, so a slow ledger
would blind the detector.

### Technology
`queue.Queue` (thread-safe, blocking `get`) plus a daemon thread. `daemon=True`
so the process can exit without joining it.

**One long-lived `httpx.Client` for the whole worker**, in contrast to the
gateway's per-call clients (**B6**):

```python
# services/monitor/app.py:597-617
def _drain() -> None:
    client = httpx.Client(timeout=pipeline.DOWNSTREAM_TIMEOUT)
    try:
        while True:
            item = _work.get()
            if item is None:
                return
            kind, payload = item[0], item[1:]
            try:
                if kind == "baseline":
                    _run_baseline(client, *payload)
                elif kind == "governance":
                    _run_governance(client, *payload)
                else:
                    _run_detection(client, *payload)
            except Exception:  # a bad event must not kill the worker
                logger.exception("%s work failed for %s", kind, payload[0].get("file_path"))
            finally:
                _work.task_done()
    finally:
        client.close()
```

The `except Exception` is the resilience property: one malformed event does not
end the worker and take every subsequent event with it.

### Where in the code
`services/monitor/app.py :: _drain() :597-617`, `:: _ensure_worker() :645-649`,
the three handlers at `:620-642`, and the queue at `:148-149`.

```python
# services/monitor/app.py:645-649
def _ensure_worker() -> None:
    global _worker
    if _worker is None or not _worker.is_alive():
        _worker = threading.Thread(target=_drain, name="monitor-pipeline", daemon=True)
        _worker.start()
```

Called from `POST /monitor/start` at `:702`, so a worker that died is replaced
on the next start.

The write-back is under `_LOCK`, because the event dict is simultaneously
readable through `/monitor/events`:

```python
# services/monitor/app.py:620-628
def _run_detection(client: httpx.Client, event: dict, features: dict, verdict: dict) -> None:
    outcome = pipeline.run(event, features, verdict, client=client)
    with _LOCK:
        event["pipeline"] = {"stages": outcome["stages"]}
        if outcome["ledger_block"]:
            event["block_id"] = outcome["ledger_block"].get("block_id")
        if outcome["prediction"]:
            event["prediction"] = outcome["prediction"].get("prediction")
            event["threat_level"] = outcome["prediction"].get("threat_level")
```

So an event dict **mutates after** `/monitor/events` may already have returned
it. `block_id`, `prediction`, `threat_level` and `pipeline.stages` appear
asynchronously; `governance_block_id` (`:635`) and `baseline_block_id` (`:642`)
likewise.

### Data in / data out
In: `(tag, *payload)` tuples. Out: side effects — HTTP calls and mutations of
the event dicts already in `EVENTS`.

`None` on the queue is the shutdown sentinel (`:602-603`). **Nothing puts it** —
there is no graceful shutdown path; the daemon thread simply dies with the
process.

### Failure mode
**The queue is unbounded, and this is measured.**
`reports/load_test.json` → `fan_out_queue`:

| Measure | Value |
|---|---|
| events produced in 8 s | 1723 (215.4/s) |
| queue depth peak | **1631** |
| `queue_is_bounded` | **false** (`maxsize: 0`) |
| projected drain at 20 ms/call × 3 calls | **97.9 s** |
| backlog grew monotonically | **true** |

The report's own conclusion:

> `app._work` is a queue.Queue with maxsize 0, which is unbounded. Producers are
> watchdog threads and the consumer is one worker making three HTTP calls per
> event, so any period where events arrive faster than the fan-out completes
> grows the backlog and nothing bounds it. The queue holds the full event dict,
> so the cost is per-event and real.

`APPROACH.md:958-966` gives the field observation that found it: **4000 events
driven, 3999 still queued.** That is a **one-consumer-versus-many-producers**
imbalance with no backpressure, and it is what the memory-growth investigation
eventually pinned down.

**This is a deliberate, recorded, unfixed limit.** §9.4.1 forbade writing
repairs in Phase 5, and it stayed unfixed through Phase 6.

There is a second consequence for the audit trail: an event sitting in the queue
when the process dies **never reaches the ledger** and leaves no trace that it
did not. With a 1631-deep backlog, that is 1631 lost audit records.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `DOWNSTREAM_TIMEOUT` | `3.0` | Per-call timeout for the worker's client (`pipeline.py:27`). |
| `PIPELINE_ENABLED` | `true` | Nothing is queued when false, so the worker starves harmlessly. |

### How it is proven
`services/monitor/tests/test_baseline.py :: test_the_worker_dispatches_baseline_and_detection_items_differently :236`
proves the dispatch; `:: test_the_baseline_write_is_not_on_the_detection_path :189`
proves the hand-off. The queue's unboundedness is **measured, not asserted** —
`reports/load_test.json` records it as a finding.

---

## E4 — `log_baseline()`: recording a known-good hash

### What happens
The first time a path is seen and found benign, and its hash was readable, one
`file_baseline` block is appended to the ledger recording what the file hashed
to in that state.

### Why it happens
**It fixes a bug that made the entire recovery integrity check inert.** The
comment is the clearest single explanation in the codebase:

```python
# services/monitor/app.py:126-136
# Recovery's integrity check compares a restored file against the last hash the
# ledger holds for it in a *good* state. Nothing wrote one: the pipeline fans out
# to the ledger only for suspicious events, so the only hash on an attacked path
# was the ciphertext's, and services/response/recovery/ledger_client.py had to
# refuse to trust it. Correct, and it left the feature inert - every real
# recovery reported "integrity could not be verified".
#
# So the first time a file is seen and found benign, its hash is recorded as
# `file_baseline`. One write per path per monitor run, off the detection path,
# and it is what a later recovery verifies against. Deviation V-5 in the
# write-up is the extra ledger traffic this costs, so it stays switchable.
```

Restated: before this existed, the newest hash on an attacked path was the
**attacker's**. Recovery comparing a restored file against that hash would pass
only if recovery handed back the **ciphertext**. `ledger_client.py`'s
`GOOD_STATE_EVENT_TYPES` allowlist correctly refused to trust it (**I8**) — and
the result was a verification step that could never verify anything.

**Why it uses the raw verdict rather than the suppressed one:**

```python
# services/monitor/app.py:557-562
        # Queued, never inline: the fan-out is an HTTP call to another container
        # and this function is what the sub-100ms detection budget is measured
        # over. The `first_sighting` test bounds it to one write per path per
        # monitor run, and the raw verdict is used rather than the suppressed
        # one so a file an operator has whitelisted into silence still cannot
        # contribute a baseline if the detector thought it was encrypted.
```

The gate is `not verdict["suspicious"]`, not `not event["suspicious"]`. A
whitelisted file whose detector verdict was `suspected_encryption` gets **no**
baseline — because the operator's rule silences the alert, it does not certify
the bytes.

**What the claim actually is**, stated exactly:

```python
# services/monitor/pipeline.py:104-108
    Written once per path per monitor run, for a file the detector found benign
    the first time it saw it. That is the strongest claim available without a
    trusted installer manifest, and the claim is exactly what it says: this is
    what the file hashed to when this monitor first saw it and had no reason to
    think it had been touched.
```

### Technology
The same `log_to_ledger` helper as everything else; the event type is the whole
mechanism.

### Where in the code
`services/monitor/pipeline.py :: log_baseline() :91-122`:

```python
# services/monitor/pipeline.py:110-122
    return log_to_ledger(
        client,
        "file_baseline",
        {
            "file_path": event.get("file_path"),
            "file_hash": event.get("file_hash"),
            "file_size": event.get("file_size"),
            "entropy": event.get("entropy"),
            "verdict": event.get("verdict"),
            "event_type": event.get("event_type"),
            "observed_at": event.get("timestamp") or utc_now(),
        },
    )
```

Queued at `services/monitor/app.py:563`, dispatched at `:606-607`, run at
`:638-642`.

### Data in / data out
In: the event dict. Out: `{"event_type": "file_baseline", "event_data": {7 fields}}`
to `POST /ledger/log`, and the returned `block_id` written back onto the event as
`baseline_block_id`.

`file_baseline` is one of exactly **three** event types
`recovery/ledger_client.py` accepts as a reference for an integrity check
(**I8**).

### Failure mode
Best-effort. `_post` returns `None` on any failure (`pipeline.py:74-83`), so a
dead ledger means the baseline is simply not written and nothing retries.
`_run_baseline` then skips the write-back (`services/monitor/app.py:640`).

**Two structural gaps:**

1. **One write per path per *monitor run*.** `_SEEN_FILES` is process state
   (**E1**), so a Monitor restart re-baselines every path — this time against
   whatever the file holds *now*. If a file was encrypted while the Monitor was
   down and the classifier does not flag it on the first post-restart event, the
   ciphertext becomes the baseline.
2. **An unreadable first sighting gets no baseline, ever** (**E2**).

Neither is recorded elsewhere.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `BASELINE_LOGGING_ENABLED` | `true` | `false` disables it. Deviation V-5 — the extra ledger traffic — is why it is switchable. |

### How it is proven
`services/monitor/tests/test_baseline.py :: test_log_baseline_writes_the_event_type_recovery_will_accept :206`
is the one that ties the two services together.
`services/response/recovery/tests/test_integration.py` carries
`test_tc04_integrity_check_catches_a_bad_snapshot`, named in
`ledger_client.py:39-40` as the test that covers the residual case where a
snapshot itself was taken after encryption.

---

## E5 — `log_governance_decision()`: chaining a *cancelled* alert

### What happens
When a suppression rule was admitted — the alert was **cancelled** — a
`suppression_decision` block is appended carrying the adjudication, the verdict
it silenced, both costs, and the validator's state. **No prediction and no
response.**

### Why it happens
**Why a cancelled alert must still reach the chain:**

```python
# services/monitor/pipeline.py:125-138
def log_governance_decision(client: httpx.Client, event: dict) -> dict | None:
    """Chain a suppression that *cancelled* an alert.

    P5.1 row M-16 and Table 9.8 row 7: an admitted suppression stops the event
    at `app.handle_event`'s fan-out gate, so the one decision an auditor most
    needs to see - the one that made a detection disappear - was the only one
    the chain never held. Coverage measured at 50.0% before this existed.

    This is not the pipeline. There is no prediction and no response, because
    the alert was cancelled and acting on it would defeat the operator's own
    rule. What is written is the decision and its two costs, so the chain shows
    that a detection existed, which rule removed it, and what that rule would
    have cost to forge against what the signal cost to avoid.
    """
```

**The coverage figure, before and after** (Table 9.8 row 7):
**50.0% → 100.0%**, from `reports/ledger_coverage.json`:

| Field | Value |
|---|---|
| `measured_coverage` | **1.0** |
| `adjudications_made` | 24 |
| `adjudications_reaching_ledger` | **24** |
| `meets_target` | true |

Broken down by population:

| Population | Events | Adjudicated | Ledger block types | Adjudications reaching the ledger |
|---|---|---|---|---|
| `cancelled` | 12 | 12 | `suppression_decision` ×12 | 12 |
| `attenuated` | 12 | 12 | `file_event` ×12, `response_action` ×12 | 12 |
| `ungoverned` | 12 | 0 | — | — |

**Record completeness**, against the five fields `NOVELTY_PROOF_PLAN.md` §9 row
10 requires: **36 of 36 chained blocks complete**, with `mitigation_id`,
`validation_state`, `capability_levels`, `policy_version` and `reason` all
present on all 36.

**A measurement bug worth repeating**, from `APPROACH.md:894-898`: the coverage
harness first counted only `file_event` blocks and reported the repair as having
changed nothing. Widening it produced **150%**, because an attenuated decision
is now chained **twice** — once on the `file_event` and once on the
`response_action`. Coverage now counts *decisions*, deduplicated by path.

**And the qualification the 100% needs**, carried in the report's own
`what_this_row_does_not_cover` field:

> it is 100% of the decisions the **governance layer** makes. The container
> exemption still never reaches `adjudicate()`, so it makes no decisions,
> cancels evidence on every event it touches, and leaves no record — while the
> coverage figure reads 100%.

### Technology
The same `log_to_ledger`. What distinguishes it is the event type and the
absence of the other two hops.

### Where in the code
`services/monitor/pipeline.py :: log_governance_decision() :125-167`:

```python
# services/monitor/pipeline.py:139-167
    admissibility = event.get("admissibility")
    if not admissibility:
        return None
    return log_to_ledger(
        client,
        "suppression_decision",
        {
            "file_path": event.get("file_path"),
            "file_hash": event.get("file_hash"),
            "event_type": event.get("event_type"),
            "entropy": event.get("entropy"),
            # The verdict as the detector reached it, before the rule applied.
            # Without this the entry says a rule fired and not what it silenced.
            "verdict": event.get("verdict"),
            "reason": event.get("reason"),
            "signal": admissibility.get("signal"),
            "admissibility": admissibility,
            "outcome": admissibility.get("outcome"),
            # The two fields NOVELTY_PROOF_PLAN.md §9 row 10 requires and this
            # block did not have. `admissibility` already carries the mitigation
            # identifier, both capability levels and the reason; these say what
            # the validator concluded and under which policy it was read.
            "validation_state": event.get("validation_state"),
            "policy_version": event.get("policy_version"),
            "suppressed_by": event.get("suppressed_by"),
            "detection_latency_ms": event.get("detection_latency_ms"),
            "observed_at": event.get("timestamp") or utc_now(),
        },
    )
```

Queued at `services/monitor/app.py:578`, run at `:631-635`.

### Data in / data out
In: the event dict, which must carry `admissibility` — the function returns
`None` otherwise.

Out: a `suppression_decision` block whose `event_data` holds **thirteen** fields.
The three that make it auditable and would otherwise be missing:

- **`verdict` and `reason`** — the detector's own conclusion *before* the rule
  applied. Without them the entry says a rule fired and not what it silenced.
- **`admissibility`** — the full eight-field record from **D6**, including both
  cost names.
- **`validation_state` and `policy_version`** — without the first, "no validator
  exists" and "the validator could not finish" are the same null; without the
  second, the decision cannot be re-derived, because the rule that made it is an
  environment variable.

### Failure mode
Best-effort, like every other ledger write. A dead ledger loses the record of a
cancelled alert entirely — which is the exact gap this step closed, reopened by
an outage. Nothing retries and nothing queues for later.

`if not admissibility: return None` means an event that reached branch 3 without
an adjudication writes nothing silently. Branch 3's own condition includes
`decision is not None`, so that is unreachable from the live path.

### Configuration
`PIPELINE_ENABLED`, `LEDGER_URL`, `DOWNSTREAM_TIMEOUT`.

### How it is proven
`services/monitor/tests/test_baseline.py :: test_a_cancelled_alert_queues_its_decision_for_the_ledger :128`
and `:: test_an_attenuated_alert_still_fans_out :151` — the two tests
`FLOW.md:576-578` names as the two that were added at the Week 24 gate.
`services/monitor/tests/test_tc23_chained_record.py` (304 lines) is the Table
9.7 acceptance row for the five required fields across all three block types.
`reports/ledger_coverage.json` and `reports/pipeline_governance.json` measure it.
---

# Part F — ML inference

## F1 — `pipeline.predict()` → `POST ml_engine:8002/predict`

### What happens
The first hop of the fan-out. The worker thread POSTs `{"features": {...}}` to
the ML engine and either gets a prediction or `None`.

### Why it happens
The Monitor's classifier is a set of hand-written thresholds. The behavioural
model is a fitted classifier over the same measurements plus their interactions,
and it produces a **confidence** the thresholds cannot. It refines the verdict;
it does not overrule it (**F8**).

### Technology
`httpx.Client.post` through `_post`, which is the single point where every
downstream failure becomes `None`:

```python
# services/monitor/pipeline.py:74-83
def _post(client: httpx.Client, base_url: str, path: str, payload: dict) -> dict | None:
    try:
        response = client.post(f"{base_url}{path}", json=payload, timeout=DOWNSTREAM_TIMEOUT)
        if response.status_code >= 400:
            logger.warning("%s%s returned %s: %s", base_url, path, response.status_code, response.text[:200])
            return None
        return response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("%s%s unreachable: %s", base_url, path, exc)
        return None
```

**`DOWNSTREAM_TIMEOUT` is 3.0 s, not the gateway's 5.0 s**, and the reason is
stated:

```python
# services/monitor/pipeline.py:25-27
# Short: this runs on the detection path, where the target is sub-100ms to
# decide and a couple of seconds to act.
DOWNSTREAM_TIMEOUT = float(os.getenv("DOWNSTREAM_TIMEOUT", "3.0"))
```

Three hops × 3 s is a 9-second worst case per event on the worker thread — which
is why it is on the worker thread and not the detection path (**E3**), and why
the queue backlog in **E3** is measurable.

### Where in the code
`services/monitor/pipeline.py :: predict() :170-171`, called from
`:: run() :221`.

### Data in / data out
In: `{"features": {14 keys}}` — the dict built at the fan-out gate (**E2**).
Out: the ML engine's response dict, or `None`.

The budget spent: this is **not** on the sub-100 ms detection budget. It is on
the *response* budget — Table 5.9's <2 s from detection to termination, measured
at **52 ms worst of 10** (`reports/phase5_baseline.json` →
`table_5_9.response_time_s: 0.0522`).

### Failure mode
`None`. `pipeline.run` then omits `"ml_predicted"` from `stages`, and:

```python
# services/monitor/pipeline.py:226-228
        model_threat_level = (prediction or {}).get("threat_level")
        threat_level = effective_threat_level(model_threat_level, verdict["suspicious"])
        label = (prediction or {}).get("prediction", "ransomware" if verdict["suspicious"] else "benign")
```

**A missing ML engine does not stop the detection.** `effective_threat_level`
floors a suspicious verdict at `high` regardless (**F8**), and `label` falls back
to the Monitor's own answer. The ledger entry is written with
`model_threat_level: null` and `confidence: null`, which is honest: those are
the two fields the model would have supplied.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `ML_URL` | `http://ml_engine:8002` | `pipeline.py:22`. |
| `DOWNSTREAM_TIMEOUT` | `3.0` | Per-hop timeout. |

### How it is proven
`services/monitor/tests/test_pipeline.py :: test_a_confident_model_still_drives_the_response_on_its_own :224`
and the four `effective_threat_level` cases at `:103`.
`reports/ni_inference_benchmark.json` measures the far end at
**end-to-end mean 1.097 ms, p95 1.314 ms** over 60 samples, model-only 0.536 ms,
against a 100 ms target.

---

## F2 — Model loading

### What happens
Both models are loaded from disk **at application startup**, in a lifespan hook
— not at import. A model file that is absent is logged as a warning and leaves
that one `/predict` path returning **503**; the service still starts and the
other path still works.

> **A correction to the specified description.** The commissioning table of
> contents says "Model loading at import". It is not: `load_artifacts()` is
> called from the `lifespan` context manager at
> `services/ml-engine/app.py:44-47`. The distinction matters — tests can import
> the module without touching the filesystem, and a container that starts
> before its `/models` mount is ready fails at startup rather than at import.

### Why it happens
```python
# services/ml-engine/app.py:17-18
A model that is not on disk is reported as not loaded rather than faked - a
prediction from a missing classifier would be worse than a 503.
```

And the degradation is per-path, not global:

```python
# services/ml-engine/app.py:91-92
def load_artifacts() -> None:
    """Load whatever is present. A missing model degrades that one path only."""
```

### Technology
`joblib.load` for the pickled XGBoost models. Metrics come from JSON on disk,
tried in two locations (`MODEL_DIR` first, then a repo-relative `reports/`).

The repo-relative fallback carries a fixed bug worth showing, because it is the
kind that only appears in a container:

```python
# services/ml-engine/app.py:95-102
    # Dev fallback only: in a source checkout this resolves to <repo>/reports.
    # In the container app.py sits at /app/app.py, which has no second parent -
    # indexing blindly here raised IndexError and killed startup. Metrics come
    # from MODEL_DIR there anyway, since that is the mounted directory.
    resolved = Path(__file__).resolve()
    reports = (
        resolved.parents[2] / "reports" if len(resolved.parents) > 2 else MODEL_DIR
    )
```

### Where in the code
`services/ml-engine/app.py :: load_artifacts() :91-128`, called from
`:: lifespan() :44-47`. Paths at `:52-55`.

```python
# services/ml-engine/app.py:104-111
    if EMBER_MODEL_PATH.is_file():
        try:
            _ember_model = joblib.load(EMBER_MODEL_PATH)
            logger.info("loaded EMBER model from %s", EMBER_MODEL_PATH)
        except Exception:
            logger.exception("failed to load EMBER model from %s", EMBER_MODEL_PATH)
    else:
        logger.warning("no EMBER model at %s; /predict ember_vector will 503", EMBER_MODEL_PATH)
    # ... same shape for BEHAVIORAL_MODEL_PATH ...
```

Note the bare `except Exception` around each load: a **corrupt** pickle is
treated the same as a missing one — logged, and that path 503s. A raise here
would take the whole service down over one bad file.

### Data in / data out
In: two `.pkl` files and up to four JSON metric files. Out: two module globals,
plus `_metrics` and `_feature_order`.

`_feature_order` is read from the **behavioural metrics file**, not from
`features.py`:

```python
# services/ml-engine/app.py:128
    _feature_order = _metrics.get("behavioral", {}).get("feature_names", [])
```

That is what makes `/predict`'s `features_importance` label its top-10 with real
column names rather than `f0`, `f1`, … (**F7**).

### Failure mode
**503 `MODEL_NOT_LOADED`, carrying the command to fix it:**

```python
# services/ml-engine/app.py:194-201
        if _ember_model is None:
            return JSONResponse(
                status_code=503,
                content=build_error(
                    "MODEL_NOT_LOADED",
                    f"No EMBER model available at {EMBER_MODEL_PATH}. Run src/train_ember_model.py.",
                ),
            )
```

The behavioural path is the same shape, naming `src/train_behavioral_model.py`.
**503 rather than a crash** because the two paths are independent: a deployment
with only the behavioural model — which is the common case, since `models/` is
gitignored and EMBER needs a 50,000-sample download — serves the Monitor's
pipeline perfectly while `ember_vector` 503s.

`/health` reports both booleans (`:182-183`), so the state is visible without
provoking a 503.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `MODEL_DIR` | `/models` | Base for both models and the metrics files. |
| `MODEL_PATH` | `<MODEL_DIR>/xgboost_model.pkl` | The EMBER model. |
| `BEHAVIORAL_MODEL_PATH` | `<MODEL_DIR>/behavioral_model.pkl` | The behavioural model. |
| `MODEL_VERSION` | `1.0.0` | Echoed on every prediction. **Not** derived from the artefact. |

`MODEL_VERSION` being a free-text environment variable rather than a hash of the
loaded pickle is a real provenance gap: two different models can report the same
version.

### How it is proven
`services/ml-engine/tests/test_ml_api.py` (283 lines) covers both model paths
and the 503s. `services/ml-engine/tests/conftest.py` gates 18 of the suite's
tests on `models/behavioral_model.pkl` existing — in CI those **skip and say
why**, because `models/` is gitignored and *"the alternative is training a model
in the job and then testing a different model from the one that ships"*
(`.github/workflows/tests.yml`). In this session's run all 48 ml-engine tests
**passed** with no skips, because the local `models/` directory is populated.

---

## F3 — `predict()` dispatch on payload shape

### What happens
One endpoint, two models, and the choice is made by which field the caller sent.

| Payload | Model | Guard |
|---|---|---|
| `ember_vector: list[float]` | `_ember_model` | must be exactly **2381** values, else **400** |
| `features: dict` | `_behavioral_model` | must map through `features_to_vector` without raising, else **400** |
| neither | — | **400** `"Provide either 'features' or 'ember_vector'"` |

### Why it happens
```python
# services/ml-engine/app.py:7-15
Two models sit behind /predict because two different callers ask two different
questions:

  * `ember_vector` - 2381 precomputed EMBER static-PE features. The primary
    classifier (train_ember_model.py).
  * `features` - the signals the Monitor can measure from a file it just saw
    change: entropy, size, magic bytes, extension. Scored by the behavioural
    model (train_behavioral_model.py). The EMBER model cannot read this shape,
    which is why this path used to return 501 and Monitor -> ML never worked.
```

**The length validation is not defensive padding.** EMBER's 2381 dimensions are
a *fixed concatenation* of named feature groups (**K6**); a vector of any other
length is not a truncated EMBER vector, it is a different thing, and XGBoost
would either raise deep in C++ or — worse — silently score the wrong columns.

### Technology
`pydantic.BaseModel` with both fields `Optional`, then explicit branching.
`numpy.asarray(..., dtype=np.float32).reshape(1, -1)` for the EMBER path;
`np.asarray([features_to_vector(payload.features)], dtype=np.float32)` for the
behavioural one.

### Where in the code
`services/ml-engine/app.py :: predict() :187-270`. The request model at
`:131-133`:

```python
# services/ml-engine/app.py:131-133
class PredictRequest(BaseModel):
    features: dict | None = None
    ember_vector: list[float] | None = None
```

```python
# services/ml-engine/app.py:202-211
        if len(payload.ember_vector) != EMBER_VECTOR_LENGTH:
            return JSONResponse(
                status_code=400,
                content=build_error(
                    "BAD_REQUEST",
                    f"ember_vector must have {EMBER_VECTOR_LENGTH} values, got {len(payload.ember_vector)}",
                ),
            )
        vector = np.asarray(payload.ember_vector, dtype=np.float32).reshape(1, -1)
        model, model_name, names = _ember_model, "ember_xgboost", []
```

`EMBER_VECTOR_LENGTH = 2381` at `:57`.

### Data in / data out
In: one of the two shapes. Out: the prediction body (**F7**), with `model`
naming which classifier ran — `"ember_xgboost"` or `"behavioral_xgboost"`.

`ember_vector` is checked **first**, so a payload carrying both scores the EMBER
model and the `features` dict is ignored entirely. Nothing warns about that.

### Failure mode
Three distinct 400s (wrong length, unreadable features, neither field) and two
503s (**F2**). The `features` path catches only `(TypeError, ValueError)` from
`features_to_vector` (`:227`); anything else propagates to the generic handler
as a 500.

### Configuration
n/a.

### How it is proven
`services/ml-engine/tests/test_ml_api.py` covers both paths and all three 400s.
`services/ml-engine/tests/test_unscored_features.py :: test_the_ember_path_reports_no_ignored_features :114`
proves the two paths report differently about what they read.

---

## F4 — `FEATURE_ORDER`: eleven columns, and a silent failure

### What happens
A module-level list of **eleven** column names, in the exact order the model was
fitted on.

> **A correction to `FLOW.md`.** `FLOW.md:392` says "seven names". The list has
> **eleven** entries (`services/ml-engine/features.py:11-23`), and
> `reports/behavioral_model_metrics.json` → `feature_names` records the same
> eleven. Recorded in §N.2.

```python
# services/ml-engine/features.py:10-23
# Must match FEATURE_NAMES in src/train_behavioral_model.py, in order.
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
```

### Why it happens

**And why a mismatch fails *silently*.**
```python
# services/ml-engine/features.py:1-6
"""Feature-dict -> model-vector mapping for the behavioural classifier - NI.

Kept as its own module because both the training script and the service have to
agree on the feature order exactly. A mismatch here does not raise; it silently
scores the wrong columns, which is the worst kind of bug to have in a detector.
"""
```

**Why silently.** XGBoost is fitted on a dense numeric matrix. Column *names*
are not part of the fitted artefact — the model knows only that column 3 had a
certain distribution and a certain split value. Hand it a row where column 3 now
holds `ransom_extension` instead of `container_structurally_valid`, and it
computes a perfectly valid prediction from the wrong number. Nothing raises;
nothing is out of range; the confidence looks normal.

The consequence is concrete. `container_structurally_valid` is the
**highest-importance** column at **0.3750**, and it is a signed ordinal in
`{−1, 0, +1}`; `ransom_extension` is a boolean in `{0, 1}`. Swapping them would
feed the model's most influential split a variable that can never take its
negative value.

### Technology
Positional correspondence between two Python lists in two repositories'-worth of
code — the service (`services/ml-engine/features.py`) and the trainer
(`src/train_behavioral_model.py:89`). The correspondence is not enforced by the
type system, so it is enforced by a test.

### Where in the code
`services/ml-engine/features.py:11-23`. The other half is
`src/train_behavioral_model.py:88-89` (`# Must match FEATURE_ORDER in
services/ml-engine/features.py, in order.`).

The third copy is the *fitted* artefact's record:
`reports/behavioral_model_metrics.json` → `feature_names`, written at training
time and read back by the service into `_feature_order` (**F2**).

### Data in / data out
n/a — a constant. It is consumed by `_importance()` for labelling (**F7**) and
by the contract tests.

### Failure mode
Silent misscoring, as above. **The mitigation is three tests, and they close the
loop three different ways:**

```
services/ml-engine/tests/test_feature_contract.py
  :82  test_the_served_column_order_is_the_one_the_model_was_fitted_on
  :92  test_the_recorded_feature_names_match_features_py_exactly
 :101  test_every_vector_position_is_a_finite_number
```

The first compares the served order to the **fitted artefact's** record; the
second compares the artefact's record to `features.py`. Together they make any
edit to one list without the other a test failure.

### Configuration
n/a.

### How it is proven
The three tests above, plus
`services/ml-engine/tests/test_tc21_per_kind_accuracy.py` (115 lines), which
reads `reports/behavioral_model_metrics.json` and is one of the two ml-engine
tests that **do not skip in CI**, because that report is tracked in git.

---

## F5 — `features_to_vector()`: each column's derivation

### What happens
One function turns the Monitor's request dict into the eleven-element row. Five
columns are read directly, two are derived, and **three are interpolated** when
the caller did not send them.

```python
# services/ml-engine/features.py:172-188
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
```

### Why it happens
The Monitor and the model have to agree on eleven numbers, and the Monitor's
request dict is not those eleven numbers — `file_size` has to become
`log_file_size`, a tri-state has to become an ordinal, and a caller that
measured nothing still has to produce a full row. Doing that mapping in one
named function, rather than inline at the call site, is what lets the contract
tests (**F4**) assert it and what stops `/analyze` and `/predict` deriving
columns differently.

#### Column by column

| # | Column | Derivation |
|---|---|---|
| 1 | `shannon_entropy` | `shannon_entropy`, falling back to `entropy` — the dashboard sends the first, older callers the second |
| 2 | `log_file_size` | `log10(max(size, 1.0))` — `max` guards `log10(0)`, and the log is what makes a 4 KB and a 4 MB file comparable |
| 3 | `has_container_header` | `_has_container_header()` — see below |
| 4 | `container_structurally_valid` | `_structural_validity()` — see below |
| 5 | `ransom_extension` | `1.0` if truthy |
| 6–8 | the three byte statistics | read, or **interpolated** — see below |
| 9–11 | the three block scalars | read, or **interpolated** |

**`_has_container_header()`** answers the question two ways, because two kinds of
caller send two different things:

```python
# services/ml-engine/features.py:111-123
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
```

A caller that already identified the container says so; one that only has magic
bytes gets them re-identified here, against a **second copy** of the signature
list at `services/ml-engine/features.py:104-108`. That copy holds **17** entries
against `detection.py`'s 20 — it omits the two extra ZIP signatures
(`PK\x05\x06`, `PK\x07\x08`) and one GIF variant is present but `%PDF` and
`ID3` are there too. The two lists can drift, and nothing tests that they agree.
That is a real fragility and is listed in §N.3.

**`_structural_validity()`** — the +1 / 0 / −1 ordinal, and the one design note
that matters most:

```python
# services/ml-engine/features.py:126-144
def _structural_validity(payload: dict) -> float:
    """The Monitor's tri-state container check as the ordinal the model was fitted on.

        +1.0  the declared format's structure is there
         0.0  nothing was checked - no validator for this format, a file still
              being written, or a caller that predates the field
        -1.0  the header is a forgery

    Absent has to map to 0.0 and not to -1.0. An older caller that never sends
    the field would otherwise have every one of its files scored as though its
    container had been examined and found fake, which is the single highest-
    importance feature in the model saying the opposite of the truth.
    """
    value = payload.get("container_valid")
    if value is True:
        return 1.0
    if value is False:
        return -1.0
    return 0.0
```

**Why absent maps to 0 and not −1.** The tri-state's `None` means *no opinion*.
Mapping it to −1 would say *examined and found forged* — and since this is the
model's highest-importance column (0.3750), it would be the loudest possible
false statement. Zero is the neutral centre of the ordinal, which is exactly
what "no opinion" should be.

**The interpolation constants**, and why they are what they are:

```python
# services/ml-engine/features.py:154-170
    The byte statistics interpolate between the two ends measured on the
    training corpus:

        uniform random bytes  printable 0.371, std 73.9, chi-square ~0.00
        English text          printable 1.000, std 28.0, chi-square ~18.2

    Note 0.371, not ~0: 95 of the 256 byte values are printable ASCII, so a
    third of a ciphertext's bytes land in that range. Assuming ciphertext is
    "unprintable" inverts the feature and the classifier with it.

    The block scalars interpolate under a uniformity assumption: with no profile
    to go on, the best available guess is that every block looks like the file
    as a whole, so the maximum block equals the file's entropy and the spread is
    zero. That is deliberately the *least* alarming shape those three can take -
    a file whose blocks vary is what the partial-encryption signal keys on, and
    inventing variation for a caller that measured none would manufacture the
    evidence. A caller that wants that signal has to send the measurement.
```

The arithmetic is a linear blend on `uniformity = entropy / 8.0`:
`printable = 1.000 − 0.629·u` runs from 1.000 at u=0 to **0.371** at u=1;
`std = 28.0 + 45.9·u` runs from 28.0 to **73.9**; `chi_square = 18.2·(1−u)²` runs
from 18.2 down to 0 quadratically.

**The block scalars are deliberately the least alarming shape.** `spread = 0.0`
means "no variation", which is precisely what the `partial_entropy` signal keys
*off*. Interpolating variation for a caller who measured none would manufacture
the evidence.

### Technology
`dict.get` with computed defaults. No branching on caller identity — the
presence of the key is the whole signal.

### Where in the code
`services/ml-engine/features.py :: features_to_vector() :147-188`,
`:: _has_container_header() :111-123`, `:: _structural_validity() :126-144`.

### Data in / data out
In: the features dict. Out: `list[float]` of length 11.

**The Monitor sends all three byte statistics and all three block scalars**
(**E2**), so interpolation is dead code on the live path. It matters for
`/analyze` when the payload came through the gateway, and for the dashboard —
which forwards the measured values *deliberately*, for exactly this reason:

```python
# services/dashboard/app.py:224-228
            # The measured statistics, forwarded rather than left to be
            # interpolated. Omitting them makes features_to_vector estimate them
            # from entropy, which is what rendered a legitimate ZIP as a threat:
            # measured and estimated byte statistics diverge most on exactly the
            # compressed-versus-encrypted case the banner exists to tell apart.
```

### Failure mode
A non-numeric value in any read field raises `ValueError` or `TypeError`, caught
at `services/ml-engine/app.py:227` and returned as **400**.
`math.log10(max(size, 1.0))` cannot raise for a negative size, because `max`
clamps it.

### Configuration
n/a.

### How it is proven
`services/ml-engine/tests/test_feature_contract.py :: test_structural_validity_maps_to_three_distinct_values :111`,
`:: test_an_absent_structural_check_is_unknown_and_not_forged :118`,
`:: test_block_scalars_are_read_from_the_payload_when_sent :133`,
`:: test_absent_block_scalars_interpolate_to_a_uniform_file :140`, and the three
behavioural assertions at `:161` (a forged container scores as ransomware where
a real one does not), `:177` (intermittent encryption scores as ransomware
despite a quiet average) and `:183` (an unvalidatable container is still benign).

---

## F6 — `UNSCORED_FEATURES` / `partition()`: accepted, reported, not scored

### What happens
`pe_imports_count` and `api_calls` are accepted by `/predict`, reported back on
every response as **ignored, with a reason**, and **not scored**.

### Why it happens
Because a caller has every reason to expect them to matter, and until this
existed the endpoint accepted them and threw them away without a word:

```python
# services/ml-engine/features.py:25-32
# Keys the caller may legitimately send that this model does not score, and the
# reason for each. Listing 3.5 sends both; section 1.4 claims "behavioral
# profiles ... based on API call sequences" and section 2.3 says CryptEncrypt,
# WriteFile and MoveFile are "integrated into the feature vector for the ML
# engine". Listing 3.22's own error example names these two as the features whose
# absence causes a prediction to fail - so a caller has every reason to expect
# them to matter, and until now /predict accepted them and threw them away
# without a word.
```

**Why fabricating those columns was rejected** — the two alternatives, and why
both are worse:

```python
# services/ml-engine/features.py:34-49
# They are not scored *by this model*, and cannot honestly be:
#
#   * The behavioural model's corpus (src/train_behavioral_model.py) is file
#     content - documents, archives, images and the same content encrypted. None
#     of it is a Portable Executable, so every sample in both classes has an
#     import count of 0 and an empty API list. Adding the columns would train two
#     features that are constant across the corpus: zero information, zero
#     importance, and a feature list that looks like it means something. That is
#     the same lie as dropping them, with more moving parts.
#   * Fabricating plausible import counts per synthetic sample would be inventing
#     dataset rows to support a claim, which is worse.
#
# PE import structure *is* scored, by the EMBER classifier on the `ember_vector`
# path - EMBER's 2381 dimensions include hashed import tables - so section 2.3's
# claim holds for the primary model. The honest thing at this endpoint is to say
# which model ran and which of the supplied features it read.
```

A constant column is not neutral — it is a feature list that **looks like it
means something**. That is the same lie as dropping the columns, with more
moving parts.

### Technology
Two dicts and a comprehension. `SCORED_INPUT_KEYS` is deliberately **not**
`FEATURE_ORDER`:

```python
# services/ml-engine/features.py:62-66
# Request keys `features_to_vector` below actually reads. Deliberately not
# FEATURE_ORDER: the model's columns are derived, not copied. `file_size` becomes
# `log_file_size`, and `has_container_header` is decided from `container_format`
# or `magic_bytes`. Reporting the column names as though they were request keys
# would tell a caller it had sent fields it never sent.
```

Thirteen request keys against eleven model columns — the two do not correspond.

### Where in the code
`services/ml-engine/features.py :: UNSCORED_FEATURES :50-59`,
`:: SCORED_INPUT_KEYS :67-81`, `:: partition() :84-102`:

```python
# services/ml-engine/features.py:85-102
    """Split what the caller sent into what is scored and what is not.

    Returned on every prediction so a caller can see that a feature it supplied
    had no effect on the answer, rather than having to read this source file.

    An unscored feature is only reported when it carries something. The Monitor
    sends `pe_imports_count: 0` and `api_calls: []` for every non-PE file it
    sees - an honest "there were none", not an expectation that was disappointed.
    Flagging those on every ordinary document would put a warning on almost every
    prediction, which is how operators learn to ignore warnings.
    """
    used = [name for name in SCORED_INPUT_KEYS if payload.get(name) is not None]
    ignored = {
        name: reason
        for name, reason in UNSCORED_FEATURES.items()
        if payload.get(name)
    }
    return used, ignored
```

Note the asymmetry: `used` tests `is not None` (so `0` and `False` count as
sent), while `ignored` tests **truthiness** (so `0` and `[]` do not). That is
the "warning fatigue" reasoning made mechanical.

Called at `services/ml-engine/app.py:234`, with a log line at `:236-239`.

### Data in / data out
In: the features dict. Out: `(used: list[str], ignored: dict[str, str])`,
surfaced on the response as `features_used` and `features_ignored`:

```python
# services/ml-engine/app.py:262-267
            # Which of the supplied features this model actually read, and which
            # it did not, with the reason. A caller that sends a documented
            # feature and gets no signal from it should be able to see that from
            # the response rather than from the source.
            "features_used": features_used,
            "features_ignored": features_ignored,
```

### Failure mode
No failure — this is a reporting mechanism. The **substantive** limit it reports
is real: the behavioural model does not score PE structure, so
*"the behavioural model does not score PE imports"* is a capability gap that
must be stated at the step where it matters. The EMBER path does score it, via
hashed import tables inside its 2381 dimensions — `reports/shap_feature_importance.json`
→ `group_totals` puts `imported_functions` at **2.355**, third of nine groups
behind `byte_entropy_histogram` (3.673) and `string_info` (3.036).

The `ember_vector` path reports `features_used: []` and `features_ignored: {}`
— both are initialised empty at `services/ml-engine/app.py:190-191` and only the behavioural branch
fills them.

### Configuration
n/a.

### How it is proven
`services/ml-engine/tests/test_unscored_features.py` (126 lines), all seven
tests: `:53` (**the two documented PE features are still absent from the model**),
`:60` (every unscored feature carries a reason), `:67` (partition reports both
sides), `:79` (quiet when the caller sends neither), `:85`
(**an empty api_call list is not reported as ignored**), `:97` (Listing 3.5 gets
a prediction that names what it ignored), `:114` (the EMBER path reports none).

---

## F7 — XGBoost inference: from probabilities to a threat level

### What happens
`model.predict_proba(vector)[0]` returns a two-element probability array. The
predicted class is `argmax`; `confidence` is that class's probability;
`prediction` is `"ransomware"` for class 1 and `"benign"` for class 0. The
threat level is a four-way bucket of the confidence — **but only when the
prediction is `ransomware`**.

```python
# services/ml-engine/app.py:248-251
    proba = model.predict_proba(vector)[0]
    predicted_class = int(np.argmax(proba))
    confidence = float(proba[predicted_class])
    prediction = "ransomware" if predicted_class == 1 else "benign"
```

```python
# services/ml-engine/app.py:152-161
def threat_level_from(confidence: float, prediction: str) -> str:
    if prediction != "ransomware":
        return "low"
    if confidence >= 0.9:
        return "critical"
    if confidence >= 0.7:
        return "high"
    if confidence >= 0.4:
        return "medium"
    return "low"
```

### Why it happens
The early return on `prediction != "ransomware"` is the important line.
`confidence` is the probability of the **predicted** class, so a confidently
benign file has `confidence = 0.99` — and without that guard it would map to
`critical`. The level is a function of *confidence in a threat*, not of
confidence.

### Technology
XGBoost's `predict_proba` through the scikit-learn API. `np.argmax` rather than
a 0.5 threshold — equivalent for two classes, but it generalises and it does not
hard-code the operating point.

### Where in the code
`services/ml-engine/app.py:248-270` and `:: threat_level_from() :152-161`.

`_importance()` at `:164-174` supplies `features_importance`:

```python
# services/ml-engine/app.py:164-174
def _importance(model, names: list[str]) -> dict:
    try:
        values = model.feature_importances_
    except AttributeError:
        return {}
    if names and len(names) == len(values):
        pairs = zip(names, (float(v) for v in values))
    else:
        pairs = ((f"f{i}", float(v)) for i, v in enumerate(values))
    top = sorted(pairs, key=lambda kv: kv[1], reverse=True)[:10]
    return {name: round(value, 4) for name, value in top}
```

**This is global gain, not per-prediction SHAP.** The same top-10 comes back for
every request. The names are used only when the length matches, so a drifted
`_feature_order` degrades to `f0`, `f1`, … rather than mislabelling.

### Data in / data out
In: a `(1, N)` float32 array. Out, the full response body:

| Field | Type | Source |
|---|---|---|
| `prediction` | `str` | `"ransomware"` / `"benign"` |
| `confidence` | `float` | 4 dp, probability of the predicted class |
| `model_version` | `str` | `MODEL_VERSION` env |
| `model` | `str` | `"ember_xgboost"` / `"behavioral_xgboost"` |
| `timestamp` | `str` | ISO-8601 Z |
| `threat_level` | `str` | `low` / `medium` / `high` / `critical` |
| `features_importance` | `dict[str, float]` | global top-10 |
| `features_used` | `list[str]` | **F6** |
| `features_ignored` | `dict[str, str]` | **F6** |
| `inference_time_ms` | `float` | 3 dp, measured over this call |

### Failure mode
`predict_proba` raising propagates to the generic 500 handler. In practice it
does not: the vector's shape is fixed by **F5** and its dtype by `np.asarray`.

**The real failure mode is the model being wrong**, and one shape of that is
measured. `reports/capability_calibration.json` → the `ml_confidence_gate` rows
show the behavioural model being walked below the 0.7 gate in two of six trials
by softening the block statistics — *"valid container, softened block
statistics"* gives `ransomware_confidence: 0.0045`. The declared cost was
**high**; the measured cost is **negligible**.

**But that gate cannot withhold a response on the live path**, and the project
restated its own finding rather than repeating it (`APPROACH.md:686-690`):
`effective_threat_level` floors a Monitor-suspicious event at `high`, and
`pipeline.run` is only reached for suspicious events. **F8** is why.

### Configuration
`MODEL_VERSION`. The four confidence bands are literals at `:155-161`.

### How it is proven
`services/ml-engine/tests/test_ml_api.py` covers the bands and both model
paths. Held-out quality, from `reports/`:

| Model | Accuracy | Precision | Recall | F1 | ROC AUC | Test set |
|---|---|---|---|---|---|---|
| EMBER static-PE | **0.9577** | 0.9625 | 0.9525 | 0.9575 | 0.9923 | 7,500 of 50,000 |
| Behavioural | **0.9954** | 1.0000 | 0.9917 | 0.9958 | 0.9999 | 870 |

Sources: `reports/model_metrics.json`, `reports/behavioral_model_metrics.json`.
The behavioural row is an **in-distribution split of a self-generated corpus**
and is reported as such (**K3**).

---

## F8 — `effective_threat_level()`: the Monitor's verdict as a **floor**

### What happens
The pipeline does not take the model's threat level. It takes the **higher** of
the model's level and the level implied by the Monitor's own verdict —
`"high"` when suspicious, `"low"` otherwise.

```python
# services/monitor/pipeline.py:61-63
    monitor_threat_level = "high" if suspicious else "low"
    model_threat_level = model_threat_level or "low"
    return max(model_threat_level, monitor_threat_level, key=_rank)
```

### Why it happens
**The measured failure it fixes**, with the sizes named:

```python
# services/monitor/pipeline.py:43-60
def effective_threat_level(model_threat_level: str | None, suspicious: bool) -> str:
    """Combine the model's score with the Monitor's own verdict, taking the higher.

    The ML engine refines the Monitor's verdict; it does not overrule it. The
    behavioural classifier's operating point needs Shannon entropy of roughly
    7.995 before it calls something ransomware with confidence, and ciphertext
    under about 40KB cannot reach that through sampling noise alone. So a small
    file encrypted in place scored "low" here while the Monitor had already
    classified it `suspected_encryption` - and because the response gate read
    only the model's answer, nothing acted on it. Measured on this machine, that
    was every trial at 4KB, 8KB and 32KB.

    Treating the Monitor as a floor rather than a fallback keeps one detector
    from silently cancelling the other, and keeps the level coherent downstream:
    the Response service runs network isolation on `high`/`critical` only, so
    forwarding "low" for a file we are confident is encrypted would trigger a
    response that then declined to do most of its job.
    """
```

Restated: **a small encrypted file scored `low` and nothing acted on it. Every
trial at 4 KB, 8 KB and 32 KB.** The cause is statistical, not a modelling
error — ciphertext under about 40 KB cannot reach ~7.995 bits/byte through
sampling noise alone, because there are not enough bytes to fill 256 bins
evenly.

**Floor, not fallback.** A fallback would use the Monitor's answer only when the
model is absent. A floor uses it always, so the model can escalate and never
de-escalate.

### Technology
`max` over an explicit rank function, with an unrecognised level ranking lowest:

```python
# services/monitor/pipeline.py:32-40
# Ascending severity. Anything unrecognised ranks lowest.
THREAT_LEVEL_ORDER = ("low", "medium", "high", "critical")


def _rank(threat_level: str) -> int:
    try:
        return THREAT_LEVEL_ORDER.index(threat_level)
    except ValueError:
        return 0
```

An unrecognised model level ranking **lowest** is the safe direction: it cannot
raise the effective level above what the Monitor already justified, and it
cannot lower it either, because `max` keeps the Monitor's floor.

### Where in the code
`services/monitor/pipeline.py :: effective_threat_level() :43-63`, called at
`:227`.

Its consumers: the ledger entry's `threat_level` (`:259`), the response gate
(`:272`), and — separately — the dashboard's banner, which reimplements the same
rule at `services/dashboard/app.py:275-279` for the same stated reason (`:262-268`).

### Data in / data out
In: `model_threat_level: str | None`, `suspicious: bool`. Out: `str`.

Both inputs are recorded in the ledger entry, and that is deliberate:

```python
# services/monitor/pipeline.py:260-264
            # What the model said before the Monitor's verdict was applied as a
            # floor. Recorded so an escalated entry ("prediction": "benign",
            # "threat_level": "high") reads as a deliberate override with both
            # inputs visible, rather than as two fields contradicting each other.
            "model_threat_level": model_threat_level,
```

### Failure mode
Because `pipeline.run` is only reached for suspicious events (**E2**), the floor
is `high` on every live call, so `threat_level` is **always** at least `high`
there and the response hop **always** fires. The response gate
(`ACTIONABLE_THREAT_LEVELS = {"high", "critical"}`) is therefore not a filter on
the live path — it is a filter that would matter if the pipeline were ever
called for a non-suspicious event.

The consequence is worth naming: **the model cannot prevent a response.** It can
only escalate `high` to `critical`. That is the intended design, and it is also
why the confidence-gate finding in `reports/capability_calibration.json` was
restated narrower rather than repeated.

### Configuration
n/a.

### How it is proven
`services/monitor/tests/test_pipeline.py`, and this is the clearest test-to-bug
mapping in the repo:
`:103` `test_effective_threat_level_takes_the_higher_of_both_detectors` (parametrised),
`:111` `test_small_in_place_encryption_is_flagged_by_the_monitor` (parametrised over sizes),
`:124` `test_small_encrypted_file_triggers_a_response_despite_a_low_model_score`,
`:138` `test_the_response_is_told_a_level_that_makes_it_isolate`,
`:161` `test_the_ledger_records_both_the_model_score_and_the_escalated_level`,
`:187` `test_a_benign_low_entropy_file_still_triggers_nothing`,
`:200` `test_a_legitimate_archive_still_triggers_nothing`.

---

## F9 — `model_metrics()`: read from disk, never hardcoded

### What happens
`GET /model/metrics` returns the primary model's headline numbers flat, plus
both models' full metric blobs nested under `models`, plus a `loaded` boolean
for each. Everything comes from JSON files read at startup.

### Why it happens
```python
# docs/FLOW.md:387-388
- `model_metrics()` — read from `reports/*.json` on disk, never hardcoded. The
  deployed service previously returned a fixed `accuracy: 0.92`.
```

**Why the hardcoded `accuracy: 0.92` was a defect** rather than a placeholder:
it appeared on the dashboard's Model Quality panel (**J3**), which is the panel
an examiner reads to judge the model. A fixed number there is a claim about a
model that was never measured — and it is off in both directions from the real
figures (EMBER **0.9577**, behavioural **0.9954**), so it was neither
conservative nor accurate.

### Technology
`json.loads` over up to four candidate paths, tried in order, with a parse
failure logged and skipped rather than raised:

```python
# services/ml-engine/app.py:81-88
def _load_json(*candidates: Path) -> dict:
    for candidate in candidates:
        if candidate.is_file():
            try:
                return json.loads(candidate.read_text())
            except ValueError:
                logger.warning("could not parse %s", candidate)
    return {}
```

### Where in the code
`services/ml-engine/app.py :: model_metrics() :273-304`, reading `_metrics`
populated at `:122-127`:

```python
# services/ml-engine/app.py:122-127
    _metrics = {
        "ember": _load_json(MODEL_DIR / "model_metrics.json", reports / "model_metrics.json"),
        "behavioral": _load_json(
            MODEL_DIR / "behavioral_model_metrics.json", reports / "behavioral_model_metrics.json"
        ),
    }
```

```python
# services/ml-engine/app.py:287-304
    # The dashboard and the gateway contract read the top-level keys, so the
    # primary model's numbers stay flat and both are also reported in full.
    primary = ember or behavioral
    return JSONResponse(
        content={
            "accuracy": primary.get("accuracy"),
            # ... precision, recall, f1_score, roc_auc ...
            "model_version": MODEL_VERSION,
            "last_trained": primary.get("trained_at", "unknown"),
            "models": {
                "ember_xgboost": {**ember, "loaded": _ember_model is not None},
                "behavioral_xgboost": {**behavioral, "loaded": _behavioral_model is not None},
            },
        }
    )
```

### Data in / data out
In: `reports/model_metrics.json` and `reports/behavioral_model_metrics.json`
(or their `MODEL_DIR` equivalents). Out: five flat float fields, two strings,
and a `models` object.

`primary = ember or behavioral` means the **EMBER** model's numbers are the flat
ones when it is present; a deployment with only the behavioural model reports
the behavioural numbers flat instead, with no indication of the substitution
except the `models` object. That is a subtle reporting ambiguity and is not
documented elsewhere.

`loaded` distinguishes *metrics exist on disk* from *the model is in memory* —
so a deployment that ships metrics without a pickle reports honest numbers and
`loaded: false`.

### Failure mode
**404 `METRICS_NOT_FOUND`** when neither file is present, carrying both training
commands (`:278-285`). Not 503 and not `{}`: the metrics genuinely do not exist,
and an empty object would render as `N/A` on the dashboard without saying why.

### Configuration
`MODEL_DIR`, `MODEL_VERSION`.

### How it is proven
`services/ml-engine/tests/test_ml_api.py` covers the route and the 404.
`services/ml-engine/tests/test_tc21_per_kind_accuracy.py` reads
`reports/behavioral_model_metrics.json` and asserts per-kind accuracy — one of
the two ml-engine tests that do not skip in CI, because that file is tracked.
The per-kind figures are worth showing, since they name the model's weakest
classes: `partial` **0.96** (25 samples) and `victim` **0.9885** (261 samples);
every other kind is **1.00**.
---

# Part G — The ledger (append-only hash chain)

## G1 — `canonical_json()`: one definition of the bytes that get hashed

### What happens
A dict becomes a string with **sorted keys and no incidental whitespace**. A
value that is already a string is passed through unchanged. Anything JSON cannot
serialise natively goes through `default=str`.

```python
# services/ledger/database.py:42-51
def canonical_json(event_data: Any) -> str:
    """Serialise event_data deterministically.

    Sorted keys and no incidental whitespace, so the same logical payload always
    produces the same bytes - and therefore the same hash.
    """
    if isinstance(event_data, str):
        # Already serialised (or a plain string payload); hash it as-is.
        return event_data
    return json.dumps(event_data, sort_keys=True, separators=(",", ":"), default=str)
```

### Why it happens

**Why "the bytes that get hashed" needs exactly one definition.**
A hash is over bytes. A dict is not bytes. Every step from one to the other is a
choice — key order, separator spacing, float formatting, non-ASCII escaping —
and **any two components that make those choices differently compute different
hashes for the same logical payload**. The chain would then break on read-back,
not because anything was tampered with, but because the writer and the verifier
disagreed about serialisation.

The module docstring states the invariant:

```python
# services/ledger/database.py:5-8
1. `canonical_json` is the single definition of how a dict becomes the bytes we
   hash. Blocks are stored as that exact text, so verification re-hashes the
   stored string rather than a re-serialised dict. Without this, key ordering or
   whitespace differences would break the chain on read-back.
```

**And this is what makes it airtight**: the stored `event_data` column holds
*that exact text*, and `verify_chain` re-hashes the **stored string**, not a
re-serialised dict. So canonicalisation happens exactly once, at write time.
Even a future change to `canonical_json` cannot retroactively invalidate an old
block.

### Technology
`json.dumps` with three arguments doing three jobs: `sort_keys=True` fixes key
order; `separators=(",", ":")` removes the default `", "` and `": "` padding;
`default=str` means a `datetime` or a `Path` stringifies rather than raising —
and a raise here would fail an audit write for a type the caller thought was
harmless.

`ensure_ascii` is left at its default `True`, so non-ASCII characters are
`\uXXXX`-escaped. That is what makes the stored text pure ASCII and the
`.encode("utf-8")` in `compute_hash` a no-op transformation — and it is what
`json_fragment` compensates for on the search path.

### Where in the code
`services/ledger/database.py :: canonical_json() :42-51`. Its companion:

```python
# services/ledger/database.py:54-61
def json_fragment(value: str) -> str:
    """How `value` appears inside canonical JSON, without the surrounding quotes.

    Windows paths pick up escaped backslashes when serialised - C:\\data becomes
    C:\\\\data in the stored text - so any substring search over event_data has
    to look for the escaped form, not the raw path.
    """
    return json.dumps(value)[1:-1]
```

That function exists because **G7**'s SQL `LIKE` prefilter searches the *stored*
text, where `C:\data` is `C:\\data`.

### Data in / data out
In: `Any`. Out: `str`.

### Failure mode
`default=str` means an unserialisable object becomes its `repr` rather than
raising. That is the right trade for an audit write, and it is lossy: a
`datetime` becomes `"2026-09-09 12:00:00+00:00"` and cannot be distinguished
from a string that happened to look like one.

### Configuration
n/a.

### How it is proven
`services/ledger/tests/test_hash_chain.py :: test_key_order_does_not_affect_the_hash :82`
is the direct test. `:: test_nested_event_data_survives_round_trip :90` covers
nesting; `:: test_filter_by_windows_path :298` and
`:: test_filter_by_path_with_unicode :314` cover `json_fragment`.

---

## G2 — The block schema, and `GENESIS_HASH`

### What happens
Six columns, one table:

```python
# services/ledger/database.py:24-33
SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY,
    timestamp TEXT,
    event_type TEXT,
    event_data TEXT,
    previous_hash TEXT,
    current_hash TEXT
)
"""
```

The first block's `previous_hash` is:

```python
# services/ledger/database.py:19-20
# previous_hash of the first block. 64 zeros = the width of a SHA-256 hexdigest.
GENESIS_HASH = "0" * 64
```

### Why it happens
`id INTEGER PRIMARY KEY` is SQLite's `rowid` alias, so it is monotonic and
assigned by the database — the chain's ordering is not something a caller can
choose.

`GENESIS_HASH` being 64 zeros rather than `NULL` or `""` means **every** block
has a `previous_hash` of the same width and type, so `compute_hash` has no
special case for the first block and `verify_chain`'s walk starts from a
concrete value rather than a sentinel.

One index exists, and it names its own purpose:

```python
# services/ledger/database.py:35-39
# Recovery looks up "the last block that mentions this file path", which is a
# reverse scan filtered by event_type. Cheap index, big help at demo sizes.
INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_blocks_event_type ON blocks(event_type)",
)
```

### Technology
SQLite with `sqlite3.Row` as the row factory, so rows are addressable by column
name.

### Where in the code
`services/ledger/database.py:19-39`; `create_tables()` at `:107-111`, called
from `HashChainLedger.__init__` at `services/ledger/hash_chain.py:50`.

The API-level shape is `services/ledger/models.py :: LedgerBlock :13-22`:

```python
# services/ledger/models.py:16-22
    block_id: int
    timestamp: datetime
    event_type: str
    event_data: dict
    previous_hash: str
    current_hash: str
    blockchain_anchor: Optional[str] = None  # Phase 5 (Polygon anchoring) - null until then
```

**`blockchain_anchor` is a stub.** It is `None` on every block ever returned
(hard-coded at `services/ledger/hash_chain.py:220`). `APPROACH.md:632` records
that Polygon anchoring was **dropped from the core plan** by Chapter 9 §9.2 and
retained as future work — *"The hash chain already provides tamper evidence and
TC-05 tests it; anchoring adds an external dependency and no new evidence."*
The field stays so the contract does not change when it is filled.

### Data in / data out
The `POST /ledger/log` request is two fields
(`services/ledger/models.py :: LedgerLogRequest :25-29`): `event_type: str`
(1–64 chars) and `event_data: dict`. **The 64-character bound is the only
validation on event type** — any string fits, so the taxonomy in **G9** is a
convention, not a constraint.

The response is five fields plus `tamper_proof: True`, and the `timestamp` is
*"the exact string that was hashed and stored, so a caller can recompute
current_hash from this response alone"* (`services/ledger/models.py:35-37`).

**Metadata only, by policy:**

```python
# services/ledger/models.py:3-4
The ledger stores metadata only - file paths, hashes, entropy, process IDs.
Raw file content never enters a block (project privacy principle, spec 1.5).
```

### Failure mode
No `NOT NULL` constraints and no `UNIQUE` constraints. The schema does not stop
a direct SQL writer from inserting a row with a null hash — which is exactly the
threat model **G6** addresses at verification time rather than at write time.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `LEDGER_DB_PATH` | `./data/ledger.db` (code), `/app/data/ledger.db` (compose) | Database file. `:memory:` is special-cased in **G6**. |

### How it is proven
`services/ledger/tests/test_hash_chain.py :: test_first_block_points_at_genesis :46`,
`:: test_blocks_link_to_their_predecessor :52`,
`:: test_hashes_are_full_width_sha256 :63`,
`:: test_blocks_expose_null_blockchain_anchor :327`.

---

## G3 — `compute_hash()`: SHA-256 over the concatenation

### What happens
$$\text{current\_hash} = \mathrm{SHA256}\big(\text{timestamp} \,\|\, \text{event\_type} \,\|\, \text{event\_json} \,\|\, \text{previous\_hash}\big)$$

as a UTF-8 encoded string concatenation, hex-digested.

```python
# services/ledger/hash_chain.py:60-64
    @staticmethod
    def compute_hash(timestamp: str, event_type: str, event_json: str, previous_hash: str) -> str:
        """Hash one block. `event_json` must be the exact stored text."""
        block_content = f"{timestamp}{event_type}{event_json}{previous_hash}"
        return hashlib.sha256(block_content.encode("utf-8")).hexdigest()
```

### Why it happens
Including `previous_hash` in the hash is what makes it a **chain** rather than a
list of independently hashed rows: each block commits to the one before it, so
editing any historical row invalidates that block **and every block after it**
(`services/ledger/hash_chain.py:5-7`).

**Why `event_json` must be the exact stored text.** If verification
re-serialised the parsed dict instead, then any difference between the writer's
serialisation and the verifier's — a Python version that changed float
formatting, a `default=str` fallback that produced a different `repr` — would
break every block. Re-hashing the stored string makes the hash a function of
what is *on disk*, which is the only thing an attacker can modify and therefore
the only thing worth hashing.

### Technology
`hashlib.sha256`. A `@staticmethod`, so it can be called without a ledger
instance — which is what lets a client recompute a hash from the `POST` response
alone.

**No separator between the four fields.** That is a theoretical weakness: the
concatenation is not injective, so a crafted `(timestamp, event_type)` pair
could in principle collide with a different pair. In practice `timestamp` is
generated server-side in a fixed ISO-8601 format and `event_type` is bounded at
64 characters, so the ambiguity is not reachable through the API. It is worth
naming because nothing else names it.

### Where in the code
`services/ledger/hash_chain.py :: compute_hash() :60-64`, called from
`add_block()` at `:79` and from `verify_chain()` at `:140-142`.

### Data in / data out
In: four strings. Out: 64 lowercase hex characters.

### Failure mode
No failure path — it is pure. **The failure it detects** is **G6**'s job.

### Configuration
n/a.

### How it is proven
`services/ledger/tests/test_hash_chain.py :: test_hash_is_recomputable_from_the_response :70`
proves the response carries enough to recompute;
`:: test_edited_timestamp_is_detected :172` and
`:: test_relabelled_event_type_is_detected :162` prove the other two inputs are
genuinely in the hash.

---

## G4 — `add_block()`: the only write path, and the lock

### What happens
Serialise, take the lock, read the tip's `current_hash`, timestamp, compute,
insert, commit, release. Return the block.

```python
# services/ledger/hash_chain.py:68-90
    def add_block(self, event_type: str, event_data: Any) -> dict:
        """Append a block and return it. The only write path in the service."""
        event_json = canonical_json(event_data)

        with self._lock:
            tip = self.conn.execute(
                "SELECT current_hash FROM blocks ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous_hash = tip["current_hash"] if tip else GENESIS_HASH

            timestamp = utc_now()
            current_hash = self.compute_hash(timestamp, event_type, event_json, previous_hash)

            cursor = self.conn.execute(
                "INSERT INTO blocks (timestamp, event_type, event_data, previous_hash, current_hash)"
                " VALUES (?,?,?,?,?)",
                (timestamp, event_type, event_json, previous_hash, current_hash),
            )
            self.conn.commit()
            block_id = cursor.lastrowid

        return {
            "block_id": block_id,
        # ...
```

### Why it happens
**Why there is no update or delete path at all:**

```python
# services/ledger/hash_chain.py:9
There is no update or delete path here on purpose: the only write is an append.
```

**Why it takes `_lock`, and what two concurrent appends would do:**

```python
# services/ledger/hash_chain.py:46-49
        # Appends read the tip and then insert. FastAPI runs sync endpoints in a
        # threadpool, so without this lock two concurrent logs could read the
        # same tip and fork the chain.
        self._lock = threading.Lock()
```

Concretely, without the lock: thread A reads tip hash `H`; thread B reads tip
hash `H`; A inserts block *n+1* with `previous_hash = H`; B inserts block *n+2*
with `previous_hash = H`. Both blocks now point at block *n*. `verify_chain`
walks in `id` order and expects block *n+2*'s `previous_hash` to equal block
*n+1*'s `current_hash`. It does not. **The chain reports itself broken at block
*n+2*, permanently, with no tampering having occurred.** That is worse than a
race: it is an unrecoverable false positive in the one mechanism the audit story
rests on.

The connection is opened `check_same_thread=False` precisely because FastAPI
runs sync endpoints in a worker threadpool (`services/ledger/database.py:9-11`),
so this lock is doing all the serialisation.

### Technology
`threading.Lock` around a read-compute-insert-commit sequence. **Not a SQL
transaction** — a transaction would give atomicity but not the mutual exclusion
this needs, because the read of the tip and the computation from it must be
indivisible.

### Where in the code
`services/ledger/hash_chain.py :: add_block() :68-96`. Reached from
`services/ledger/main.py :: log_event() :101-110`, which returns **201 Created**:

```python
# services/ledger/main.py:98-100
# 201, not 200: Table 3.2 names a ledger entry as its example of Created, and
# gateway.yaml already declared it. An append is a new resource on an append-only
# chain, so the status code may as well say so.
```

### Data in / data out
In: `event_type: str`, `event_data: Any`. Out: the six-field block dict with
`event_data` **decoded back** through `decode_event_data(event_json)` — so the
caller receives the parsed dict, not the canonical text.

### Failure mode
The lock is **per process**. Two ledger container replicas writing the same
SQLite file would fork the chain exactly as described. That is why the recovery
client talks to the ledger over **HTTP** rather than opening the file:

```python
# services/response/recovery/ledger_client.py:3-5
Recovery runs in the Response service (port 8004) and the ledger runs in its own
container (port 8003), so this talks over HTTP rather than touching the SQLite
file. Two containers writing the same chain file would race and fork it.
```

A SQLite error inside the lock propagates to `services/ledger/main.py`'s generic handler as
**500 `LEDGER_ERROR`** — and, importantly, the `with` block releases the lock on
the way out, so one failed write does not deadlock the service.

### Configuration
n/a.

### How it is proven
`services/ledger/tests/test_hash_chain.py` covers the chain-linking properties;
`services/response/tests/test_tc11_concurrent.py` (131 lines) and
`services/monitor/tests/test_tc11_concurrent.py` cover concurrent load from the
two services that generate it.

---

## G5 — `connect()`: `journal_mode=DELETE`, **not** WAL

### What happens
Every connection sets three pragmas: `journal_mode=DELETE`,
`busy_timeout=5000`, `synchronous=FULL`. The first two are skipped for
`:memory:`.

```python
# services/ledger/database.py:84-104
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    if db_path != ":memory:":
        # Deliberately NOT WAL. WAL coordinates readers and writers through a
        # shared-memory index (the -shm file), and that coordination does not
        # survive a bind mount from a macOS/Windows host into the Linux VM that
        # Docker Desktop runs. Observed consequence: the service kept answering
        # /ledger/verify from a snapshot taken before a row was rewritten in the
        # file underneath it, so a tamper went undetected - the exact failure
        # TC-05 exists to catch.
        #
        # The rollback journal uses only POSIX locks on the database file, which
        # do cross that boundary. The ledger appends small audit rows and is read
        # by one dashboard, so WAL's concurrency advantage was never load-bearing
        # and is not worth a hole in the integrity guarantee.
        conn.execute("PRAGMA journal_mode=DELETE")
        # Readers and writers can now briefly block each other; wait rather than
        # returning "database is locked".
        conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=FULL")
    return conn
```

### Why it happens

**This is a deliberate decision, not an oversight.**
`APPROACH.md` §4.1 is titled *"`journal_mode=DELETE`, not WAL — do not change
this back"*, which is unusually direct for a design document and is warranted.

WAL is the obvious choice for a service with concurrent readers and writers, and
it is **wrong here for one specific reason**: WAL coordinates readers and
writers through a shared-memory index (the `-shm` file), and that shared memory
does not survive the bind mount from a Windows or macOS host into the Linux VM
Docker Desktop runs (**A5**).

**The observed consequence was a tamper going undetected** — the service kept
answering `/ledger/verify` from a pre-tamper snapshot. That is **exactly** the
failure TC-05 exists to catch, produced by a performance optimisation.

The trade is explicit: the rollback journal uses only POSIX locks on the
database file, which *do* cross the boundary; readers and writers can now block
each other, so `busy_timeout=5000` waits 5 seconds rather than returning
"database is locked".

`synchronous=FULL` (applied even to `:memory:`, harmlessly) means SQLite fsyncs
at each commit. For an audit trail whose whole purpose is durability, the
performance cost is the point.

### Technology
Three SQLite pragmas. Note `journal_mode` is **persistent** in the database
file, so setting it here also fixes a database that was previously created in
WAL mode.

### Where in the code
`services/ledger/database.py :: connect() :78-104`. Called from
`HashChainLedger.__init__` at `hash_chain.py:45` **and again**, per verification,
at `hash_chain.py:126` (**G6**).

### Data in / data out
In: `db_path: str`. Out: a configured `sqlite3.Connection`. The parent directory
is created if missing (`:80-82`).

### Failure mode
`busy_timeout=5000` means a contended read can block for **5 seconds**. The
gateway's `call_downstream` timeout is 5.0 s and the Monitor's is 3.0 s, so a
contended ledger read is at the edge of both. Nothing measures that case.

### Configuration
`LEDGER_DB_PATH`. The three pragmas are literals, deliberately.

### How it is proven
`services/ledger/tests/test_hash_chain.py :: test_journal_mode_is_not_wal :113`
asserts the pragma directly — a regression test against the exact change the
docstring warns about.
`:: test_tamper_by_a_live_external_connection_is_detected :131` proves the
property the pragma protects.

---

## G6 — `verify_chain()`: two failures, and a fresh connection

### What happens
One query reads every row in `id` order, then an in-memory walk recomputes each
block's hash and checks its back-pointer. The walk **stops at the first break**
and reports its id. The read goes through a connection opened for this call and
closed afterwards.

```python
# services/ledger/hash_chain.py:138-149
        for row in rows:
            blocks_checked += 1
            recomputed = self.compute_hash(
                row["timestamp"], row["event_type"], row["event_data"], row["previous_hash"]
            )
            # Two independent failures: the row's own contents no longer hash to
            # its stored hash, or its back-pointer doesn't match the real prior
            # block (a deleted or reordered row).
            if recomputed != row["current_hash"] or row["previous_hash"] != expected_previous:
                invalid_block_id = row["id"]
                break
            expected_previous = row["current_hash"]
```

#### The two independent failures

| Check | Detects |
|---|---|
| `recomputed != row["current_hash"]` | **the row's own contents changed** — any edit to `timestamp`, `event_type` or `event_data` |
| `row["previous_hash"] != expected_previous` | **the sequence changed** — a deleted or reordered row, where the row itself is internally consistent but no longer follows the block it claims to |

The second is what catches a deletion. A deleted middle row leaves the *next*
row internally valid — its own hash still matches its own contents — but its
`previous_hash` now points at a block that is no longer its predecessor.

### Why it happens

**Why it opens a *fresh* connection.**
```python
# services/ledger/hash_chain.py:107-116
        Single query plus an in-memory walk - the sub-50ms target (Table 5.9)
        does not survive a query per block.

        The read goes through a *fresh* connection, not `self.conn`. The threat
        TC-05 models is an attacker editing the SQLite file directly, and a
        long-lived connection can answer from a snapshot taken before that edit
        - which was observed in Docker, where the service kept certifying a
        chain as valid after a row had been rewritten underneath it. An
        integrity check that trusts its own cache cannot detect the one thing it
        exists to detect, so this one always re-reads from disk.
```

**The cache-poisoning behaviour, explained.** SQLite connections hold a page
cache. A long-lived connection that has already read page *P* may answer a
subsequent query from that cached page rather than from disk. When an external
process — a different connection, or `sqlite3` on the command line — rewrites
page *P*, the long-lived connection's cache is stale. Under WAL that staleness
persisted across the bind-mount boundary (**G5**); even without WAL, a connection
inside an open read transaction sees a consistent snapshot.

So the check that exists to detect an on-disk edit was answering from memory.
**An integrity check that trusts its own cache cannot detect the one thing it
exists to detect.** Opening a new connection guarantees a cold cache.

`:memory:` is special-cased, correctly: there is no file to re-open and no
external writer (`:120-124`).

### Technology
`SELECT ... ORDER BY id ASC` then a Python loop. One query, not one per block,
because the sub-50 ms target does not survive N round-trips.

### Where in the code
`services/ledger/hash_chain.py :: verify_chain() :100-158`. Route at
`services/ledger/main.py :: verify_chain() :113-116`.

### Data in / data out
In: nothing. Out (`services/ledger/models.py :: VerifyResponse :46-52`):

```
{valid: bool, blocks_checked: int, invalid_block_id: int | None, verification_time_ms: float}
```

**`blocks_checked` is how far it got, not the chain length.** On a valid chain
they are equal; on a broken one it tells you where verification stopped. Row
D-01 in `docs/MITIGATION_INVENTORY.md` lists that as one of the five
*non*-evidence-cancelling rows: *"verify_chain reports how far it got rather
than certifying a short walk."*

### Failure mode

**This is the most important limit in Part G.**

**The chain detects in-place edits. It does not detect structural rewriting.**
`reports/tamper_sweep.json` measures every shape at every position against a
fresh 40-block chain, tampering through SQL rather than the API:

| Class | Cases | Detected | Rate |
|---|---|---|---|
| **in-place** edits | 20 | **20** | **100%** |
| **structural** rewrites | 8 | **0** | **0%** |

The eight undetected shapes: `delete_block` (last), `append_forged_block`,
`truncate_tail` (first/middle/last), `rechain_suffix` (first/middle/last).

The report states why, and it is a property of the scheme, not a bug:

> An unkeyed SHA-256 chain verifies internal consistency and nothing else. Its
> inputs are all public, so an attacker who can write the database file can
> recompute every hash the verifier will recompute. Appending a block,
> truncating the tail — including by deleting the single newest block — and
> rewriting a block and re-chaining everything after it all produce a chain that
> verifies. … Closing it needs something the attacker cannot recompute — a
> signing key they do not hold, or an external anchor recording what the tip was
> at a time before they arrived. Chapter 9 §9.13 places anchoring outside this
> project's scope, so the limit stands and is reported rather than worked around.

**So the tamper claim is stated over in-place edits.** That is claim C-12 in
`reports/claim_matrix.json`, and it is why `blockchain_anchor` (**G2**) exists as
a field: an external anchor is the fix, and it was dropped from scope.

### Configuration
n/a.

### How it is proven
Ten tamper tests in `services/ledger/tests/test_hash_chain.py`: `:101` (edited
event data), `:162` (relabelled event type), `:172` (edited timestamp), `:180`
(**deleted block**), `:193` (**rewriting a block with a valid hash still breaks
the chain**), `:219` (tampering does not crash on invalid JSON), `:229` (verify
reports the first break only), `:131` (**tamper by a live external connection**).

Performance: `:: test_verify_1000_blocks_under_50ms :244` and
`:: test_verification_still_meets_the_50ms_target_with_a_fresh_connection :151`
— the second exists because opening a connection per verification is a real
cost. `reports/phase5_baseline.json` records **4.758 ms worst of 20 over 500
blocks** against the 50 ms target.
`services/ledger/tests/test_tamper_sweep.py` (273 lines) is the suite behind
`reports/tamper_sweep.json`.

---

## G7 — `get_blocks()`: pagination, filters, and why `LIKE` is only a prefilter

### What happens
A paginated read with two optional filters and a direction flag. The
`file_path` filter is applied **twice**: once as a SQL `LIKE` prefilter, and
again exactly, in Python.

```python
# services/ledger/hash_chain.py:182-207
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)

        if file_path:
            # Canonical JSON has no spaces, so this substring is a tight
            # prefilter. Exact matching still happens in Python below.
            # JSON-encode first (backslashes get doubled), then escape for LIKE.
            clauses.append("event_data LIKE ? ESCAPE '\\'")
            params.append(f'%"file_path":"{_like_escape(json_fragment(file_path))}"%')

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        order = "DESC" if newest_first else "ASC"

        total = self.conn.execute(
            f"SELECT COUNT(*) AS n FROM blocks{where}", params
        ).fetchone()["n"]

        rows = self.conn.execute(
            f"SELECT {_BLOCK_COLUMNS} FROM blocks{where} ORDER BY id {order} LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()

        blocks = [self._row_to_block(row) for row in rows]
        if file_path:
            blocks = [b for b in blocks if b["event_data"].get("file_path") == file_path]
```

### Why it happens

**Why `LIKE` is only a prefilter.**
`event_data` is opaque text to SQLite. A substring match on
`"file_path":"<value>"` is *tight* — canonical JSON has no spaces, so the
pattern is unambiguous — but it is still a **substring** match, and a substring
can appear inside a longer path. `/watch/a.docx` is a substring of
`/watch/a.docx.bak` only if the closing quote is absent, which the pattern
includes — but a path appearing as some *other* field's value, or nested inside
a `features` blob (as `analysis` blocks carry, **B8**), would also match.

So SQL narrows the candidate set cheaply, and Python decides. The exact test
`b["event_data"].get("file_path") == file_path` reads the **top-level**
`file_path` key of the parsed dict, which the substring match cannot express.

`_like_escape` closes a different hole:

```python
# services/ledger/hash_chain.py:37-39
def _like_escape(value: str) -> str:
    """Escape LIKE wildcards so a path containing % or _ can't widen the match."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
```

`_` matches any single character in SQL `LIKE`, and `_` is extremely common in
filenames. Without escaping, a query for `my_file.docx` would also match
`myXfile.docx`. Combined with `ESCAPE '\'` in the SQL, that is closed. Note the
ordering: backslashes are doubled **first**, so the escape character itself is
escaped before the wildcards that use it.

**The composition with `json_fragment` matters and is easy to get wrong.**
`json_fragment` first (a Windows `C:\data` becomes `C:\\data`, as stored), then
`_like_escape` (that becomes `C:\\\\data` for `LIKE`). Two escaping layers, in
that order, because the stored text is JSON and the query language is `LIKE`.

### Technology
Parameterised SQL throughout — every user value goes through `?`. The `WHERE`
clause is assembled from a fixed list of clause strings, so nothing
caller-controlled reaches the SQL text.

### Where in the code
`services/ledger/hash_chain.py :: get_blocks() :165-209`, `:: _like_escape() :37-39`,
`:: _row_to_block() :211-221`. Route at `services/ledger/main.py :: get_blocks() :119-136`
with `Query` bounds: `offset >= 0`, `1 <= limit <= 500`.

### Data in / data out
In: `offset`, `limit`, `event_type`, `file_path`, `newest_first`. Out:
`{blocks: [LedgerBlock], total: int, offset: int, limit: int}`.

**`total` is the count *before* the Python filter**, so a response can report
`total: 5` and return 3 blocks. That is a genuine inconsistency in the contract
and it is not documented elsewhere.

`GET /ledger/entries` is the compatibility view: newest-first, `tamper_proof:
True` stamped on each, kept because the gateway and dashboard already consume
that shape (`services/ledger/main.py:139-151`).

### Failure mode
Recovery's `last_known_hash` requests `limit: 100` newest-first
(`ledger_client.py:112`). **A path with more than 100 blocks newer than its most
recent good-state block will not find it** — the good-state block falls off the
page and recovery reports *unverified*. On a path under sustained attack, 100
`file_event` blocks is not a large number. Nothing paginates past it, and
nothing documents the limit.

### Configuration
n/a — bounds are literals in the `Query` declarations.

### How it is proven
`services/ledger/tests/test_hash_chain.py`: `:264` (pagination), `:273`
(newest-first), `:280` (filter by event type), `:290`
(**filter by file path is exact**), `:298` (Windows path), `:314` (unicode),
`:320` (**filter by file path ignores LIKE wildcards**).

---

## G8 — `decode_event_data()`: degrading instead of raising

### What happens
Parsing stored `event_data` back to a dict never raises. Invalid JSON becomes
`{"_raw": <the text>}`; valid JSON that is not an object becomes
`{"_value": <parsed>}`.

```python
# services/ledger/database.py:64-75
def decode_event_data(raw: str) -> dict:
    """Parse stored event_data back to a dict.

    A tampered row may no longer be valid JSON. Verification must still be able
    to report *which* block broke, so decoding failure degrades to a wrapper
    dict instead of raising.
    """
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {"_raw": raw}
    return parsed if isinstance(parsed, dict) else {"_value": parsed}
```

### Why it happens

**Why verification must survive a tampered row.**
This is a **circular-dependency argument**, and it is the crux.

Verification exists to find tampered rows. A tampered row may no longer be valid
JSON — an attacker editing bytes in a SQLite file has no obligation to leave
parseable JSON behind. If decoding raised, the read that verification depends on
would fail on precisely the rows verification exists to find. **The check would
crash on its own success case.**

Worse, the crash would surface as a **500** from `GET /ledger/verify` — which an
operator would read as "the ledger service is broken", not as "your audit trail
has been tampered with". The two states must not be confusable.

Note that `verify_chain` itself does not call `decode_event_data` at all — it
re-hashes `row["event_data"]` as raw text (**G3**). This function protects the
*read* paths: `get_blocks`, `entries`, and `add_block`'s return value. Between
them they are how an operator inspects the chain after verification reports a
break, so they must survive the same tampering.

### Technology
Two `except` clauses and an `isinstance` check. `TypeError` as well as
`ValueError` because `json.loads(None)` raises the former.

### Where in the code
`services/ledger/database.py :: decode_event_data() :64-75`. Called at
`hash_chain.py:93` (`add_block`'s return) and `:217` (`_row_to_block`).

### Data in / data out
In: `str`. Out: always a `dict`. The two wrapper keys are the signal:
`_raw` means the text was not JSON; `_value` means it was JSON but not an
object.

### Failure mode
This *is* the failure handler. Its own residual: a block whose `event_data` was
tampered into `{"_raw": ...}` will not match a `file_path` filter (**G7**), so a
tampered block **disappears from filtered reads** while still appearing in
unfiltered ones and still breaking verification. That is defensible — a tampered
row's `file_path` is not trustworthy — and it is not documented elsewhere.

### Configuration
n/a.

### How it is proven
`services/ledger/tests/test_hash_chain.py :: test_tampering_does_not_crash_on_invalid_json :219`.

---

## G9 — The event-type taxonomy: eleven types, and who writes each

### What happens
`event_type` is a free string bounded at 64 characters (**G2**). By convention
the system writes **eleven** distinct values from production code.

#### The complete enumeration

| # | `event_type` | Written by | Line | When |
|---|---|---|---|---|
| 1 | `file_event` | `services/monitor/pipeline.py :: run()` | `:267` | a suspicious event survived the fan-out gate (**E2** branch 1) |
| 2 | `file_baseline` | `services/monitor/pipeline.py :: log_baseline()` | `:112` | first benign sighting of a readable path (**E4**) |
| 3 | `suppression_decision` | `services/monitor/pipeline.py :: log_governance_decision()` | `:144` | a suppression **cancelled** an alert (**E5**) |
| 4 | `response_action` | `services/monitor/pipeline.py :: run()` | `:286` | after a successful `/response/trigger` |
| 4 | `response_action` | `services/response/app.py :: terminate()` | `:139`, `:158` | refused / succeeded termination |
| 4 | `response_action` | `services/response/app.py :: isolate()` | `:182` | isolation applied or planned |
| 4 | `response_action` | `services/response/app.py :: trigger()` | `:228` | one incident's full reaction (**H7**) |
| 5 | `auth_failure` | `services/gateway/main.py :: audit_access_denial()` | `:103` | every 401 and 403 (**B4**) |
| 6 | `analysis` | `services/gateway/main.py :: analyze_file()` | `:227` | `POST /analyze` completed both prior hops (**B8**) |
| 7 | `file_recovered` | `services/response/recovery/recovery.py :: _recover_one()` | `:302` | per file restored (**I9**) |
| 8 | `recovery_failed` | `services/response/recovery/recovery.py :: _recover_one()` | `:281` | per file that could not be restored |
| 9 | `recovery_completed` | `services/response/recovery/recovery.py :: recover()` | `:245` | once per `POST /response/recover` (**I9.5**) |
| 10 | `snapshot_created` | `services/response/recovery/vss_manager.py :: create_snapshot()` | `:265` | a VSS shadow copy succeeded |
| 11 | `snapshot_failed` | `services/response/recovery/vss_manager.py :: _scheduled_snapshot()` | `:451` | a **scheduled** snapshot raised |

**`response_action` has five writers across two services** — one in the
Monitor's pipeline and four in the Response service. `pipeline.run` writes one
*after* calling `/response/trigger`, and `trigger()` writes its own. **A single
incident therefore produces two `response_action` blocks.** That is the
double-count that made the ledger-coverage harness first report 150%
(`APPROACH.md:894-898`), and it is why coverage counts *decisions* deduplicated
by path rather than writes.

**Which three the recovery integrity check trusts** — an allowlist, not a
denylist (**I8**): `file_baseline`, `file_recovered`, `snapshot_created`.

Test and script fixtures write these same types plus nothing new;
`scripts/tamper_sweep.py:137` relabels a block to `file_baseline` as a tamper
case, which is deliberately *not* a production writer.

### Why it happens
The type is what distinguishes a human-initiated `analysis` from an automatic
`file_event` (**B8**), and it is what `GOOD_STATE_EVENT_TYPES` filters on. It is
also the only indexed column (**G2**).

### Technology
A plain `TEXT` column with an index. **Not an enum, and not constrained.** Any
service can invent a new type by writing one, and nothing validates it against a
list.

### Where in the code
See the table. The type's only validation is
`services/ledger/models.py:28`: `event_type: str = Field(min_length=1, max_length=64)`.

### Data in / data out
Each type carries a different `event_data` shape. The most consequential
overlap: **four types carry `file_hash`** — `file_event`, `file_baseline`,
`suppression_decision`, `response_action` — and only two of those are in
`GOOD_STATE_EVENT_TYPES`. That distinction is the whole of **I8**.

### Failure mode
**An unconstrained type is a real hazard here**, because `GOOD_STATE_EVENT_TYPES`
is an allowlist keyed on it. A typo — `file_baseline ` with a trailing space —
produces a block that recovery silently will not trust, with no error anywhere.
The allowlist direction makes that the *safe* failure (`integrity could not be
verified` rather than certifying ciphertext), which is exactly why it is an
allowlist:

```python
# services/response/recovery/ledger_client.py:31-34
# A denylist would be one new event type away from reintroducing exactly that, so
# an unrecognised event type is not trusted here. Being wrong in this direction
# costs "integrity could not be verified", which is honest; being wrong in the
# other direction certifies the attacker's output as the recovered file.
```

### Configuration
n/a.

### How it is proven
`reports/ledger_coverage.json` → `by_population` enumerates the block types each
population produces and asserts the counts.
`services/monitor/tests/test_baseline.py :: test_log_baseline_writes_the_event_type_recovery_will_accept :206`
ties the Monitor's writer to the recovery client's allowlist.

---

## G10 — Why the ledger has **no authentication of its own**

### What happens
None of `/ledger/log`, `/ledger/verify`, `/ledger/blocks` or `/ledger/entries`
requires a credential. There is no `Depends(get_current_user)` anywhere in
`services/ledger/`.

```python
# docs/FLOW.md:432-434
FastAPI routes: `/ledger/log`, `/entries`, `/verify`, `/blocks`, `/health`.
No authentication - the gateway is the authenticated door, and the port binds to
loopback.
```

### Why it happens

**What makes it acceptable.**
Two things, and **both** are required:

1. **The gateway is the only authenticated door**, and it enforces roles per
   route: appending needs `admin` or `enterprise`
   (`services/gateway/routers/ledger.py:15`); reading needs only a valid token.
2. **The port binds to `127.0.0.1`** (**A3**), so the unauthenticated routes are
   not reachable from the network.

The compose comment states the dependency between the two explicitly:

```yaml
# docker-compose.yml:3-6
# Port publication: the four backend services bind to 127.0.0.1 only. They carry
# no authentication of their own - POST :8003/ledger/log with no token appends to
# the audit trail, and :8004/response/isolate is reachable the same way - so
# publishing them on 0.0.0.0 exposed every one of those routes to the LAN.
```

The **positive** reason for the choice — not merely its acceptability — is that
loopback binding also keeps the host-side tooling working:
`scripts/si_demo.py` and `scripts/verify_vss.py` talk to `:8003` and `:8004`
directly, which is what makes the TC-04/TC-05 demonstrations runnable outside
the compose network.

#### What would make it unacceptable
Any one of these, and each is a single edit away:

| Change | Consequence |
|---|---|
| Publishing `8003` on `0.0.0.0` | Anyone on the LAN can append arbitrary blocks and read the whole audit trail. |
| Running the ledger on a multi-tenant host | Any local process, any container that can route to loopback, has full append and read. |
| Adding a second gateway with different role rules | The ledger cannot tell them apart; its authorisation is whatever the front doors happen to enforce. |
| Moving the ledger to its own host | The loopback assumption dissolves, and there is **no TLS** (**A3**) either. |

The third is worth dwelling on: **the ledger has no notion of who wrote a
block.** `event_data` carries whatever the writer chose. An `auth_failure` block
records the *client's* IP but not the writer's identity, because the writer is
always the gateway. Any accountability the chain provides is accountability for
*what happened*, never for *who recorded it*.

**And the ledger cannot bound its own growth.** `audit_access_denial` appends on
every 401 — from an unauthenticated endpoint (**B4**) — so an attacker who can
reach the gateway can grow the chain without limit. The gateway's rate limiter
does not apply, because a 401 is raised before `enforce_rate_limit` runs.

### Technology
Absence of a dependency. `services/ledger/main.py` imports no auth module.

### Where in the code
`services/ledger/main.py`, whole file — the absence is the mechanism. Contrast
`services/gateway/routers/ledger.py:12`, where the router carries
`dependencies=[Depends(get_current_user), Depends(enforce_rate_limit)]` and the
write route adds `require_role("admin", "enterprise")`.

### Data in / data out
n/a — this step is the absence of a check.

### Failure mode
Described above. The mitigation is entirely **A3**'s port binding, which means
**a compose-file edit is a complete authorisation bypass** for the whole audit
trail. Nothing in the code would notice.

### Configuration
n/a. The binding is in `docker-compose.yml:81-82` and there is deliberately no
variable for it.

### How it is proven
`services/gateway/tests/test_compose_contract.py` asserts the loopback binding,
which is the *only* enforcement. `services/gateway/tests/test_authz.py:105-133`
asserts the gateway-side role split that the loopback binding backs up.
`services/ledger/tests/test_api.py` (198 lines) exercises the routes with no
credential — which is itself the demonstration that none is required.
---

# Part H — Response

## H1 — `POST /response/trigger`: one incident in, the full reaction out

### What happens
The Monitor's pipeline posts one incident. The Response service attempts
termination if asked, isolation if the threat level warrants it, always appends
`admin_notified`, writes one `response_action` block, and returns what actually
happened.

```python
# services/response/app.py:196-225
@app.post("/response/trigger")
def trigger(payload: TriggerRequest) -> JSONResponse:
    """One incident in, the full reaction out.

    Actions are attempted in severity order and each records what actually
    happened - `actions_taken` only lists work that succeeded.
    """
    actions_taken: list[str] = []
    details: dict = {}

    if payload.action_required == "terminate_process":
        # Attempt it even for an implausible PID: the guard's refusal reason is
        # what makes the incident record explain why nothing was killed.
        try:
            details["terminate"] = terminate_process(payload.process_id, force=True)
            actions_taken.append("process_terminated")
        except TerminationError as exc:
            details["terminate"] = {"status": "refused", "reason": str(exc)}
    elif payload.process_id <= 1:
        details["terminate"] = {
            "status": "skipped",
            "reason": "no offending PID was attributed to this event; see /monitor/events",
        }

    if payload.threat_level in {"high", "critical"}:
        isolation = isolate_host(level="full", duration_seconds=300, allow_localhost=True)
        details["isolate"] = isolation
        actions_taken.append("network_isolated" if isolation["enforced"] else "network_isolation_planned")

    actions_taken.append("admin_notified")
```

**`actions_taken` only lists work that succeeded.** A refused termination
appears in `details` with its reason and **not** in `actions_taken`. That is row
R-02 in `docs/MITIGATION_INVENTORY.md`, listed as one of the five
*non*-evidence-cancelling rows.

### Why it happens

**Why `action_required` is `terminate_process` only when the PID is known.**
The decision is made upstream, in the Monitor:

```python
# services/monitor/pipeline.py:183-196
    Termination is only requested when the offending PID is actually known.
    Watchdog cannot attribute a file event to a process, so for a filesystem
    detection it is not - asking for a kill anyway would name some unrelated
    process in the Response container's PID namespace.
    """
    return _post(
        client,
        RESPONSE_URL,
        "/response/trigger",
        {
            "incident_id": incident_id,
            "process_id": process_id or 0,
            "threat_level": threat_level,
            "action_required": "terminate_process" if process_id else "isolate_and_log",
```

So for a filesystem detection — every automatic detection this system makes —
`action_required` is **always `isolate_and_log`** and `process_id` is **always
0**. `terminate_process` is reachable only when a caller supplies a PID some
other way.

### Technology
FastAPI with a Pydantic body. The `admissibility` field is `Optional` so a
caller predating the governance layer still validates:

```python
# services/response/app.py:68-76
class TriggerRequest(BaseModel):
    incident_id: str
    process_id: int
    threat_level: str
    action_required: str
    # The Monitor's adjudication, carried through so the Response service's own
    # ledger entry records why the alert survived to reach it. Optional, so a
    # caller that predates the governance layer still validates.
    admissibility: dict | None = None
```

### Where in the code
`services/response/app.py :: trigger() :196-250`. The Monitor's caller is
`services/monitor/pipeline.py :: trigger_response() :174-203`, gated at
`:272-273`:

```python
# services/monitor/pipeline.py:272-273
        if threat_level in ACTIONABLE_THREAT_LEVELS:
            incident_id = f"inc_{(block or {}).get('block_id', 'na')}_{event.get('event_id', 'na')}"
```

The incident id embeds the ledger block id and the event id, so an incident can
be joined back to both. When the ledger write failed, it reads `inc_na_evt_...`
— honest, and still joinable to the event.

### Data in / data out
In: `{incident_id: str, process_id: int, threat_level: str, action_required: str, admissibility: dict | None}`.

Out:
```json
{"status": "success", "incident_id": "...", "actions_taken": ["network_isolation_planned", "admin_notified"],
 "details": {"terminate": {...}, "isolate": {...}}, "block_id": 42, "timestamp": "...Z"}
```

`status` is **always `"success"`** — it reports that the reaction ran, not that
every action landed. What landed is in `actions_taken` and `details`.

### Failure mode
`admin_notified` is appended unconditionally at `:225` and **nothing notifies an
admin**. There is no mail, no webhook, no queue. It is a label on a step that
does not exist. That is the clearest stub in the Response service and nothing
else names it.

### Configuration
`RESPONSE_URL` (Monitor side), `LEDGER_URL` and `LEDGER_TIMEOUT` (default 3.0 s)
for the block write.

### How it is proven
`services/response/tests/test_api.py` (148 lines) covers the route.
`reports/attack_chain_results.json` records `response_triggered: true` and
`response_action_audited: true` against the running stack.

---

## H2 — The PID attribution gap

### What happens
`process_id` on every Monitor event is **`None`**, and every automatic incident
therefore carries `process_id: 0`.

### Why it happens

**And why `None` rather than the Monitor's own PID.**
```python
# services/monitor/app.py:527-532
        # watchdog reports *what* changed, never *who* changed it - attribution
        # needs eBPF/fanotify (Linux) or ETW (Windows), which is Phase 5 work.
        # Reporting the monitor's own PID here would be worse than admitting the
        # gap: the response service runs in a different PID namespace, so that
        # number would name an unrelated process for it to kill.
        "process_id": None,
```

**Two independent reasons, and the second is the sharper one.** First, watchdog
reports *what* changed and never *who*: inotify and `ReadDirectoryChangesW` both
deliver a path and an operation, with no originating process. Second — and this
is what makes reporting the Monitor's own PID actively dangerous — **the
Response service runs in a different PID namespace.** Monitor PID 1 and Response
PID 1 are different processes. A number passed between them names an unrelated
process, and `/response/trigger` would then ask `terminate_process` to kill it.

The guard at `services/response/actions.py:77` refuses PID ≤ 1, so PID 1 in
particular is safe — but any other cross-namespace number would not be.

> **Note the inconsistency at C4**: the `deleted` branch sets
> `"process_id": os.getpid()` (`services/monitor/app.py:387`), contradicting this reasoning. It
> is inert because that branch never fans out, but the two branches disagree.

#### What would be required to fix it
| Platform | Mechanism | Why it is not here |
|---|---|---|
| Linux | **eBPF** (`tracepoint/syscalls/sys_enter_write`) or **fanotify** with `FAN_REPORT_PID` | needs `CAP_SYS_ADMIN` and a kernel ≥ 5.1; a privileged container |
| Windows | **ETW** — `Microsoft-Windows-Kernel-FileIO` | needs an elevated process and a Windows host, not the Linux container this ships in |

`APPROACH.md:637` lists it in "What is deliberately not built": *"Process
attribution | Needs eBPF/ETW. Phase 5."*

Even with attribution, the cross-namespace problem remains: a PID observed by an
eBPF probe in the Monitor's namespace still means nothing in the Response
container's. A real fix needs a host-namespace responder or a PID-to-cgroup
translation, which is a deployment change, not a code change.

### Technology
The absence of a mechanism.

### Where in the code
`services/monitor/app.py:532` (`None` on every classified event) and `:387`
(`os.getpid()` on the deleted branch).
`services/monitor/pipeline.py:194` (`process_id or 0`).
`APPROACH.md` §2.5, *"`process_id` is null, deliberately"*.

### Data in / data out
Out: `process_id: None` on the event, `0` in the trigger request.

### Failure mode
**Every automatic detection reaches the Response service unable to kill
anything.** The recorded reaction is isolation-planned plus a notification that
does not happen (**H1**). What actually protects the files is **Part I** —
recovery from a snapshot — not termination.

`reports/attack_chain_results.json` records this honestly, with `null` rather
than `false`:

```json
  "tc07_process_terminated": null,
  "kill_time_under_2s": null,
```

`null` means *not exercised*, which is the correct answer for a check that had
no PID to act on.

### Configuration
n/a.

### How it is proven
`services/response/tests/test_api.py` and
`services/response/tests/test_actions.py` cover the termination path with an
explicitly supplied PID. The gap itself is proven by its absence — and by
`reports/attack_chain_results.json` reporting `null` rather than a result.

---

## H3 — `guard(pid)`: four refusals

### What happens
Before any signal is sent, four checks. Each raises `TerminationError` with a
reason.

```python
# services/response/actions.py:75-93
def guard(pid: int) -> None:
    """Refuse the PIDs that must never be killed. Raises TerminationError."""
    if pid <= 1:
        raise TerminationError(f"PID {pid} is reserved (0 = kernel, 1 = init); refusing to terminate")

    if pid in _self_and_ancestors():
        raise TerminationError(
            f"PID {pid} is the response service itself or one of its ancestors; refusing to terminate"
        )

    try:
        name = psutil.Process(pid).name().lower()
    except psutil.NoSuchProcess as exc:
        raise TerminationError(f"PID {pid} does not exist") from exc
    except psutil.AccessDenied as exc:
        raise TerminationError(f"PID {pid} is not inspectable by this user") from exc

    if name in PROTECTED_NAMES:
        raise TerminationError(f"PID {pid} is a protected system process ({name}); refusing to terminate")
```

### Why it happens

**Why each refusal.**

| Refusal | Why |
|---|---|
| **`pid <= 1`** | 0 is the kernel and 1 is `init`/`systemd`. Killing PID 1 in a container **kills the container**; on a host it panics the system. It also catches negatives, which on POSIX `kill(2)` address a whole **process group** — `kill(-1, SIGKILL)` signals every process the caller may signal. |
| **self or ancestor** | Kills the responder mid-response. Descendants are deliberately **not** protected: *"a process this service happens to sit above in the tree can still be the one encrypting files, and refusing those would block legitimate kills"* (`actions.py:63-65`). |
| **does not exist** | Nothing to kill, and the PID may since have been recycled onto an unrelated process. |
| **not inspectable** | If the process cannot be read it cannot be identified, so the name check below cannot run — and terminating something you cannot name is exactly what these guards exist to stop. |
| **protected name** | 18 names covering init systems, container runtimes, SSH, and the Windows processes whose death is a bugcheck: `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `smss.exe`, `winlogon.exe` (`actions.py:38-45`). |

The whole set exists because *"a wrong PID here is destructive"*
(`actions.py:7-9`).

### Technology
`psutil` for the process name and the ancestor walk:

```python
# services/response/actions.py:59-72
def _self_and_ancestors() -> set[int]:
    """This process and everything it descends from.
    # ...
    pids = {os.getpid(), os.getppid()}
    try:
        pids.update(parent.pid for parent in psutil.Process().parents())
    except psutil.Error:
        pass
    return pids
```

`psutil.Error` is swallowed, so a failed ancestor walk falls back to
`{getpid(), getppid()}` rather than refusing every kill.

### Where in the code
`services/response/actions.py :: guard() :75-93`, `:: _self_and_ancestors() :59-72`,
`PROTECTED_NAMES` at `:38-45`. Called first thing in `terminate_process()` at
`:99`.

### Data in / data out
In: `pid: int`. Out: `None`, or `TerminationError` with a reason string.

The reason is what makes the incident record explain itself
(`services/response/app.py:207-208`): the refusal is attempted even for an
implausible PID, so `details["terminate"]["reason"]` says why nothing was killed.

### Failure mode
The name check is a **string comparison**, and a process name is trivially
attacker-controlled: a ransomware binary named `lsass.exe` is refused. That is
the *safe* direction (refuse rather than kill), but it means the guard is
bypassable as a shield, not as a weapon. Nothing else notes this.

`PROTECTED_NAMES` is a fixed set: a critical process not on the list gets no
protection.

### Configuration
n/a.

### How it is proven
`services/response/tests/test_actions.py` (236 lines) covers each refusal.
`services/response/app.py:150-155` maps `TerminationError` to **409**, and
`APPROACH.md:583-594` records that 409 is a deliberate deviation from Table
3.2's nine listed codes, with the reasoning: 400 would claim the caller sent
something malformed; 403 already means "your role is not permitted" at this
gateway, and reusing it would collapse an authorisation failure and a
target-selection failure into one code the caller cannot tell apart.

---

## H4 — `terminate_process()`: SIGTERM, grace, SIGKILL

### What happens
Guard, then `terminate()`, wait `TERM_GRACE_SECONDS` (1.0 s). On timeout: if
`force`, `kill()` and wait `KILL_GRACE_SECONDS` (0.5 s); if not, raise. Report
which method worked.

```python
# services/response/actions.py:96-125
def terminate_process(pid: int, force: bool = True) -> dict:
    """SIGTERM, wait, then SIGKILL if `force`. Target: under 2 seconds."""
    started = perf_counter()
    guard(pid)

    process = psutil.Process(pid)
    name = process.name()
    method = "sigterm"

    try:
        process.terminate()
        try:
            exit_code = process.wait(timeout=TERM_GRACE_SECONDS)
        except psutil.TimeoutExpired:
            if not force:
                raise TerminationError(
                    f"PID {pid} ({name}) ignored SIGTERM after {TERM_GRACE_SECONDS}s and force was not set"
                )
            process.kill()
            method = "sigkill"
            try:
                exit_code = process.wait(timeout=KILL_GRACE_SECONDS)
            except psutil.TimeoutExpired as exc:
                raise TerminationError(f"PID {pid} ({name}) survived SIGKILL") from exc
    except psutil.NoSuchProcess:
        # Died between the guard and the signal. The goal was "not running".
        exit_code = 0
        method = "already_exited"
    except psutil.AccessDenied as exc:
        raise TerminationError(f"Not permitted to terminate PID {pid} ({name})") from exc
```

### Why it happens

**Why `NoSuchProcess` is a *success* and `AccessDenied` is a *failure*.**
The distinction is about **whether the objective was met**, not about whether an
exception was raised.

`NoSuchProcess` between the guard and the signal means the process died on its
own in that window. **The goal was "not running", and it is not running.**
Reporting a failure would make the caller retry an objective already achieved,
and would put a false negative in the audit trail. So `method` becomes
`"already_exited"`, `exit_code` becomes 0, and the function returns normally.

`AccessDenied` means the process **is still running** and this service cannot
stop it. The objective was not met, nothing about the situation has improved,
and an operator needs to know. So it raises, becomes a **409**, and is recorded
as `outcome: "refused"` with the reason.

### Technology
`psutil.Process.terminate()` / `.kill()`. On POSIX those are SIGTERM and
SIGKILL; **on Windows both map to `TerminateProcess`**, which no process can
ignore. That platform difference is why two tests skip on Windows (**L3**).

The budget: 1.0 + 0.5 = **1.5 seconds** worst case, inside the <2 s target.

### Where in the code
`services/response/actions.py :: terminate_process() :96-138`. Grace periods at
`:32-33`.

### Data in / data out
In: `pid: int`, `force: bool` (default `True`). Out:

```json
{"status": "terminated", "process_id": 4242, "process_name": "python.exe",
 "method": "sigterm" | "sigkill" | "already_exited", "exit_code": 0,
 "termination_time_ms": 90.9, "timestamp": "...Z"}
```

`exit_code` is coerced: `exit_code if exit_code is not None else 0` (`:135`) —
`psutil.wait()` returns `None` for a process the caller does not own.

### Failure mode
Three `TerminationError` cases beyond the guard: SIGTERM ignored with
`force=False`; **survived SIGKILL** (an uninterruptible-sleep process blocked in
the kernel — SIGKILL cannot preempt a `D`-state task); and `AccessDenied`.

All three become **409 `TERMINATION_REFUSED`**, and all three are written to the
ledger as `response_action` with `outcome: "refused"` **before** the 409 is
returned (`services/response/app.py:137-155`) — so a refusal is auditable, not
just an error to the caller.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `TERMINATE_GRACE_SECONDS` | `1.0` | How long SIGTERM gets. |
| `KILL_GRACE_SECONDS` | `0.5` | How long SIGKILL gets. |

### How it is proven
`services/response/tests/test_actions.py` covers all three methods.
`reports/as_benchmarks.json` → `process_kill_time_s`: **0.0909 s measured
against a 2.0 s target**. `reports/phase5_baseline.json` records the same at
`table_5_9.response_time_s: 0.0522` — 52 ms worst of 10.

---

## H4.5 — The `skipped` branch when no PID was attributed *(addition)*

### What happens
When `action_required` is **not** `terminate_process` and the PID is 0 or 1, the
response records an explicit `skipped` outcome with a reason.

```python
# services/response/app.py:214-218
    elif payload.process_id <= 1:
        details["terminate"] = {
            "status": "skipped",
            "reason": "no offending PID was attributed to this event; see /monitor/events",
        }
```

### Why it happens
Without it, an incident from a filesystem detection would carry **no
`terminate` key at all** — and "we chose not to" would be indistinguishable from
"the field is missing". Given that this is the path **every** automatic
detection takes (**H2**), that would be the modal case reading as an omission.

It also points the operator at where the answer is: `/monitor/events`, where
`process_id: null` is visible on the event itself.

### Technology
An `elif` branch and a two-key dict.

### Where in the code
`services/response/app.py:214-218`.

### Data in / data out
Out: `details.terminate = {"status": "skipped", "reason": "..."}`. **It does not
append to `actions_taken`** — nothing was done, so nothing is claimed.

### Failure mode
None. It is a reporting branch.

The residual: this is the branch taken on **every automatic detection**, so the
most common `response_action` block in a real deployment records a skipped
termination, a planned-not-applied isolation (**H6**), and a notification that
does not happen (**H1**). The honest reading of a typical incident record is
that the Response service **recorded** an incident rather than responding to
one.

### Configuration
n/a.

### How it is proven
`services/response/tests/test_api.py` covers `/response/trigger` for the
no-PID case.

---

## H5 — `build_plan()`: platform dispatch, built but not run

### What happens
`build_plan(level, allow_localhost)` dispatches on `platform.system()` and
returns an `IsolationPlan` — a backend name, a supported flag, a reason, and a
list of commands. **It never runs anything.**

```python
# services/response/actions.py:186-194
def build_plan(level: str = "full", allow_localhost: bool = True) -> IsolationPlan:
    system = platform.system()
    if system == "Linux":
        return _linux_plan(level, allow_localhost)
    if system == "Darwin":
        return _macos_plan(level, allow_localhost)
    if system == "Windows":
        return _windows_plan(level, allow_localhost)
    return IsolationPlan("none", False, f"No isolation backend for platform '{system}'")
```

| Platform | Backend | Full isolation | Partial |
|---|---|---|---|
| Linux | `iptables` | `-A OUTPUT -j DROP` **and** `-A INPUT -j DROP` | egress only |
| macOS | `pfctl` | `block drop out all` + `block drop in all` | egress only |
| Windows | `netsh advfirewall` | `firewallpolicy blockoutbound,blockinbound` | `allowinbound,blockoutbound` |

`allow_localhost` prepends accept rules for `lo`/`lo0` — inserted at position 1
on Linux (`-I OUTPUT 1`), so they precede the DROP rules appended later.

### Why it happens

**Why the plan is built without being run.**
Two reasons.

**Separation of decision from action.** Building the plan is pure and testable;
running it is neither. Every response can therefore *report* exactly what it
would do, on any platform, including one where the binary is missing.

**Because applying it is a foot-gun:**

```python
# services/response/actions.py:10-15
**Isolation** is real but opt-in. Writing firewall rules is a foot-gun: applied
to the wrong host it locks an operator out of the machine they are defending.
So the rules are built and reported always, and only applied when
`RESPONSE_ISOLATION_ENABLED` is explicitly set. The response says which of the
two happened rather than claiming a block that never landed - the same posture
VSSManager takes on a host that cannot do shadow copies.
```

`shutil.which()` is checked per platform, so an image without `iptables` returns
`supported: False` with the reason rather than failing at execution time.

### Technology
`platform.system()`, `shutil.which()`, and a `@dataclass`:

```python
# services/response/actions.py:144-149
@dataclass
class IsolationPlan:
    backend: str
    supported: bool
    reason: str
    commands: list[list[str]] = field(default_factory=list)
```

Commands are `list[list[str]]` — argv lists, not shell strings — so
`subprocess.run` never goes through a shell and no value can be
shell-interpreted.

The macOS plan carries a pseudo-command `["#rules", rules]` holding the pf
ruleset text, skipped at execution (`:237-238`). That is a small wart: a data
item inside a command list.

### Where in the code
`services/response/actions.py :: build_plan() :186-194`, `:: _linux_plan() :152-165`,
`:: _macos_plan() :168-174`, `:: _windows_plan() :177-183`.

### Data in / data out
In: `level: str`, `allow_localhost: bool`. Out: `IsolationPlan`. Rendered as
strings for the response: `[" ".join(c) for c in plan.commands]` (`:205`).

### Failure mode
The plan is not validated against the running host beyond `which`. On Linux
inside a container without `NET_ADMIN`, `iptables` exists and **fails at
execution**, which is caught in `isolate_host` (**H6**) rather than here.

`level` is a free string: anything that is not `"full"` is treated as partial,
so a typo silently gets egress-only isolation.

### Configuration
n/a — `build_plan` reads no environment.

### How it is proven
`services/response/tests/test_actions.py` covers all three platform plans by
monkeypatching `platform.system()`, which is possible precisely because the
function is pure.

---

## H6 — `isolate_host()`: the gate and the `enforced: false` shape

### What happens
Build the plan, render it, then branch on `ISOLATION_ENABLED`. If off, return
**immediately** with `status: "simulated"`, `enforced: False`, and the rules that
would have been applied. If on but unsupported, `status: "unsupported"`. If on
and supported, run each command and return `status: "isolated"`, `enforced: True`.

### Why it happens
```python
# services/response/actions.py:198-202
    """Apply (or plan) network isolation.

    Returns `enforced: False` with the exact rule set when isolation is not
    switched on, rather than reporting a block that did not happen.
    """
```

The default is **off**:

```python
# services/response/actions.py:35
ISOLATION_ENABLED = os.getenv("RESPONSE_ISOLATION_ENABLED", "false").lower() in {"true", "1", "yes"}
```

`APPROACH.md` §5.1 is titled *"Network isolation is off by default, and should
stay off"*, and `FLOW.md:630` marks it **"Do not enable casually — applies real
firewall rules to this host."**

### Technology
`subprocess.run(command, check=True, capture_output=True, timeout=5)` per
command, with `check=True` so a non-zero exit raises. No shell.

**Read at import** (`:35`), not per call — unlike the gateway's
`dev_tokens_allowed()` (**B7**). Changing it needs a restart, which for a
setting that applies real firewall rules is the conservative direction.

### Where in the code
`services/response/actions.py :: isolate_host() :197-270`. Four return shapes:

```python
# services/response/actions.py:207-219
    if not ISOLATION_ENABLED:
        return {
            "status": "simulated",
            "enforced": False,
            "isolation_level": level,
            "duration_seconds": duration_seconds,
            "backend": plan.backend,
            "backend_supported": plan.supported,
            "reason": "RESPONSE_ISOLATION_ENABLED is not set; rules were planned but not applied",
            "planned_rules": rendered,
            "isolation_time_ms": round((perf_counter() - started) * 1000, 2),
            "timestamp": utc_now(),
        }
```

### Data in / data out
In: `level`, `duration_seconds`, `allow_localhost`. Out, one of four shapes:

| `status` | `enforced` | Extra fields | When |
|---|---|---|---|
| `simulated` | `false` | `planned_rules` | `RESPONSE_ISOLATION_ENABLED` unset |
| `unsupported` | `false` | `planned_rules` | enabled, but no backend binary |
| `failed` | `false` | `planned_rules`, `applied_rules` | a rule returned non-zero |
| `isolated` | `true` | `planned_rules`, `applied_rules` | every rule applied |

**`duration_seconds` is echoed and never acted on.** Nothing schedules an
un-isolation. A real `isolated` response leaves the rules in place indefinitely.
That is a genuine gap, and it is not documented anywhere else.

### Failure mode
The `failed` branch is where a container without `NET_ADMIN` lands: `iptables`
exists so `which` passes, the first command exits non-zero, and the function
returns with `applied_rules` listing whatever landed before the failure.
**Isolation can therefore be half-applied** — some rules in force, the host in a
state neither open nor closed. Nothing rolls back.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `RESPONSE_ISOLATION_ENABLED` | `false` | `true`/`1`/`yes` applies real rules. **Read at import.** |

### How it is proven
`services/response/tests/test_actions.py` covers the gate.
`reports/failure_injection.json` includes `response_isolation` as one of the
five injections and records a distinct outcome for it, none reported as
verified.

---

## H7 — The `response_action` block, and why the adjudication travels

### What happens
Every response path writes a `response_action` block, best-effort. The
`/response/trigger` block carries the **adjudication** the Monitor made.

```python
# services/response/app.py:227-239
    block = log_action(
        "response_action",
        {
            "action": "trigger",
            "incident_id": payload.incident_id,
            "process_id": payload.process_id,
            "threat_level": payload.threat_level,
            "action_required": payload.action_required,
            "actions_taken": actions_taken,
            "admissibility": payload.admissibility,
            "timestamp": utc_now(),
        },
    )
```

### Why it happens

**Why the adjudication travels with the incident.**
```python
# services/monitor/pipeline.py:197-200
            # The governance record travels with the incident. An operator rule
            # that was consulted and outranked is why this response is firing at
            # all, and the Response service's own ledger entry should say so
            # rather than making an auditor join two chains on a timestamp.
```

**Why a timestamp join is not good enough.** Ledger timestamps are generated at
**append** time, in the ledger process (`hash_chain.py:78`). The Monitor's
`file_event` and the Response service's `response_action` are two separate HTTP
calls from two containers, so the gap between their timestamps is network and
scheduling latency — variable, and not bounded. Under load (**E3** measured a
1631-deep queue) the gap can be tens of seconds. With multiple concurrent
incidents, a nearest-timestamp join would pair the wrong ones.

Carrying the record makes the join **exact**: the same eight-field adjudication
dict appears verbatim in both blocks, and `incident_id` — which embeds the
`file_event`'s block id (**H1**) — links them structurally.

That is why the record is on **three** block types: `file_event`
(`pipeline.py:246`), `response_action` from the Monitor (`:293`), and
`response_action` from the Response service (`services/response/app.py:236`) — plus
`suppression_decision` for the cancelled case (**E5**). TC-23 asks for the same
five fields on all of them:

```python
# services/monitor/pipeline.py:294-298
                        # The third block that can hold an adjudication, and so
                        # the third that TC-23 reads. An attenuated decision is
                        # chained here as well as on the `file_event`; a record
                        # complete on one and truncated on the other is not a
                        # complete record.
```

### Technology
A synchronous `httpx.post` with a 3-second timeout, wrapped so nothing escapes:

```python
# services/response/app.py:111-125
def log_action(event_type: str, event_data: dict) -> dict | None:
    """Best-effort ledger write. A response that happened must be recorded, but
    an unreachable ledger must not stop the next action from being taken."""
    try:
        response = httpx.post(
            f"{LEDGER_URL}/ledger/log",
            json={"event_type": event_type, "event_data": event_data},
            timeout=LEDGER_TIMEOUT,
        )
        if response.status_code < 400:
            return response.json()
        logger.warning("ledger rejected %s: %s", event_type, response.text[:200])
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("ledger unreachable for %s: %s", event_type, exc)
    return None
```

Note this is `httpx.post` (a fresh connection per call), not a pooled client —
the Response service's call rate is incidents, not events.

### Where in the code
Four writers in `services/response/app.py`: `:139` (refused termination), `:158`
(successful termination), `:182` (isolation), `:228` (trigger). Plus the
Monitor's own at `services/monitor/pipeline.py:284-303`.

### Data in / data out
The `trigger` block's nine fields are listed above. The Monitor's parallel block
carries `file_path`, `file_hash`, `incident_id`, `threat_level`,
`actions_taken`, `admissibility`, `validation_state`, `policy_version`,
`timestamp` — **including `file_path` and `file_hash`, which the Response
service's own block does not have**, because the Response service was never told
them.

That asymmetry is why both blocks exist and why coverage counts decisions rather
than writes (**E5**).

### Failure mode
Best-effort in both services. A dead ledger loses the response record entirely;
`block_id` in the HTTP response is `None` and the caller is not told why. The
action still happened — that is the trade the docstring names.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `LEDGER_URL` | `http://ledger:8003` | `services/response/app.py:35`. |
| `LEDGER_TIMEOUT` | `3.0` | Per-write timeout. |

### How it is proven
`reports/pipeline_governance.json` → `gates`: *decision reaches the Response
service* **PASS**, *response action is chained with the decision* **PASS**.
`reports/ledger_coverage.json` → `by_population.attenuated` shows the doubling
directly: 12 events, 24 ledger writes (`file_event` ×12, `response_action` ×12),
12 adjudications reaching the ledger.
`services/monitor/tests/test_tc23_chained_record.py` (304 lines) asserts the
five required fields across all three block types.
---

# Part I — Recovery (VSS)

## I1 — `platform_status()`: six fields, and an honest `supported: false`

### What happens
One function answers *can this host take shadow copies, and if not, precisely
why*. It returns early with a reason at each of three gates, and only a host
that clears all three gets the full six-field answer.

| Gate | Failure reason |
|---|---|
| not Windows | *"Volume Shadow Copy is a Windows feature; this host reports '<system>'. Snapshot creation and restore-from-snapshot are unavailable here."* |
| Windows older than 6.1 | names the version and the minimum (Windows 7 / Server 2008 R2 — the first with a usable VSS API) |
| `pywin32` not importable | *"pywin32 is not installed. Install it with: pip install pywin32"* |

A host that clears all three returns:

```python
# services/response/recovery/vss_manager.py:198-205
        return {
            "supported": True,
            "platform": "Windows",
            "version": platform.version(),
            "edition": "client" if not self._is_server() else "server",
            "backend": "wmi:Win32_ShadowCopy",
            "elevated": self._is_elevated(),
        }
```

### Why it happens
```python
# services/response/recovery/vss_manager.py:159-164
    def platform_status(self) -> dict:
        """Whether VSS can run here, and if not, precisely why.

        Returned by /response/recover/status so teammates on Linux or macOS get
        an explanation instead of a mystery failure.
        """
```

**Why `edition` matters** — it is the reason the backend is WMI and not
`vssadmin`:

```python
# services/response/recovery/vss_manager.py:3-14
Backend choice: WMI `Win32_ShadowCopy.Create` via pywin32, not `vssadmin`.

`vssadmin` has no `Create Shadow` verb on client editions of Windows - only
Server SKUs get it. Checked on the target machine (Windows 11 Home, build
26100), `vssadmin /?` lists only Delete Shadows, List Providers, List Shadows,
List ShadowStorage, List Volumes, List Writers and Resize ShadowStorage. The
WMI class exposes Create on the same machine. Since the team develops and demos
on client Windows, shelling out to vssadmin would fail everywhere except a
server, so WMI is the creation path.

`vssadmin list shadows` *is* available on client editions, so it stays as a
fallback for enumeration when WMI querying is blocked.
```

**Why `elevated` is reported up front:** both creation and enumeration need an
elevated process, and reporting it in the status means an operator sees the
blocker without provoking a failure.

### Technology
`platform.system()`, `platform.version()`, `platform.win32_edition()`, a guarded
`import win32com.client`, and `ctypes.windll.shell32.IsUserAnAdmin()`.

Both helpers swallow their exceptions and return `False` (`:207-222`), so a
partial platform never crashes the status call.

### Where in the code
`services/response/recovery/vss_manager.py :: platform_status() :159-205`,
`:: _is_server() :207-212`, `:: _is_elevated() :214-222`,
`:: ensure_supported() :224-228`.

### Data in / data out
In: nothing. Out: a dict with `supported: bool` always, and either `reason` or
the five-field detail.

Reached over HTTP at `GET /response/recover/status`
(`services/response/recovery/recovery.py:382-393`), which also reports the
snapshot-root override and the ledger URL — *"Exists so a teammate hitting a 503
on Linux can see why in one request."*

### Failure mode
**The honest `supported: false` is the point.** In the compose stack — Linux —
this always returns `supported: false` with the platform reason, and
`create_snapshot` and `list_snapshots` raise `VSSUnavailableError` rather than
crashing the service (**I4**).

**The measured state on the development machine** is in
`reports/vss_status.json`, and it is worth quoting in full because it is a
measurement of a blocker rather than a capability:

```json
  "platform_status": {"supported": true, "platform": "Windows", "version": "10.0.26200",
                      "edition": "client", "backend": "wmi:Win32_ShadowCopy", "elevated": false},
  "attempts": [
    {"operation": "list_snapshots", "succeeded": false, "error_type": "VSSError",
     "error": "Enumerating shadow copies requires an elevated process. ..."},
    {"operation": "create_snapshot", "succeeded": false, "error_type": "SnapshotCreationError",
     "error": "Creating a shadow copy requires an elevated process. ..."}],
  "acceptance_check_run": false,
  "blocker": "elevation",
  "what_this_does_not_show": "Whether a VSS-backed restore verifies. Nothing here creates a
     snapshot or restores from one. What it records is that the host reports VSS as supported
     and that both operations refuse for one stated reason, so the gap in row 12 is a shell
     privilege and not an unmeasured capability."
```

That distinction — *a shell privilege, not an unmeasured capability* — is the
difference between "we could not" and "we did not try".

### Configuration
n/a — it reads the platform, not the environment.

### How it is proven
`services/response/recovery/tests/test_vss_manager.py` (314 lines) covers each
gate. `services/response/recovery/tests/test_recovery.py :: test_status_endpoint_explains_the_platform :377`
covers the HTTP surface.

---

## I2 — `create_snapshot()`: WMI, 2.8 s, and the `vssadmin` stdout quirk

### What happens
Check support, check elevation, time a WMI `Win32_ShadowCopy.Create` call,
resolve the new snapshot's device object, and append a `snapshot_created` block.

### Why it happens
```python
# services/response/recovery/vss_manager.py:233-239
        """Create a shadow copy and return its ID.

        Logs a `snapshot_created` event to the ledger on success. Target for
        creation is under 30 seconds (spec Table 5.9); a slower one still
        succeeds but is recorded and warned about, because a snapshot that
        exists is worth more than a tidy metric.
        """
```

**A snapshot that exists is worth more than a tidy metric** — so an over-budget
snapshot warns and succeeds rather than failing.

**The measured figure: 2.8 s against a 30 s target**, recorded in
`README.md:20`: *"Verified on Windows 11 build 26200: a real shadow copy of
`C:\` in 2.8s against the 30s target."*

#### The `vssadmin`-writes-errors-to-**stdout** quirk
Not on this path — on the *enumeration fallback* — but it belongs here because
it is the same tool:

```python
# services/response/recovery/vss_manager.py:351-359
        if completed.returncode != 0:
            # vssadmin writes its errors to stdout, not stderr - reading stderr
            # here reported an empty reason for every failure.
            detail = (completed.stdout or completed.stderr or "").strip()
            detail = " ".join(line for line in detail.splitlines() if line.strip().startswith("Error"))
            raise VSSError(
                f"vssadmin list shadows failed (exit {completed.returncode}). "
                f"{detail[:200] or 'No detail reported; it usually requires an elevated shell.'}"
            )
```

Reading `stderr`, which is what every convention says to do, **reported an empty
reason for every failure.** The fix reads stdout first, filters to lines
beginning `Error`, and falls back to a sentence naming the usual cause.

### Technology
`win32com.client.GetObject("winmgmts:\\\\.\\root\\cimv2")`, then
`Win32_ShadowCopy.Methods_("Create").InParameters.SpawnInstance_()` with
`Context = "ClientAccessible"` — the context that makes the snapshot readable
for file restore rather than backup-only.

**The fourteen return codes are mapped by name** (`:41-56`), so a failure says
*"Access denied (run the service elevated)"* rather than surfacing a bare `1`.

### Where in the code
`services/response/recovery/vss_manager.py :: create_snapshot() :232-269`,
`:: _create_via_wmi() :271-294`:

```python
# services/response/recovery/vss_manager.py:240-256
        status = self.ensure_supported()
        volume = volume or self.default_volume

        if not status.get("elevated", False):
            raise SnapshotCreationError(
                "Creating a shadow copy requires an elevated process. "
                "Start the Response service from an Administrator shell."
            )

        started = time.perf_counter()
        shadow_id = self._create_via_wmi(volume)
        duration = time.perf_counter() - started

        if duration > SNAPSHOT_TIMEOUT_SECONDS:
            logger.warning(
                "Snapshot %s took %.1fs, over the %ss target", shadow_id, duration, SNAPSHOT_TIMEOUT_SECONDS
            )
```

The COM exception handling re-raises the typed error and wraps everything else:

```python
# services/response/recovery/vss_manager.py:291-294
        except SnapshotCreationError:
            raise
        except Exception as exc:  # COM errors are not a useful type to callers
            raise SnapshotCreationError(f"Shadow copy creation failed for {volume}: {exc}") from exc
```

### Data in / data out
In: `volume: str | None` (default `"C:\\"`). Out: the shadow ID as a string.

Side effect: a `snapshot_created` ledger block carrying `snapshot_id`, `volume`,
`device_object`, `created_at` and `duration_seconds`. That is one of the three
event types recovery trusts for an integrity reference (**I8**).

### Failure mode
Three typed exceptions, and the split is deliberate:

```python
# services/response/recovery/vss_manager.py:59-72
class VSSError(RuntimeError):
    """Base class for shadow copy failures."""


class VSSUnavailableError(VSSError):
    """VSS cannot run here at all - wrong OS, missing pywin32, too old.

    Distinct from SnapshotCreationError because callers treat it differently:
    this one means "don't bother retrying on this machine".
    """


class SnapshotCreationError(VSSError):
    """VSS is available but this particular snapshot failed."""
```

*"Don't bother retrying on this machine"* versus *"this attempt failed"* is
exactly the distinction `resolve_snapshot_root` acts on (**I7**).

**The residual, named in `ledger_client.py:36-40`:** a `snapshot_created` block
attests to what the snapshot holds — so **a snapshot taken after encryption
would attest to ciphertext.** `file_baseline` (**E4**) is what catches that, and
`test_tc04_integrity_check_catches_a_bad_snapshot` covers it.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| *(constructor)* `default_volume` | `"C:\\"` | Volume snapshotted. |
| *(literal)* `SNAPSHOT_TIMEOUT_SECONDS` | 30, `:35` | Table 5.9 target; a warning threshold, not a hard cap. |

### How it is proven
`services/response/recovery/tests/test_vss_manager.py` covers the elevation
guard, the return-code mapping and the stdout parsing.
`scripts/verify_vss.py` is the acceptance check — it needs Windows, `pywin32`
and an **elevated shell**, so it cannot run in CI or in the container, and it
says so. `reports/vss_status.json` records the `--status-only` run: both
operations refused, `acceptance_check_run: false`, `blocker: "elevation"`.

---

## I3 — `list_snapshots()` / `_device_object_for()`

### What happens
Enumerate shadow copies newest-first, trying WMI and falling back to parsing
`vssadmin list shadows`. `_device_object_for(id)` resolves one snapshot to its
device path — `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`, the root you
copy files out of.

### Why it happens
The device object is what makes a shadow copy a **filesystem**. `os.path.join`
onto it plus a volume-stripped relative path (**I6**) gives a real openable
path, which is how `restore_file` reads from a snapshot without any VSS API.

The fallback exists because the two paths fail for different reasons —
`vssadmin list shadows` *is* available on client editions, unlike `Create`
(**I2**).

### Technology
`wmi.ExecQuery("SELECT * FROM Win32_ShadowCopy")`, then `vssadmin` text parsing
with three regexes for shadow ID, original volume and device path
(`:362-388`). WMI's `CIM_DATETIME` is converted at `:401-410`.

### Where in the code
`services/response/recovery/vss_manager.py :: list_snapshots() :298-322`,
`:: _list_via_wmi() :324-338`, `:: _list_via_vssadmin() :340-360`,
`:: parse_vssadmin_output() :362-388`, `:: _device_object_for() :390-399`.

The double-failure message is the part worth showing:

```python
# services/response/recovery/vss_manager.py:305-322
        try:
            return self._list_via_wmi()
        except Exception as exc:
            logger.warning("WMI enumeration failed (%s), falling back to vssadmin", exc)
            try:
                return self._list_via_vssadmin()
            except VSSError as fallback:
                # Both paths need admin: querying Win32_ShadowCopy as a standard
                # user fails with a bare OLE 0x80041014, and vssadmin refuses
                # outright. Say that once, instead of making the operator decode
                # a COM error followed by an exit code.
                if not status.get("elevated", False):
                    raise VSSError(
                        "Enumerating shadow copies requires an elevated process. "
                        "Neither Win32_ShadowCopy nor vssadmin is readable as a standard "
                        "user; start the Response service from an Administrator shell."
                    ) from fallback
                raise
```

Two failures with one shared cause are reported as **one sentence naming the
cause**, not as two stack traces. That message is exactly what
`reports/vss_status.json` captured.

### Data in / data out
Out: `list[dict]` with `snapshot_id`, `volume`, `device_object`, `created_at`,
sorted `created_at` descending. `_device_object_for` returns `str` — `""` when
it cannot resolve.

### Failure mode
`_device_object_for` **swallows every exception and returns `""`** (`:397-399`).
`create_snapshot` then records a `Snapshot` with an empty `device_object`, and
`resolve_snapshot_root` raises `RecoveryError` for exactly that case
(`recovery.py:152-157`). So the failure is deferred to the point where it
matters rather than aborting the snapshot — which is correct, since the snapshot
itself succeeded.

The `vssadmin` parser is text-based and locale-sensitive: `"Shadow Copy ID:"` is
English-only. On a localised Windows the fallback silently returns an empty
list.

### Configuration
n/a.

### How it is proven
`services/response/recovery/tests/test_vss_manager.py` includes fixed
`vssadmin` output parsed by `parse_vssadmin_output` — a `@staticmethod`
specifically so it is testable without Windows.

---

## I4 — `start_scheduler()`: APScheduler, 6-hourly, and why it does not fail startup

### What happens
On Response service startup, a background scheduler is asked to snapshot every
six hours. **Off Windows it logs why it cannot and returns `False`; startup
continues.**

```python
# services/response/recovery/vss_manager.py:414-424
    def start_scheduler(self, interval_hours: Optional[int] = None, run_immediately: bool = False) -> bool:
        """Snapshot every N hours (default 6).

        Returns False rather than raising when VSS is unavailable, so importing
        or starting the Response service on Linux does not take it down - the
        acceptance criterion for Phase 3.
        """
        status = self.platform_status()
        if not status["supported"]:
            logger.warning("Snapshot scheduler not started: %s", status["reason"])
            return False
```

### Why it happens

**Why it logs and continues.**
**The Response service ships in a Linux container.** Raising here would mean the
container never starts — and the Response service owns three other things that
work perfectly well on Linux: termination, isolation planning, and
directory-backed recovery (**I7**). Taking all three down because one Windows
feature is absent would be the wrong trade.

The same posture as `isolate_host` (**H6**) and `platform_status` (**I1**):
report what cannot be done, keep doing what can.

Contrast **A6**, where the gateway *does* refuse to boot. The difference is that
a committed JWT secret in production is a security failure, while VSS on Linux
is a capability absence — one must stop the service, the other must not.

### Technology
`apscheduler.schedulers.background.BackgroundScheduler`, imported **inside the
function** (`:426`) so `apscheduler` is not needed to import the module. Job
options that matter:

```python
# services/response/recovery/vss_manager.py:430-439
        self._scheduler.add_job(
            self._scheduled_snapshot,
            trigger="interval",
            hours=hours,
            id="vss_snapshot",
            replace_existing=True,
            max_instances=1,  # a slow snapshot must not stack up behind itself
            coalesce=True,
            next_run_time=datetime.now(timezone.utc) if run_immediately else None,
        )
```

`max_instances=1` and `coalesce=True` together mean a snapshot that overruns its
interval does not stack: missed runs collapse into one.

### Where in the code
`services/response/recovery/vss_manager.py :: start_scheduler() :414-442`,
`:: _scheduled_snapshot() :444-452`, `:: stop_scheduler() :454-458`.
Wired at `services/response/app.py :: lifespan() :41-48`:

```python
# services/response/app.py:41-48
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Snapshot every 6 hours. On non-Windows hosts - including this Linux
    # container - this logs why it cannot run and returns False; startup
    # continues either way.
    _vss_manager.start_scheduler()
    yield
    _vss_manager.stop_scheduler()
```

The scheduled job cannot raise:

```python
# services/response/recovery/vss_manager.py:444-452
    def _scheduled_snapshot(self) -> None:
        """Scheduled runs must never raise - that would kill the job."""
        try:
            self.create_snapshot()
        except VSSError as exc:
            logger.error("Scheduled snapshot failed: %s", exc)
            self.ledger.try_log_event(
                "snapshot_failed", {"volume": self.default_volume, "error": str(exc), "occurred_at": utc_now()}
            )
```

**A failed scheduled snapshot writes a `snapshot_failed` block** — so the audit
trail records that recovery data was *not* captured, which is the more important
half.

### Data in / data out
In: `interval_hours: int | None`, `run_immediately: bool`. Out: `bool`.

### Failure mode
`return False` off Windows, or unelevated on Windows (elevation is checked
inside `create_snapshot`, so an unelevated Windows host **starts** the scheduler
and then writes a `snapshot_failed` block every six hours).

The gap: **nothing surfaces that the scheduler did not start**, other than a log
line. `GET /response/recover/status` reports `vss.supported` but not
`scheduler_running`. An operator on Windows who forgot to elevate sees a healthy
service taking no snapshots.

`daemon=True` on the scheduler plus `stop_scheduler()` in the lifespan's
teardown means a clean shutdown; an unclean one loses nothing, since snapshots
are the state and they live in VSS.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| *(constructor)* `interval_hours` | `6` | `DEFAULT_INTERVAL_HOURS` at `:36`. |

No environment variable — the interval is a constructor argument and
`services/response/app.py:38` constructs `VSSManager()` with no arguments.

### How it is proven
`services/response/recovery/tests/test_vss_manager.py` asserts the `False`
return off Windows.
`services/response/recovery/tests/test_recovery.py :: test_teammate_endpoints_are_untouched :384`
asserts the Response service's other routes still work — which is the
acceptance criterion this design exists to satisfy.

---

## I5 — `ensure_com_apartment()`: COM init and teardown ordering

### What happens
COM is initialised **once per thread** and deliberately **never uninitialised**.

```python
# services/response/recovery/vss_manager.py:78-100
def ensure_com_apartment() -> None:
    """Initialise COM once per thread, and leave it initialised.

    Pairing CoInitialize/CoUninitialize around each call reads as tidier, but
    it is wrong here. A failed WMI query raises `com_error`, and that exception
    keeps a COM pointer alive inside its own traceback - which outlives the
    call it was raised in, because callers chain it (`raise VSSError(...) from
    exc`). Releasing that pointer after the apartment has been torn down is
    what makes pywin32 print "Win32 exception occurred releasing IUnknown" to
    stderr at shutdown, once per failed enumeration. Verified on Windows 11
    build 26200: keeping the apartment up for the thread's lifetime removes it,
    on both the request thread and the scheduler's worker.

    An apartment is per-thread state that the OS reclaims with the thread, so
    there is nothing to leak by holding it.
    """
    if getattr(_com_apartment, "ready", False):
        return

    import pythoncom  # type: ignore

    pythoncom.CoInitialize()
    _com_apartment.ready = True
```

### Why it happens

**Why the teardown ordering matters.**
The chain of causation is worth spelling out, because the bug is entirely
non-obvious:

1. A WMI query fails and raises `com_error`.
2. That exception object holds a **COM pointer** in its arguments.
3. The caller chains it: `raise VSSError(...) from exc` — so the `com_error`
   survives as `__cause__`, reachable from the new exception's traceback.
4. The new exception outlives the function call that raised it.
5. If `CoUninitialize()` ran at the end of that call, the apartment is gone
   while the pointer is still live.
6. When the exception is finally collected — at interpreter shutdown — the
   pointer's release runs against a torn-down apartment.
7. pywin32 prints **`Win32 exception occurred releasing IUnknown`** to stderr,
   once per failed enumeration.

Keeping the apartment up for the thread's lifetime removes it entirely. **And
there is nothing to leak**: a COM apartment is per-thread state that the OS
reclaims when the thread ends.

### Technology
`threading.local()` as the per-thread flag (`:75`) plus
`pythoncom.CoInitialize()`. The import is inside the function, so the module
imports on Linux.

`CoInitialize` rather than `CoInitializeEx(COINIT_MULTITHREADED)` — the default
single-threaded apartment, which is what WMI's automation interfaces expect.

### Where in the code
`services/response/recovery/vss_manager.py :: ensure_com_apartment() :78-101`,
called at `:274` (`_create_via_wmi`) and `:327` (`_list_via_wmi`).

### Data in / data out
In: nothing. Out: nothing. Side effect: `_com_apartment.ready = True`.

### Failure mode
`pythoncom` missing raises `ImportError` — but `platform_status` has already
checked `win32com.client` importable (**I1**) and both ship in the same
`pywin32` package, so the path is unreachable in practice.

Two threads reaching it concurrently both initialise, which is correct:
`CoInitialize` is per-thread, so each needs its own call. `threading.local()`
means no lock is needed.

### Configuration
n/a.

### How it is proven
Not directly asserted — the symptom is stderr output at interpreter shutdown,
which no test framework observes. The evidence is the recorded verification on
Windows 11 build 26200, on both the request thread and the scheduler's worker.
That is a genuine gap and is listed in §N.3.

---

## I6 — `to_relative()`: why **both** `ntpath` and `posixpath` are required

### What happens
Strip the volume from an absolute path and normalise separators to `/`, so the
remainder can be re-rooted inside a snapshot.

```
C:\data\report.doc  ->  data/report.doc
/data/report.doc    ->  data/report.doc
```

```python
# services/response/recovery/recovery.py:77-80
    _, tail = ntpath.splitdrive(file_path)
    if tail == file_path:  # no drive letter; may still be a POSIX path
        _, tail = posixpath.splitdrive(file_path)
    return tail.replace("\\", "/").lstrip("/")
```

### Why it happens

**Why both halves are required.**
`APPROACH.md` §5.3 is titled *"Path portability took two attempts"*, and the
docstring gives both:

```python
# services/response/recovery/recovery.py:60-76
    """Strip the volume so a path can be re-rooted inside a snapshot.
    ...
    `os.path.splitdrive` is `posixpath.splitdrive` off Windows, which does not
    recognise a drive letter and hands the path back untouched. The response
    service runs in a Linux container, so a Windows-sourced path has to be
    split with `ntpath` explicitly or it never gets re-rooted.

    Separators are normalised to `/` for the same reason, and it is the half
    that stripping the drive alone does not fix. A backslash is an ordinary
    filename character on Linux, so joining `data\\report.doc` onto the snapshot
    root there yields one oddly-named file rather than a path into a directory,
    and the restore misses a file that is present. Forward slashes open
    correctly on both platforms, so normalising one way suits both.
    """
```

**Half one — `ntpath` explicitly.** `os.path` is `posixpath` on Linux, and
`posixpath.splitdrive("C:\\data\\report.doc")` returns `("", "C:\\data\\report.doc")`.
The drive is not stripped. Joining that onto a snapshot root produces
`/app/snapshots/snap1/C:\data\report.doc`, which does not exist.

**Half two — separator normalisation.** Stripping the drive with `ntpath` leaves
`\data\report.doc`. On Linux, `\` is an ordinary filename character, so
`os.path.join(root, "data\\report.doc")` is a single file named
`data\report.doc` — not a path into a `data/` directory. The restore then
reports the file absent from a snapshot that contains it.

**Both are needed and neither is sufficient.** That is the "two attempts".

The order also matters: `ntpath` first, then `posixpath` only if `ntpath`
changed nothing. `ntpath.splitdrive` also understands UNC paths
(`\\server\share`), so those are handled by the first branch.

### Technology
`ntpath` and `posixpath` imported by name rather than through `os.path`, which
is the whole point — `os.path` is whichever one matches the *running* platform,
and the running platform is not the platform the path came from.

### Where in the code
`services/response/recovery/recovery.py :: to_relative() :59-80`, called from
`restore_file()` at `:181`.

### Data in / data out
In: `file_path: str`. Out: `str` — relative, forward-slashed, no leading slash.

`.lstrip("/")` is what makes the result safe for `os.path.join`: a leading `/`
would make `os.path.join(root, tail)` **discard the root entirely** and return
an absolute path. That single call is what stops a restore reading from the live
filesystem instead of the snapshot.

### Failure mode
A relative input path passes through mostly unchanged, so `restore_file` would
look for it relative to the snapshot root — reasonable, and undocumented.

There is **no path-traversal guard**. `to_relative("/../../etc/passwd")` yields
`../../etc/passwd`, and `os.path.join(snapshot_root, that)` escapes the snapshot
root. `POST /response/recover` is admin-only at the gateway
(`services/gateway/routers/response.py:15`), so the caller is already trusted —
but the ledger's `/response/recover` equivalent on loopback is not authenticated
at all (**G10**). Nothing else notes this.

### Configuration
n/a.

### How it is proven
`services/response/recovery/tests/test_recovery.py :: test_paths_are_re_rooted_without_their_volume :115`
— parametrised over both path shapes, which is the test that would have caught
either half.

---

## I7 — `resolve_snapshot_root()`: real device object vs directory stand-in

### What happens
Two sources, tried in order. If `RECOVERY_SNAPSHOT_ROOT` is set and
`<root>/<snapshot_id>` is a directory, that is the root. Otherwise, enumerate
Windows shadow copies and return the matching one's device object. Failing both,
raise `RecoveryError` **naming everywhere it looked**.

```python
# services/response/recovery/recovery.py:140-171
        searched = []

        if self.snapshot_root:
            candidate = os.path.join(self.snapshot_root, snapshot_id)
            if os.path.isdir(candidate):
                return candidate
            searched.append(f"snapshot root {self.snapshot_root}")

        target = normalise_snapshot_id(snapshot_id)
        try:
            for snapshot in self.vss.list_snapshots():
                if normalise_snapshot_id(snapshot.get("snapshot_id", "")) == target:
                    device = snapshot.get("device_object") or ""
                    if not device:
                        raise RecoveryError(
                            f"Snapshot {snapshot_id} has no device object; cannot read files from it."
                        )
                    return device
            searched.append("Windows shadow copies")
        except VSSUnavailableError as exc:
            # This host cannot do VSS at all - that is context for "not found",
            # not a lookup failure. Reported either way so a teammate on Linux
            # sees both places we looked.
            searched.append(f"VSS unavailable ({exc})")
        except VSSError as exc:
            # VSS exists but the query failed - a real operational problem, and
            # the default state on a non-elevated Windows box, where both
            # enumeration paths need admin. Where we already looked still
            # belongs in the message: a configured snapshot root is often the
            # answer, and dropping it made the dev fallback look broken.
            where = f" Already searched: {'; '.join(searched)}." if searched else ""
            raise RecoveryError(f"Cannot access snapshot {snapshot_id}: {exc}{where}") from exc
```

### Why it happens

**Why the stand-in exists — and that it *is* a stand-in.**
> **Development-only affordance, flagged here.**

```python
# services/response/recovery/recovery.py:35-38
# Dev/CI fallback: treat <RECOVERY_SNAPSHOT_ROOT>/<snapshot_id> as a snapshot.
# Lets the whole pipeline be exercised on Linux, in the container, and in CI,
# where VSS does not exist. Not a production backup mechanism.
SNAPSHOT_ROOT_ENV = "RECOVERY_SNAPSHOT_ROOT"
```

```yaml
# docker-compose.yml:113-115
      # VSS does not exist in a Linux container; this directory stands in as the
      # snapshot source so recovery is exercisable in compose. See README-SI.md.
      - RECOVERY_SNAPSHOT_ROOT=${RECOVERY_SNAPSHOT_ROOT:-/app/snapshots}
```

**A directory is not a snapshot.** It is not atomic, not point-in-time, not
read-only, and not protected from the ransomware it exists to recover from. It
makes the *path* exercisable, and that is all it claims.

`FLOW.md:631` says the operational rule: **"Leave unset on Windows for real
VSS."** If it is set, it wins — the directory is checked first.

#### Why the two exception branches differ
`VSSUnavailableError` is **context for "not found"**: this host cannot do VSS at
all, which is not a lookup failure. It is appended to `searched` and the
"not found" message is produced normally.

`VSSError` is **a real operational problem** — VSS exists and the query failed,
which is the default state on a non-elevated Windows box. It raises immediately,
carrying *where we already looked*, because a configured snapshot root is often
the answer and dropping it made the dev fallback look broken.

### Technology
`os.path.isdir` for the stand-in; `normalise_snapshot_id` for the comparison,
which accepts `{GUID}`, `GUID`, or the spec's illustrative `vss_<GUID>` form:

```python
# services/response/recovery/vss_manager.py:123-129
def normalise_snapshot_id(snapshot_id: str) -> str:
    """Accept `{GUID}`, `GUID`, or the spec's illustrative `vss_<GUID>` form.

    The API contract example in the spec shows "vss_...", but Windows hands back
    a braced GUID. Rather than force one on the caller, normalise to what
    Windows uses so lookups match.
    """
```

### Where in the code
`services/response/recovery/recovery.py :: resolve_snapshot_root() :134-175`.
Snapshot root read at `:130`.

### Data in / data out
In: `snapshot_id: str`. Out: a directory path or a device object string — a
plain string either way, which is what lets `restore_file` be
platform-agnostic.

### Failure mode
`RecoveryError` → **404 `SNAPSHOT_UNAVAILABLE`**
(`services/response/recovery/recovery.py:367-371`).
`VSSError` escaping → **503 `VSS_UNAVAILABLE`** (`:372-377`), *"Wrong platform
or no VSS - say so plainly instead of a 500."*

The "not found" message lists everywhere it looked, or `"nowhere configured"`
when neither source was available — which is the state a Linux container has
with `RECOVERY_SNAPSHOT_ROOT` unset.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `RECOVERY_SNAPSHOT_ROOT` | *(unset)*; `/app/snapshots` in compose | Directory-backed stand-in. **Checked first — set it and real VSS is never consulted.** |

### How it is proven
`services/response/recovery/tests/test_recovery.py :: test_unknown_snapshot_raises :170`,
`:: test_unknown_snapshot_says_where_it_looked :175`,
`:: test_an_operational_vss_failure_is_distinct_from_not_found :185`,
`:: test_recover_endpoint_404s_on_an_unknown_snapshot :352`.

---

## I8 — `_known_hash()` → `LedgerClient.last_known_hash()`

### What happens
Query the ledger for blocks mentioning this path, newest first, up to 100.
Walk them; take the first whose `event_type` is in a three-entry allowlist and
whose `event_data` carries a hash under one of three keys.

```python
# services/response/recovery/ledger_client.py:109-127
        body = self._request(
            "GET",
            "/ledger/blocks",
            params={"file_path": file_path, "newest_first": True, "limit": 100},
        )
        for block in body.get("blocks", []):
            if block.get("event_type") not in GOOD_STATE_EVENT_TYPES:
                continue
            event_data = block.get("event_data") or {}
            for key in HASH_KEYS:
                value = event_data.get(key)
                if isinstance(value, str) and value:
                    return {
                        "file_hash": value,
                        "block_id": block["block_id"],
                        "event_type": block["event_type"],
                        "timestamp": block["timestamp"],
                    }
        return None
```

### Why it happens

**Why `newest_first`, and why an *allowlist*.**
`newest_first` because the most recent good-state hash is the right reference —
a file legitimately edited three times should be verified against its latest
known-good state, not its first.

**The allowlist is the whole point of the function**, and the reasoning is the
best single paragraph in the repository:

```python
# services/response/recovery/ledger_client.py:21-41
# Event types whose `file_hash` records the file in a state worth restoring *to*.
#
# An allowlist, and it has to be one. The Monitor only reaches the ledger for
# events it has already judged suspicious - services/monitor/pipeline.py fans out
# only when `verdict["suspicious"]` - and the hash it writes is the hash of the
# file *as the attacker left it*. `response_action` then carries that same hash a
# second time. So on a path that is under attack the newest hash is the
# ciphertext's, and checking a restored file against it inverts the test: it
# passes only when recovery hands back the encrypted file.
#
# A denylist would be one new event type away from reintroducing exactly that, so
# an unrecognised event type is not trusted here. Being wrong in this direction
# costs "integrity could not be verified", which is honest; being wrong in the
# other direction certifies the attacker's output as the recovered file.
# `snapshot_created` is included because it is written by the snapshot process
# about content the defender captured, never in response to an attacker's
# write. Note the residual limit: it attests to what the snapshot holds, so a
# snapshot taken after encryption would attest to ciphertext. `file_baseline`
# is what catches that, and test_tc04_integrity_check_catches_a_bad_snapshot
# covers it.
GOOD_STATE_EVENT_TYPES = frozenset({"file_baseline", "file_recovered", "snapshot_created"})
```

**The inversion, restated.** On an attacked path the newest `file_event` carries
the **ciphertext's** hash. Comparing a restored file against it means the check
passes **only if recovery handed back the encrypted file**. The test would be
exactly backwards.

**Why each of the three is admissible:**

| Type | Why it records a state worth restoring *to* |
|---|---|
| `file_baseline` | written on a **benign** first sighting, by the detector, before any attack (**E4**) |
| `file_recovered` | written after a restore, about content the defender put back |
| `snapshot_created` | written by the snapshot process about content the defender captured — never in response to an attacker's write |

And the residual is named in the same comment: `snapshot_created` attests to what
the *snapshot* holds, so a snapshot taken after encryption attests to
ciphertext. `file_baseline` is what catches that.

`HASH_KEYS = ("file_hash", "sha256", "hash")` (`:19`) is tolerance in the safe
direction: *"Monitor/Response teammates are asked to send `file_hash`; the
others are tolerated so an integrity check never fails purely on naming."*

### Technology
HTTP, not direct SQLite — *"Two containers writing the same chain file would
race and fork it"* (`ledger_client.py:5-6`). A `client_factory` hook lets
integration tests pass a `TestClient` reaching a real ledger app in-process
(`:56-59`).

### Where in the code
`services/response/recovery/ledger_client.py :: last_known_hash() :98-127`,
wrapped by `services/response/recovery/recovery.py :: _known_hash() :315-321`:

```python
# services/response/recovery/recovery.py:315-321
    def _known_hash(self, file_path: str) -> Optional[dict]:
        """Last hash the ledger holds for this path, if the ledger is reachable."""
        try:
            return self.ledger.last_known_hash(file_path)
        except Exception as exc:
            logger.warning("Could not read prior hash for %s: %s", file_path, exc)
            return None
```

A bare `except`, so a ledger outage becomes *unverified* rather than a failed
restore.

### Data in / data out
In: `file_path: str`. Out: `{file_hash, block_id, event_type, timestamp}` or
`None`.

The block id is returned so the mismatch message can name it: *"Restored file
hash does not match ledger block 41"* — which is what
`reports/failure_injection.json` records for the `mismatched_restore_hash`
injection.

### Failure mode
**`limit: 100`.** A path with more than 100 blocks newer than its good-state
block loses the reference and reports *unverified* (**G7**). On a path under
sustained attack, 100 `file_event` blocks is not many. Nothing paginates past
it.

A ledger outage → `None` → *unverified*. Correct, and it means an operator
cannot distinguish "no baseline was ever written" from "the ledger is down".

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `LEDGER_URL` | `http://localhost:8003`; `http://ledger:8003` in compose | `ledger_client.py:55`. |

### How it is proven
`services/response/recovery/tests/test_recovery.py :: test_integrity_verified_against_the_ledger_hash :214`,
`:: test_integrity_fails_when_the_snapshot_copy_does_not_match :228`,
`:: test_no_prior_hash_reports_unverified_rather_than_claiming_success :242`,
`:: test_recovery_survives_the_ledger_being_down :303`.
`services/response/recovery/tests/test_integration.py` (469 lines) carries
`test_tc04_integrity_check_catches_a_bad_snapshot`.

---

## I9 — `_recover_one()` / `recover()`: **unverified is not passed**

### What happens
Per file: restore it, hash the result, and — if verification was asked for —
compare against the last good-state hash. Then one aggregate summary.

**The distinction that is the point of the whole module** is between three
outcomes, not two:

| `integrity_verified` | `reason` | Meaning |
|---|---|---|
| `true` | `null` | restored, and the bytes match a known-good hash |
| `false` | *"No prior hash for this path in the ledger; integrity could not be verified"* | restored, and **no claim is made** |
| `false` | *"Restored file hash does not match ledger block N"* | restored, and it **does not match** |

```python
# services/response/recovery/recovery.py:289-299
        if verify_integrity:
            known = self._known_hash(file_path)
            if known is None:
                outcome["reason"] = "No prior hash for this path in the ledger; integrity could not be verified"
            else:
                outcome["expected_hash"] = known["file_hash"]
                outcome["integrity_verified"] = known["file_hash"] == restored_hash
                if not outcome["integrity_verified"]:
                    outcome["reason"] = (
                        f"Restored file hash does not match ledger block {known['block_id']}"
                    )
```

### Why it happens

**Why unverified must not read as passed.**
```python
# services/response/recovery/recovery.py:11-14
Integrity verification depends on the ledger already holding a hash for the
path. If nothing ever logged one, the file is still restored but reported as
unverified rather than silently passed: claiming verification we did not do
would be worse than admitting we could not.
```

**Make this unmissable, because it is the module's reason for existing.** A
recovery tool that reports "verified" when it merely restored bytes is worse
than one with no verification at all: the operator stops checking. The three
outcomes above are three genuinely different facts, and the code refuses to
collapse them.

The same discipline runs through the aggregate:

```python
# services/response/recovery/recovery.py:224-234
        recovered = [r for r in results if r["restored"]]
        # An unverifiable file is not a verified one. With verify_integrity off
        # we make no claim either way, so the flag stays False.
        all_verified = bool(verify_integrity) and bool(results) and all(r["integrity_verified"] for r in results)

        if len(recovered) == len(files):
            overall = "success" if (all_verified or not verify_integrity) else "partial"
        elif recovered:
            overall = "partial"
        else:
            overall = "failed"
```

Three guards on `all_verified`, and each rules out a different way of claiming
something false: `bool(verify_integrity)` — no claim when not asked;
`bool(results)` — an empty list does not vacuously verify (`all([])` is `True`);
`all(...)` — one unverified file is enough to withhold the claim.

And `overall` distinguishes *everything restored and verified* (`success`) from
*everything restored but not all verified* (`partial`) from *some restored*
(`partial`) from *none* (`failed`).

### Technology
`shutil.copy2` — copies content **and** metadata (mtime, permissions), which
matters for a file that should look as it did.

`preserve_damaged_copy` writes the damaged file aside with a UTC timestamp
suffix before overwriting (`:189-192`), so a forensic copy survives the restore.
Off by default.

### Where in the code
`services/response/recovery/recovery.py :: _recover_one() :256-313`,
`:: recover() :199-254`, `:: restore_file() :179-195`.
Route at `:: recover_files() :352-379`.

### Data in / data out
In: `{snapshot_id, files: list[str], verify_integrity, preserve_damaged_copy, incident_id, admissibility}`
(`services/response/recovery/recovery.py :: RecoverRequest :86-98`). The last two
are optional and exist so a restore joins back to the detection that caused it:

```python
# services/response/recovery/recovery.py:92-96
    # Which incident this restore answers, and the governance decision that let
    # that incident stand. Both optional, so a manual restore still validates.
    # Without them the `file_recovered` block is the one link in the chain that
    # cannot be joined back to the detection that caused it, and an auditor
    # reading the ledger has to match a restore to an alert on a timestamp.
```

Out: `{status, files_recovered, integrity_verified, timestamp, files: [RecoveredFile]}`,
each `RecoveredFile` carrying `file_path`, `restored`, `integrity_verified`,
`restored_hash`, `expected_hash`, `reason`.

### Failure mode
Per file: `RecoveryError` or `OSError` sets `restored: false` with the reason and
writes a `recovery_failed` block. The batch continues — one missing file does
not abandon the rest.

### Configuration
`LEDGER_URL`, `RECOVERY_SNAPSHOT_ROOT`.

### How it is proven
`reports/failure_injection.json` — five injections against the real
`RecoveryManager`, real `HashChainLedger` and real `isolate_host`, each producing
a **distinct** outcome and **none reported as verified**:

| Injection | `restored` | `integrity_verified` | Reason |
|---|---|---|---|
| `missing_baseline` | true | **false** | *"No prior hash for this path in the ledger; integrity could not be verified"* |
| `mismatched_restore_hash` | true | **false** | *"Restored file hash does not match ledger block 41"* |
| `corrupted_snapshot` | **false** | false | *"… is not present in the snapshot"* |
| `ledger_tampering` | n/a | n/a | chain broken at block 4, detected |
| `response_isolation` | n/a | n/a | distinct outcome recorded |

Tests: `test_recovery.py:214, 228, 242, 253, 263, 279, 295, 303`; the Table 9.7
acceptance row is `services/response/tests/test_tc24_recovery_outcomes.py`
(257 lines). `reports/simulator_families.json` records
`all_restore_round_trips: true` across 13 families, and
`reports/phase5_baseline.json` records `file_recovery_success` **met**.

---

## I9.5 — `recovery_completed` and `recovery_failed` *(addition)*

### What happens
Beyond the per-file `file_recovered` block, two more types are written: a
`recovery_failed` block per file that could not be restored, and **one**
`recovery_completed` block per `POST /response/recover` call.

```python
# services/response/recovery/recovery.py:244-253
        self.ledger.try_log_event(
            "recovery_completed",
            {
                "snapshot_id": snapshot_id,
                "status": overall,
                "files_requested": len(files),
                "files_recovered": len(recovered),
                "integrity_verified": all_verified,
            },
        )
```

### Why it happens
The per-file blocks say what happened to each file; the aggregate says what the
**operator asked for** and what they got. Without it, a request for ten files
that restored three leaves seven silences — and a silence is not a record.
`files_requested` versus `files_recovered` is the difference.

`recovery_failed` matters for the same reason: a file that could not be restored
writes nothing else, so without it the ledger would hold no trace of the
attempt.

### Technology
`try_log_event` — the non-raising variant:

```python
# services/response/recovery/ledger_client.py:83-89
    def try_log_event(self, event_type: str, event_data: dict) -> Optional[int]:
        """Best-effort append.

        Used where the action has already happened (a snapshot exists, a file is
        restored) and losing the audit line is bad but discarding the work is
        worse. Returns None and warns loudly if the ledger is down.
        """
```

### Where in the code
`services/response/recovery/recovery.py:244-253` (`recovery_completed`),
`:280-283` (`recovery_failed`), `:301-312` (`file_recovered`).

### Data in / data out
`recovery_completed` carries six fields and **no `file_path`** — it is about the
batch. That means it is **invisible to `/ledger/blocks?file_path=...`** (**G7**),
which filters on a top-level `file_path` key. An auditor tracing one file sees
the `file_recovered` block and not the batch it belonged to.

### Failure mode
Neither type is in `GOOD_STATE_EVENT_TYPES` — correct for `recovery_failed`
(nothing was restored) and correct for `recovery_completed` (it carries no
hash).

### Configuration
`LEDGER_URL`.

### How it is proven
`services/response/recovery/tests/test_recovery.py :: test_every_restore_is_logged :279`
and `:: test_failed_restores_are_logged_too :295`.
`reports/failure_injection.json` records the `ledger_events` list per injection —
`["file_recovered", "recovery_completed"]` for the two partial cases and
`["recovery_failed", "recovery_completed"]` for the corrupted snapshot.
---

# Part J — Dashboard

## J1 — Streamlit, the 1-second auto-refresh, and what it costs

### What happens
A Streamlit script re-runs top to bottom every **1000 ms**, driven by
`streamlit_autorefresh`. Each run mints a token, makes five gateway GETs and one
POST, and redraws every panel.

```python
# services/dashboard/app.py:121-122
st.set_page_config(page_title="URDS Dashboard", page_icon="URDS", layout="wide")
st_autorefresh(interval=1000, key="urds_refresh")
```

### Why it happens

**Why 1 second.**
Table 5.9's dashboard-latency target is *"<1 second — time from event to
dashboard display"*. A 1 Hz refresh is the coarsest interval that can meet it.

#### The cost of that refresh rate, per viewer, per second
| Call | Route | Line |
|---|---|---|
| 1 | `GET /health` (unauthenticated, direct) | `services/dashboard/app.py:187` |
| 2 | `GET /monitor/status` | `:188` |
| 3 | `GET /monitor/events?limit=30` | `:189` |
| 4 | `GET /model/metrics` | `:190` |
| 5 | `GET /ledger/entries?limit=10` | `:191` |
| 6 | `POST /predict` — **only when there is a latest event** | `:252` |

**Six requests per second per viewer**, and the sixth is a **model inference**.
The gateway's `/health` in turn fans out to all four backends
(`services/gateway/main.py:151-155`), so one dashboard refresh is **nine or ten
backend requests**.

Measured cost: the gateway's own overhead is p95 **2.528 ms**
(`reports/gateway_benchmarks.json`), and dashboard update latency is
**mean 9.183 ms, max 13.226 ms** over 5 samples
(`reports/as_benchmarks.json` → `dashboard_update_latency_ms`) against the
1000 ms target. `reports/phase5_baseline.json` records **31.016 ms** for the
same row at the Week 20 gate. Comfortably inside the target — but the *rate* is
what matters: a `POST /predict` every second is one inference per second
indefinitely, for a page nobody may be watching.

Against the free tier's 60 requests/minute (**B5**), six requests per second is
360/minute — **six times over budget**. The dashboard escapes that only because
it mints itself an `admin` token, which maps to the `enterprise` tier at 1000
rpm (**J2**). A dashboard on a `free` token would 429 within ten seconds.

### Technology
Streamlit's execution model: the whole script is a function of its inputs, re-run
on every interaction. `streamlit_autorefresh` schedules that re-run.

There is **no caching** — no `@st.cache_data`, no conditional fetch. Every
refresh re-fetches everything.

### Where in the code
`services/dashboard/app.py:122`, fetches at `:186-194`, prediction at `:251-254`.

```python
# services/dashboard/app.py:186-194
try:
    health = requests.get(f"{GATEWAY_URL}/health", timeout=3).json()
    monitor = gateway_get("/monitor/status", token)
    events_payload = gateway_get("/monitor/events", token, {"limit": 30})
    metrics = gateway_get("/model/metrics", token)
    ledger_payload = gateway_get("/ledger/entries", token, {"limit": 10})
except Exception as exc:
    st.error(f"Gateway data unavailable: {exc}")
    st.stop()
```

### Data in / data out
In: five JSON responses. Out: rendered HTML.

Timeouts: 3 s on GETs (`:37`), 5 s on POSTs (`:49`). With a 1 s refresh, a
gateway taking 3 s to answer means refreshes overlap — Streamlit serialises them
per session, so the page falls behind rather than piling up.

### Failure mode
**Any one of the five failing stops the whole page**: `st.error(...)` then
`st.stop()`. The dashboard is all-or-nothing — a ledger outage blanks the
service-health panel too, even though four of the five calls succeeded.

The `POST /predict` is the exception, wrapped separately (`:251-254`) so a
missing model leaves `latest_prediction = None` and the rest still renders.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `GATEWAY_URL` | `http://localhost:8000`; `http://gateway:8000` in compose | `:15`. |

The 1000 ms interval is a literal at `:122`.

### How it is proven
`reports/as_benchmarks.json` → `dashboard_update_latency_ms` and
`reports/attack_chain_results.json` → `tc09_dashboard_within_1s: true`, measured
against the running stack by `scripts/attack_chain_demo.py`.
`services/monitor/tests/test_benchmarks.py :: test_tc09_detection_is_queryable_within_one_second :364`
covers the Monitor-side half.

---

## J2 — Token minting in the dashboard

> **Development-only affordance, flagged here.**

### What happens
The dashboard signs its **own** `admin` / `enterprise` JWT, in-process, using
the shared `JWT_SECRET`, and sends it as a bearer token to the gateway.

```python
# services/dashboard/app.py:20-29
def make_dashboard_token() -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "dashboard",
        "role": "admin",
        "tier": "enterprise",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=2)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
```

### Why it happens

**Why this is development-only.**
It bypasses `POST /auth/token` entirely — which means it bypasses **both** of
that endpoint's guards (**B7**): `ALLOW_DEV_TOKENS=false` does not stop it, and
the `X-Bootstrap-Secret` requirement does not apply. A deployment that carefully
switched off dev tokens still has a container minting `admin` credentials.

It requires the dashboard to **hold the signing secret**. `docker-compose.yml:180`
passes `JWT_SECRET` into the dashboard for exactly this. So the secret lives in
two containers, and compromising the dashboard — a Streamlit app rendering
unsanitised `unsafe_allow_html` strings from event data — yields the ability to
forge any token for any role.

And the role is **`admin`**, the highest: it can reach `/response/terminate`,
`/response/isolate` and `/response/recover` (**B3**). The dashboard only *reads*,
plus one `POST /predict` — so it holds far more privilege than it uses. There is
no `require_role` narrower than `admin` that would still allow `POST /predict`
(that needs `admin` or `enterprise`), but `enterprise` alone would suffice and
would not reach response actions.

The correct arrangement is a service account with a scoped role, issued by the
identity management that `/auth/token` is a placeholder for. `APPROACH.md:638`
puts *"Real identity management"* in Semester 2.

### Technology
`python-jose`, the same library and algorithm the gateway verifies with
(`services/gateway/auth.py:9`). Symmetric HS256 means the verifier's key is the
signer's key — which is precisely why sharing it is the problem.

Two-hour expiry, re-minted on **every refresh** (`:184`), so expiry never
actually occurs.

### Where in the code
`services/dashboard/app.py :: make_dashboard_token() :20-29`, called at `:184`.
Secrets read at `:16-17`. Compose wiring at `docker-compose.yml:180-181`.

`scripts/start_monitor.py:13-27` does the same thing with the secret **hardcoded
in the script** — `JWT_SECRET = "dev-only-change-me"  # matches docker-compose.yml's default`.
That is a third minter, and it is a script rather than a service.

### Data in / data out
Out: a signed JWT with five claims, sent as `Authorization: Bearer <jwt>`
(`:35`, `:46`).

### Failure mode
If `JWT_SECRET` differs between dashboard and gateway, **every** call 401s and
`st.stop()` blanks the page with `Gateway data unavailable: 401 Client Error`.
The message does not say the secrets disagree, which is the most likely cause.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `JWT_SECRET` | `dev-only-change-me` | **Must match the gateway's.** |
| `JWT_ALGORITHM` | `HS256` | Likewise. |

### How it is proven
Not covered by any test — there is no dashboard test suite. The mechanism is
exercised end-to-end by `scripts/attack_chain_demo.py`, which drives the gateway
and dashboard only, and `reports/attack_chain_results.json` records
`tc09_dashboard_within_1s: true`. That absence of unit coverage is listed in
§N.3.

---

## J3 — The panels, and which endpoint feeds each

### What happens
Nine rendered regions, from six calls.

| Panel | Fed by | Line |
|---|---|---|
| Status banner (Threat Detected / System Secure) | `/monitor/events` + `/predict` | `:289-303` |
| End-to-End Pipeline (4 tiles) | `/health`, `/predict`, `/ledger/entries` | `:305-328` |
| Overview metrics (5) | `/health`, `/monitor/status` | `:330-335` |
| **Current Event Under Review** + adjudication table | `/monitor/events` | `:339-382` |
| **Model Decision** + importance bar chart | `/predict` | `:384-404` |
| **Entropy Trend** line chart with a 7.5 threshold line | `/monitor/events` | `:408-432` |
| **Ledger Evidence** | `/ledger/entries` | `:434-448` |
| **Service Health** table | `/health` | `:450-484` |
| **Recent File Events** table + governance counts | `/monitor/events` | `:488-527` |
| **Model Quality** | `/model/metrics` | `:529-541` |

#### Chain verification — **not implemented**

> **The specified table of contents lists "ledger evidence and chain
> verification" as a panel. There is no chain-verification panel.**
>
> Evidence: `grep -n "verify\|chain" services/dashboard/app.py` returns **no
> matches**, run in this session. The dashboard never calls `/ledger/verify`.
> The Ledger Evidence panel (`:434-448`) shows the latest block's id, its
> current and previous hashes truncated by `short_hash()`, and a
> `tamper_proof` field — which is a **constant `True`** stamped on every entry
> by `services/ledger/main.py:150`, not a verification result.
>
> `FLOW.md:506-507` also claims the panel exists. Both are wrong. An operator
> cannot verify the chain from the dashboard; they must call
> `GET /ledger/verify` themselves.

That matters more than a missing widget: `tamper_proof: true` displayed next to
a hash **looks like** a verification result and is not one. A tampered chain
would render identically.

### Why it happens

**Why the panels are shaped this way.**
Two panels are fixes for specific defects, and both comments are worth having.

**The banner scores the file that was actually seen**, not the reference
document's illustrative constants:

```python
# services/dashboard/app.py:203-208
    # Every value here is read off the event the Monitor actually measured.
    # These used to be the reference document's illustrative constants, which
    # meant the banner was scoring a file that did not exist: magic_bytes pinned
    # to 4D5A held has_container_header - the model's highest-importance feature
    # - at 0 for everything, so a ZIP the Monitor had correctly cleared as
    # benign_compressed could still be rendered as a threat.
```

**The banner reports what the *system* decided**, applying the same floor rule
as `pipeline.effective_threat_level` (**F8**):

```python
# services/dashboard/app.py:262-268
# The banner reports what the *system* decided, which is the Monitor's verdict
# and the model's score together - the same rule services/monitor/pipeline.py
# applies when it decides whether to fire a response. Showing only the model
# score made the banner disagree with the system standing behind it: the
# behavioural classifier is not confident on ciphertext under about 40KB, so a
# small file encrypted in place read "System Secure" on screen while the
# Monitor had already flagged it and the Response engine had acted on it.
```

**The Service Health panel** shows whatever each service reports about itself,
rather than a hardcoded field:

```python
# services/dashboard/app.py:460-464
    This column used to read `service_data.get("placeholder", name != "gateway")`.
    No backend /health returns a `placeholder` key, so the default always won and
    the dashboard labelled monitor, ml_engine, ledger and response as
    placeholders on every load - contradicting the README, and on screen during
    the demo. The services do report real detail; this shows that instead.
```

### Technology
Streamlit for layout, `pandas.DataFrame` for tables, `plotly.express` /
`plotly.graph_objects` for the two charts, and raw HTML through
`unsafe_allow_html=True` for the banner and chips.

**The banner interpolates event fields — including `file_path` — into HTML with
`unsafe_allow_html=True`** (`:289-303`). A filename containing markup is
rendered as markup. Nothing escapes it, and an attacker who can write a file
into the watched tree controls that string. That is a genuine stored-XSS
surface and nothing else names it.

### Where in the code
`services/dashboard/app.py:181-541`.

### Data in / data out
The `POST /predict` payload deliberately forwards **measured** statistics rather
than letting `features_to_vector` interpolate them (**F5**):

```python
# services/dashboard/app.py:224-228
            # The measured statistics, forwarded rather than left to be
            # interpolated. Omitting them makes features_to_vector estimate them
            # from entropy, which is what rendered a legitimate ZIP as a threat:
            # measured and estimated byte statistics diverge most on exactly the
            # compressed-versus-encrypted case the banner exists to tell apart.
```

and it sends `container_valid` with **no default**, so an older event arrives as
`null` (*not checked*) rather than `False` (*checked and forged*) — the same
reasoning as `_structural_validity` (**F5**).

### Failure mode
`st.stop()` on any fetch failure (**J1**). The `/predict` call is separately
wrapped.

### Configuration
`GATEWAY_URL`, `JWT_SECRET`, `JWT_ALGORITHM`.

### How it is proven
`reports/pipeline_governance.json` → `dashboard` is the only automated evidence,
and it works by **lifting the three governance functions out of the file by AST
and executing them** — so it proves those three, not the panels.
`reports/attack_chain_results.json` → `tc09_dashboard_within_1s: true` proves
the round trip.

---

## J4 — `GOVERNANCE_OUTCOMES` / `governance_outcome()` / `governance_chip()`

### What happens
Three labels, one lookup function, one renderer. The outcome is read from the
adjudication record on the event and **never inferred from `suspicious`**.

```python
# services/dashboard/app.py:72-87
# The three outcomes an operator rule can have, and how each reads on screen.
# P5.1 found this vocabulary absent from the dashboard entirely: an alert that a
# whitelist had cancelled and an alert that was never raised looked identical
# here, which is the one distinction the governance layer exists to make.
#
#   cancelled   a rule matched and was expensive enough to fake that it was
#               allowed to remove the alert. The detection happened.
#   attenuated  a rule matched and was outranked. The alert stands, and the
#               operator should see that their rule was consulted and lost.
#   deferred    no verdict was reached now - an unreadable file, a first
#               sighting with no entropy history. Not a benign finding.
GOVERNANCE_OUTCOMES = {
    "cancelled": ("Cancelled", "#f59e0b", "an operator rule removed this alert"),
    "attenuated": ("Attenuated", "#38bdf8", "a rule matched and was outranked; the alert stands"),
    "deferred": ("Deferred", "#a78bfa", "no verdict was reached on this event"),
}
```

### Why it happens

**Why a cancelled alert and a benign file both report `suspicious: false`.**

This is the crux, and it follows from **E2**. `handle_event` computes:

```python
# services/monitor/app.py:495
        "suspicious": verdict["suspicious"] and suppression is None,
```

So `event["suspicious"]` is `False` in **two completely different situations**:

1. the detector found nothing — `verdict["suspicious"]` was `False`;
2. the detector found encryption **and an operator rule cancelled it** —
   `verdict["suspicious"]` was `True` and `suppression` was not `None`.

On that field alone the two are identical. The distinction lives in
`event["admissibility"]`, which is present only in case 2 — and the detector's
own answer is preserved separately in `verdict` and `reason`
(`services/monitor/app.py:491-494`).

Hence:

```python
# services/dashboard/app.py:90-103
def governance_outcome(event: dict) -> str | None:
    """`cancelled`, `attenuated`, `deferred`, or None when no rule was involved.

    Read from the adjudication record the Monitor puts on the event, never
    inferred from `suspicious` - a cancelled alert and a benign file both report
    `suspicious: false`, and telling them apart from that field is exactly the
    mistake this function exists to stop.
    """
    adjudication = event.get("admissibility")
    if isinstance(adjudication, dict) and adjudication.get("outcome"):
        return adjudication["outcome"]
    if event.get("verdict") in {"unreadable", "deferred"}:
        return "deferred"
    return None
```

The `isinstance` check matters: `admissibility` is `None` on an ungoverned
event, and `None.get` would raise inside a page that re-renders every second.

**And the banner reads it, so a cancelled alert does not say "System Secure":**

```python
# services/dashboard/app.py:270-273
# A cancelled alert reads `suspicious: false`, so the banner would call it
# "System Secure" and say nothing about the detection an operator rule removed.
# The outcome is read from the adjudication record instead.
latest_outcome = governance_outcome(latest_event)
```

### Technology
A dict of `(label, colour, meaning)` tuples plus an inline-styled `<span>` chip:

```python
# services/dashboard/app.py:106-114
def governance_chip(outcome: str | None) -> str:
    if outcome not in GOVERNANCE_OUTCOMES:
        return ""
    label, colour, _ = GOVERNANCE_OUTCOMES[outcome]
    return (
        f'<span style="background:{colour}22;color:{colour};border:1px solid {colour}66;'
        f'border-radius:6px;padding:2px 8px;font-size:0.78rem;font-weight:600;">'
        f"{label}</span>"
    )
```

Three visually distinct colours — amber, sky, violet — none of which is the
red/green the banner uses, so a governance outcome never reads as a verdict.

### Where in the code
`services/dashboard/app.py:83-114`. Surfaced in three places: the banner
(`:296`), the current-event panel **with both costs** (`:358-380`), and a
`Governance` column on the recent-events table plus a count caption
(`:504-525`).

The adjudication table shows both costs deliberately:

```python
# services/dashboard/app.py:354-357
        # The adjudication, in full, when a rule was involved. Both costs are
        # shown because the outcome is a comparison between them and an operator
        # who can only see the verdict cannot tell whether their rule won on
        # merit or on a tie.
```

Seven rows: rule, matched value, signal it would cancel, cost to forge, cost to
avoid, outcome, and the full reason sentence.

### Data in / data out
In: an event dict. Out: `"cancelled"`, `"attenuated"`, `"deferred"` or `None`;
`""` or an HTML span.

### Failure mode
`deferred` is inferred from `verdict in {"unreadable", "deferred"}` — and under
the **default** `legacy` policy the `deferred` verdict never fires (**C12.5**).
So on a stock deployment the Deferred chip appears only for `unreadable` files.

The `Governance` column reads `"-"` for `None`
(`GOVERNANCE_OUTCOMES.get(..., ("-",))[0]`), so an ungoverned event is visually
distinct from all three outcomes.

### Configuration
n/a.

### How it is proven
`reports/pipeline_governance.json` → `dashboard`, and its method is the reason
it counts: *"GOVERNANCE_OUTCOMES, governance_outcome and governance_chip lifted
from services/dashboard/app.py by AST and executed"* — the real functions, not a
reimplementation. Results:

| Check | Result |
|---|---|
| `surfaces_distinctly` | **true** |
| `outcome_read_back` | `cancelled → "cancelled"`, `attenuated → "attenuated"`, `deferred → "deferred"`, `no_rule_applied → null` |
| `labels_are_distinct` | **true** |
| `chips_render` | true for all three |
| `cancelled_is_not_read_from_suspicious` | **true** |

That last row is the assertion this whole step exists for, and it is gate 6 of
the six in `reports/pipeline_governance.json` → `gates`, all of which pass.

---

# Part K — Training and offline analysis (`src/`)

## K1 — `fetch_ember_subset.py`: shard selection, resume, retries

### What happens
Downloads only the EMBER-2018 shards that hold the classes needed, rather than
streaming the whole dataset, and writes a balanced parquet.

### Why it happens
```python
# src/fetch_ember_subset.py:1-6
"""Fetch a balanced EMBER-2018 subset and build the training parquet - NI.

`download_ember.py` streams the whole dataset through the `datasets` library to
collect 25k of each class. That works, but it pulls far more than it keeps: the
shards are label-ordered, so the stream walks ~28GB of JSONL to fill both
buckets. This fetches only the shards that hold the classes we need.
```

**Shard selection is empirical**, not documented upstream:

```python
# src/fetch_ember_subset.py:31-36
# Probed from the published shard order: label 0 lives in the low shards, label
# 1 around 200-300, and -1 (unlabeled, discarded) is scattered through the rest.
# Shards near 100 straddle the 0/1 boundary and yield under half a shard of
# label 1, so the denser ones are listed first.
BENIGN_SHARDS = [1, 2, 3, 4, 5, 6, 7, 8]
MALICIOUS_SHARDS = [200, 250, 300, 201, 251, 301, 202, 252, 302, 100, 203, 253]
```

**Retries exist because the transfer actually failed:** *"HuggingFace closed the
connection part-way through more than once over a ~70MB body, so a single
urlretrieve is not enough to get through a dozen"*.

### Technology
`urllib.request` against HuggingFace's resolve endpoint, `RETRIES = 4`, resume
by checking for an already-downloaded shard on disk.

### Where in the code
`src/fetch_ember_subset.py`, 128 lines. `BASE` at `:27`, shards at `:35-36`,
`RETRIES` at `:38`.

### Data in / data out
In: `--per-class N`. Out: `data/ember_subset/ember_subset.parquet` with the
`{x, label}` shape `train_ember_model.py` expects.

### Failure mode
Shard indices are **empirically probed**, so a change to the published dataset
layout silently yields the wrong classes or too few rows. Nothing validates the
class balance after the fetch — `src/train_ember_model.py` does that
downstream.

### Configuration
`--per-class`. No environment variables.

### How it is proven
`reports/eda_datasets.json` → `datasets.EMBER` measures the result:
**50,000 samples, 2,381 features, class balance 25,000 / 25,000 (ratio 1.0),
50,000 unique SHA-256 values (no duplicates)**, `appeared_range`
`["2006-12", "2018-04"]`.

---

## K2 — `train_ember_model.py`: the static-PE classifier

### What happens
Loads the parquet, splits 70/15/15 stratified with `random_state=42`, fits an
XGBoost classifier, evaluates on the held-out 15%, and writes
`models/xgboost_model.pkl` and `reports/model_metrics.json`.

### Why it happens
This is the **primary** classifier — the one §3.4.2 names as the ML Engine's
model, and the one the `ember_vector` path serves (**F3**). EMBER ships its 2381
features precomputed, so this script's job is entirely fit-and-evaluate: there
is no feature engineering to do, which is why the interesting decisions are the
split, the seed and the class weighting rather than the model.

### Technology
XGBoost with hand-picked constants — `n_estimators=300, max_depth=6,
learning_rate=0.1` — which is exactly what **K4** was written to test.
`scale_pos_weight` is the class-imbalance mitigation, and it computes to ~1.0 on
a balanced corpus (**K2** note below).

### Where in the code
`src/train_ember_model.py`, 158 lines. Path resolution at `:30-46` accepts either
subset builder's output (`ember_subset.parquet` or `ember_50k.parquet`).

### Data in / data out
In: the parquet. Out: the pickle and the metrics JSON.

**The measured split and accuracy, from `reports/model_metrics.json`:**

| Field | Value |
|---|---|
| `accuracy` | **0.9577** |
| `precision` | 0.9625 |
| `recall` | 0.9525 |
| `f1_score` | 0.9575 |
| `roc_auc` | 0.9923 |
| `train_samples` | 35,000 |
| `val_samples` | 7,500 |
| `test_samples` | 7,500 |
| `total_samples` | 50,000 |
| `class_balance` | 25,000 / 25,000 |
| `features` | 2,381 |
| `trained_at` | 2026-08-12T14:59:23Z |

**SMOTE is deliberately absent**, and `APPROACH.md:614-620` gives the
measurement that decides it:

> p. 40 prescribes "SMOTE oversampling + class weights in XGBoost" … Only the
> class weights are here. The reason is that the condition the mitigation
> addresses does not arise: the training set is 25,000 benign and 25,000
> malicious, exactly balanced, so synthetic minority oversampling has no
> minority to oversample and `scale_pos_weight` computes to ~1.0. Implementing
> it would be a no-op that looked like a safeguard.

`reports/smote_comparison.json` runs the comparison anyway on a **different,
imbalanced** corpus (2,626 Windows samples, 469 benign / 2,157 ransomware, ratio
0.2174) and finds SMOTE **lowers** accuracy 0.8816 → 0.8716 while raising ROC
AUC 0.9412 → 0.9546 — and, more tellingly, leave-one-source-out accuracy is
**0.0015 without and 0.0091 with**, i.e. near zero either way. That corpus does
not generalise across sources, which is a finding about the corpus, not the
resampling.

### Failure mode
The 15% validation split is fitted-on-nothing — it is carved out and, in this
script, not used for early stopping. **K4** uses the training split only and
leaves the test split untouched, which is the stricter discipline.

### Configuration
n/a — paths are relative to the script.

### How it is proven
`reports/model_metrics.json`, and the comparison baseline in
`reports/baseline_comparison.json`: a Random Forest on the identical split
reaches **0.9389** accuracy / 0.9859 ROC AUC, against XGBoost's 0.9577 / 0.9923
(**K7**).

---

## K3 — `train_behavioral_model.py`: the corpus, and the labelling rule

### What happens
Builds a corpus procedurally, computes each sample's features **using the
Monitor's own code**, fits an XGBoost classifier on the eleven columns, and
writes `models/behavioral_model.pkl` and
`reports/behavioral_model_metrics.json`.

### Why it happens
The EMBER model cannot score the Monitor's feature dict — different feature
space, different dimensionality — so the `features` path returned **501** and
the Monitor → ML hop did not work at all
(`services/ml-engine/app.py:15`). This trains the model that closes it.

#### The corpus is **synthetic** — a correction

> **`FLOW.md:517` and the commissioning brief both say the corpus is "real files
> plus the same content AES-encrypted". The code says that was wrong, in its own
> docstring, by name.**

```python
# src/train_behavioral_model.py:15-37
What the corpus is, stated plainly
----------------------------------
It is **synthetic and procedurally generated**. Nothing in it is a real
photograph, document, recording or ransomware artefact. The previous version of
this docstring claimed "real archives, images, PDFs and documents for the benign
class, and the same content actually AES-encrypted for the malicious class", and
all three parts of that were wrong: there is no AES anywhere (the malicious
samples are `os.urandom`), the malicious samples are not encrypted copies of the
benign ones, and several of the "images" were a magic number followed by random
bytes.

That last one was not only inaccurate, it made the corpus **self-contradictory**.
`photo_N.png` was `\\x89PNG\\r\\n\\x1a\\n` + `os.urandom` and labelled benign;
`spoofed_N.png` was the same construction labelled ransomware. The two classes
were the same distribution with opposite labels, so no model could separate them
and none should have been able to. Measured per-kind accuracy on the model that
resulted: `spoofed` 15.2%, dragging `archive` to 66.7% and `clip` to 80%.

The fix is not to drop a class. It is to make the benign files genuinely be the
format they claim - real deflate streams, real CRCs, real marker chains, a real
cross-reference table - so that `container_structurally_valid` has something to
separate them by. scripts/synthetic_corpus.py builds them; the forgeries stay
exactly as they were. The pair is the experiment.
```

**The corpus was self-contradictory**: two classes with the same distribution
and opposite labels. `spoofed` scored 15.2%. The fix was to make the benign
files *genuinely be* the format they claim, so
`container_structurally_valid` — the model's highest-importance column at
0.3750 — has something real to separate them by.

#### The labelling rule
**Labels come from how each file was produced, not from an entropy rule**
(`src/train_behavioral_model.py:218`: *"One sample of every kind per iteration,
labelled by how it was produced."*).

**Why that means the model may legitimately disagree with the Monitor.** The
Monitor's `classify` is a threshold cascade; the model is fitted on production
provenance. A file produced by the encryptor path is labelled ransomware **even
if its entropy is below 7.5** — so the model can learn to flag something
`classify` calls benign. Conversely a genuine bzip2 of prose at 7.87 bits/byte
is labelled benign, so the model can learn to clear something a pure entropy
rule would flag.

That is the *point*: two detectors trained on two different definitions
disagreeing is information, not error. It is also why `effective_threat_level`
takes the **maximum** rather than trusting either (**F8**).

#### Why the features are computed by the Monitor's own code
```python
# src/train_behavioral_model.py:39-48
Why the features are computed by the Monitor's own code
-------------------------------------------------------
`detection.measure` and `containers.container_status` are imported from
services/monitor rather than reimplemented here. A second implementation of
"what is this file's block-entropy profile" is precisely how a training corpus
and a detector end up disagreeing about the same file, and the model is then
scoring columns that mean something slightly different from the ones it was
fitted on. The service-side mapping from a request dict to this vector lives in
services/ml-engine/features.py and has to be kept in step with FEATURE_NAMES
below - it is checked by test_feature_contract in the ml-engine suite.
```

`sys.path.insert` at `:81-82` then `from detection import ... measure` at `:86`.

### Technology
XGBoost again, but the notable choice is what computes the features: the
Monitor's own `detection.measure` and `containers.container_status`, imported
across the repository boundary via `sys.path.insert`
(`src/train_behavioral_model.py:81-86`), rather than reimplemented. The corpus
itself is built by `scripts/synthetic_corpus.py`.

### Where in the code
`src/train_behavioral_model.py`, 405 lines. `FEATURE_NAMES` at `:88-89`,
`build_corpus()` at `:217`, `per_kind_accuracy()` at `:309`, `main()` at `:328`.

### Data in / data out
Out: the pickle plus `reports/behavioral_model_metrics.json` carrying
`feature_names`, `feature_importance`, and `per_kind_accuracy`.

**Measured, 870 held out:** accuracy **0.9954**, precision **1.0000**, recall
0.9917, F1 0.9958, ROC AUC 0.9999.

**Per-kind accuracy** names the weak classes: `partial` **0.96** (25 samples),
`victim` **0.9885** (261); all fifteen other kinds at **1.00**.

### Failure mode
**The headline row is an in-distribution split of a self-generated corpus, and
is reported as such.** `APPROACH.md:944-947`:

> The behavioural row is an in-distribution split of a self-generated corpus and
> is reported as such — see §3.1. The held-out evidence for that model's problem
> is the simulator sweep, not this row.

0.9954 on a corpus you generated is a statement about the generator's
separability, not about ransomware. The out-of-distribution evidence is
`reports/simulator_families.json` — **13 of 13 families detected** — and that is
the Monitor's heuristic, not the model.

### Configuration
n/a.

### How it is proven
`services/ml-engine/tests/test_tc20_corpus_labels.py` (133 lines) **rebuilds the
training corpus from its seed** and asserts the labelling rule — one of the two
ml-engine tests that do not skip in CI.
`services/ml-engine/tests/test_feature_contract.py :: test_the_recorded_feature_names_match_features_py_exactly :92`
keeps the two `FEATURE_NAMES` lists in step.

---

## K4 — `tune_ember_model.py`: search grid, CV, and fold-level variance

### What happens
A randomised hyperparameter search over a stated 2,592-point grid, 5-fold
stratified CV, selecting on F1, scoring the **incumbent** hand-picked
configuration on the identical folds.

### Why it happens

**Four design decisions, each a defence against a specific way of overstating a result.**
```python
# src/tune_ember_model.py:11-25
Design, and why
---------------
* **The search runs on the training split only.** The 15% test split is not
  touched here at all. Selecting on data that later reports the headline number
  is how a tuned model comes out looking better than it is.
* **Randomised, not exhaustive.** The stated grid below has 2,592 combinations.
  One fit on 35,000 x 2,381 takes ~35s measured on this machine, so exhaustive
  5-fold search is ~63 days. `--iterations` samples from that grid instead; the
  grid is stated in full so the sampling frame is visible.
* **The incumbent is scored on the identical folds.** A search that only reports
  its winner cannot show the winner is an improvement. The hand-picked
  configuration is evaluated as one more candidate, so the comparison is
  like-for-like.
* **Fold-level variance is reported, not just the mean.** A mean F1 that hides
  a 3-point spread across folds is a different claim from one that does not.
```

Each is a defence against a specific way of overstating a result.

### Technology
`sklearn.model_selection.ParameterSampler` + `StratifiedKFold`.

### Where in the code
`src/tune_ember_model.py`, 224 lines.

### Data in / data out
**The grid, from `reports/hyperparameter_search.json`:**

| Parameter | Values |
|---|---|
| `max_depth` | 4, 6, 8, 10 |
| `learning_rate` | 0.03, 0.05, 0.1, 0.2 |
| `n_estimators` | 200, 300, 500 |
| `subsample` | 0.6, 0.8, 1.0 |
| `colsample_bytree` | 0.6, 0.8, 1.0 |
| `min_child_weight` | 1, 3, 5 |
| `reg_lambda` | 1.0, 3.0 |

**Grid size 2,592; 12 configurations sampled; 5 folds; seed 42; selection metric
F1; 35,000 rows × 2,381 features.**

**The result, and the fold-level variance:**

| | Incumbent | Best sampled |
|---|---|---|
| params | `depth 6, lr 0.1, n 300, sub 0.8, col 0.8, mcw 1, λ 1.0` | `depth 10, lr 0.2, n 500, sub 1.0, col 0.6, mcw 5, λ 1.0` |
| CV seconds | 321.3 | 589.9 |
| **F1 mean** | 0.954719 | **0.957054** |
| F1 std across folds | **0.000404** | 0.001027 |
| F1 min / max | 0.95409 / 0.95533 | 0.95516 / 0.95824 |
| ROC AUC mean | 0.99157 | 0.99227 |

`improvement_over_incumbent`: **0.002335**.
`improvement_exceeds_incumbent_fold_std`: **true** — 0.002335 against an
incumbent fold std of 0.000404, so the improvement is about **5.8×** the
fold-level noise. That comparison is exactly what the fourth design decision
exists to enable, and it is why the improvement can be called real rather than
noise. It also costs **1.8× the training time**.

### Failure mode
12 of 2,592 is **0.46%** of the grid. The sampling frame is stated so the reader
can judge that; the winner is the best of twelve, not the best available.

### Configuration
`--iterations`, `--folds`. Seed fixed at 42.

### How it is proven
`reports/hyperparameter_search.json` records every one of the 13 evaluations
(12 sampled + incumbent) with per-fold F1, ROC AUC, accuracy, precision and
recall — so the variance claim is checkable rather than asserted.

---

## K5 — `analyze_behavioral_signals.py`: RanSAP + CLEAR EDA

### What happens
Loads RanSAP I/O traces (a WannaCry run and a Firefox run) and CLEAR behavioural
logs, characterises entropy differences, compares write rates, and summarises the
CLEAR **WAR / RAR / RAW / WAW** access-pattern fingerprint.

### Why it happens
```python
# src/analyze_behavioral_signals.py:6-14 (abridged)
Analyzes the RanSAP (I/O traces) and CLEAR (behavioral) datasets to:
 - characterize entropy differences between ransomware and benign I/O
 - calibrate the entropy detection threshold used by the Monitor Service
 - summarize behavioral (WAR/RAR/RAW/WAW) patterns from CLEAR

NOTE: These logs are continuous single-process traces (one WannaCry run,
one Firefox run) rather than per-sample rows like EMBER. They are NOT
merged into the EMBER feature matrix for training the XGBoost classifier -
they're used to calibrate thresholds and produce the demonstration evidence
```

#### The WAR/RAR/RAW/WAW fingerprint
Four access-ordering counters: **W**rite-**A**fter-**R**ead,
**R**ead-**A**fter-**R**ead, **R**ead-**A**fter-**W**rite,
**W**rite-**A**fter-**W**rite. From `reports/eda_datasets.json` →
`CLEAR.access_pattern_means_by_label`:

| Label | WAR | RAR | RAW | WAW |
|---|---|---|---|---|
| **0 (benign)** | 0.1074 | **9.4206** | 1.0201 | 2.6130 |
| **1 (ransomware)** | 0.0000 | **0.0000** | 0.0018 | **14.3363** |

**That is the fingerprint, and it is stark.** Benign I/O re-reads
(RAR 9.42); ransomware never does (RAR 0.00) and overwrites repeatedly
(WAW 14.34 against 2.61). Ransomware reads a file once, encrypts, and writes —
so there is nothing to re-read.

### Technology
`pandas` over CSV; `matplotlib` for the figures.

### Where in the code
`src/analyze_behavioral_signals.py`, 120 lines. Column definitions at `:33-34`.

### Data in / data out
In: `data/ransap_logs/**`, `data/clear_io/*.csv`. Out:
`reports/behavioral_analysis_summary.txt` and charts.

Scale, from `reports/eda_datasets.json`: RanSAP **668,881** operations total,
the WannaCry write trace **454,596** operations over 93 seconds with **99.99%
of writes exactly 4096 bytes**; CLEAR **1,000** operations, 447 benign / 553
ransomware, across six processes.

### Failure mode
**One WannaCry run and one Firefox run.** `reports/eda_datasets.json` states it:
*"Rows are individual I/O operations from one instrumented run, not per-file
samples. There is no key on which a CLEAR row could be joined to an EMBER row,
so the two corpora train two models rather than one merged feature matrix."*

`APPROACH.md:621-626` records the related divergence: §6.1 describes the training
corpus as EMBER *"augmented with CLEAR behavioral logs"*. It is not — the EMBER
classifier is trained on EMBER alone, and CLEAR informs the exploratory analysis
and the behavioural feature design.

### Configuration
n/a.

### How it is proven
`reports/eda_datasets.json` and `reports/eda_report.md` (120 lines), generated
by `src/eda_datasets.py` (**K7.5**).

---

## K6 — `shap_analysis.py`: offline, and **not** wired into `/predict`

### What happens
Loads the trained EMBER model, computes SHAP values, and groups the 2,381
dimensions by EMBER's named feature ranges.

```python
# src/shap_analysis.py:28-41
# EMBER's 2381-dim vector is a concatenation of named feature groups, in
# this fixed order. Mapping an index to its group makes SHAP output
# interpretable instead of a bare "ember_637".
EMBER_FEATURE_GROUPS = [
    (0, 10, "general_file_info"),
    (10, 72, "header_info"),
    (72, 328, "byte_histogram"),
    (328, 584, "byte_entropy_histogram"),
    (584, 688, "string_info"),
    (688, 1968, "imported_functions"),
    (1968, 2096, "exported_functions"),
    (2096, 2351, "section_info"),
    (2351, 2381, "data_directories"),
]
```

### Why it happens
`/predict` returns XGBoost's global gain (**F7**) — the same top-10 for every
request. That says which columns matter in general and not which drove *this*
alert, and §1.4's "Explainable AI" claim is about the second. SHAP computes
per-sample attributions, so this script is the evidence that the claim is
supportable even though the endpoint does not yet serve it.

#### What it produces
`reports/shap_feature_importance.json` — a top-20 with each feature's group, and
group totals:

| Group | Total SHAP |
|---|---|
| `byte_entropy_histogram` | **3.673** |
| `string_info` | **3.036** |
| `byte_histogram` | 2.870 |
| `imported_functions` | **2.355** |
| `data_directories` | 1.460 |
| `header_info` | 0.845 |
| `general_file_info` | 0.188 |
| `section_info` | 0.173 |
| `exported_functions` | 0.123 |

Top three individual features: `ember_637` (0.804, `string_info`), `ember_2359`
(0.593, `data_directories`), `ember_626` (0.502, `string_info`).

**`imported_functions` at 2.355 is what backs the claim in F6** that PE import
structure *is* scored — by the EMBER model, on the `ember_vector` path.

#### It is offline and not served — explicitly
`FLOW.md:520`: *"SHAP over the EMBER model, grouped by EMBER's named feature
ranges. **Offline; not wired into `/predict`.**"*

`APPROACH.md:635` puts it in the deferred table: *"SHAP served per-prediction |
Table 5.4 puts SHAP analysis in Weeks 17–24. `src/shap_analysis.py` exists and
produces real evidence offline; `/predict` returns XGBoost gain-based
importances, which are **global rather than per-alert**."*

**The difference matters.** `/predict`'s `features_importance` (**F7**) is the
model's global gain — the same top-10 for every request, saying which columns
matter *in general*. SHAP would say which columns drove *this* prediction. Only
the second is an explanation of an alert.

### Technology
The `shap` library, `joblib` for the model, `matplotlib` for the plots. None of
these is in `services/ml-engine/requirements.txt` — the service does not ship
`shap`, which is why serving it would be a real change, not a wiring change.

### Where in the code
`src/shap_analysis.py`, 106 lines. `feature_group()` at `:45`.

### Data in / data out
In: `models/xgboost_model.pkl`, `data/ember_subset/ember_50k.parquet`. Out:
`reports/shap_feature_importance.json` plus plots.

### Failure mode
It reads `ember_50k.parquet` specifically (`:24`), not the `ember_subset.parquet`
that `fetch_ember_subset.py` writes — so a checkout built with the newer fetcher
would need a rename. `train_ember_model.py` accepts either (**K2**); this does
not.

### Configuration
n/a.

### How it is proven
`reports/shap_feature_importance.json` is the artefact. No test asserts it —
it is offline analysis, and its correctness is the `shap` library's.

---

## K7 — `train_baseline_comparison.py` and `validate_ransomware_and_latency.py`

### What happens
Two scripts producing two different kinds of evidence.

**`train_baseline_comparison.py`** fits a Random Forest on the **identical
split** — same `test_size`, same `random_state=42` — so the comparison is
like-for-like:

```python
# src/train_baseline_comparison.py:35-41
# Same split logic/seed as train_ember_model.py so the comparison is apples-to-apples
X_train, X_temp, y_train, y_temp = train_test_split(
    X, y, test_size=0.30, stratify=y, random_state=42
)
X_val, X_test, y_val, y_test = train_test_split(
    X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
)
```

**The baseline it establishes**, from `reports/baseline_comparison.json`:

| Model | Accuracy | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|---|
| Random Forest (200 trees) | 0.9389 | 0.9490 | 0.9277 | 0.9382 | 0.9859 |
| **XGBoost** (`reports/model_metrics.json`) | **0.9577** | **0.9625** | **0.9525** | **0.9575** | **0.9923** |

XGBoost is ahead on all five, by **1.88 points of accuracy** and 1.93 of F1.
That is what the baseline establishes: the gradient-boosting choice is worth
something on this corpus, and by a stated amount.

**`validate_ransomware_and_latency.py`** does two things: filters the malicious
EMBER samples to known ransomware families via avclass and reports metrics on
**that subset specifically**, and benchmarks per-sample inference latency.

```python
# src/validate_ransomware_and_latency.py:6-11
Your doc's title and Chapter 6.4 ("Known Ransomware Simulation") promise
ransomware-specific detection, not just general malware detection. This
script:
  1. Filters the malicious EMBER samples down to known ransomware families
     (via avclass) and reports accuracy/recall on THAT subset specifically.
  2. Benchmarks per-sample inference latency against the <100ms target
```

**What it establishes**, from `reports/ransomware_specific_metrics.json`:
accuracy **0.99934**, precision **1.0**, recall 0.99867,
`ransomware_detection_rate` **0.99867**. The model is markedly better on the
ransomware subset than on general malware (0.9577) — which is the claim the
project's title makes and this is the evidence for it.

Latency, from `reports/latency_benchmark.json`: mean **0.935 ms**, median
0.693 ms, p95 **2.669 ms**, p99 4.439 ms, max 16.846 ms — against a 100 ms
target. And `reports/ni_inference_benchmark.json` gives the served figure:
end-to-end mean **1.097 ms**, p95 1.314 ms over 60 samples, model-only 0.536 ms.

### Why it happens
A headline accuracy with nothing to compare it against is not a result. The
Random Forest establishes what a reasonable alternative achieves on the
identical split, and the ransomware-specific script establishes that the model
is good at the thing the project's title claims rather than at general malware.

### Technology
`sklearn.ensemble.RandomForestClassifier` (200 trees) for the baseline;
`time.perf_counter` around `model.predict` for the latency benchmark; `avclass`
family labels carried in the EMBER parquet for the ransomware filter.

### Where in the code
`src/train_baseline_comparison.py`, 86 lines — split at `:35-42`, forest at
`:44`. `src/validate_ransomware_and_latency.py`, 129 lines — family list at
`:33-37`.

### Data in / data out
In: `data/ember_subset/ember_50k.parquet` and `models/xgboost_model.pkl`.
Out: `reports/baseline_comparison.json`,
`reports/ransomware_specific_metrics.json`, `reports/latency_benchmark.json`.

### Failure mode
The family list is **hand-maintained and the script says so**:

```python
# src/validate_ransomware_and_latency.py:32-37
# Known ransomware family names as they commonly appear in avclass output.
# EDIT THIS LIST after checking what ransomware families actually show up
# in your avclass value_counts (wannacry is confirmed present; add others
# you see - e.g. locky, cerber, ryuk, cryptolocker, teslacrypt, petya, gandcrab).
RANSOMWARE_FAMILIES = ["wannacry", "locky", "cerber", "ryuk", "cryptolocker",
                       "teslacrypt", "petya", "gandcrab", "sodinokibi", "revil"]
```

So the "ransomware subset" is whatever those ten strings match. A family present
in the data but absent from the list is scored as general malware, and the
0.99934 figure is over a subset the analyst chose. That is stated in the script
and worth restating here.

### Configuration
n/a.

### How it is proven
The three report files named above.

---

## K7.5 — `eda_datasets.py` and `train_io_behavior_model.py` *(addition)*

> **Two `src/` modules the specified table of contents does not list.**

### What happens
**`src/eda_datasets.py`** (434 lines) is the generator behind
`reports/eda_datasets.json` and `reports/eda_report.md`. It measures all three
datasets — EMBER, CLEAR and RanSAP — and writes the numbers **K1** and **K5**
quote. `reports/eda_report.md:1-6` names its deliverable: Table 5.4, Weeks 1–4,
*"Dataset acquisition (EMBER, CLEAR, RanSAP), exploratory data analysis, feature
understanding"*, success criterion *"Dataset characteristics documented"*.

**`src/train_io_behavior_model.py`** (628 lines) trains a **third** model —
`models/io_behavior_model.pkl` — over I/O operation windows from CLEAR and
RanSAP. `reports/eda_datasets.json` names both corpora's role as *"training
input — the I/O behaviour classifier (models/io_behavior_model.pkl)"*.

### Why it happens

**Why they matter to this document.**
Because the system has **three** models, not two, and only two are served.
`services/ml-engine/app.py` loads `_ember_model` and `_behavioral_model`
(**F2**) and nothing else. `io_behavior_model.pkl` has **no serving path** — no
route, no loader, no reference anywhere under `services/`.

#### What the third model measures
From `reports/io_behavior_model_metrics.json`: 16 feature names, 8 optional
features, a `deployability` block, a `leave_one_source_out` block, `smote: false`,
and two source datasets. Its features are I/O-window statistics — the
WAR/RAR/RAW/WAW counters of **K5** among them — which no service currently
collects at runtime. Collecting them needs the same eBPF/ETW attribution
**H2** says is out of scope.

So it is a **trained model with no runtime input source**, which is a coherent
piece of offline work and not part of the running system.

### Technology
`pandas` over the three corpora for the EDA; XGBoost over windowed I/O
operations for the third model, with the WAR/RAR/RAW/WAW counters of **K5**
among its sixteen features.

### Where in the code
`src/eda_datasets.py`, `src/train_io_behavior_model.py`.

### Data in / data out
`eda_datasets.py` → `reports/eda_datasets.json`, `reports/eda_report.md`.
`train_io_behavior_model.py` → `models/io_behavior_model.pkl`,
`reports/io_behavior_model_metrics.json`.

### Failure mode
n/a for `eda_datasets.py` — it measures and writes.

For the I/O model, the artefact **declares its own undeployability**, and the
reason is the most useful sentence in any report here —
`reports/io_behavior_model_metrics.json` → `deployability`:

> `"deployable": false` — *"leave-one-source-out accuracy is 0.0015 over only 6
> independent runs, against a held-out temporal score of 0.8816. The gap is the
> finding: with one substantial run per class, removing it removes the entire
> class from the feature space and the model confidently assigns the remaining
> label. That is memorisation of a recording, not learning of a behaviour, so
> this model is a research artefact and is **NOT** wired into the detection
> path."*

**0.8816 held-out versus 0.0015 leave-one-source-out** is the whole story: a
temporal split of one recording measures how well the model remembers that
recording. `reports/smote_comparison.json` reports the same collapse on the
related Windows corpus (0.0015 without SMOTE, 0.0091 with).

### Configuration
n/a.

### How it is proven
`reports/eda_datasets.json`, `reports/eda_report.md`,
`reports/io_behavior_model_metrics.json`. No test suite covers `src/`.
---

# Part L — Evidence, tests and configuration

## L1 — The test map, re-measured

### What happens
Five per-service pytest runs.

### Why it happens
Five processes, not one, and the reason is **L2**. Re-measuring rather than
citing is the point of this step: three documents in this repository record
three different totals, all correct for their own scope, and none of them is
today's.

#### The measurement, run in this session

```bash
for svc in gateway ledger monitor ml-engine response; do (cd services/$svc && python -m pytest -q); done
```

Executed on **9 September 2026**, branch `main` at commit `92219fa`, Python
3.13.9, Windows 11 build 26200:

| Suite | Passed | Skipped | Failed | Seconds |
|---|---|---|---|---|
| `services/gateway/tests/` | **86** | 0 | 0 | 4.84 |
| `services/ledger/tests/` | **67** | 0 | 0 | 15.87 |
| `services/monitor/tests/` | **382** | 0 | 0 | 63.21 |
| `services/ml-engine/tests/` | **48** | 0 | 0 | 4.10 |
| `services/response/tests/` + `recovery/tests/` | **95** | **2** | 0 | 34.16 |
| **Total** | **678** | **2** | **0** | ~122 |

**678 passed, 2 skipped, 0 failed.** Exit code 0 on all five.

> **Do not copy the number from `FLOW.md`.** `FLOW.md:569-575` records
> 78 / 42 / 224 / 37 / 86 = **467 passed, 2 skipped**, measured on
> `feat/admissibility-governance-novelty-v2` at the Week 24 gate. Every one of
> those five figures is now low. `reports/phase5_baseline.json` →
> `test_suite` records the Week 20 figures (222 / 78 / 42 / 37 / 86 = 465), and
> `.github/workflows/tests.yml` cites **632** from a clean-checkout run on
> 5 September 2026 — which is itself lower than today's 678, because CI's
> ml-engine job skips 18 model-gated tests that ran here.
>
> Three different, all-correct numbers for three different scopes. Recorded in
> §N.2.

**The skips, identified by running `pytest -q -rs`:**

```
SKIPPED [1] tests\test_actions.py:91: SIGTERM cannot be ignored on Windows; terminate() is TerminateProcess
SKIPPED [1] tests\test_actions.py:100: SIGTERM cannot be ignored on Windows; terminate() is TerminateProcess
```

Both are in `services/response/tests/test_actions.py` — see **L3**.

**Notable content per suite:**

| Suite | Notable |
|---|---|
| gateway | `test_gateway.py` (contract + OpenAPI parity, both directions), `test_authz.py` (roles, token issuance, TC-10 auditing, secret hygiene), `test_benchmarks.py` (API p95), `test_compose_contract.py`, `test_tc25_full_traverse.py` |
| ledger | `test_hash_chain.py` (tamper detection, verification benchmark), `test_api.py`, `test_tamper_sweep.py` |
| monitor | `test_detection.py`, `test_api.py`, `test_benchmarks.py`, `test_suppression.py`, `test_baseline.py`, `test_pe_features.py`, `test_pipeline.py`, `test_claim_matrix.py`, and TC-01, TC-11, TC-13, TC-13b, TC-14…TC-19, TC-22, TC-23 |
| ml-engine | `test_ml_api.py` (both model paths), `test_feature_contract.py`, `test_unscored_features.py`, TC-20, TC-21 |
| response | `test_actions.py` (TC-07), `test_api.py`, `test_tc11_concurrent.py`, TC-24, plus `recovery/tests/` — `test_recovery.py`, `test_vss_manager.py`, `test_integration.py` |

### Technology
`pytest -q` per service directory. Each service has its own `conftest.py`
inserting that service's directory on `sys.path`, which is what makes the flat
imports work — and what makes one combined process impossible (**L2**).

### Where in the code
`services/gateway/tests/`, `services/ledger/tests/`, `services/monitor/tests/`,
`services/ml-engine/tests/`, `services/response/tests/` and
`services/response/recovery/tests/`.

### Data in / data out
In: the five service directories. Out: five exit codes, five pass/skip/fail
counts, and — because `URDS_WRITE_REPORTS` was unset — **no writes to
`reports/`**.

### Failure mode
A wall-clock assertion can fail on a loaded machine without the code being wrong
(**L3**). Two tests in `services/monitor/tests/` are known to do that; both
passed here.

### Configuration
`URDS_WRITE_REPORTS` is unset in this run, so the benchmark tests **measured and
asserted but wrote nothing** to `reports/` (**L4**).

### How it is proven
The command above, and its output, are the proof. `pytest -q` exit code 0 on
each of the five.

---

## L2 — Why the suites must run **per service**

### What happens
One pytest process over `services/` does not work, and cannot be made to without
changing how the containers load.

### Why it happens
Because the container layout decides the import layout, and the import layout
decides the test layout. Inside `services/monitor`'s image the application root
*is* that directory, so the modules must import flat.

#### The flat-module-name collision, concretely
The five services use **flat module names that match their container layout**.
Inside a container, `services/monitor/` *is* the application root, so `app.py`
imports as `app`, and `detection.py` as `detection`. That is why
`services/monitor/app.py:37` reads `import pipeline` and not
`from services.monitor import pipeline`.

The consequence when five such roots are collected in one process:

| Basename | Services that have it |
|---|---|
| `app.py` | monitor, ml-engine, response, dashboard, **and** ledger (a shim) |
| `main.py` | **gateway** and **ledger** |
| `models.py` | gateway and ledger |
| `test_api.py` | ledger, monitor, response |
| `test_tc11_concurrent.py` | monitor, response |
| `conftest.py` | all five |

Python caches modules by name in `sys.modules`. Whichever `services/*/`
directory reaches `sys.path` first wins the name `app`. Every later service then
imports **that** `app` — so `services/response`'s tests exercise
`services/monitor/app.py`, and `services/ledger`'s `main` may be the gateway's.
The failures are not import errors so much as tests asserting against the wrong
module.

**Measured, on 5 September 2026** — both `FLOW.md:605-607` and
`.github/workflows/tests.yml:10-11` record it:

> **19 failed and 113 collection errors in one pass, against 632 passed across
> five per-service runs.**

The 113 collection errors are largely the `test_api.py` / `conftest.py`
basename collisions, which pytest reports before any test runs; the 19 failures
are tests that collected and then asserted against a foreign module.

**Why it cannot simply be fixed:**

> Restructuring the imports so one process works would mean changing how the
> containers themselves load, for no gain a matrix does not already give.
> — `.github/workflows/tests.yml:12-13`

Adding `__init__.py` files and importing as `services.monitor.app` would make one
pytest process work — and would break every `Dockerfile`, because inside the
container there is no `services/` directory above the code. The test layout is a
consequence of the deployment layout, and the deployment layout is the one that
has to be right.

### Technology
`sys.modules` caching by module name, and pytest's rootdir/`conftest.py`
resolution. Neither is configurable around a genuine name collision.

### Where in the code
`.github/workflows/tests.yml:6-13`, `docs/FLOW.md:600-608`, and the flat imports
themselves — e.g. `services/monitor/app.py:37-61`,
`services/ledger/hash_chain.py:19-27`, `services/gateway/main.py:11-24`.

### Data in / data out
n/a — this step is a property of the layout, not a data boundary.

### Failure mode
This *is* the failure mode: 19 failed and 113 collection errors in one pass.
Worse than the count is the shape — tests that collect and then assert against a
foreign module do not obviously look wrong.

### Configuration
n/a — no environment variable changes it. The fix would be a layout change.

### How it is proven
The 19-failed / 113-error measurement, and the fact that the CI matrix
(**L5**) is structured around it.

---

## L3 — The two known-flaky wall-clock tests, and the two skips

### What happens
Two tests skip on Windows, and two more are known to flake under full-suite
load. All four are pre-existing and none is a regression.

### Why it happens
A skip and a flake are different claims. A skip says *this assertion has no
meaning on this platform*; a flake says *this assertion is measuring the machine
as well as the code*. Both need saying, and neither should be quietly rerun
until green.

#### The two skips
```
services/response/tests/test_actions.py:91  — SIGTERM cannot be ignored on Windows; terminate() is TerminateProcess
services/response/tests/test_actions.py:100 — same
```

Both assert a **POSIX guarantee with no Windows equivalent**: that a process
which installs a SIGTERM handler and ignores it survives `terminate()` long
enough to require the SIGKILL escalation (**H4**). On Windows,
`psutil.terminate()` maps to `TerminateProcess`, which **no process can ignore**,
so the escalation path is unreachable and the assertion is meaningless.

`APPROACH.md:947-951`: *"The two skips are correct … A Windows-specific test
covers the same ground."*

These are the two skips in every count in this repository — Week 20's 465, Week
24's 467, and this session's 678.

#### The two flaky tests
`FLOW.md:580-586` names them:

- `services/monitor/tests/test_benchmarks.py :: test_detection_latency_under_100ms :83`
- `services/monitor/tests/test_tc11_concurrent.py :: test_tc11_detection_stays_within_budget_under_load`

**Why pre-existing, and how that was established:** each failed **once across
seven full monitor runs**, each passes **6 of 6 in isolation**, and *"the flake
reproduces with the Phase 6 changes stashed"*. That last clause is the one that
makes it a pre-existing condition rather than a regression — the standard
`APPROACH.md` §7.4 sets, *"A flaky test is a defect, not bad luck"*.

**Why they flake:** both assert a **wall-clock threshold**, so an unrelated test
holding the CPU fails them. They are not measuring the code under test in
isolation; they are measuring the machine.

The load test quantifies the same effect from the other side:
`reports/load_test.json` → `concurrent_detection` shows **36 of 1200 events over
the 100 ms budget** at 16-way concurrency, p95 94.650 ms and p99 110.550 ms. A
wall-clock assertion inside a full suite is sampling that same tail.

**Both passed in this session's run** (382 monitor tests, 0 failed).

### Technology
`pytest.mark.skipif` on `sys.platform` for the two skips; plain wall-clock
assertions for the two flakes.

### Where in the code
`services/response/tests/test_actions.py:91` and `:100`;
`services/monitor/tests/test_benchmarks.py:83`;
`services/monitor/tests/test_tc11_concurrent.py`.

### Data in / data out
n/a — these are test outcomes, not a data boundary.

### Failure mode
The flakes fail the suite without the code having changed. The discipline
`APPROACH.md` §7.4 sets is that this is a defect to be characterised, not
bad luck to be rerun — hence the seven-run and six-of-six measurements, and the
stash test that established it is pre-existing.

### Configuration
n/a.

### How it is proven
The seven-run measurement recorded in `FLOW.md:580-586`, and
`reports/load_test.json` for the mechanism.

---

## L4 — `URDS_WRITE_REPORTS`: measurement always runs, writing is gated

### What happens
Benchmarks and harnesses **always measure and always assert**. Whether they
**write** to `reports/` is gated on `URDS_WRITE_REPORTS=1`.

### Why it happens
```
# docs/FLOW.md:634
| `URDS_WRITE_REPORTS` | *(unset)* | Benchmarks and harnesses always measure and always assert; this gates whether they **write** to `reports/`. Committed evidence is refreshed deliberately, never as a test side effect. |
```

**The separation matters in both directions.**

If measurement were gated, a green suite would prove nothing about performance —
the assertions would be skipped along with the writing. So measurement and
assertion always run: `test_detection_latency_under_100ms` fails on a slow
machine whether or not reports are being written.

If writing were *not* gated, every test run would rewrite committed evidence. A
frozen artefact — `corpus-frozen-week21`, `cost-table-frozen-week20` — pins a
number that a later run must be comparable to. A test that silently replaced it
would destroy the comparison it exists to enable.

CI sets it to empty explicitly, and says why:

```yaml
# .github/workflows/tests.yml:32-36
env:
  # Reports are gated on this. CI measures nothing and must write nothing into
  # reports/: a green run that regenerated an artefact would silently replace
  # something a frozen tag is supposed to pin.
  URDS_WRITE_REPORTS: ""
```

One harness takes the discipline further: `scripts/phase5_baseline.py`'s
`--quick` **refuses to write at all**, so a short run cannot stand in for the
one-hour CPU window Table 5.9 specifies (`FLOW.md:545`).

### Technology
A single environment-variable check at each write site. Measurement and
assertion are unconditional; only the `Path.write_text` is guarded.

### Data in / data out
In: `URDS_WRITE_REPORTS`. Out: either a written JSON artefact under `reports/`,
or nothing — with the assertion having run either way.

### Where in the code
`services/monitor/tests/test_benchmarks.py`, the four other benchmark suites,
and the twelve `scripts/` harnesses. `.github/workflows/tests.yml:33-36`.

### Failure mode
A developer who runs the suite with `URDS_WRITE_REPORTS=1` on a loaded laptop
overwrites committed evidence with numbers from a machine that was doing
something else. Nothing stops that; the gate makes it deliberate rather than
accidental, which is all it claims.

### Configuration
| Variable | Default | Effect |
|---|---|---|
| `URDS_WRITE_REPORTS` | *(unset)* | `1` permits writes to `reports/`. |

### How it is proven
This session's run (**L1**) had it unset, and `git status` remained clean after
678 tests including every benchmark — which is the property demonstrated.

---

## L5 — `.github/workflows/tests.yml`: the matrix and the named acceptance job

### What happens
Two jobs. A **five-service matrix**, one job per service, `fail-fast: false`. And
a separate named job, **`TC-14 … TC-25`**, running Table 9.7's acceptance rows.

### Why it happens
Because a green suite on a developer machine proves less than it looks: those
machines have all five services' requirements installed in one environment. A
per-service matrix from a clean checkout is the only arrangement that can catch
an undeclared dependency, and it caught one on its first run.

#### The matrix, and the per-service `extras`
Each job installs from **that service's own `requirements.txt`**, plus a named
test-only extra:

| Service | `extras` | Why |
|---|---|---|
| gateway | — | |
| ledger | — | |
| monitor | `psutil` | *"Test-only. `test_benchmarks.py` measures CPU and RSS against Table 5.9's targets; nothing the container runs imports psutil."* |
| ml-engine | — | 18 tests `skipif`-gated on `models/behavioral_model.pkl`, which is gitignored |
| response | `watchdog==6.0.0` | test-only; TC-04 loads `services/monitor/app.py` by file location |

**Why per-service installation, and what it caught.** The `watchdog` entry is the
best argument for the whole arrangement:

```yaml
# .github/workflows/tests.yml:66-78
            # Test-only, and the same case as `psutil` above. TC-04's
            # `test_tc04_a_real_detect_encrypt_recover_cycle_verifies` loads
            # `services/monitor/app.py` by file location, because a real
            # detect-encrypt-recover cycle needs the real detector rather than a
            # stand-in for it - and the Monitor imports `watchdog` at module
            # scope. Nothing the Response container runs imports it, so it does
            # not belong in `services/response/requirements.txt`; it belongs
            # here, named as what it is.
            #
            # This is the first thing the first CI run ever found. It passed on
            # every developer machine because those have all five services'
            # requirements installed in one environment, which is exactly the
            # condition the per-service matrix exists to stop hiding.
```

**The first thing CI ever found** was a dependency that every developer machine
had for some other reason.

**Why the ml-engine skips are the honest outcome:**

```yaml
# .github/workflows/tests.yml:57-63
            # ... `models/` is gitignored - a
            # pickle is not a source artefact and does not belong in the tree.
            # They skip in CI and say why, which is the honest outcome: the
            # alternative is training a model in the job and then testing a
            # different model from the one that ships. **TC-20 and TC-21 do not
            # skip** - TC-20 rebuilds the training corpus from its seed and
            # TC-21 reads reports/behavioral_model_metrics.json, which is
            # tracked - so Table 9.7's rows are covered either way.
```

#### The named `TC-14 … TC-25` job
```yaml
# .github/workflows/tests.yml:100-109
  # Table 9.7's acceptance rows, named on their own so a pull request shows at a
  # glance whether they still hold. These same tests run inside the matrix above;
  # this job exists so the answer is a line in the checks list rather than
  # something a reviewer has to go and find in a log.
  #
  # It installs every service's requirements because the rows cross services:
  # TC-25 drives the Monitor's pipeline and the Response service's
  # RecoveryManager in one test, and TC-20 rebuilds the training corpus from
  # `src/train_behavioral_model.py`, which imports both the Monitor's detection
  # module and the scientific stack the ml-engine ships.
```

Six steps, mapping rows to owners:

| Step | Rows | Directory |
|---|---|---|
| AS rows | TC-14 … TC-19 | `services/monitor` |
| NI row | TC-22 | `services/monitor` |
| SI row | TC-23 | `services/monitor` |
| NI rows | TC-20, TC-21 | `services/ml-engine` |
| SI row | TC-24 | `services/response` |
| SH row | TC-25 | `services/gateway` |

This job is the one place that installs **every** service's requirements,
because the rows cross services.

### Technology
`ubuntu-latest`, Python 3.12 with pip caching keyed on each service's
`requirements.txt`. Triggers: `pull_request`, `push` to `main`,
`workflow_dispatch`. Concurrency group cancels superseded runs.

> **Note**: CI runs Python **3.12**; the reports were measured on **3.13.9**
> (`reports/phase5_baseline.json` → `provenance.host.python`). Two different
> interpreters, and nothing reconciles them.

### Where in the code
`.github/workflows/tests.yml`, whole file.

### Data in / data out
In: a pull request, a push to `main`, or a manual dispatch. Out: six check lines
— five service jobs plus the named `TC-14 … TC-25` job — and no writes to
`reports/`.

### Configuration
`URDS_WRITE_REPORTS: ""` at the workflow level (**L4**). Python pinned to 3.12;
pip cache keyed on each service's `requirements.txt`.

### Failure mode
`fail-fast: false` so one service's failure does not cancel the others.
`URDS_WRITE_REPORTS: ""` so nothing is written (**L4**).

The gap: CI runs on Linux, and several behaviours are **Windows-specific** — the
lock-retry budget (**C6**), the `9p` observer selection (**C1**), the whole VSS
path (**Part I**), and the two skipped SIGTERM tests (**L3**). CI green does not
mean Windows green.

### How it is proven
`reports/reproduction_check.json` records a clean-checkout reproduction:
**27 stages**, five services installed, dashboard excluded (with a stated
reason).

---

## L6 — The full configuration table, re-verified against the code

### What happens
Thirty-eight environment variables change this system's behaviour. Every one
below was found by `grep -rhn 'os.getenv("' services/ --include=*.py` in this
session and then read in place. The **Default** column is the code's default;
where `docker-compose.yml` overrides it, that is noted.

### Why it happens
`FLOW.md` §11 lists fourteen. That is a useful selection and it is not an
inventory, so a reader working from it can change a variable this system reads
without knowing they have. The gap matters most for four of them —
`BASELINE_LOGGING_ENABLED` silently disables recovery's reference data,
`DOWNSTREAM_TIMEOUT` is 3.0 s and not the gateway's 5.0 s, and
`HIGH_ENTROPY_BLOCK` and `ENTROPY_RISE_FLOOR` move detection thresholds nothing
else mentions.

### Technology
`os.getenv` with a literal default at every site. Two read-timing conventions
coexist and the difference is load-bearing: **read at import** (`JWT_SECRET`,
`RESPONSE_ISOLATION_ENABLED`, `CONTAINER_EXEMPTION_POLICY`) cannot change in a
running process; **read per call** (`URDS_ENV`, `ALLOW_DEV_TOKENS`) can. Each
choice is the conservative one for its variable.

### Where in the code
The `os.getenv` call sites, cited per row below, plus `docker-compose.yml:20-30,
60-62, 88-90, 111-116, 135-153, 178-181` for the compose-level values.

### Data in / data out
In: the process environment. Out: module-level constants, most read once at
import.

### Failure mode
One variable validates its input: `CONTAINER_EXEMPTION_POLICY` raises
`ValueError` at import on an unrecognised value (**C13**). **Every other
variable silently accepts whatever it is given.** `ENTROPY_THRESHOLD=abc` raises
`ValueError` from `float()` at import — loudly, by accident rather than design —
but `MAX_EVENTS=0` yields a deque that discards every event, and
`READ_RETRY_BUDGET_SECONDS=100` puts a locked file 1000× over the detection
budget. Neither is checked.

### Configuration
This step *is* the configuration.

### How it is proven
The grep above, re-run in this session, and each site read in place. No test
asserts the table's completeness — that is a genuine gap, listed in §N.3.

#### Gateway — authentication and posture

| Variable | Default | What actually changes |
|---|---|---|
| `JWT_SECRET` | `dev-only-change-me` | The HS256 signing key. **Read at import** (`auth.py:26`). Warns on every start; **refuses to boot** when `URDS_ENV` is production/staging (**A6**). Must match the dashboard's (**J2**). |
| `JWT_ALGORITHM` | `HS256` | Passed to `jwt.encode` and `jwt.decode`. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `120` | Lifetime of tokens the gateway mints. |
| `URDS_ENV` | `development` | **Read per call** (`auth.py:88`). Only `development` tolerates the committed secret; `production`/`prod`/`staging` make it fatal. |
| `ALLOW_DEV_TOKENS` | `true` | **Read per call** (`auth.py:49`). Non-truthy makes every `POST /auth/token` a 403 `DEV_TOKENS_DISABLED`. |
| `DEV_TOKEN_BOOTSTRAP_SECRET` | *(unset in code)*; `dev-bootstrap-change-me` in compose | Required in `X-Bootstrap-Secret` to mint above `free`. **Unset fails closed** — nothing matches (**B7**). |

#### Service URLs

| Variable | Code default | Compose value | Read by |
|---|---|---|---|
| `MONITOR_URL` | `http://localhost:8001` | `http://monitor:8001` | gateway |
| `ML_URL` | `http://localhost:8002` (gateway) / `http://ml_engine:8002` (monitor) | `http://ml_engine:8002` | gateway, monitor |
| `LEDGER_URL` | `http://localhost:8003` (gateway, recovery) / `http://ledger:8003` (monitor, response) | `http://ledger:8003` | gateway, monitor, response, recovery |
| `RESPONSE_URL` | `http://localhost:8004` (gateway) / `http://response:8004` (monitor) | `http://response:8004` | gateway, monitor |
| `GATEWAY_URL` | `http://localhost:8000` | `http://gateway:8000` | dashboard |

#### Monitor — detection

| Variable | Default | What actually changes |
|---|---|---|
| `ENTROPY_THRESHOLD` | `7.5` | Bits/byte at or above which a file is "high entropy". Gates branches 4 and 5 of `classify` (**C8**, **C12**). |
| `ENTROPY_BLOCK_BYTES` | `4096` | Block size for the entropy profile. Below ~2 KB every block looks non-uniform (**C7**). |
| `HIGH_ENTROPY_BLOCK` | `7.9` | A block at or above this counts as ciphertext. **Higher than the file threshold on purpose** (`detection.py:65-68`). |
| `MIN_PROFILE_BLOCKS` | `4` | Minimum measurable blocks before `partial_entropy` can fire. |
| `PARTIAL_BLOCK_FRACTION` | `0.15` | Minimum fraction of blocks at ciphertext entropy. |
| `PARTIAL_BLOCK_SPREAD` | `2.0` | Minimum max-minus-min block entropy. All three must hold (**C12**). |
| `ENTROPY_RISE_THRESHOLD` | `2.0` | Bits/byte of rise that counts as replacement. |
| `ENTROPY_RISE_FLOOR` | `7.0` | Where a rise must land. Below the static threshold on purpose (**C11**). |
| `MIN_BASELINE_BYTES` | `1024` | Smallest file whose reading can become a baseline. |
| `ENTROPY_HISTORY_WINDOW` | `5` | Readings kept per path. The **minimum** is kept outside it and never evicted. |
| `ENTROPY_HISTORY_PATHS` | `4096` | Paths kept overall, LRU-evicted. |
| `READ_RETRY_BUDGET_SECONDS` | `0.04` | Wall-clock ceiling for Windows file-lock retries (**C6**). |
| `READ_RETRY_BACKOFF_SECONDS` | `0.005` | First backoff; doubles, clamped to the remaining budget. |
| `CONTAINER_EXEMPTION_POLICY` | `legacy` | One of five (**C13**). **The repair is off by default** — D5 fired at 100 pp against 15.0. **An unrecognised value raises at import.** |

#### Monitor — service and governance

| Variable | Default | What actually changes |
|---|---|---|
| `MONITOR_OBSERVER` | `auto` | `native` / `polling` override the filesystem detection (**C1**). |
| `MONITOR_POLLING_INTERVAL` | `1.0` | Seconds between polling passes. |
| `MAX_EVENTS` | `500` | `EVENTS` deque bound. **`_SEEN_FILES` is not bounded by it** (**E1**). |
| `PIPELINE_ENABLED` | `true` | `false`/`0`/`no` disables **all three** fan-out branches — a complete audit blackout (**E2**). |
| `BASELINE_LOGGING_ENABLED` | `true` | `false`/`0`/`no` disables the `file_baseline` write only (**E4**). |
| `WHITELIST_PATH` | `""` | JSON file of `{paths, hashes}`. Missing or unparseable yields an **empty** whitelist (**D1**). |
| `TRAINING_DWELL_SECONDS` | `30` | How long a path must be observed before its reading can raise a ceiling (**D2**). |
| `TRAINING_MAX_CANDIDATES` | `64` | Candidate paths retained per (extension, structure). |
| `DOWNSTREAM_TIMEOUT` | `3.0` | Per-hop timeout in the worker's client. **Not** the gateway's 5.0 s. |

#### ML engine

| Variable | Default | What actually changes |
|---|---|---|
| `MODEL_DIR` | `/models` | Base for both models and both metrics files. |
| `MODEL_PATH` | `<MODEL_DIR>/xgboost_model.pkl` | EMBER model. Absent → `ember_vector` 503s. |
| `BEHAVIORAL_MODEL_PATH` | `<MODEL_DIR>/behavioral_model.pkl` | Behavioural model. Absent → `features` 503s. |
| `MODEL_VERSION` | `1.0.0` | Echoed on every prediction. **Not derived from the artefact** (**F2**). |

#### Ledger

| Variable | Default | What actually changes |
|---|---|---|
| `LEDGER_DB_PATH` | `./data/ledger.db`; `/app/data/ledger.db` in compose | The chain file. `:memory:` skips the journal pragmas and the fresh-connection re-read (**G5**, **G6**). |

#### Response

| Variable | Default | What actually changes |
|---|---|---|
| `TERMINATE_GRACE_SECONDS` | `1.0` | SIGTERM grace before escalation (**H4**). |
| `KILL_GRACE_SECONDS` | `0.5` | SIGKILL grace. Together, a 1.5 s worst case inside the 2 s target. |
| `RESPONSE_ISOLATION_ENABLED` | `false` | `true`/`1`/`yes` **applies real firewall rules to this host**. **Read at import.** Do not enable casually (**H6**). |
| `LEDGER_TIMEOUT` | `3.0` | Per-write timeout for the Response service's ledger writes. |
| `RECOVERY_SNAPSHOT_ROOT` | *(unset)*; `/app/snapshots` in compose | Directory-backed snapshot stand-in. **Checked before real VSS** — set it and shadow copies are never consulted (**I7**). Leave unset on Windows. |

#### Cross-cutting

| Variable | Default | What actually changes |
|---|---|---|
| `LOG_LEVEL` | `INFO` | `logging.basicConfig` level in monitor, ml-engine, response. |
| `URDS_WRITE_REPORTS` | *(unset)* | Gates **writing** to `reports/`; measurement and assertion always run (**L4**). |

#### Ports

Gateway `8000` and dashboard `8501` publish on all interfaces; monitor `8001`,
ledger `8003` and response `8004` bind `127.0.0.1`; `ml_engine` publishes an
ephemeral loopback port (**A3**, **A4**).

#### Divergences from `FLOW.md` §11

`FLOW.md`'s table lists 14 variables. The code has **38**. Everything in
`FLOW.md` §11 is accurate; it is a selection, not an inventory. The ones missing
from it that most change behaviour: `BASELINE_LOGGING_ENABLED`,
`TRAINING_DWELL_SECONDS`, `HIGH_ENTROPY_BLOCK`, `ENTROPY_RISE_THRESHOLD`,
`ENTROPY_RISE_FLOOR`, `DOWNSTREAM_TIMEOUT`, and the four
`MODEL_*` / `BEHAVIORAL_MODEL_PATH` variables.

---

# Part M — Two worked end-to-end traces

Written last, and the place to start reading. Each trace names every step number
it passes through.

## M1 — A benign save: `report.docx`

### What happens
A user saves `report.docx` into the watched tree. It is 48 KB, a real Office
document, entropy about 6.1 bits/byte, and this is the first time the Monitor
has seen the path. Twenty-three steps later it has been classified as `benign`,
recorded in a bounded in-memory buffer, and had exactly **one** ledger block
written about it. Nothing else happened.

### Why it happens
This is the modal case. Almost every event a real deployment sees is this one,
so what this trace costs is what the system costs. The design decisions that
look austere elsewhere — no ML call on a benign event, no ledger write after the
first sighting — are all paid for here, tens of thousands of times a day.

### Technology
The watchdog observer (**C1**), one file read (**C7**), one byte histogram
(**C8**, **C15**), one bounded structural walk (**C9**), one full-file SHA-256
(**C14**), and one queued HTTP POST on a worker thread (**E3**, **E4**).

### Where in the code
`services/monitor/app.py :: handle_event() :357-580` for steps 3–21, then
`services/monitor/pipeline.py :: log_baseline() :91-122` for step 22.

### Data in / data out
In: a `FileSystemEvent` carrying a path and an operation. Out: one event dict in
`EVENTS`, one `file_baseline` ledger block, and a `baseline_block_id` written
back onto the event.

### Failure mode
Named per step in the trace. The one worth restating: if the file had been
**locked** on this first sighting, `file_hash` would be `None`, branch 2 would
not fire, and — because `_SEEN_FILES` now holds the path — **no baseline would
ever be written for it in this monitor run** (**E2**). Recovery would later
report *unverified* for a file that was never attacked.

### Configuration
`MAX_EVENTS`, `PIPELINE_ENABLED`, `BASELINE_LOGGING_ENABLED`,
`ENTROPY_THRESHOLD`, `MONITOR_OBSERVER`, `CONTAINER_EXEMPTION_POLICY` — all at
their defaults for this trace.

### How it is proven
`services/monitor/tests/test_baseline.py :: test_a_first_benign_sighting_records_one_baseline :68`
and `:: test_a_second_sighting_of_the_same_path_records_nothing :80` assert
exactly this trace's two outcomes.
`reports/as_benchmarks.json` → `false_positive_rate` records **0 of 40**, of
which 32 were high-entropy.

#### The trace

| # | Step | What happens to this file |
|---|---|---|
| 1 | **C1** | The observer is already running. On a Linux host `/watch` is `ext4`, so the **native** inotify backend is watching. On Windows through Docker Desktop it is `9p`, so a `PollingObserver` at 1 s is watching instead — and the write may wait up to a second before anything sees it. |
| 2 | **C2** | `on_modified` fires (Word writes and renames, so `on_moved` may fire too). `event.is_directory` is `False`, so `handle_event(path, "modified")` is called. |
| 3 | **C3** | `perf_counter()` starts. `_file_patterns` is empty, so `matches_patterns` returns `True`. |
| 4 | **C4** | `event_type` is not `"deleted"`, so the short-circuit is skipped. |
| 5 | **C4.5** | `os.path.isfile` passes; `os.path.getsize` returns 48,128. |
| 6 | **C5** | `read_magic` reads 16 bytes: `PK\x03\x04...` — a `.docx` **is** a ZIP. `identify_container` returns `"zip"`. |
| 7 | **C6** | The read succeeded first time; no lock retry was needed. `looks_unreadable(magic, 48128)` is `False`, so `readable = True`. |
| 8 | **C7** | `sample_file` reads the leading 1 MB — the file is 48 KB, so `head` **is** the whole file and it is returned as `tail` too. **One read, no second seek.** `measure` makes one pass: entropy 6.11, plus the seven statistics. |
| 9 | **C9** | `container_status(head, tail, "zip", 48128)` walks the ZIP: local header parses, EOCD found, comment length reaches EOF, central directory in bounds. → **`valid`**. |
| 10 | **C10** | `tristate("valid")` → `True`. |
| 11 | **C13** | `compression_evidence` measures the central directory's declared sizes — a real `.docx` compresses well, so `compressed: true`. Under `legacy` this is **measured and ignored**. `_inner_content` returns `None` immediately, because the policy is not `+inner`. |
| 12 | **C11** | `ENTROPY_HISTORY.observe(path, 6.11, 48128)` — **first sighting**, so `baseline is None` and it returns **`None`**. The reading is recorded as the new floor. |
| 13 | **C12** | `classify` walks the branches: not unreadable; `entropy_delta is None` so no rise; `container_valid` is `True` not `False` so no structural mismatch; `high_entropy` is `False` (6.11 < 7.5) and `partial` is `False`, so no partial-entropy; `explains` is `True` but `high_entropy` is `False`, so **not** `benign_compressed`; not high entropy; no ransom extension. → **falls through to `benign`**, `signal: None`, reason *"entropy 6.11 below threshold 7.5"*. |
| 14 | **C14** | `readable` is `True`, so `sha256_file` hashes all 48 KB. |
| 15 | **C15** | The three byte statistics are already in `statistics` from step 8. |
| 16 | **D2** | `TRAINING_MODE.observe(...)` is called on **every** event. Training mode is `IDLE`, so it returns `False` immediately. |
| 17 | **D1**, **D6** | `verdict["suspicious"]` is `False`, so `adjudicate` is **never called**. `decision` stays `None`; `suppression` stays `None`. |
| 18 | **E1** | `_record(event)` appends to `EVENTS` under `_LOCK` and returns `first_sighting = True`. |
| 19 | — | `perf_counter()` stops. `detection_latency_ms` is written onto the event. **This is where the measured budget ends.** |
| 20 | **E2** | Branch 1's condition fails (`suspicious` is `False`). The **`elif`** is evaluated: `BASELINE_LOGGING_ENABLED` ✓, `PIPELINE_ENABLED` ✓, `first_sighting` ✓, `file_hash` ✓, `not verdict["suspicious"]` ✓ → **branch 2 fires.** Branch 3's condition fails (`decision is None`). |
| 21 | **E3** | `_work.put(("baseline", event))`. The watchdog thread **returns now**. |
| 22 | **E4** | On the worker thread, `pipeline.log_baseline` POSTs one `file_baseline` block. `baseline_block_id` is written back onto the event under `_LOCK`. |
| 23 | **J1**, **J3** | Within a second the dashboard's `GET /monitor/events` returns it. The banner reads "System Secure"; the Governance column reads `-`. |

#### Where it stops, and why

**No ML call.** **No `file_event` ledger write.** **No response.** The only thing
that left the Monitor is a single `file_baseline` block, and only because this
was the first sighting. A *second* save of the same file produces **nothing at
all** downstream — `first_sighting` is `False`, so even branch 2 does not fire.

#### What that buys

**CPU near the measured figure.** `reports/as_benchmarks.json` → `cpu_percent`
records **1.02% of total CPU** across 14 cores over 98 files written, against a
15% target; `reports/phase5_baseline.json` records **1.278%** measured over a
full hour with 3,600 samples. Fanning out on every benign event would mean an
HTTP round trip and a ledger append **per file touched** — and the queue-depth
measurement in **E3** (1631 events backlogged in 8 seconds) shows what that
would do under load.

**A ledger free of noise.** A build tree with 20,000 files would otherwise
produce 20,000 `file_event` blocks per build. `verify_chain` walks every block
(**G6**), so chain-verification time is linear in blocks written — and the
50 ms budget is measured at 500 blocks (**4.758 ms**) and 1,000 blocks. Noise is
not merely untidy; it is a cost on the one operation the audit story depends on.

#### The deliberate divergence from Figure 3.3

`APPROACH.md:604-611` records it:

> **Benign events do not reach ML or the ledger.** Figure 3.3 shows a benign
> file operation flowing Detect → Predict → Log. Here it stops at Detect and
> Record. Fanning out on every benign event means an HTTP round-trip and a
> ledger append per file touched, which is what the CPU and ledger-noise numbers
> in §10 are avoiding. The documented flow is still reachable on demand:
> `POST /analyze` runs Monitor → ML → Ledger for any file regardless of verdict,
> so the capability exists and is tested — it simply is not automatic.

`FLOW.md:44-47` records the same. **The capability exists and is tested; it is
not automatic** — and `POST /analyze` (**B8**) writes an `analysis` block, not a
`file_event`, so the two paths are distinguishable in the chain afterwards.

One qualification the divergence note does not make: the baseline write
(**E4**) means a benign event **does** reach the ledger, once per path per
monitor run. That is a partial re-convergence with Figure 3.3, introduced for
recovery's sake rather than for the flow's.

---

## M2 — A ransomware encryption, and the recovery

### What happens
`quarterly.docx` — the same file, now with a baseline recorded — is encrypted in
place by a process on the machine. Its contents are replaced with AES ciphertext
and a `PK\x03\x04` header is written over the top, so it still *claims* to be a
ZIP. The extension is unchanged. Forty-one steps later it has been detected,
adjudicated against an operator rule that lost, scored by a model, chained in
five ledger blocks, responded to, restored from a snapshot, and verified against
the hash **M1** recorded.

### Why it happens
This is the trace the whole system exists for, and it is the one that shows the
layers are not redundant. The entropy rise misses by 0.12 bits/byte; the
structural validator catches it; a whitelist rule tries to cancel it and is
outranked; the model agrees; the response cannot kill anything; and recovery
succeeds anyway — because a benign event recorded, four steps into **M1**, what
the file used to hash to.

### Technology
Every mechanism in Parts C through I, in order. Nothing in this trace is a
special case.

### Where in the code
`services/monitor/app.py :: handle_event() :357-580` →
`services/monitor/pipeline.py :: run() :206-307` →
`services/response/app.py :: trigger() :196-250` →
`services/response/recovery/recovery.py :: recover() :199-254`.

### Data in / data out
In: one `on_modified` event. Out: **five** ledger blocks (one `file_event`, two
`response_action`, one `file_recovered`, one `recovery_completed`), one restored
file, and one `integrity_verified: true`.

### Failure mode
Three, all live in this trace. The **PID gap** (**H2**) means nothing was killed
— `process_id` is `null` and the terminate step is `skipped`. **Isolation was
planned, not applied** (**H6**) — `RESPONSE_ISOLATION_ENABLED` is unset.
**`admin_notified` notifies nobody** (**H1**). What actually protected the file
was Part I, not Part H.

### Configuration
All defaults, including `CONTAINER_EXEMPTION_POLICY=legacy` — which is why
step 6's forged-ZIP detection worked, and why a `Rar!` header would not have
been caught at all (**C10**).

### How it is proven
`reports/attack_chain_results.json` records the same chain against the running
stack: `tc01_detected`, `tc02_flagged_as_ransomware`,
`detection_latency_under_100ms`, `tc06_ml_classified`, `ledger_logged`,
`response_triggered`, `ledger_event_carries_file_hash`, `tc08_chain_verified`
and `response_action_audited` — all **true**; `tc07_process_terminated` and
`kill_time_under_2s` **null**, because there was no PID to act on.

#### Part C — detection

| # | Step | What happens |
|---|---|---|
| 1 | **C1**, **C2** | `on_modified` fires. `handle_event(path, "modified")`. Timer starts. |
| 2 | **C3**–**C4.5** | Passes the pattern filter; not a delete; `isfile` and `getsize` succeed at 48,128 bytes. |
| 3 | **C6** | The encryptor may still hold the file open. `read_magic` retries `PermissionError` within the **40 ms** budget and succeeds. |
| 4 | **C5** | Magic is `PK\x03\x04` → `identify_container` returns `"zip"`. **The header is a lie, and nothing here can tell.** |
| 5 | **C7** | One read, one pass. Entropy **7.99**. Block profile: every block ≥ 7.9. |
| 6 | **C9** | `container_status` walks the ZIP: `_zip_head` unpacks the local file header and finds a compression method that is **not** one of the 23 assigned values (random bytes land outside that set 99.97% of the time). → **`forged`**. |
| 7 | **C10** | `tristate("forged")` → **`False`**. |
| 8 | **C11** | `ENTROPY_HISTORY.observe(path, 7.99, 48128)`. The floor from **M1** is **6.11**, and it was never evicted. Returns **`+1.88`**. |
| 9 | **C12** | Branch order decides. Branch 1 (`entropy_rise`): delta 1.88 < 2.0 → **does not fire**. Branch 2 (`structural_mismatch`): `container` is `"zip"`, `container_valid is False`, `high_entropy` is `True` → **fires**. → `suspected_encryption`, **`signal: "structural_mismatch"`**, reason *"the file declares a zip container but the zip structure is not there behind it, and the content is high entropy (7.99)"*. |
| 10 | **C14** | `sha256_file` hashes the ciphertext. |

> The near miss at step 9 is worth pausing on. A rise of 1.88 fell just under
> `ENTROPY_RISE_THRESHOLD` (2.0), so the strongest signal did **not** fire —
> and `structural_mismatch` caught it instead. Had the attacker written no
> header at all, `static_entropy` would have caught it (7.99 ≥ 7.5). Had they
> written a `Rar!` header instead of `PK`, **neither** would have fired
> (**C10** — `rar` has no validator), and only a rise ≥ 2.0 would have saved
> it. The layers are not redundant; they cover different attacks.

#### Part D — governance

| # | Step | What happens |
|---|---|---|
| 11 | **D2** | `TRAINING_MODE.observe` — training is `IDLE`, returns `False`. Had it been `LEARNING`, `verdict["container_valid"] is False` would have refused this event from the baseline anyway (`suppression.py:383`). |
| 12 | **D6** | `verdict["suspicious"]` is `True`, so `adjudicate` **is** called. |
| 13 | **D1** | `WHITELIST.match(path, hash, verdict)`: the ciphertext's hash is not approved; suppose the operator has a path rule `/watch/*.docx`. → `{"rule": "path", "value": "/watch/*.docx"}`. |
| 14 | **D5**, **D4** | `forgery_cost("path")` = **LOW (1)**. `avoidance_cost("structural_mismatch")` = **MODERATE (2)**. |
| 15 | **D7**, **D6** | `admitted = 1 > 2` → **`False`**. → `outcome: "attenuated"`. The alert **stands**. |
| 16 | — | `suppression` stays `None` (it is set only when `admitted`), so `event["suspicious"]` is `True`. `event["admissibility"]` carries all eight fields including both cost **names** and the full reason sentence. |
| 17 | **E1** | `_record` appends. `first_sighting` is `False` — the path was seen in M1. |
| 18 | — | Timer stops. `detection_latency_ms` recorded. |

#### Part E — the fan-out gate

| # | Step | What happens |
|---|---|---|
| 19 | **E2** | Branch 1: `suspicious` ✓, `suppression is None` ✓, `PIPELINE_ENABLED` ✓ → **fires**. The 14-key features dict is built inline from values already in hand. Branch 3: `decision.get("admitted")` is `False` → **does not fire**. |
| 20 | **E3** | `_work.put(("detection", event, features, verdict))`. Watchdog thread returns. |

#### Parts F, G, H — the fan-out, on the worker thread

| # | Step | What happens | Ledger block |
|---|---|---|---|
| 21 | **F1**, **F3** | `POST ml_engine:8002/predict` with `{"features": {...}}`. Dispatches to the behavioural model. | |
| 22 | **F5** | All eleven columns are read from the payload — nothing interpolated. `container_structurally_valid` is **−1.0** (forged). | |
| 23 | **F6** | `pe_imports_count` and `api_calls` are not in the fan-out features dict at all, so `features_ignored` is `{}`. | |
| 24 | **F7** | `predict_proba` → `prediction: "ransomware"`, high confidence → `threat_level: "critical"`. | |
| 25 | **F8** | `effective_threat_level("critical", suspicious=True)` = `max("critical", "high")` = **`critical`**. | |
| 26 | **G1**–**G4** | `POST ledger:8003/ledger/log` with `event_type: "file_event"` and 17 `event_data` fields — including `file_hash`, `signal`, the full `admissibility` record, `validation_state: "forged"`, `policy_version: "legacy"`, and **`model_threat_level`** recorded separately from the effective one. | **① `file_event`** |
| 27 | **H1** | `critical ∈ {"high","critical"}` → `incident_id = f"inc_{block_id}_{event_id}"`, then `POST response:8004/response/trigger` with `action_required: "isolate_and_log"`, `process_id: 0` — because **H2**: watchdog never attributes a PID. | |
| 28 | **H4.5** | `action_required` is not `terminate_process` and `process_id <= 1` → `details["terminate"] = {"status": "skipped", "reason": "no offending PID was attributed to this event; see /monitor/events"}`. Nothing is added to `actions_taken`. | |
| 29 | **H5**, **H6** | `threat_level` is `critical`, so `isolate_host("full", 300, True)` runs. `RESPONSE_ISOLATION_ENABLED` is unset → `status: "simulated"`, `enforced: false`, with `planned_rules` listing the real `iptables` commands. `actions_taken` gets **`network_isolation_planned`**. | |
| 30 | **H1** | `admin_notified` is appended unconditionally — **and nothing notifies an admin**. | |
| 31 | **H7** | The Response service writes its own block carrying `admissibility` verbatim. | **② `response_action`** (Response) |
| 32 | **H7** | Back in `pipeline.run`, the Monitor writes a **second** `response_action` block — with `file_path` and `file_hash`, which the Response service was never told. | **③ `response_action`** (Monitor) |
| 33 | **E3** | `_run_detection` writes `stages: ["ml_predicted", "ledger_logged", "response_triggered"]`, `block_id`, `prediction` and `threat_level` back onto the event under `_LOCK`. | |

#### The ledger blocks produced, in order

| Order | `event_type` | Written by | Carries |
|---|---|---|---|
| — | `file_baseline` | Monitor (**M1**, earlier) | the **plaintext** SHA-256 — this is what recovery will verify against |
| ① | `file_event` | `pipeline.run` (`pipeline.py:267`) | `file_hash` (ciphertext), `entropy` 7.99, `entropy_delta` 1.88, `verdict`, `reason`, `signal: "structural_mismatch"`, `admissibility` (attenuated, low vs moderate), `container_format: "zip"`, `container_valid: false`, `validation_state: "forged"`, `policy_version: "legacy"`, `detection_latency_ms`, `process_id: null`, `prediction`, `confidence`, `threat_level: "critical"`, `model_threat_level` |
| ② | `response_action` | Response `trigger()` (`services/response/app.py:228`) | `incident_id`, `process_id: 0`, `threat_level`, `action_required`, `actions_taken`, **`admissibility`** |
| ③ | `response_action` | `pipeline.run` (`pipeline.py:286`) | `file_path`, `file_hash`, `incident_id`, `threat_level`, `actions_taken`, `admissibility`, `validation_state`, `policy_version` |

**Three blocks for one incident, two of them the same `event_type`.** That
doubling is why `reports/ledger_coverage.json` counts *decisions* deduplicated
by path rather than writes — counting writes reported **150%** (**E5**).

Had the whitelist rule been a **hash** rule instead of a path rule, step 15 would
have read `HIGH > MODERATE` → `admitted: True` → `outcome: "cancelled"`, branch 1
would **not** have fired, branch 3 **would**, and the chain would hold exactly
**one** block: a `suppression_decision` (**E5**) carrying the verdict it
silenced and both costs. No prediction, no response.

#### Part I — the operator recovers the file

| # | Step | What happens |
|---|---|---|
| 34 | **B3** | The operator calls `POST /response/recover` through the gateway. `require_role("admin")` at the router — enterprise is not enough. |
| 35 | **I7** | `resolve_snapshot_root(snapshot_id)`. In compose, `RECOVERY_SNAPSHOT_ROOT=/app/snapshots` is checked **first**, and `<root>/<id>` is a directory → that is the root. On Windows with the variable unset, **I3** enumerates shadow copies and returns `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`. |
| 36 | **I6** | `to_relative("/watch/quarterly.docx")` → `watch/quarterly.docx`. On a Windows-sourced path, `ntpath.splitdrive` strips `C:` and the separators are normalised to `/`. |
| 37 | **I9** | `restore_file` finds the source, `shutil.copy2`s it over the damaged file, and hashes the result. |
| 38 | **I8** | `_known_hash("/watch/quarterly.docx")` → `GET /ledger/blocks?file_path=...&newest_first=true&limit=100`. Newest first, the blocks are ③, ②, ①, then the `file_baseline`. **③ and ① are skipped** — `response_action` and `file_event` are not in `GOOD_STATE_EVENT_TYPES`. ② carries no `file_path` in the Response service's version. **The `file_baseline` is taken.** |
| 39 | **I9** | `known["file_hash"] == restored_hash` → **`integrity_verified: true`**. |
| 40 | **I9** | Per-file block written. | **④ `file_recovered`** |
| 41 | **I9.5** | Aggregate block written: `status: "success"`, `files_requested: 1`, `files_recovered: 1`, `integrity_verified: true`. | **⑤ `recovery_completed`** |

#### Why step 38 is the whole point

Without the `file_baseline` from **M1**, the newest hash on this path would be
the **ciphertext's** — written by block ① and again by block ③. Comparing the
restored plaintext against it would report **mismatch**, and comparing the
*ciphertext* against it would report **verified**. The check would be exactly
inverted.

`GOOD_STATE_EVENT_TYPES` refuses to trust either block. Before **E4** existed,
that meant every real recovery reported *"integrity could not be verified"* —
correct, and completely inert. **E4** and **I8** are one mechanism split across
two services, and neither works without the other.

#### Verifying the chain afterwards

`GET /ledger/verify` (**G6**) walks all five blocks plus everything before them,
recomputing each hash and checking each back-pointer, through a **fresh**
connection. Measured at **4.758 ms worst of 20 over 500 blocks** against the
50 ms target.

**And what that verification does not prove** (**G6**): an attacker who can
write the SQLite file directly can truncate the tail, append a forged block, or
rewrite a block and re-chain everything after it — **0 of 8 structural rewrites
detected**, against **20 of 20 in-place edits detected**
(`reports/tamper_sweep.json`). The tamper claim is stated over in-place edits,
and closing the rest needs a signing key or an external anchor, which Chapter 9
§9.13 places outside scope.

---

# §N — Verification pass, divergences, and gaps

## N.1 What was checked, and how

Four automated checks plus one manual re-measurement, all run against this
document on **9 September 2026** at commit `92219fa`.

| # | Check | Method | Result |
|---|---|---|---|
| 1 | **Every cited path exists** | every `` `path` `` and `path :: symbol` in the document resolved against the working tree | **360 paths, 0 failures** |
| 2 | **Every cited symbol resolves** | each `path :: symbol` parsed with `ast` and the symbol looked up among that module's top-level defs, classes and assignments | **147 symbols, 0 failures** |
| 3 | **Every line number is in range** | each `path:START` / `path:START-END` checked against the file's real length | **525 citations, 0 failures** |
| 4 | **Every quoted block matches the lines it cites** | each fenced block whose first line is `# path:start-end` walked line-by-line against the source, elisions (`# ...`) allowed to skip forward | **243 blocks, 0 mismatches** |
| 5 | **Every step has all eight headings** | the document split on `## <step>` and each block checked for the eight fixed `###` headings | **101 steps, 0 missing** |
| 6 | **Every quantitative claim matches its report** | 130+ figures re-read out of `reports/*.json` and compared to the document | **0 mismatches** |
| 7 | **The suites are green** | `pytest -q` per service | **678 passed, 2 skipped, 0 failed** |

Check 4 is the one that matters most, and it found the most: **57 line citations
were off by one to three lines** (docstrings that begin on the line after their
`def`, comment blocks whose first line was miscounted) and **11 code blocks had
been abridged with an inline `...` rather than a standalone elision** — which is
paraphrasing code, and is forbidden. Both classes were corrected against the
source before this document was finalised.

Step numbering was checked separately: **all 96 steps A1…M2 are present, in
order, none renumbered or merged**, plus the five decimal additions listed in
§0.4.

**Jargon**: all ten terms in the §0.2 glossary — `signal`, `avoidance cost`,
`forgery cost`, `attenuated`, `cancelled`, `deferred`, `validation_state`,
tri-state, fan-out gate, `first_sighting` — are defined there and again at the
step that introduces them.

---

## N.2 Where the documents disagree with the code

**Not silently reconciled.** Each row below is a place a careful reader working
from an existing document would be misled. In every case **the code governs**,
because the code is what runs.

### Substantive disagreements

| # | Document | Says | The code | Where |
|---|---|---|---|---|
| 1 | `FLOW.md:339` | *"The comparison is `>=` (`:147`), so an equal-cost tie goes to the suppression."* | `admitted = forging > avoiding` — **strict**, and a tie does **not** admit | `services/monitor/admissibility.py:159`; **D7** |
| 2 | `FLOW.md:392` | *"`FEATURE_ORDER` — **seven** names"* | **eleven** names | `services/ml-engine/features.py:11-23`; `reports/behavioral_model_metrics.json` → `feature_names`; **F4** |
| 3 | `FLOW.md:506-507` and the commissioning brief (J3) | the dashboard has a *"chain verification"* panel | **there is none.** `grep -n "verify\|chain" services/dashboard/app.py` returns nothing; the dashboard never calls `/ledger/verify` | **J3** |
| 4 | `FLOW.md:517` and the commissioning brief (K3) | the behavioural corpus is *"real files + the same content AES-encrypted"* | **synthetic and procedurally generated.** The docstring retracts the older claim by name: *"there is no AES anywhere … the malicious samples are not encrypted copies of the benign ones"* | `src/train_behavioral_model.py:15-37`; **K3** |
| 5 | `FLOW.md:381` and the commissioning brief (F2) | both models are loaded *"at import"* | loaded in a **lifespan hook**, at application startup | `services/ml-engine/app.py:44-47`; **F2** |
| 6 | The commissioning brief's note on `README.md` | the README *"calls the four backend services stubs"* | `README.md:7` says the **opposite**: *"All six services are implemented. Nothing in `services/` is a stub any more."* | **§0.3** |

Rows 3–6 are worth separating: **3 is a capability that does not exist**, and a
reader told it does would look for a panel and not find one. **4 is the most
consequential**, because it changes what the behavioural model's 0.9954 accuracy
*means* — an in-distribution split of a self-generated corpus, not a result on
real ransomware.

### Stale line numbers

`docs/MITIGATION_INVENTORY.md` was, by its own header, *"derived by reading the
six services on branch `feat/admissibility-governance-novelty-v2`"*, and the code
has moved since. Its **mechanisms are all still accurate**; its line citations
are not:

| Cited as | Now at | What it is |
|---|---|---|
| `detection.py:702` (M-06) | `services/monitor/detection.py:687-704` | the container exemption. **The literal expression `container_valid is not False` no longer exists** — the equivalent logic is the legacy arm of `container_explains_entropy()`, which returns `True` for both `None` and `True`. The *behaviour* the row describes is unchanged. |
| `detection.py:690` (M-09) | `services/monitor/detection.py:885` | `partial_explained = container_valid is True and policy != CONTAINER_POLICY_OFF` |
| `services/monitor/app.py:491` (M-16) | `services/monitor/app.py:539` | the fan-out gate |
| `services/monitor/app.py:424-425` (M-05) | `services/monitor/app.py:464-465` | `if verdict["suspicious"]:` before `adjudicate` |
| `services/monitor/app.py:343 / 346-368 / 349 / 369 / 375` (M-10…M-14) | `services/monitor/app.py:368 / 371-392 / 374 / 394 / 400` | the pre-classification drops |
| `services/monitor/app.py:520` (`_record`) | `services/monitor/app.py:583` | the bounded buffer |
| `containers.py:406 / 436` (M-07, M-08) | `services/monitor/containers.py:406 / 439` | `UNVALIDATED`; the tri-state `None` |
| `admissibility.py:147` (`FLOW.md`) | `services/monitor/admissibility.py:159` | the comparison — **and it changed from `>=` to `>`**, see row 1 |
| `suppression.py:365 / 443 / 426 / 428` | unchanged | `observe`, the training rule, the two refusals |
| `detection.py:563 / 661` (`capability_calibration.json`) | `services/monitor/detection.py:562 / 851` | the first-sighting `None`; the rise branch |
| `ml-engine/app.py:157` (`capability_calibration.json`) | `services/ml-engine/app.py:157` | unchanged — the 0.7 confidence gate |

### A superseded measurement

`docs/APPROACH.md:919` quotes the Phase 6 detection-path latency as
*"4.192 ms median, 6.486 ms IQR, 13.661 ms p95 (140 samples)"*. The current
`reports/three_arm_experiment.json` → `latency_ms.A` reports **3.093 / 0.388 /
5.393** for the same arm and the same 140 samples. **The report is the
artefact**; the prose predates its last regeneration. Both are inside the 100 ms
budget, so no conclusion changes.

### Three test totals, all correct

| Source | Total | Scope |
|---|---|---|
| `reports/phase5_baseline.json` → `test_suite` | **465** passed, 2 skipped | Week 20 gate, branch `feat/admissibility-governance-novelty-v2` |
| `docs/FLOW.md:575` | **467** passed, 2 skipped | Week 24 gate, same branch — *"up two from the Week 20 figure of 465, both in `test_baseline.py`"* |
| `.github/workflows/tests.yml:10` | **632** passed | clean checkout, 5 September 2026, CI conditions (ml-engine model tests skip) |
| **this document, §L1** | **678** passed, 2 skipped | branch `main`, 9 September 2026, local `models/` populated so nothing skips in ml-engine |

None is wrong. All four are stale as a description of `main` today except the
last. **Re-measure rather than cite** (**L1**).

### Where the implementation departs from the specification

Recorded in `docs/APPROACH.md` §8 and repeated at the step where each matters:

| Divergence | Step | Which governs |
|---|---|---|
| **No TLS between services** — against Table 3.1 | **A3** | the code. Network placement (loopback binding) stands in; the gap is real and stated. |
| **`--scale ml_engine=3`** — Listing 3.20's compose file forbids the command Listing 3.21 documents | **A4** | the code follows Listing **3.21**; the specification contradicts itself. |
| **`FileEvent.hash_md5` is `file_hash` and holds SHA-256** — §3.5.1 names it `hash_md5` | **C14** | the code. *"a name that lies about its contents is worse than a name that differs from the spec"*. |
| **Benign events do not reach ML or the ledger** — Figure 3.3 shows Detect → Predict → Log | **M1**, **B8** | the code. The documented flow stays reachable through `POST /analyze`. |
| **409 on `/response/terminate`** — not among Table 3.2's nine codes | **H3** | the code, declared in `gateway.yaml`. |
| **SMOTE is not used** — p. 40 prescribes it | **K2** | the code. The corpus is exactly balanced, so it would be a no-op that looked like a safeguard. |
| **CLEAR is used for EDA, not training** — §6.1 describes the corpus as EMBER *"augmented with CLEAR"* | **K5** | the code. |
| **`vss_` snapshot-id form** — the API example shows `vss_<GUID>`, Windows returns `{GUID}` | **I7** | both: `normalise_snapshot_id` accepts either. |

---

## N.3 Gaps this document found, and could not close

Stated rather than left to be discovered.

### Behaviours with no test

| Behaviour | Step | Why it is not covered |
|---|---|---|
| The two silent pre-classification drops (`isfile`, `getsize`) | **C4.5** | exercised incidentally; nothing asserts that a vanished path produces no event and no log line. |
| `UNKNOWN_AVOIDANCE` / `UNKNOWN_FORGERY` fail-closed defaults | **D8** | asserted only from the other side, by `test_tc18_every_live_cell_is_covered:99` requiring no key to be missing. |
| `ensure_com_apartment()`'s teardown ordering | **I5** | the symptom is stderr output at interpreter shutdown, which no test framework observes. |
| The dashboard, as a whole | **J1**–**J4** | there is no dashboard test suite. `reports/pipeline_governance.json` lifts three functions out by AST and executes them; nothing covers the panels, the fetch loop or the token minting. |
| `src/` as a whole | **Part K** | no test suite. TC-20 and TC-21 test the *artefacts* it produces, not the scripts. |
| The completeness of the configuration table | **L6** | nothing asserts that every `os.getenv` site is documented. |

### Things the code does that nothing bounds

| Thing | Step | Measured? |
|---|---|---|
| `_work` queue depth | **E3** | yes — **1631** deep after 8 s, `queue_is_bounded: false`. Unfixed by design (§9.4.1 forbade Phase 5 repairs). |
| `_SEEN_FILES` growth | **E1** | yes — **214.3 bytes per path**, 71,797 paths after one hour. Unfixed. |
| `_buckets` in the rate limiter | **B5** | no. One entry per `(sub, tier)`, never evicted. |
| Ledger growth from `auth_failure` | **B4**, **G10** | no. The endpoint is unauthenticated; the docstring says bounding it *"is deliberately not attempted here"*. |
| `X-Request-ID` length and content | **B1** | no. Caller-controlled, echoed, and written into ledger `event_data`. |
| Full-file SHA-256 on the detection path | **C14** | no. `reports/as_benchmarks.json` covers 40 files; a multi-gigabyte file is unmeasured and is the largest latency risk in Part C. |

### Open findings carried from `reports/`, still open

| Finding | Source | Status |
|---|---|---|
| **`base64.b64encode(ciphertext)` lands at exactly 6.000 bits/byte** and is under all three entropy thresholds — one standard-library call defeats `static_entropy`, `partial_entropy` and `entropy_rise` together | `reports/capability_calibration.json`; claim C-11 | **open.** `grep -rn base64 services/monitor/` returns nothing — no detector exists for it. |
| The container exemption never reaches `adjudicate()`, so it makes no decisions, cancels evidence on every event it touches, and leaves no record — while ledger coverage reads 100% | `reports/ledger_coverage.json` → `what_this_row_does_not_cover`; rows M-05/M-06 | **open.** Recorded, not repaired. |
| **D5 fired at 100 pp against 15.0 pp**, so the container-exemption repair does not ship | `reports/benign_tradeoff.json` → `d5` | **decided.** `CONTAINER_EXEMPTION_POLICY` stays `legacy`. |
| The chain detects **0 of 8** structural rewrites | `reports/tamper_sweep.json` | **open by design.** Needs a signing key or an external anchor; §9.13 places anchoring out of scope. |
| Detection latency **misses the 100 ms budget at p99** (110.550 ms) under 16-way concurrency | `reports/load_test.json`; claim C-13 | **open and stated.** The claim is made at p95, not p99. |
| Process attribution: `process_id` is always `null` | **H2**; `APPROACH.md` §9 | **out of scope.** Needs eBPF/fanotify or ETW. |
| VSS acceptance row 12 is blocked on **shell elevation**, not on capability | `reports/vss_status.json` → `blocker` | **open.** `acceptance_check_run: false`, stated as such. |
| The I/O behaviour model is trained and **not deployed** | `reports/io_behavior_model_metrics.json` → `deployability` | **deliberate.** `deployable: false`, LOSO accuracy **0.0015** over six runs — *"memorisation of a recording, not learning of a behaviour"*. |

### Findings this document adds

Not in any existing report, found while reading:

1. **An unreadable first sighting never gets a baseline, ever** (**E2**, **E4**).
   `_SEEN_FILES` records the path, so no later event on it is a first sighting.
   Recovery then reports *unverified* for a file that was never attacked.
2. **A Monitor restart re-baselines every path** against whatever the file holds
   *now* (**E4**). `_SEEN_FILES` is process state.
3. **`last_known_hash` pages only 100 blocks** (**G7**, **I8**). A path with more
   than 100 newer blocks loses its good-state reference silently.
4. **`get_blocks`'s `total` is counted before the exact Python filter** (**G7**),
   so a response can report `total: 5` and return three blocks.
5. **The `deleted` branch sets `process_id: os.getpid()`** (**C4**), contradicting
   the five-line comment 145 lines below it explaining why that would be worse
   than `None` (**H2**). Inert, because that branch never fans out.
6. **`isolate_host`'s `duration_seconds` is echoed and never acted on** (**H6**).
   Nothing schedules an un-isolation; a real `isolated` response leaves the rules
   in place indefinitely.
7. **Isolation can be half-applied** (**H6**). The `failed` branch returns after
   a rule fails, listing `applied_rules` — with no rollback.
8. **`admin_notified` notifies nobody** (**H1**). No mail, no webhook, no queue.
9. **The dashboard interpolates `file_path` into HTML with
   `unsafe_allow_html=True`** (**J3**). An attacker who can write a file into the
   watched tree controls that string.
10. **`features.py` holds a second, 17-entry copy of the container signature
    list** (**F5**) against `detection.py`'s 20. Nothing tests that they agree.
11. **`to_relative()` has no path-traversal guard** (**I6**). Admin-only at the
    gateway, but the Response service itself is unauthenticated on loopback.
12. **The 1-second dashboard refresh is 6 requests/s per viewer**, 360/minute —
    **six times the free tier's 60 rpm** (**J1**). It works only because the
    dashboard mints itself an `admin` token.
13. **`MODEL_VERSION` is free text, not derived from the artefact** (**F2**), so
    two different models can report the same version.
14. **Polling adds up to 1 s that is outside the measured detection latency**
    (**C1**). The timer starts when the event arrives, not when the write
    happened.
15. **Entropy is measured over the first 1 MB only** (**C7**). A large file whose
    first megabyte is untouched measures as benign.

---

## N.4 The cross-cutting questions, answered

### Latency budgets, and whether they are met

| Budget | Target | Measured | Met |
|---|---|---|---|
| Detection, over `handle_event` | <100 ms | **23.992 ms** p95 (Table 5.9); **3.093 ms** median under Phase 6 measurement | yes |
| Detection, **under 16-way load** | <100 ms | p95 **94.650 ms**; **p99 110.550 ms** | **at p95 only** |
| Chain verification | <50 ms | **4.758 ms** worst of 20 over 500 blocks | yes |
| Response, detection → termination | <2 s | **52 ms** worst of 10 | yes |
| ML inference | <100 ms | **1.097 ms** end-to-end | yes |
| API p95 | <200 ms | **2.528 ms** | yes |
| Dashboard, event → display | <1 s | **31.016 ms** | yes |
| Snapshot creation | <30 s | **2.8 s** (`README.md:20`) | yes |
| CPU while monitoring | <15% | **1.278%** over a full hour | yes |
| RAM peak | <500 MB | **69.79 MB** | yes |

Which budget each step spends against is named at the step: Part C spends the
detection budget; Parts F–H spend the response budget; **G6** spends the
verification budget; **J1** spends the dashboard budget.

### What is on the hot path, and what was moved off it

**On**: everything in Part C. **Moved off, deliberately**: the ML call, the
ledger write and the response trigger (**E3**); the baseline ledger write, which
is queued even though it concerns a benign file (**E4**); `extract_features()`
and the whole PE parser, called only by `POST /features` (**C7**); and the
inner-content inflate, taken only when the policy that reads it is active
(**C13**).

### What is best-effort, and what "independently reported" means

Every downstream hop from the Monitor. `_post` returns `None` on any failure
(`services/monitor/pipeline.py:74-83`), and `pipeline.run` records which hops
completed in a `stages` list:

```python
# services/monitor/pipeline.py:214-216
    result = PipelineResult(
        {"prediction": None, "ledger_block": None, "response": None, "stages": []}
    )
```

`stages` accumulates `"ml_predicted"` (`:224`), `"ledger_logged"` (`:270`) and
`"response_triggered"` (`:283`) — **only when that hop actually returned
something**. A dead ledger costs an absent `"ledger_logged"` and nothing else:
the response still fires, because *"a ledger that is briefly down must not stop a
process from being killed, and a failed kill must still leave an audit trail"*
(`services/monitor/pipeline.py:4-6`).

The list is written back onto the event (`services/monitor/app.py:623`) and is
readable at `GET /monitor/events`.

**The contrast is `POST /analyze`** (**B8**), which is fail-fast: any hop ≥400
aborts the whole route with a distinct 503. Different callers, different
contracts.

### Where the audit trail has a gap, and whether it is deliberate

| Gap | Deliberate? |
|---|---|
| Benign events after the first sighting reach nothing | **yes** — **M1**, `APPROACH.md` §8 |
| `matches_patterns` filters an event out of existence entirely (**C3**) | **yes**, operator-controlled; visible on `/monitor/status` |
| The two silent drops (**C4.5**) | **no** — a race, unrecorded and unlogged |
| A cancelled suppression reached nothing (**E5**) | **was** a gap, M-16, measured at 50.0%. **Closed** — now 100.0% |
| The container exemption reaches neither `adjudicate` nor the ledger | **no** — rows M-05/M-06, open, and it is the Monitor's most-used cancelling path |
| A dead ledger loses `auth_failure` (**B4**), the governance decision (**E5**), the baseline (**E4**), and the response record (**H7**) | **yes**, best-effort by design; no retry, no queue |
| An event in the `_work` queue when the process dies never reaches the chain (**E3**) | **no** — up to 1631 records |
| `PIPELINE_ENABLED=false` is a total blackout (**E2**) | **yes**, for tests |
| The chain cannot detect structural rewriting (**G6**) | **yes**, a property of an unkeyed chain, out of scope |

### Every stub and development-only affordance

| Affordance | Step | Flagged at |
|---|---|---|
| `POST /auth/token` — *"THIS IS NOT AUTHENTICATION"* | **B7** | its own banner comment, `services/gateway/main.py:165-178` |
| The dashboard's self-minted `admin` token | **J2** | bypasses both of `/auth/token`'s guards |
| `scripts/start_monitor.py`'s hardcoded `JWT_SECRET` | **J2** | `start_monitor.py:14` |
| The directory-backed snapshot root | **I7** | *"Not a production backup mechanism"*, `recovery.py:35-38` |
| `blockchain_anchor: None` on every block | **G2** | hard-coded, `hash_chain.py:220`; dropped from scope by §9.2 |
| `admin_notified` with nothing behind it | **H1** | this document |
| Network isolation planned, not applied | **H6** | `enforced: false` in the response body |
| `tamper_proof: true` as a **constant**, not a verification result | **J3**, **G2** | `services/ledger/main.py:150` |
| The committed `JWT_SECRET` and `DEV_TOKEN_BOOTSTRAP_SECRET` | **A6**, **B7** | `docker-compose.yml:140, 152` |
| No TLS between services | **A3** | `APPROACH.md` §8 |
| `models/io_behavior_model.pkl`, trained and unserved | **K7.5** | `deployable: false` in its own metrics |

---

## N.5 The question this document exists to leave answerable

> *Why does a whitelist **hash** cancel an alert when a whitelist **path** does
> not — and where is the code that decides it?*

**The code is one line:**

```python
# services/monitor/admissibility.py:159
    admitted = forging > avoiding
```

**The reasoning.** Forging a `hash` rule means producing a file whose SHA-256
already appears in the operator's approved set — a second-preimage attack, with
no known method better than brute force at 2^256. That is priced `HIGH`
(`services/monitor/admissibility.py:96`). Forging a `path` rule means writing
into a directory the operator approved, which *"an attacker who is running on the
machine at all can usually do"* — priced `LOW` (`:99`).

Against a `structural_mismatch` signal, whose avoidance cost is `MODERATE`
(`:80`), `HIGH > MODERATE` admits and `LOW > MODERATE` does not. The hash rule
**cancels**; the path rule is **attenuated** — the alert stands, and both costs
are recorded on the event so the operator can see their rule was consulted and
lost (**D6**).

And the deeper reason the hash rule is allowed to outrank *everything*: a file
whose bytes hash to an approved value **is** the approved file. There is nothing
left to adjudicate. That is also why `Whitelist.match` reports a hash rule
**ahead of** a path rule (`services/monitor/suppression.py:156-159`) — if the
weaker rule matched first, the adjudication would be made at the weaker rule's
price (**D1**).
