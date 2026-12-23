# Architecture

This document covers the parts of PramaanAPI and how they fit together. Algorithms and schemas are in [DESIGN.md](DESIGN.md); reasons for the choices are in [DECISION.md](DECISION.md).

## 1. Principles

1. **One inventory.** Every source feeds the same record of an API.
2. **Small and fast inline, slower work offline.** The request path does lookups and simple arithmetic. Learning happens elsewhere.
3. **Evidence before action.** Every finding states why it was raised.
4. **Narrow, temporary, reversible.** No action is permanent or wider than needed.
5. **Private from the first byte.** Values are pseudonymised before leaving the capture process.
6. **Buildable in stages.** Each stage works without the later ones.

## 2. System view

```mermaid
flowchart TB
    subgraph Sources
        SRC[Source code]
        SPEC[OpenAPI specs]
        CFG[Gateway, Kubernetes, serverless configs]
        APK[Mobile APKs]
    end

    subgraph DataPlane[Data plane - inline]
        CL[Clients] --> ENV[Envoy gateway]
        ENV <-->|ext_proc| GUARD[Guard - Go]
        ENV --> APP[Microservices]
        APP --> EGR[Envoy egress listener]
        EGR --> TP[Mock third-party APIs]
        EGR <-->|ext_proc| GUARD
    end

    subgraph ControlPlane[Control plane - offline]
        DISC[Discovery connectors]
        REC[Reconciler]
        LEARN[Learner]
        CTRL[Control API]
        UI[Dashboard]
    end

    REDIS[(Redis: hot state, streams)]
    PG[(PostgreSQL: durable records)]

    SRC --> DISC
    SPEC --> DISC
    CFG --> DISC
    APK --> DISC
    DISC --> REC
    REC --> PG
    GUARD -->|pseudonymised events| REDIS
    REDIS --> REC
    REDIS --> LEARN
    LEARN -->|versioned snapshots| REDIS
    REDIS --> GUARD
    LEARN --> PG
    CTRL <--> PG
    CTRL -->|policy and overrides| REDIS
    UI <--> CTRL
```

## 3. Components

| Component | Responsibility | Must not | Stage |
|---|---|---|---|
| **Envoy** | Route traffic, call the guard, apply its answer | Contain detection logic | S0 pass-through, S2 with guard, S3 outbound |
| **Guard** (Go) | Resolve identity and route, extract object IDs, pseudonymise, score, decide, emit events | Query PostgreSQL inline; write raw values anywhere | S2 |
| **Discovery connectors** (Python) | Turn one source type into standard evidence records | Decide labels | S1, S5 |
| **Reconciler** (Python) | Merge evidence into one API record, label it, build the dependency graph | Discard conflicting evidence | S1 |
| **Learner** (Python) | Build bindings, baselines, flows and contracts; publish snapshots | Learn from suspicious events | S2, S3 |
| **Control API** (Python) | Inventory, findings, policy, overrides, rollback, audit | Sit in the request path | S1 onwards |
| **Dashboard** (React) | Inventory, risk-ranked findings, enforcement console, graph | Show raw personal data | S1 onwards |
| **Evaluation harness** | Replay labelled traffic and compute metrics | Share labels with the detector | S0 |

## 4. Main flows

### 4.1 Discovery

```mermaid
sequenceDiagram
    participant S as Source
    participant C as Connector
    participant R as Reconciler
    participant P as PostgreSQL
    S->>C: Code, spec, config, APK or traffic events
    C->>R: Evidence (method, host, path, source, location)
    R->>R: Apply gateway rewrites and normalise path
    R->>P: Find candidate APIs
    R->>R: Score the match, then merge or create
    R->>R: Recalculate labels and risk
    R->>P: Save API, evidence and history
```

Discovery is continuous. Static sources run again when they change; traffic evidence arrives as a stream.

### 4.2 Request and response

```mermaid
sequenceDiagram
    participant U as Client
    participant E as Envoy
    participant G as Guard
    participant A as Application
    U->>E: Request
    E->>G: Request headers (body only if the route needs it)
    G->>G: Identify user, route and object, then score and choose action
    alt Block, challenge or over limit
        G-->>E: Immediate response
        E-->>U: 403, 401 or 429
    else Allow
        G-->>E: Continue
        E->>A: Forward
        A-->>E: Response
        E->>G: Response headers, and body for selected routes
        G->>G: Update ownership and check exposed fields
        G-->>E: Continue
        E-->>U: Response
    end
    G--)G: Emit decision event asynchronously
```

Object ownership is updated **before** the response reaches the client on ID-issuing routes. Otherwise a fast client could use a new ID before the guard knows it is legitimate.

### 4.3 Learning

1. The guard publishes pseudonymised events to a Redis stream.
2. The learner ignores suspicious events and holds the rest for a delay period.
3. It updates bindings, baselines, flows and contracts.
4. It publishes a new versioned snapshot.
5. The guard loads the snapshot in the background and swaps it in atomically. The previous snapshot is kept for rollback.

### 4.4 Human control

An analyst can cancel an action or add a temporary exception. An administrator can also change the policy, roll it back or use the kill switch. The control API saves and audits the change in PostgreSQL first, then publishes it to every guard through Redis.

| Redis key | Content |
|---|---|
| `pramaan:control` | One JSON document with the policy, overrides, cancelled actions and kill switch. Guards read it every 200 ms |
| `pramaan:actions` | Stream of actions. Guards write to it and read each other's |
| `pramaan:guard:<name>` | What each guard is running. It disappears 5 seconds after the guard stops |

## 5. Envoy integration

Used in S2 with Envoy 1.40.2, the version pinned in S0. S3 added outbound calls. The configuration is in `lab/gateway/envoy.yaml`.

| Listener | Port in the lab | Purpose |
|---|---|---|
| Guarded | 10000 | Calls from clients, checked by the guard |
| Plain | 10001 | Same app without the guard, to compare latency |
| Egress | 10002 | Calls from the app to a third party, checked by the same guard |

The egress listener tells the guard that a call is outbound, so those events and decisions go to separate files. The app must be configured to send its calls there.

| Setting | Plan | Reason |
|---|---|---|
| Request headers | Always sent | Enough for most routing, identity and path-ID checks |
| Request body | `BUFFERED_PARTIAL`, only for JSON requests | Avoid paying for every request |
| Response body | `BUFFERED_PARTIAL`, only for JSON responses | `BUFFERED` returns an error when the body exceeds the limit |
| `allow_mode_override` | On, with allowed modes restricted | Lets the guard choose body handling per route |
| `message_timeout` | 200 ms, set explicitly | Far above the measured latency. Kept in S4, because a shorter limit would let more requests pass unjudged during a pause |
| `failure_mode_allow` | `true` by default, `false` on `/v2/admin/` in the lab | The Envoy default is fail-closed; per-route override is supported |
| `observability_mode` | Not used on the main path | It ignores the processor's response, so it cannot enforce |

Observe mode is implemented **inside the guard**: it computes and logs the full decision but always answers "continue". The path measured in observe mode is therefore the path used for enforcement.

## 6. State

| State | Location | If lost |
|---|---|---|
| APIs, evidence, findings, policies, audit | PostgreSQL | Restore from backup |
| Ownership edges | Model file, plus guard memory for what was learned live | Reload the model and replay the last 24 hours of the guard's own log |
| Rolling counters | Guard memory | Replayed from the same log ([D-21](DECISION.md#d-21-one-control-document-and-memory-rebuilt-from-the-log)) |
| Active actions and overrides | Guard memory, Redis and PostgreSQL | The control service republishes them from PostgreSQL |
| Last raw numeric ID, for step detection | Guard memory only, short lifetime | Lost by design; never saved |
| Pseudonymisation key | Secret store or environment, never in a database | Learned links cannot be matched; relearn |

## 7. Failure behaviour

| Failure | Behaviour |
|---|---|
| Guard slow or down | Traffic continues by default; selected routes fail closed; the console shows that no guard is running |
| Guard restarted | It replays its own log, so it still remembers recent attacks. Its active actions return from Redis |
| Redis down | Guard uses its in-memory model and active actions, and makes no new `block` decisions |
| PostgreSQL down | Inline path is unaffected; the console answers 503 and changes nothing. The kill file still works |
| Control service down | Actions still expire on time; no changes can be made from the console |
| Learner down | Last good snapshot stays in use and its age is displayed |
| Bad snapshot | Validation rejects it, or an operator rolls back |
| Body truncated or unreadable | Missing IDs are marked "unknown", never treated as proof of abuse |
| Decision log full | Requests are not delayed. Any loss is counted and alerted |
| Suspected mass false positive | Kill switch returns all routes to observe mode |

## 8. Security of PramaanAPI itself

- The guard trusts identity claims only from verified tokens. Unverified identities are marked and cannot build ownership.
- Envoy-to-guard and internal traffic uses mutual TLS outside the single-machine lab.
- The control API has viewer, analyst and administrator roles. Every change records actor, reason and time.
- Parsers treat code, specs, APKs and archives as hostile input: size limits, no execution, isolated temporary folders.
- Active reachability checks run only against an explicit list of local lab hosts.

## 9. Deployment

**Lab (S0-S5):** one machine using Docker Compose, containing the test application, Envoy, one guard, Redis, PostgreSQL, the Python services and the dashboard.

**Production-like (S6, optional):** Kubernetes with several guards beside Envoy. Requests from one identity **must** reach the same guard: with random routing, two guards let more records through and refused normal requests. Counters are not shared through Redis. This layout has not been deployed. See [ISS-13](ISSUES.md#iss-13-state-across-several-guards).

## 10. Performance targets

These are our targets; the problem statement asks only that latency be reported.

| Measure | Target |
|---|---|
| Added latency, header-only routes | p50 up to 2 ms, p99 up to 10 ms |
| Added latency, routes with body inspection | p99 up to 25 ms |
| Time for a new action to take effect | Up to 1 second |
| Time for one-step rollback | Up to 1 second |

Latency is measured by running the same load through (a) Envoy alone, (b) Envoy with the guard in observe mode, and (c) enforcement on. Hardware, load and percentiles are always reported together.

## 11. What each stage adds

| Stage | Architecture change |
|---|---|
| S0 | Test app with a capture proxy, crAPI behind pass-through Envoy, privacy library, evaluation harness |
| S1 | Connectors, reconciler, SQLite store, local inventory API and page |
| S2 | Guard beside Envoy, ownership learner, findings API and page |
| S3 | Flow and contract learners, egress listener with mock third party |
| S4 | Enforcement in the guard, control service, PostgreSQL, Redis, React dashboard with sign-in, model change without a restart |
| S5 | Connectors for deployment files, serverless and Android apps; dependency graph; the guard applies gateway renames |
| S6 | Load and crash tests, Akto in its own closed network, evaluation page. Several guards were tested in the lab proxy, not in Kubernetes |
