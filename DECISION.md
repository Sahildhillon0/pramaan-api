# Decisions

A record of important choices, why they were made and what they cost.

**Accepted** means the project owner has chosen it. **Proposed** means it is the working default and the team should confirm it before the stage shown. To change a decision, add a new entry and mark the old one "Superseded"; do not rewrite history.

| ID | Decision | Status | Confirm by |
|---|---|---|---|
| [D-01](#d-01-combine-ownership-with-contracts) | Combine ownership with contracts | Accepted | - |
| [D-02](#d-02-build-in-gated-stages) | Build in gated stages | Accepted | - |
| [D-03](#d-03-seeing-an-id-does-not-prove-ownership) | Seeing an ID does not prove ownership | Proposed | S2 |
| [D-04](#d-04-use-envoy-with-ext_proc) | Use Envoy with `ext_proc` | Proposed | S0 |
| [D-05](#d-05-inspect-bodies-selectively) | Inspect bodies selectively | Proposed | S2 |
| [D-06](#d-06-go-inline-python-offline) | Go inline, Python offline | Accepted | - |
| [D-07](#d-07-explainable-models-first) | Explainable models first | Proposed | S2 |
| [D-08](#d-08-pseudonymise-at-capture) | Pseudonymise at capture | Proposed | S0 |
| [D-09](#d-09-fail-open-by-default) | Fail open by default | Proposed | S4 |
| [D-10](#d-10-one-event-cannot-block) | One event cannot block | Proposed | S4 |
| [D-11](#d-11-store-labels-on-separate-axes) | Store labels on separate axes | Proposed | S1 |
| [D-12](#d-12-postgresql-and-redis-only) | PostgreSQL and Redis only | Proposed | S1 |
| [D-13](#d-13-learn-only-from-trusted-delayed-events) | Learn only from trusted, delayed events | Proposed | S2 |
| [D-14](#d-14-start-with-crapi) | Start with crAPI | Superseded by D-15 | - |
| [D-15](#d-15-start-with-our-own-test-app) | Start with our own test app, then crAPI | Proposed | S1 |
| [D-16](#d-16-one-pseudonym-domain-for-all-object-ids) | One pseudonym domain for all object IDs | Proposed | S2 |
| [D-17](#d-17-sqlite-and-a-plain-page-for-s1) | SQLite and a plain page for S1 | Proposed | S2 |
| [D-18](#d-18-hide-unknown-path-words) | Hide unknown path words | Proposed | S2 |
| [D-19](#d-19-one-guard-in-memory-until-s4) | One guard, in memory, until S4 | Proposed | S4 |
| [D-20](#d-20-learn-the-rules-then-let-a-person-approve-them) | Learn the rules, then let a person approve them | Proposed | S4 |
| [D-21](#d-21-one-control-document-and-memory-rebuilt-from-the-log) | One control document, and memory rebuilt from the log | Proposed | S6 |

---

## D-01: Combine ownership with contracts

**Context.** Three approaches were compared. Scores were a judgement of fit, feasibility and originality, not a measurement.

| Option | Score | Strength | Weakness |
|---|---|---|---|
| Ownership graph and flow model | 9/10 | Direct evidence for BOLA and flow abuse | Must inspect responses |
| Auto-generated contracts | 7/10 | Strong on roles and fields; fast | Weak on sequences of valid calls |
| Deep-learning anomaly detection | 6/10 | May catch unknown patterns | Data-hungry and hard to explain |

**Decision.** Use the first as the core and add role and field contracts from the second.

**Consequences.** Broad attack coverage, and useful protection for new APIs with little history. The cost is two models to keep consistent.

## D-02: Build in gated stages

**Context.** The scope is large: seven discovery sources, several attack types, inline enforcement and a dashboard.

**Decision.** Build S0 to S6. Each stage ends with a demo and a measurable gate. Do not start the next stage's core work until the gate passes.

**Alternatives.** Building all components in parallel risks having many parts and no working whole.

**Consequences.** There is always something to demonstrate. APK and serverless discovery arrive late, so their input formats should be examined as soon as the organiser's development set is available.

## D-03: Seeing an ID does not prove ownership

**Context.** The first idea was "flag any object the server never issued to this user". crAPI breaks it: a normal community-posts response contains other users' vehicle IDs, which an attacker then uses on the location API.

**Decision.** Use three relationships: `OWNS`, `GRANTED` and `MENTIONED`. Only the first two justify access. Classify them per response field.

**Alternatives.** Trust every returned ID (misses this attack). Ask teams to define ownership manually (accurate, but does not scale).

**Consequences.** Detects harvested IDs as well as guessed ones. Needs several identities' traffic to learn which fields are self-only.

## D-04: Use Envoy with ext_proc

| Option | Request blocking | Response body | Main drawback |
|---|---|---|---|
| **Envoy `ext_proc`** | Yes | Yes | Extra network hop |
| Envoy `ext_authz` | Yes | No | Cannot learn from responses |
| Envoy WebAssembly filter | Yes | Yes | Harder state sharing and debugging |
| Apache APISIX plugin | Yes | Yes | Logic is tied more closely to the gateway |

**Decision.** Use `ext_proc`, because ownership is learned from responses and enforcement happens on requests.

**Consequences.** The guard is a separate, testable service. We must measure and control the extra hop. The core decision logic stays independent of Envoy so another gateway can be added.

## D-05: Inspect bodies selectively

**Decision.** Use `BUFFERED_PARTIAL`, only on routes that need it.

**Reason.** Full `BUFFERED` mode returns an error when a body exceeds the limit, which could break a genuine large response. `STREAMED` mode leaves us to handle IDs split across chunks.

**Consequences.** Large bodies may be cut off. Incomplete data is marked unknown and never used as proof that a user lacks ownership.

## D-06: Go inline, Python offline

**Decision.** Go for the guard; Python for discovery, learning and the control API.

**Reason.** The guard needs predictable latency and concurrency. Discovery and analysis benefit from Python's parsing and data libraries. The problem statement suggests both languages.

**Consequences.** Shared logic such as pseudonymisation needs common test vectors so both languages give identical output.

**Rust was considered.** It offers lower memory use and no garbage-collection pauses, but takes longer to build with, and most of the added delay is expected to come from the network hop and body parsing. Revisit only if S6 measurements show the guard itself is too slow.

## D-07: Explainable models first

**Decision.** Use graphs, robust statistics, transition probabilities and learned rules.

**Reason.** Blocking a real user needs a reason a person can check. These methods also need less data and run quickly.

**Consequences.** Some new patterns may be missed. A more complex model may be added offline as an extra signal, but it may not block by itself.

## D-08: Pseudonymise at capture

**Decision.** Apply keyed HMAC-SHA256 inside the capture process and store only pseudonyms.

**Alternatives.** Plain hashes are easy to guess for short IDs. Encryption keeps raw data recoverable. Redacting everything destroys the links needed for ownership.

**Consequences.** Links survive but values do not. Losing the key means relearning; leaking it exposes low-variety IDs to guessing. Pseudonymised data may still count as personal data, so access and retention limits remain necessary.

## D-09: Fail open by default

**Context.** If the guard fails, either protection or service must stop.

**Decision.** Let traffic continue by default and raise an alert. Allow selected high-risk routes to fail closed.

**Consequences.** A guard outage does not become a business outage, but attackers might try to overload it. Capacity limits and health alerts are part of S4. Envoy's default is fail-closed, so this must be set explicitly.

## D-10: One event cannot block

**Decision.** One suspicious event may raise an alert only. Blocking needs repeated behaviour and at least two independent signal types.

**Reason.** Shared links, support work and incomplete history can all look unusual once.

**Consequences.** An attacker may read a small number of records first. Optional strict mode closes that gap on routes with reliable ownership data. We report the number of records read before a block.

## D-11: Store labels on separate axes

**Context.** An API can be both internal and deprecated, or shadow and partner-facing. One label would hide this.

**Decision.** Store lifecycle, audience and direction separately, and derive one primary label for the seven categories requested.

**Consequences.** More accurate, with a simple view for scoring. The precedence order must be checked against the organiser's labels.

## D-12: PostgreSQL and Redis only

**Decision.** PostgreSQL for durable data; Redis for fast state and event streams.

**Alternatives.** Kafka and a graph database suit larger deployments but add setup and operating work. The ownership queries needed inline are direct lookups, not deep graph searches.

**Consequences.** A simple lab. Storage is kept behind interfaces so it can be replaced later.

## D-13: Learn only from trusted, delayed events

**Decision.** Do not learn from suspicious events; hold others before learning; keep every snapshot reversible.

**Reason.** Otherwise a patient attacker can teach the system that abuse is normal.

**Consequences.** The model adapts more slowly. New releases need the special handling in DESIGN section 4.8.

## D-14: Start with crAPI

**Decision.** Use OWASP crAPI for S0 to S4. Add VAmPI and Juice Shop to check that we have not designed for one app only.

**Reason.** Its documentation lists challenges for object and function authorisation, authentication, excessive data exposure, rate limiting and coupons.

**Consequences.** crAPI has no official list of shadow and zombie APIs that we know of, so we must seed our own with known answers. Good crAPI scores do not guarantee good held-out scores.

## D-15: Start with our own test app

**Context.** Docker was not available when S0 started, so crAPI and Envoy could not run. crAPI also has no known list of shadow and zombie APIs to score against.

**Decision.** Build PaisaBank, a small, deliberately vulnerable Go API with known hidden APIs, labelled attacks and benign twins. Capture its traffic with our own proxy. Add crAPI behind Envoy when Docker is available, and before S2 ends.

**Consequences.** The lab needs only Go and Python, replays in seconds and gives identical results each time. The risk is designing the detector around an app we wrote ourselves, so results on crAPI and the organiser's data matter more than results on PaisaBank.

## D-16: One pseudonym domain for all object IDs

**Context.** The first design mixed the object type into each pseudonym, so account `1001` and order `1001` would differ. But the learner discovers types by noticing that a response ID and a later request ID are equal, so it needs to compare them **before** it knows their type.

**Decision.** All object IDs share one domain. Identities, network sources and clients keep separate domains. Object types are added by the learner afterwards.

**Consequences.** Links can be learned. Two unrelated objects with the same short number also look equal, so a binding needs repeated evidence, not one match.

## D-17: SQLite and a plain page for S1

**Context.** [D-12](#d-12-postgresql-and-redis-only) planned PostgreSQL, and the dashboard was planned in React.

**Decision.** Use SQLite and one plain HTML page for S1. The move to PostgreSQL, Redis and React was first planned for S2 and is now S4 ([D-19](#d-19-one-guard-in-memory-until-s4)).

**Consequences.** S1 runs without Docker or extra packages. Storage sits behind one small class, so only that class should need to change. The page works only on the local machine and has no user accounts yet.

**Update, S4.** The same storage class now works on SQLite and PostgreSQL. The plain page stays for `python -m discovery serve`, which needs no Docker. The React dashboard has sign-in and roles and runs with the control service.

## D-18: Hide unknown path words

**Context.** `/people/ravi` and `/people/search` look the same to a machine. Storing every word would sometimes store a name.

**Decision.** Keep a path word only if it appears in code or specs, or once five different callers have used it. Otherwise store a pseudonym.

**Consequences.** Names in paths stay private. The cost is that a rarely used route missing from both code and specs appears as `/v2/{word}`. The API is still reported, but several such routes can look like one. A name that five callers visit would be revealed.

## D-19: One guard, in memory, until S4

**Context.** S2 only watches. There is one guard, and no action to share or undo.

**Decision.** The guard loads a model file when it starts, keeps recent activity in memory and writes decisions to a file. PostgreSQL, Redis and React wait until S4, when actions, overrides and rollback need shared, lasting state.

**Consequences.** S2 is simpler and quicker to test. Restarting the guard forgets the last 24 hours of activity, and a new model needs a restart. Neither is acceptable once the guard enforces, so both are part of S4.

**Update, S4.** Both are solved, see [D-21](#d-21-one-control-document-and-memory-rebuilt-from-the-log).

## D-20: Learn the rules, then let a person approve them

**Context.** Coupon, checkout and OTP abuse depend on how each business works. Rules written by hand for PaisaBank would score well there and be useless on another estate.

**Decision.** The guard contains no route names. The learner finds order rules, one-time steps, staff-only APIs and usual response shapes from traffic. A learned order rule stops at `alert` until a person approves it. Since S4 this is done in the console and is part of the policy version; the estate file only sets the first policy.

**Alternatives.** Hand-written rules per app are quicker and more exact but do not transfer. A machine-learned sequence model might catch more, but it is harder to explain and needs more data than we have.

**Consequences.** The same detectors can run on another application. A rule exists only if enough normal traffic showed it, so rarely used features and staff APIs may get none ([ISS-32](ISSUES.md#iss-32-rare-behaviour-is-not-learned)). Skipping payment stays at `alert` until its rule is approved.

## D-21: One control document, and memory rebuilt from the log

**Context.** Guards need the policy, overrides and kill switch within a second, and must not forget an attack when they restart.

**Decision.** The control service publishes everything a guard must obey as one numbered JSON document, saved in PostgreSQL first. Guards read it every 200 ms. After a restart, a guard replays the last 24 hours of its own pseudonymised log instead of loading counters from Redis.

**Alternatives.** Separate Redis keys per override would be smaller, but a guard could see half of a change. Writing every counter to Redis would survive the loss of the guard's disk, but it adds a network call to each request.

**Consequences.** A change is seen whole or not at all, and rollback only means publishing an older version. The request path never waits for Redis. A guard that loses its log starts with the model only. Counters are not shared between guards, which stays open in [ISS-13](ISSUES.md#iss-13-state-across-several-guards).

## D-22: Read apps and deployment files with our own small readers

**Context.** We planned to use jadx and apktool for Android apps and Semgrep or tree-sitter for code. They need Java or large downloads, and they produce source code that we would still have to search.

**Decision.** A small Python reader opens the compiled code inside an app directly and follows only text and network calls. Deployment files are parsed as data with PyYAML and never rendered or run. No scanner contacts a network.

**Alternatives.** jadx recovers more from complex apps and is well tested. Rendering Helm charts would cover templates, but it runs the chart's own logic.

**Consequences.** A scan takes under a second, needs one package and works offline. An app is untrusted input, and nothing from it is run or unpacked to disk. The cost is that less is recovered from unusual apps ([ISS-11](ISSUES.md#iss-11-apk-paths-may-be-hidden)), and the reader is our own code to maintain.
