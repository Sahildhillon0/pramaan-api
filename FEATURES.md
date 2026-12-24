# Features

**Status:** S0 (F-P1, F-P2, F-V1, F-V2, F-V3) and S1 (F-D1 to F-D8, F-U1) and S2 (F-B1, F-B2, F-B3, F-B8, F-T1, F-T8, F-E1, F-E7, F-E9, F-U2) and S3 (F-D13, F-B4 to F-B7, F-T2 to F-T7) and S4 (F-E2 to F-E6, F-E8, F-U3) and S5 (F-D9 to F-D12, F-U4, F-U5) and S6 (F-V4, F-V5, F-T9, F-X1) are done.

- **Must:** needed to answer the problem statement.
- **Should:** strengthens the result.
- **Could:** only after all Must items work.

Targets here are our own unless marked as a PDF requirement.

## Feature list

### Discovery

| ID | Feature | Priority | Stage | Done when |
|---|---|---|---|---|
| F-D1 | OpenAPI import | Must | S1 | Methods, paths, authentication, fields and deprecation are read from valid specs; invalid specs give a clear error |
| F-D2 | Source-code route extraction | Must | S1 | Routes are found in the frameworks used by the test app, with file and line |
| F-D3 | Traffic discovery | Must | S1 | APIs absent from code and specs appear from replayed traffic |
| F-D4 | Path templating | Must | S1 | Different IDs on one route produce one API; fixed words and versions are preserved |
| F-D5 | Cross-source reconciliation | Must | S1 | One API seen in three sources becomes one record with three pieces of evidence; merges can be undone |
| F-D6 | Labelling | Must | S1 | Every API has the three label fields, a primary label and a reason |
| F-D7 | API profile | Must | S1 | Owner, authentication and exposure are shown, or explicitly "unknown" |
| F-D8 | Sensitive data detection | Must | S1 | Aadhaar-like, PAN-like, card and account data are detected from traffic without storing values |
| F-D9 | Gateway and Kubernetes ingress import | Must | S5 | Routes and path rewrites link public paths to services |
| F-D10 | Serverless import | Must | S5 | HTTP routes are read from the supplied definition format |
| F-D11 | APK discovery | Must | S5 | URLs and API paths are extracted without contacting any host |
| F-D12 | Dependency graph | Must | S5 | Callers, services, APIs and outbound links are displayed |
| F-D13 | Outbound API inventory | Must | S3 | Calls leaving through the egress listener are labelled outbound |

### Behaviour model

| ID | Feature | Priority | Stage | Done when |
|---|---|---|---|---|
| F-B1 | Identity resolution | Must | S2 | A user stays the same across token refreshes; unverified identities are marked |
| F-B2 | Object binding | Must | S2 | Response IDs are linked to the request parameters that use them |
| F-B3 | Ownership graph | Must | S2 | `OWNS`, `GRANTED` and `MENTIONED` are separated, including crAPI's community feed |
| F-B4 | Volume and timing baselines | Must | S3 | Fast and slow patterns are measured over four time windows |
| F-B5 | Flow model | Must | S3 | Skipped, repeated and reordered steps are identified |
| F-B6 | Auto-generated contracts | Must | S3 | Roles and fields are drafted with sources and confidence |
| F-B7 | New API and release handling | Must | S3 | A new version does not trigger blocking while it is learning |
| F-B8 | Poisoning-safe learning | Must | S2 | Replaying an attack repeatedly does not make it look normal |

### Detection

| ID | Feature | Priority | Stage | Done when |
|---|---|---|---|---|
| F-T1 | BOLA detection | Must | S2 | Guessed and harvested IDs are detected; public objects are not |
| F-T2 | Role abuse detection | Must | S3 | A normal user calling an administrator function is detected |
| F-T3 | Business-flow abuse | Must | S3 | OTP, coupon and checkout scenarios are detected below the rate limit |
| F-T4 | Credential stuffing | Must | S3 | Many usernames with few attempts each are detected |
| F-T5 | Excessive data exposure | Must | S3 | Unexpected or excessive sensitive fields are reported |
| F-T6 | Unsafe third-party responses | Must | S3 | Malformed or unexpected responses from a mock provider are detected |
| F-T7 | Multi-step incidents | Must | S3 | Related findings become one ordered incident |
| F-T8 | Evidence and OWASP mapping | Must | S2 | Every finding has a reason, signals, timeline and category |
| F-T9 | Coordinated abuse across accounts | Should | S6 | Several accounts sharing a pattern are grouped |

### Enforcement

| ID | Feature | Priority | Stage | Done when |
|---|---|---|---|---|
| F-E1 | Inline guard in observe mode | Must | S2 | Decisions are calculated for live requests and none is altered |
| F-E2 | Five-level action ladder | Must | S4 | Observe, alert, challenge, rate-limit and block all work |
| F-E3 | Narrowest-scope selection | Must | S4 | Blocking one identity does not affect another on the same route |
| F-E4 | Automatic expiry | Must | S4 | Actions stop at expiry even if the cleanup job is off |
| F-E5 | Human override | Must | S4 | An analyst can cancel or exempt, with reason and audit entry |
| F-E6 | One-step rollback | Must | S4 | One operation restores the previous policy |
| F-E7 | Complete decision log | Must | S2 | One pseudonymised record exists per request, including allowed ones |
| F-E8 | Failure mode and kill switch | Must | S4 | Guard failure and kill switch behave as documented |
| F-E9 | Latency reporting | Must | S2 | Results are compared with Envoy alone; repeated in S4 and S6 |

### Dashboard

| ID | Feature | Priority | Stage | Done when |
|---|---|---|---|---|
| F-U1 | Inventory page | Must | S1 | APIs can be searched and filtered, with evidence |
| F-U2 | Findings page | Must | S2 | Findings are ranked by priority and explain why |
| F-U3 | Enforcement console | Must | S4 | Actions, time left, override and rollback are available |
| F-U4 | Dependency graph page | Must | S5 | Shadow and zombie APIs are highlighted |
| F-U5 | Evaluation page | Should | S6 | Metrics and run details are shown |

### Privacy and evaluation

| ID | Feature | Priority | Stage | Done when |
|---|---|---|---|---|
| F-P1 | Keyed pseudonymisation | Must | S0 | Go and Python produce identical results from shared test vectors |
| F-P2 | Planted-secret leak test | Must | S0 | No planted value is found in any output; runs in every later stage |
| F-V1 | One-command local lab | Must | S0 | A new machine can start the lab from the README |
| F-V2 | Labelled traffic with benign twins | Must | S0 | Every scenario has a label and a matching legitimate case |
| F-V3 | Metrics harness | Must | S0 | One command produces a repeatable report |
| F-V4 | Akto comparison | Should | S6 | Both systems see the same traffic, and settings are recorded |
| F-V5 | Unseen-scenario evaluation | Must | S6 | Reserved attacks are tested without further tuning |
| F-X1 | Finding export | Could | S6 | Findings export as JSON for other security tools |

## Build stages and exit gates

No dates are given because the team size and challenge deadlines are not recorded here. See [ISS-24](ISSUES.md#iss-24-deadlines-and-scoring-are-unknown).

### S0: Foundation

**Goal:** make progress measurable before building detection.

1. Install the tools and confirm language choices.
2. Run crAPI and Envoy locally, with Envoy passing traffic through.
3. Create at least five shadow and five zombie test APIs, and keep their answer list separate.
4. Script normal users, attacks and benign twins.
5. Build pseudonymisation, the leak test and the metrics harness.

**Exit gate**
- [x] The lab starts with one command.
- [x] Replaying the same data gives the same report.
- [x] The leak test passes, and fails when a leak is deliberately added.

**Status on 23 December 2026: complete.** The gate passes for PaisaBank with `python run_s0.py`, and crAPI runs behind pass-through Envoy with `python lab/crapi/check.py`. The lab has 6 shadow APIs, 5 zombie APIs, 12 attacks and 12 benign twins, plus a reserved set of 3 attacks and 3 twins.

**Moved to later stages**
- Labelled crAPI traffic: S1 for discovery, S2 for attacks and benign twins.
- An unsafe third-party response scenario: S3 with F-T6, because it needs outbound capture.

### S1: Discovery core

**Goal:** one trustworthy inventory from code, OpenAPI and traffic.

1. Build the three connectors.
2. Build templating, reconciliation, labelling and sensitivity detection.
3. Add the inventory API and page.
4. Examine the organiser's development set if available, including APK and serverless formats.

**Exit gate**
- [x] At least 90% recall and 90% precision on seeded shadow and zombie APIs.
- [x] Every label can be traced to evidence.
- [x] A wrong merge can be undone.

**Status on 23 December 2026: complete.** Run `python run_s1.py --crapi`. Frameworks covered: Go `net/http` and gorilla/mux, Spring, Django, Flask and Express. Task 4 waits for the organiser's development set.

### S2: Ownership and BOLA

**Goal:** detect one important attack very well, without affecting traffic.

1. Connect the guard to Envoy in observe mode.
2. Build identity, binding, ownership and safe learning.
3. Build BOLA scoring, evidence and the findings page.
4. Take the first latency measurement.

**Exit gate**
- [x] Both guessed-ID and harvested-ID attacks are detected.
- [x] Shared-link, support-agent and public-object twins would not be challenged, limited or blocked.
- [x] Every replayed request has one decision record.
- [x] Latency is reported against Envoy alone.

**Status on 23 December 2026: complete.** Run `python run_s2.py --crapi`. The guard runs beside Envoy in observe mode. It also checks that Envoy and the lab proxy give identical decisions, and that traffic continues when the guard is down.

**Moved to later stages**
- PostgreSQL, Redis and the React dashboard: S4 ([D-19](DECISION.md#d-19-one-guard-in-memory-until-s4)).
- Swapping in a new model without a restart: S4, together with policy rollback.

### S3: Flows and contracts

**Goal:** cover the remaining attack types. This is the largest stage, so it has two parts.

- **S3a, flows:** baselines, OTP, coupon, checkout and credential stuffing.
- **S3b, contracts:** roles, exposed fields, outbound APIs, third-party responses and release handling.

Then link findings into multi-step incidents.

**Exit gate**
- [x] At least one attack and one benign twin per type behave as expected.
- [x] A multi-step attack appears as one ordered incident.
- [x] A simulated new release causes no computed action above alert.

**Status on 23 December 2026: complete.** Run `python run_s3.py`. Nine attack types are covered, each with a normal twin. The check also trains with half the users missing, trains twice to confirm the same model, and compares Envoy with the lab proxy, including outbound calls.

**Moved to later stages**
- Approving learned rules from the page instead of the estate file: S4, with policy versions.
- Baselines for each user and role: S6, if the evaluation shows they are needed.

### S4: Enforcement

**Goal:** act safely.

1. Build the ladder, scope and expiry.
2. Build override, rollback, kill switch and the console.
3. Run in observe mode first, compare computed with expected actions, then enable route by route.
4. Test guard, Redis and database failures.

**Exit gate**
- [x] The attacker is blocked while a second user on the same route is unaffected.
- [x] Benign disruption is at most 0.1% on development replays, with the sample size stated.
- [x] Expiry, override, rollback and kill switch pass automated tests.
- [x] Records read before block are reported.

**Status on 23 December 2026: complete.** Run `python run_s4.py`. No normal request was refused: 0 of 1,215 on the development set, and 0 of 9,849 in eight more replays where the same people make new random choices. The check also stops Redis, PostgreSQL, the control service and the guard while an attack is running.

**Moved to later stages**
- Sharing counters between several guards: S6 ([ISS-13](ISSUES.md#iss-13-state-across-several-guards)).
- A web page for the step-up code: only the API exists ([ISS-12](ISSUES.md#iss-12-a-challenge-needs-application-support)).

### S5: Full coverage

**Goal:** complete every discovery source in the problem statement.

1. Add gateway, Kubernetes, serverless and APK connectors.
2. Apply gateway rewrites in reconciliation.
3. Build the dependency graph.
4. Test a second application.

**Exit gate**
- [x] All source types feed one inventory.
- [x] Discovery recall has not fallen since S1.
- [x] The APK connector makes no network calls.
- [x] The second application needs configuration only, not code written for that app.

**Status on 23 December 2026: complete.** Run `python run_s5.py`. Three public apps are read with only a configuration file. The first two needed new general patterns in the scanner before their routes were found; the first-run scores are kept in `eval/answers/outside.json` and in the README.

**Not covered**
- gRPC and GraphQL ([ISS-18](ISSUES.md#iss-18-other-api-protocols)).
- Terraform and unrendered Helm templates ([ISS-37](ISSUES.md#iss-37-some-deployment-files-cannot-be-read)).
- Routes an app makes while it starts ([ISS-38](ISSUES.md#iss-38-some-routes-exist-only-while-an-app-runs)).

### S6: Hardening and final evaluation

**Goal:** prove it and present it.

1. Freeze thresholds, then test reserved scenarios.
2. Compare with Akto using the same traffic.
3. Run load, failure and privacy tests.
4. Prepare the report, demo script and a recorded backup.

**Exit gate**
- [x] Recall, benign disruption and latency are reported with test conditions and known failures.
- [x] The full demo runs twice from a clean start.
- [x] Every PDF requirement below has a demo step or a stated gap.

**Status on 24 December 2026: complete.** Run `python run_s6.py --akto` and `python run_demo.py --twice`. The report is in [docs/EVALUATION.md](docs/EVALUATION.md), and the demo steps and gaps are in [docs/DEMO.md](docs/DEMO.md).

**Not done**
- Akto's attack detection was not compared, only its API discovery.
- Baselines for each user and role were not built. The unseen attacks did not show a need for them.
- Guessed records without a known owner ([ISS-39](ISSUES.md#iss-39-records-with-no-known-owner-are-only-reported)) and the missed partner key ([ISS-40](ISSUES.md#iss-40-a-stolen-partner-key-is-not-noticed)) were fixed later. A fair score for both fixes needs a new unseen set.

## Problem statement traceability

| PDF requirement | Features |
|---|---|
| Find APIs in code, specs, gateway and Kubernetes configs, serverless, APKs and traffic | F-D1, F-D2, F-D3, F-D9, F-D10, F-D11 |
| Merge into one inventory and label | F-D4, F-D5, F-D6, F-D13 |
| Owner, authentication, exposure, sensitivity | F-D7, F-D8 |
| Normal behaviour per identity and endpoint | F-B1 to F-B5 |
| Handle new releases and new APIs | F-B6, F-B7 |
| Detect BOLA | F-T1 |
| Detect role abuse | F-T2 |
| Detect OTP, coupon and checkout abuse | F-T3 |
| Detect credential stuffing | F-T4 |
| Detect excessive data exposure | F-T5 |
| Detect unsafe third-party responses | F-T6 |
| Detect multi-step attacks from valid calls | F-T7 |
| Observe, alert, challenge, rate-limit or block inline | F-E1, F-E2 |
| Narrow scope, expiry, override, rollback | F-E3, F-E4, F-E5, F-E6 |
| Inventory and dependency graph, with recall reported | F-U1, F-D12, F-U4, F-V3 |
| OWASP mapping and benign traffic untouched | F-T8, F-V2, F-V5 |
| Report latency and log every decision | F-E7, F-E9 |
| Dashboard of risk-ranked findings with evidence | F-U2 |
| Beat the Akto baseline (suggested) | F-V4 |
| Never store raw tokens, secrets or personal data | F-P1, F-P2 |

## Out of scope

- Scanning public, production or third-party systems.
- Replacing application-level authorisation. PramaanAPI is a second line of defence.
- Fixing vulnerable source code automatically.
- Decompiling protected apps by bypassing their security controls.
- A general web application firewall for injection attacks.
