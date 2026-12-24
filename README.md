# PramaanAPI

**Ownership-aware API discovery and runtime abuse defence.**

PramaanAPI finds every API an organisation runs, learns who legitimately owns which data, detects abuse made of valid-looking requests, and responds inline with actions that are narrow, temporary and reversible.

It is a proposed solution for **PS-03: API Discovery and Runtime Abuse Defence**, Cyber Security Innovation Challenge 2.0. "Pramaan" means proof: the system looks for proof that a user was given access to a record.

> **Status: all stages, S0 to S6, are complete.** On 11 attacks it had never seen, the detector found 10 and disrupted none of 1,049 normal requests. Attackers still read about half the records. Two weaknesses it showed have since been fixed, and a new unseen set is needed to score those fixes fairly ([final evaluation](docs/EVALUATION.md)). PramaanAPI builds one labelled API inventory from code, specifications, gateway and Kubernetes files, serverless definitions, Android apps and traffic. It learns who owns which record and how the app is normally used, detects eleven kinds of abuse live behind Envoy, and can challenge, slow or block the attacker. **Every API starts in watch mode**; an administrator turns enforcement on for one API at a time. Unless marked as measured, numbers in these documents are targets or starting values.

## The problem in one example

Ravi is a genuine PaisaBank customer who owns account 1001.

1. He opens account 1001 through `/v2/accounts/1001`. This is normal.
2. He finds an old URL, `/v1/accounts/{id}`, inside the mobile app. It was replaced by v2 but never switched off, and it has no ownership check.
3. He requests accounts 1002, 1003 and 1004, one every 20 seconds, and reads other customers' balances and PAN details.

His login is valid, each request is well-formed and he is under the rate limit. A firewall sees nothing wrong.

| Step | What PramaanAPI does |
|---|---|
| Discover | Finds v1 in the app and in traffic but not in the documentation, and labels it **zombie** |
| Learn | Knows Ravi owns 1001 and that 1002 belongs to someone else |
| Detect | Raises a broken object-level authorisation (BOLA) finding with evidence |
| Enforce | Limits, then blocks, only Ravi on only that route, with an expiry and an undo |

## How it works

```mermaid
flowchart LR
    A[Code, specs, configs, APKs, traffic] --> B[Discovery and reconciliation]
    B --> C[(API inventory)]
    C --> D[Behaviour model]
    D --> E[Inline guard at Envoy]
    E --> F[Findings, decisions, dashboard]
    F -->|human override and rollback| E
```

Three parts are our own work, as the problem statement requires:

1. **Cross-source reconciliation:** recognising that a code route, a traffic URL and a string in an APK are the same API.
2. **Behaviour model:** an ownership graph, a flow model and auto-generated contracts.
3. **Staged enforcement:** observe, alert, challenge, rate-limit, block.

## Build stages

We build in stages. Each one ends in something that can be demonstrated, and the next starts only when the exit gate passes. These are build stages S0-S6, not the challenge's own Stage 1 and Stage 2.

| Stage | Goal | Demo at the end |
|---|---|---|
| **S0 Foundation** | Local lab, labelled traffic, privacy layer, metrics harness | Replay normal and attack traffic; print a score |
| **S1 Discovery core** | Code + OpenAPI + traffic into one labelled inventory | Seeded shadow and zombie APIs appear, with recall |
| **S2 Ownership and BOLA** | Ownership graph, inline guard in observe mode | A BOLA attack is detected with evidence |
| **S3 Flows and contracts** | OTP, coupon, credential stuffing, role abuse, data exposure, third-party responses | Multi-step attack shown as one incident |
| **S4 Enforcement** | Full action ladder, expiry, override, rollback | Attacker blocked while another user is unaffected |
| **S5 Full coverage** | Gateway, Kubernetes, serverless and APK discovery; dependency graph | Whole-estate graph |
| **S6 Hardening** | Akto comparison, unseen attacks, latency tests, rehearsal | Final evaluation report |

If time runs short, S0, S1, S2 and S4 form the smallest convincing end-to-end product. The problem statement still asks for S3 and S5. Tasks and exit gates are in [FEATURES.md](FEATURES.md#build-stages-and-exit-gates).

## Documents

| File | Read it for |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data flow, deployment, failure behaviour |
| [DESIGN.md](DESIGN.md) | Algorithms, data models, scoring, interfaces |
| [DECISION.md](DECISION.md) | Choices made, alternatives and trade-offs |
| [FEATURES.md](FEATURES.md) | Features, acceptance criteria, stages, PDF traceability |
| [ISSUES.md](ISSUES.md) | Known problems, risks and open questions |
| [docs/EVALUATION.md](docs/EVALUATION.md) | Final results, how they were measured, and what fails |
| [docs/DEMO.md](docs/DEMO.md) | Demo script, and a demo step or gap for every requirement |

Suggested order for a new team member: this file, FEATURES, ARCHITECTURE, DESIGN, then DECISION and ISSUES.

## Technology

| Area | Choice |
|---|---|
| Inline gateway | Envoy with an external processing (`ext_proc`) service |
| Inline guard | Go |
| Discovery, learning, control API | Python |
| Storage | PostgreSQL (durable), Redis (fast state and event streams) |
| Dashboard | React with Vite |
| Route and APK extraction | Our own readers in Python; PyYAML for YAML files |
| Traffic generation | Our own replay and load tools in Go |
| Test applications | PaisaBank (our own, in `lab/`), then OWASP crAPI |
| Baseline | Akto |

## Repository layout

```text
pramaan-api/
  run_s0.py       Runs every S0 check with one command
  cmd/lab/        Command that runs the lab
  lab/            PaisaBank test app, traffic capture, labelled scenarios, crAPI setup
  privacy/        Pseudonyms in Go and Python, with shared test vectors
  eval/           Answers, metrics, leak test and simple-rules baseline

  run_s1.py       Runs every S1 check with one command
  run_s2.py       Runs every S2 check with one command (needs Docker)
  run_s3.py       Runs every S3 check with one command (needs Docker)
  discovery/      Source connectors, matching, labels, inventory and findings pages
  learner/        Learns ownership, flows and contracts; groups decisions into findings and incidents
  guard/          Go decision engine and its Envoy connection (S2)
  identity/       Checks token signatures
  cmd/guard/      Runs the guard; cmd/load/ measures its latency
  sensitive/      Detects Aadhaar-like, PAN-like, card and similar values
  cmd/capture/    Records traffic in front of a local gateway

  run_s4.py       Runs every S4 check with one command (needs Docker and Node.js)
  control/        Policy, overrides, rollback, kill switch, sign-in and audit log
  dashboard/      React interface

  run_s5.py       Runs every S5 check with one command
  lab/estate/     Small extra services, deployment files and an Android app for the lab
  lab/estates/    One configuration file for each application we scan
  lab/apps.py     Downloads the source of public test apps, at a fixed version

  run_s6.py       Final evaluation (needs Docker and Node.js)
  run_demo.py     The whole demo, with a check at every step
  eval/results/   Saved scores; first.json is never updated
  lab/akto/       Akto in a network without internet, for the comparison
  docs/           Final evaluation, demo script and a recording
```

## Getting started

You need **Go 1.27+** and **Python 3.13+**. Go downloads its own libraries on the first run. S2, S3, S4 and crAPI also need Docker, and S4 needs **Node.js 22+** to build the dashboard. S5 and crAPI read YAML files, which needs one Python package:

```text
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt     (on Linux and macOS: .venv/bin/python)
```

Then use that Python for the commands below.

```text
python run_s0.py
```

This runs the tests, starts PaisaBank on this machine only, replays about 1,600 labelled requests, scores a simple rule-based detector, and searches every output file for leaked personal data. Results are saved in `runs/dev/`, with a readable summary in `report.md`.

PaisaBank is **deliberately vulnerable**. All its people and numbers are synthetic. Do not expose it to a network.

### API inventory (S1)

```text
python run_s1.py            check discovery on PaisaBank
python run_s1.py --crapi    also check it on crAPI (needs Docker)
python -m discovery serve   open the inventory at http://127.0.0.1:8910
```

Run `run_s1.py` once before `serve`, because it creates the traffic that the inventory reads. The page shows every API with its label, risk, personal data, evidence and reasons, and lets you undo a wrong match.

| Measured on PaisaBank | Shadow found | Shadow precision | Zombie found | Zombie precision |
|---|---|---|---|---|
| Simple rules | 6 of 6 | 54.5% | 0 of 5 | n/a |
| PramaanAPI without source code | 3 of 6 | 60.0% | 4 of 5 | 80.0% |
| PramaanAPI, all S1 sources | 6 of 6 | 100.0% | 5 of 5 | 100.0% |

PaisaBank is our own app, so 100% there is expected, not proof. As an outside check, the code scanner found all 44 operations documented in OWASP crAPI's published specification, plus 20 that are not in it.

### Ownership and BOLA (S2)

```text
python run_s2.py                                   check detection live behind Envoy
python run_s2.py --crapi                           also attack crAPI through the guard
python -m discovery serve --run runs/s2/live       open the inventory and the findings
```

The findings page explains each suspected attack, shows its timeline, and lets you mark it as a real attack, a false alarm or allowed access. To learn from allowed access, run `python -m learner --reviewed runs/s2/live`.

- **BOLA:** all 5 single-attack BOLA scenarios are detected. In four of them, 2 records are read before the block level. The slow attack using IDs from the community feed reaches rate-limit but never block, so all 10 records could still be read at this stage; with enforcement in S4 it is 4.
- **crAPI:** all 3 requests using vehicle IDs taken from the feed were flagged, starting with the first. None of 173 normal requests raised an alert.

| Latency at 300 requests a second, all S3 detectors on | p50 | p95 | p99 |
|---|---|---|---|
| Envoy alone | 0.43 ms | 0.63 ms | 0.85 ms |
| Envoy with the guard | 0.93 ms | 1.15 ms | 1.58 ms |

Latency was measured with 4,500 requests on each path. The load tool, Envoy, guard and app all ran on one laptop with small responses, so treat it as a first reading. PaisaBank is our own app and its users are synthetic; these scores say nothing about real-world accuracy.

### Flows, contracts and incidents (S3)

```text
python run_s3.py                                   check every attack type live behind Envoy
python -m discovery serve --run runs/s3/live       open the inventory, incidents and findings
```

It needs Docker. The findings page now starts with attacks that have several steps, shown in order. The contracts learned for each API are saved in `runs/s3/contracts.json`.

| Attack type | Attacks detected | Strongest action | Normal twin that is left alone |
|---|---|---|---|
| Reading others' records | 6 of 6 | block | Shared statement, feed reader, support work |
| Password stuffing | 2 of 2 | block | Many people signing in from one office |
| OTP guessing | 1 of 1 | block | A mistyped code |
| OTP flooding | 1 of 1 | rate-limit | Asking for a code again |
| Coupon stacking, skipped payment | 2 of 2 | rate-limit, alert | One coupon, normal payment |
| Staff API used by a customer | 2 of 2 | block | Real admin and support work |
| Heavy use | 1 of 1 | block | App refreshing often |
| Extra personal data in a response | 1 of 1 | alert | New harmless fields |
| Unsafe reply from a third party | 1 of 1 | alert | Provider adds a harmless field |

Together that is **17 of 17** attack scenarios, against **2 of 17** for simple rules. Of 1,215 normal requests, none would be disrupted and 25 raised an alert: 24 from a simulated new release, shown as one finding, and 1 from a shared statement.

**Read these scores with care**
- The detectors were built while looking at these same scenarios, in an app we wrote. Scores on attacks kept aside are in the [final evaluation](docs/EVALUATION.md).
- With half the users missing from training, 14 of 17 are detected. Admin abuse, customer search abuse and coupon stacking are missed, because too little normal traffic was left to learn from ([ISS-32](ISSUES.md#iss-32-rare-behaviour-is-not-learned)).
- Two settings were made by hand in `lab/estates/paisabank.json`: the coupon rule is approved, and the profile contact route is marked private.

### Enforcement (S4)

```text
python run_s4.py           check enforcement live, including failures
python run_s4.py --demo    start everything, run one attack and leave it open to explore
python run_s4.py --attack  repeat the attack, to see it refused once the API is enforced
python run_s4.py --stop    stop the demo; its database is kept
```

The demo prints the dashboard address, `http://127.0.0.1:8930`, and an access key. Keys for all three roles are in `.lab/access-keys.json`.

| Private records read by attackers | Watching only | Enforcing | Enforcing, strict on 3 APIs |
|---|---|---|---|
| Guessed account IDs, 3 scenarios | 48 | 6 | 0 |
| IDs taken from the feed | 10 | 4 | 4 |
| Statements | 8 | 2 | 2 |
| Attack in several steps | 14 | 7 | 4 |
| Password stuffing, then theft | 6 | 0 | 0 |
| Customer search | 7 | 3 | 3 |
| Staff API used by a customer | 3 | 2 | 2 |
| Hidden parameter | 3 | 3 | 3 |
| **All** | **99** | **27** | **18** |

- **Normal use:** 0 of 1,215 normal requests were refused, and 0 of 9,849 in eight more replays with new random choices, using strict mode.
- **Speed of changes:** a new policy, cancel, rollback and the kill switch each took effect in under a second.
- **Narrow:** a blocked attacker still reaches their own account, and other users of the same API notice nothing.
- **Failures:** with Redis or PostgreSQL down, existing blocks stay and users are served. With the guard down, normal APIs stay open and the admin API closes.

| Latency at 300 requests a second | p50 | p95 | p99 |
|---|---|---|---|
| Envoy alone | 0.44 ms | 0.62 ms | 0.79 ms |
| Guard, watching | 0.94 ms | 1.13 ms | 1.46 ms |
| Guard, enforcing | 0.93 ms | 1.10 ms | 1.41 ms |

**Read these results with care**
- A few records are still read before the guard is sure. Strict mode stops the first request only when the owner is known, which is why it does not help with feed IDs or statements. The hidden parameter attack is only reported, never stopped, because the reply is the app's mistake.
- An attacker who is slowed but not blocked can still read one record a minute ([ISS-34](ISSUES.md#iss-34-a-limited-attacker-can-still-read-slowly)).
- The extra replays use the same synthetic people and the same kinds of behaviour, so they show stability, not real-world accuracy.
- Latency used 1,800 requests on each path, on one laptop. Volume limits were off, because 30 test users at this speed look like heavy use.

### The whole estate (S5)

```text
python run_s5.py                                                          check every source, about 10 seconds
python -m discovery serve --estate lab/estates/bank.json --run runs/s5    open the inventory, then choose Graph
```

It does not need Docker. The first run downloads the source of three public test apps, which is read but never run. The graph shows who calls each API, which service answers it, and what each service calls next. The S4 dashboard has the same page.

| Sources used, 48 APIs in the wider lab estate | Shadow found | Shadow precision | Zombie found | Zombie precision |
|---|---|---|---|---|
| Specifications and traffic only | 4 of 9 | 50.0% | 4 of 7 | 66.7% |
| Everything except source code | 5 of 9 | 62.5% | 7 of 7 | 100.0% |
| All sources | 9 of 9 | 100.0% | 7 of 7 | 100.0% |

We wrote this estate and its answers, so read the table as "what each source adds". These are apps we did not write. Each has only a configuration file in `lab/estates/`:

| App | Written routes found in code, first run | Now | Routes made while the app starts |
|---|---|---|---|
| Online Boutique | 0 of 13 | 13 of 13 | 0 |
| VAmPI | 0 of 14 | 14 of 14 | 0 |
| OWASP Juice Shop | 116 of 118 | 118 of 118 | 32, not found |

**Read these results with care**
- The first run is the honest score. Both zeros came from common patterns the scanner did not know: a prefix joined to the path in Go, and routes declared in the specification in Python. We added the patterns, not code for one app, and then tried Juice Shop for the first time.
- VAmPI's 14 APIs were in the inventory on the first run, from its specification. Only the link to the code was missing.
- Only the source of these apps was read. They were not running, so this says nothing about labels or traffic.
- Without source code, shadow APIs are still hard to name ([ISS-27](ISSUES.md#iss-27-rare-routes-are-hard-to-name-without-code)).
- gRPC, GraphQL, Terraform and Helm templates are not read ([ISS-18](ISSUES.md#iss-18-other-api-protocols), [ISS-37](ISSUES.md#iss-37-some-deployment-files-cannot-be-read)).

### Final evaluation and demo (S6)

```text
python run_s6.py           score every attack set, then test load and a crash
python run_s6.py --akto    also compare with Akto; the first run downloads about 1.2 GB
python run_demo.py         the whole demo from an empty database
```

| Attack set | Detected | Normal requests disrupted | Records read: watching / enforcing |
|---|---|---|---|
| Unseen, first score | 10 of 11 | 0 of 1,049 | 99 / 49 |
| Reserved, first score | 1 of 3 | 0 of 988 | 10 / 2 |
| Reserved, after we fixed what it showed | 3 of 3 | 0 of 988 | 10 / 2 |
| Development | 17 of 17 | 0 of 1,215 | 99 / 27 |

- **Missed at first:** a stolen partner key. A key used from a new address now raises an alert on the first request. The set then scores 11 of 11, but it is no longer unseen. Nothing is blocked unless the API is strict, because a partner that moves its server looks the same.
- **Detected but not stopped at first:** guessed customer IDs, on an API without history. The guard now also checks whose data is in the answers, and stops the guessing after 2 of 16 records. This was fixed after the first score too.
- **Speed:** no request failed at 3,000 a second, and the guard added about 0.6 ms at p50 and 1.4 ms at p99.
- **Akto:** both find 33 of 33 APIs from the same traffic. Akto's attack detection was not tested, so this is not a claim to be better at it.

Test conditions and all known failures are in [docs/EVALUATION.md](docs/EVALUATION.md).

### Recorded traffic and outside answer lists

```text
go run ./cmd/capture -har traffic.har -claims -host api.example -out runs/file/input
python -m eval --answers answers.json --inventory runs/s1/output/inventory.json
```

The first command reads a recorded traffic file (HAR) instead of live traffic. Nothing is sent anywhere, and names, numbers, tokens and addresses are replaced by pseudonyms as they are read. `-claims` reads the user from each token without a key, which is right only for recorded traffic that the app already checked. With `-model` it also writes a decision for every request. The second command prints how many hidden APIs an inventory found, and its precision, against any list of known APIs.

### crAPI behind Envoy

This part needs Docker with Compose. The first run downloads several large images.

```text
python lab/crapi/check.py
```

It starts OWASP crAPI behind Envoy at `http://127.0.0.1:8900`, without the guard, then confirms that login works, that the harvested vehicle-ID attack succeeds, and that crAPI cannot reach the internet. Image versions are pinned. crAPI's AI chatbot is left out because it needs an external API key.

To stop it, run `docker compose stop` in `lab/crapi`.

### The baseline: simple rules, not PramaanAPI

| Measure | Simple rules on the dev set |
|---|---|
| Attack scenarios detected | 2 of 17 |
| Benign requests disrupted | 0 of 1,215 |
| Hidden shadow APIs found | 6 of 6, but only 54.5% of its shadow labels were right |
| Hidden zombie APIs identified | 0 of 5 |

The rules are a rate limit and a failed-login limit. This is the score PramaanAPI has to beat. It comes from our own synthetic traffic, so it says nothing about real-world accuracy.

## Rules every contributor must follow

- Test only against the organiser's estate and the listed applications, **run locally**.
- Never scan public IP addresses, real mobile backends, production services or third-party APIs.
- Never store raw tokens, secrets or personal data in inventories, logs or model features.
- Keep organiser datasets, keys and `.env` files out of version control.
- Never report a target as a result. Every published number must come from the `eval/` harness.
