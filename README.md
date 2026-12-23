# PramaanAPI

**Ownership-aware API discovery and runtime abuse defence.**

PramaanAPI finds every API an organisation runs, learns who legitimately owns which data, detects abuse made of valid-looking requests, and responds inline with actions that are narrow, temporary and reversible.

It is a proposed solution for **PS-03: API Discovery and Runtime Abuse Defence**, Cyber Security Innovation Challenge 2.0. "Pramaan" means proof: the system looks for proof that a user was given access to a record.

> **Status: S0 (Foundation) is complete.** The local lab, privacy layer, scoring harness, and crAPI behind Envoy all work. **There is no PramaanAPI detector yet**; that starts in S1 and S2. Unless marked as measured, numbers in these documents are targets or starting values.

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

Suggested order for a new team member: this file, FEATURES, ARCHITECTURE, DESIGN, then DECISION and ISSUES.

## Planned technology

| Area | Choice |
|---|---|
| Inline gateway | Envoy with an external processing (`ext_proc`) service |
| Inline guard | Go |
| Discovery, learning, control API | Python |
| Storage | PostgreSQL (durable), Redis (fast state and event streams) |
| Dashboard | React |
| Route and APK extraction | Semgrep or tree-sitter; jadx and apktool |
| Traffic generation | k6 or Locust |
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

  discovery/      Planned: source connectors and reconciler (S1, S5)
  control/        Planned: control API (S1, S4)
  dashboard/      Planned: React interface (S1 onwards)
  guard/          Planned: Go inline decision service (S2)
  learner/        Planned: ownership, flow and contract learning (S2, S3)
```

## Getting started

You need **Go 1.27+** and **Python 3.13+**. No other packages are required.

```text
python run_s0.py
```

This runs the tests, starts PaisaBank on this machine only, replays about 1,360 labelled requests, scores a simple rule-based detector, and searches every output file for leaked personal data. Results are saved in `runs/dev/`, with a readable summary in `report.md`.

PaisaBank is **deliberately vulnerable**. All its people and numbers are synthetic. Do not expose it to a network.

### crAPI behind Envoy

This part needs Docker with Compose. The first run downloads several large images.

```text
python lab/crapi/check.py
```

It starts OWASP crAPI behind a pass-through Envoy at `http://127.0.0.1:8900`, then confirms that login works, that the harvested vehicle-ID attack succeeds, and that crAPI cannot reach the internet. Image versions are pinned. crAPI's AI chatbot is left out because it needs an external API key.

To stop it, run `docker compose stop` in `lab/crapi`.

### Measured so far: simple rules, not PramaanAPI

| Measure | Simple-rules baseline on the dev set |
|---|---|
| Attack scenarios detected | 1 of 12 |
| Benign requests disrupted | 0 of 1,106 |
| Hidden shadow APIs found | 6 of 6, but only 54.5% of its shadow labels were right |
| Hidden zombie APIs identified | 0 of 5 |

The rules are a rate limit and a failed-login limit. This is the score PramaanAPI has to beat. It comes from our own synthetic traffic, so it says nothing about real-world accuracy.

## Rules every contributor must follow

- Test only against the organiser's estate and the listed applications, **run locally**.
- Never scan public IP addresses, real mobile backends, production services or third-party APIs.
- Never store raw tokens, secrets or personal data in inventories, logs or model features.
- Keep organiser datasets, keys and `.env` files out of version control.
- Never report a target as a result. Every published number must come from the `eval/` harness.
