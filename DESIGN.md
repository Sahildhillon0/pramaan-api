# Design

This document describes how PramaanAPI makes its decisions. Weights, windows and thresholds are **starting values** to be tuned on development data, not measured results.

## 1. Terms

| Term | Meaning |
|---|---|
| Evidence | One observation that an API exists, from one source |
| Identity | A pseudonymised user, client, partner or service |
| Object | A pseudonymised record such as an account, order or vehicle |
| Binding | A learned link between a response field and a later request parameter |
| Ownership edge | What we know about one identity's relationship to one object |
| Contract | Expected roles, fields and limits for one API |
| Finding | A suspected problem with its evidence |
| Action | A temporary enforcement measure |

## 2. Pseudonymisation

```text
pseudonym = key_version + "." + base64url( HMAC-SHA256(key, domain + 0x00 + trimmed_value) )[0:22]
```

- `domain` is one of `obj`, `identity`, `source` or `client`. All object IDs share `obj`, because the learner must compare them before it knows their type ([D-16](DECISION.md#d-16-one-pseudonym-domain-for-all-object-ids)).
- Passwords, one-time codes and similar secrets are never recorded, not even as pseudonyms.
- A plain hash is not enough: account numbers have few possible values and could be guessed. The secret key prevents this only while it stays secret, so it is never stored beside the data.
- Tokens are never stored, even as pseudonyms. Only the verified subject claim is pseudonymised.
- Pseudonyms carry a key version. During rotation the guard checks the new and old versions until old edges expire.
- A path word that is not in code or specs may be a person's name. It stays hidden until five different callers have used it ([D-18](DECISION.md#d-18-hide-unknown-path-words)).
- Hashing hides whether two IDs are neighbours, so the guard calculates the numeric step in memory **before** hashing and keeps only a category: `first`, `same`, `+1`, `small`, `other`.

## 3. Discovery

### 3.1 Evidence record

```json
{
  "source": "openapi | code | traffic | gateway | ingress | serverless | apk",
  "method": "GET",
  "host": "api.paisabank.local",
  "raw_path": "/v1/accounts/{id}",
  "location": "services/accounts/routes.py:42",
  "direction": "inbound | outbound",
  "attributes": {"auth": "bearer", "deprecated": false},
  "first_seen": "timestamp",
  "last_seen": "timestamp"
}
```

Traffic paths are templated in memory before being written, because a raw path can contain personal data.

### 3.2 Path templating

1. Match against templates already known from code, specs and configs.
2. Otherwise classify each segment: integer, UUID, long hexadecimal or token, date, email, fixed word.
3. For uncertain segments, compare values at that position. Many values followed by the same structure suggests a parameter.
4. Keep version segments such as `v1` fixed.
5. Record a confidence. Uncertain templates stay separate until more evidence arrives.

Example: `/api/v1/accounts/1002` becomes `/api/v1/accounts/{integer}`.

### 3.3 Reconciliation

**Hard rules, all required:** compatible HTTP method; same number of segments after gateway rewrites; no conflict between fixed segments; same direction.

**Then a score.** When the path is identical, response fields are ignored: a difference there means the specification is out of date, and it is reported as a finding instead.

| Feature | Starting weight |
|---|---|
| Fixed path segments match | 0.40 |
| Host or service match | 0.20 |
| Parameter types and positions match | 0.15 |
| Request or response fields overlap | 0.15 |
| Gateway or deployment link between the two | 0.10 |

Unavailable features are left out and the remaining weights rescaled, with a lower confidence.

- **0.80 or more:** merge.
- **0.55 to 0.80:** keep separate and show as a suggested merge.
- **Below 0.55:** separate APIs.
- A path word that is still hidden for privacy (section 2) can only be suggested, never merged automatically.
- Traffic that was never answered cannot create an API or join a merely similar one.

Merges keep all original evidence and can be undone. Different versions are never merged; they are linked as a **version family**, which is how zombie candidates are found.

### 3.4 Labels

The seven labels in the problem statement describe different things, so three fields are stored and one primary label is derived for display.

| Field | Values |
|---|---|
| Lifecycle | documented, shadow, deprecated, zombie, unconfirmed |
| Audience | public, internal, partner |
| Direction | inbound, outbound |

| Label | Rule |
|---|---|
| **Outbound** | Our service calls a host outside the estate |
| **Zombie** | Evidence of retirement **and** still reachable |
| **Shadow** | In use, not in any documentation, no evidence of retirement |
| **Deprecated** | Marked as deprecated but still officially supported |
| **Partner** | Used through partner credentials, routes or configuration |
| **Internal** | Reachable only from inside the estate |
| **Documented** | Present in a current specification |

Primary label order: outbound, zombie, shadow, deprecated, partner, internal, documented.

Evidence of retirement: removed from the current spec or code, a sunset date in the past, a declared retirement, or a newer version in the family while the old one is missing from the docs. Reachable means a response other than 404 or 405 in traffic, a route still present in the deployed code, a live gateway route (S5), or a permitted local probe.

An API found only in code, with no traffic or documentation, is `unconfirmed`. It is shown but not counted as shadow until there is evidence of use.

### 3.5 API profile

| Attribute | Sources, strongest first |
|---|---|
| Owner | CODEOWNERS or service catalogue, Kubernetes labels, repository path; otherwise "unassigned" |
| Authentication | Observed traffic, then spec security, code middleware and gateway config; disagreements are findings |
| Exposure | Gateway and ingress config, then observed source networks |
| Sensitivity | Values detected in request and response bodies |

### 3.6 Sensitive data detection

| Type | Check |
|---|---|
| Aadhaar-like | 12 digits, first digit 2-9, valid Verhoeff checksum |
| PAN-like | `AAAAA9999A` pattern with a valid holder-type fourth letter |
| Card-like | 13-19 digits, known prefix, valid Luhn checksum |
| Account number | Digits **and** a supporting field name such as `accountNo` |
| IFSC, UPI ID, phone, email | Pattern plus field-name context |

Only the type, field path, count and confidence are stored. A checksum alone still passes some random numbers, so field name and frequency also count: a type is reported only when at least 80% of the values in a field match.

## 4. Behaviour model

### 4.1 Identity

Order of preference: verified token subject, verified session, API key or client certificate, then source network plus client fingerprint for requests before login. Identities are linked to a role when known. Sessions and tokens can change without losing the user's history.

### 4.2 Binding response fields to request parameters

When the pseudonym from response field `accounts[].id` often appears later in parameter `{id}` of another API, the two are bound to the same object type. This gives us object types without manual setup, and data dependencies for the graph and flow model.

### 4.3 Ownership graph

The key lesson from OWASP crAPI is that **seeing an ID is not owning it**. Its `/community/api/v2/community/posts/recent` response includes each author's `vehicleid`. That ID can then be used on `/identity/api/v2/vehicle/<vehicleid>/location` to locate another user. A system that trusted every ID returned by the server would miss this attack.

| Edge | Meaning | Created when |
|---|---|---|
| `OWNS` | The object belongs to this identity | The identity created it, or it came from a learned self-only field |
| `GRANTED` | Access was deliberately given | Share, assignment or role rule |
| `MENTIONED` | The identity has merely seen the ID | It came from a feed, search result or shared field |

**Self-only or shared?** For each response **field**, not just each route:

```text
exclusivity = objects seen by exactly one identity / all objects seen in that field
```

High exclusivity over enough identities suggests a self-only field such as `/me/accounts`. Low exclusivity suggests a feed. Fields without enough data create only `MENTIONED` edges. At least five identities are needed to judge a field.

**Repeated use.** Some records never appear in a self-only field. If one user alone returns to at most two such records in separate sessions, a weaker `OWNS` edge (confidence 0.6) is created. This has a known risk, described in [ISS-04](ISSUES.md#iss-04-an-attack-can-teach-false-ownership).

**Poisoning protection:**

- An ID that merely echoes the requested ID never creates an edge.
- IDs in a response to a suspicious request are quarantined.
- Without this, one successful attack would teach the system that the attacker owns the victim's record.

Edges store identity, object, type, kind, source field, confidence, first and last seen, and expiry.

### 4.4 Private or public objects

Any user may open `/products/{id}`, so missing ownership means nothing there. Each route has a privacy score:

```text
route_privacy = share of trusted past accesses where the caller owned or was granted the object
```

It is calculated from routes with sufficient ownership coverage and multiplies the BOLA score. A public catalogue has a value near 0. A route used by fewer than five identities is still learning, so its strongest action is `alert`.

**Staff.** Roles listed as staff in the estate file are compared with their own role. Opening up to twice the largest daily number seen in training is normal; beyond that the usual scoring applies.

### 4.5 Volume and timing

For each identity and route we track request count, distinct objects, failure ratio and time gaps over 5 minutes, 1 hour, 24 hours and 7 days. Long windows catch slow attacks.

Values are compared using median and median absolute deviation, which one extreme value cannot easily distort. New identities borrow from wider groups:

```text
baseline = w * identity + (1 - w) * role_or_endpoint,   w = n / (n + 20)
```

### 4.6 Flow model

- **Transitions:** the probability of the next API given the previous one or two, with coarse time gaps.
- **Learned rules:** for example "payment follows checkout" or "a coupon is used once per order". A rule needs enough support and very high consistency, and is reviewed before it can trigger blocking.
- **Shared values:** the order ID used at payment should be the one created at checkout.

### 4.7 Contracts

```yaml
api: GET /v2/accounts/{id}
version: 3
state: active            # learning | active | retired
roles: [customer, support]
object: {type: account, relation: [OWNS, GRANTED]}
response:
  allowed_fields: [id, type, balance, currency]
  sensitive_fields: [balance]
sources: [openapi, code, traffic]
confidence: 0.93
```

Contracts are drafted from specs, code and trusted traffic. If sources disagree, the contract stays in `learning` and the conflict is shown.

### 4.8 New APIs and releases

1. A new API starts in `learning`; the strongest automatic action is `alert`.
2. A new version inherits its family's baseline at reduced confidence.
3. If many unrelated identities change behaviour together soon after a deployment, treat it as a likely release, pause learning and ask for review.
4. The API becomes active after enough identities, requests and days, or human approval.

### 4.9 Safe learning

Only low-risk events are learned, after a delay (24 hours by default, shortened for lab replays). Anything later linked to an incident is removed first. Snapshots are versioned and reversible.

## 5. Detection

### 5.1 Detectors

| Attack | Main signals | OWASP API Top 10 (2023) |
|---|---|---|
| Reading others' records | No ownership, another owner known, several objects, ID stepping | API1 Broken Object Level Authorization |
| Credential stuffing | One source, many usernames, high failure ratio, few tries each | API2 Broken Authentication |
| OTP guessing | Many failed verifications for one target, or old-version use | API2, API6 |
| Excessive data exposure | Fields outside the contract, sensitive fields, unusual record count | API3 Broken Object Property Level Authorization |
| Resource abuse | Volume or cost far above baseline | API4 Unrestricted Resource Consumption |
| Functions above role | Role outside the contract; admin route never used by that role | API5 Broken Function Level Authorization |
| OTP, coupon, checkout abuse | Skipped or repeated steps, one-time rule broken, automated timing | API6 Unrestricted Access to Sensitive Business Flows |
| Shadow or zombie use | Inventory label plus live traffic | API9 Improper Inventory Management |
| Unsafe third-party response | Unexpected schema, type, size, redirect or active content from an outbound API | API10 Unsafe Consumption of APIs |

API7 (Server Side Request Forgery) and API8 (Security Misconfiguration) are not among the attacks named in the problem statement. We report them only when evidence appears, such as an unexpected outbound host or conflicting authentication settings.

### 5.2 Scoring

Each signal has a strength `s` from 0 to 1 and a weight `w`. Independent signals combine so that several weak ones can add up without passing 1:

```text
risk = gate * (1 - product(1 - w_i * s_i))
```

`gate` is `route_privacy` for BOLA and 1 for most other detectors.

| BOLA signal | Weight | Strength |
|---|---|---|
| No `OWNS` or `GRANTED` edge | 0.30 | 1 if absent, 0 if ownership data is incomplete |
| Another identity `OWNS` it | 0.55 | Confidence of that edge |
| Distinct unowned objects, `k` | 0.60 | `min(1, (k - 1) / 4)` |
| Regular ID steps | 0.35 | 1 from the second consistent step |
| Zombie or shadow route | 0.15 | 1 if labelled |

### 5.3 Worked example: Ravi

`route_privacy = 0.95`, all owner edges have confidence 1, and v1 is a zombie. Route v1 inherits its ownership and privacy data from v2.

| Request | k | Calculation | Risk | Action |
|---|---|---|---|---|
| Account 1001 (his own) | 0 | Ownership satisfied, BOLA not evaluated | 0 | Allow |
| Account 1002 | 1 | 0.95 x (1 - 0.70 x 0.45 x 0.85) | 0.70 | Alert (first-event cap) |
| Account 1003 | 2 | adds 0.85 x 0.65 | 0.81 | Rate-limit |
| Account 1004 | 3 | adds 0.70 x 0.65 | 0.83 | Rate-limit |
| Account 1005 | 4 | adds 0.55 x 0.65 | 0.86 | Block before forwarding |

In this default setting Ravi can still read up to three records before he is blocked. That is the cost of not punishing a single unusual click. Routes with reliable ownership data can use **strict mode**, which refuses the first request for an object with a known different owner. See [ISS-21](ISSUES.md#iss-21-some-records-are-read-before-a-block).

### 5.4 Multi-step incidents

Findings are linked when they share an identity, object, source or data dependency within a time window. For example: *used a zombie API, collected IDs from a feed, then opened records owned by others.* The incident keeps the ordered steps and maps to every relevant OWASP category. Its risk uses the same combination formula, with duplicate signals counted once.

### 5.5 Priority

```text
priority = risk * impact
impact   = 0.5 * data_sensitivity + 0.3 * internet_exposure + 0.2 * affected_objects   (each 0 to 1)
```

The dashboard shows the components as well as the total.

### 5.6 Evidence

Every finding shows a plain-language reason, contributing signals and weights, pseudonymised identity and objects, the request timeline, API label and version, model and policy versions, OWASP mapping and confidence.

> Identity `u:7f3a...` opened 4 accounts it does not own through a retired API in 80 seconds. All 4 have a different known owner, and the IDs increased by 1 each time.

## 6. Enforcement

### 6.1 Ladder

| Level | Risk | Effect | Default expiry |
|---|---|---|---|
| Observe | Below 0.40 | Log only | - |
| Alert | 0.40 | Create a finding | - |
| Challenge | 0.60 | Ask for OTP or re-login | 10 minutes |
| Rate-limit | 0.75 | Slow this identity on this route | 15 minutes |
| Block | 0.85 | Refuse this identity on this route | 15 minutes |

**Guard rails**

- One event cannot exceed `alert`, except on routes explicitly set to strict mode.
- Block needs at least two independent signal types besides missing ownership.
- Learning routes cannot exceed `alert`.
- If the application does not support a challenge, use rate-limit instead.
- Repeated abuse can double the expiry, up to 24 hours. A person must approve anything longer.
- To step down, risk must stay below the level's threshold by 0.10 for 5 minutes, which prevents rapid switching.

### 6.2 Scope

Choose the first scope that stops the behaviour: identity + route + object type, identity + route, identity + API family, then source + route for pre-login attacks. A whole-route action always needs human approval.

### 6.3 Action record

```json
{
  "action_id": "act_01",
  "level": "block",
  "scope": {"identity": "u:7f3a...", "route": "GET /v1/accounts/{id}"},
  "reason": "BOLA",
  "finding_id": "fnd_01",
  "risk": 0.86,
  "policy_version": 12,
  "created_at": "timestamp",
  "expires_at": "timestamp",
  "created_by": "system"
}
```

An action without an expiry is invalid. Expiry is checked when the action is used, so it works even if a cleanup job stops.

### 6.4 Override and rollback

Priority: kill switch, human override, active action, automatic decision.

- **Override:** allow or restrict a scope, with a reason and an expiry.
- **Rollback:** one step makes the previous policy version active and removes automatic actions created by the bad version. Human overrides stay.
- **Kill switch:** every route returns to observe mode.

### 6.5 Decision log

Every request produces one record, including allowed requests: decision ID, time, pseudonymised identity, API ID, risk, signals, computed action, applied action, versions and guard latency. "Computed" and "applied" differ in observe mode, which lets us see what would have happened before turning enforcement on.

## 7. Data model

```mermaid
erDiagram
    API ||--o{ EVIDENCE : has
    API ||--o{ CONTRACT : has
    API }o--|| API_FAMILY : belongs_to
    API ||--o{ API_DEPENDENCY : calls
    IDENTITY ||--o{ OWNERSHIP_EDGE : has
    OBJECT ||--o{ OWNERSHIP_EDGE : has
    API ||--o{ DECISION : receives
    IDENTITY ||--o{ DECISION : makes
    FINDING }o--o{ DECISION : supported_by
    INCIDENT ||--o{ FINDING : groups
    FINDING ||--o{ ACTION : causes
    POLICY_VERSION ||--o{ ACTION : governs
    ACTION ||--o{ AUDIT_EVENT : records
```

## 8. Control API

| Method and path | Purpose | Role | Stage |
|---|---|---|---|
| `GET /inventory` | Search and filter APIs | Viewer | S1 |
| `GET /inventory/{id}` | API profile and evidence | Viewer | S1 |
| `POST /inventory/merges` | Accept a suggested merge | Analyst | S1 |
| `POST /inventory/merges/undo` | Undo a wrong merge | Analyst | S1 |
| `POST /inventory/merges/forget` | Remove an earlier correction | Analyst | S1 |
| `GET /findings` | Risk-ranked findings | Viewer | S2 |
| `PATCH /findings/{id}` | Confirm, dismiss or comment | Analyst | S2 |
| `GET /decisions` | Search the decision log | Analyst | S2 |
| `GET /actions` | Current and past actions | Viewer | S4 |
| `POST /actions/{id}/cancel` | Cancel an action | Analyst | S4 |
| `POST /overrides` | Add a temporary exception | Analyst | S4 |
| `POST /policy/rollback` | Return to the previous version | Administrator | S4 |
| `POST /policy/kill-switch` | Return everything to observe | Administrator | S4 |
| `GET /graph` | Dependency graph | Viewer | S5 |

## 9. Dashboard

| Page | Content | Stage |
|---|---|---|
| Inventory | Labels, owner, authentication, exposure, sensitivity, source evidence | S1 |
| Findings | Priority list, reason, timeline, OWASP category | S2 |
| Enforcement | Active actions, time left, cancel, override, rollback | S4 |
| Graph | Services, APIs, data links, shadow and zombie highlights | S5 |
| Evaluation | Recall, precision, false positives, latency, run details | S6 |

## 10. Testing and measurement

| Measure | Definition |
|---|---|
| Discovery recall | Hidden APIs correctly found and labelled / all hidden APIs |
| Discovery precision | Correct shadow or zombie labels / all such labels given |
| Detection recall | Attack scenarios detected / all attack scenarios, per type |
| Benign disruption | Benign requests challenged, limited or blocked / all benign requests |
| Time to detect | Records accessed, and seconds passed, before alert and before block |
| Added latency | Percentiles with guard minus Envoy alone, under the same load |

- Split data by **user and scenario**, not randomly by request, so the same attack does not appear in both tuning and testing.
- Keep some attack variants unseen until S6.
- Every attack needs a **benign twin**, such as a support agent opening many accounts or a user opening a shared link.
- A privacy test plants known fake tokens, PANs and Aadhaar-like numbers, then searches databases, logs, streams and snapshots. Any match fails the build.
