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

**Hard rules, all required:** compatible HTTP method; same number of segments after gateway rewrites; no conflict between fixed segments; same direction; not known to belong to two different services.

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

**Gateway routes.** Specifications, apps and traffic use the public path, while code uses the path inside the service. Public paths are changed the way the gateway changes them before matching, so `/mobile/v1/accounts/{id}` and `/v1/accounts/{id}` become one API. A route for one exact path is evidence of an API. A route for everything under a prefix is not; it is stored as the way in to the APIs it covers. If nothing is known behind it, it is listed as a gap.

The guard uses the same list of renames (`-rewrites`). Without it, an attacker could use the second path to avoid what was learned about the first.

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

Evidence of retirement: removed from the current spec or code, a sunset date in the past, a declared retirement, or a newer version in the family while the old one is missing from the docs. Reachable means a response other than 404 or 405 in traffic, a route still present in the deployed code, a deployed serverless function, a live gateway route, or a permitted local probe.

An API found only in code, with no traffic or documentation, is `unconfirmed`. It is shown but not counted as shadow until there is evidence of use. A released app that calls a deployed, undocumented API counts as evidence of use.

An API is `internal` only when its service appears in the deployment files and no public route leads to it. If the service is missing from those files, exposure stays `unknown`, because missing files prove nothing.

### 3.5 API profile

| Attribute | Sources, strongest first |
|---|---|
| Owner | CODEOWNERS or service catalogue, Kubernetes labels, repository path; otherwise "unassigned" |
| Authentication | Observed traffic, then spec security, code middleware and gateway config; disagreements are findings |
| Exposure | Gateway and ingress config, then observed source networks |
| Sensitivity | Values detected in request and response bodies |

### 3.6 Deployment files, serverless and Android apps

| Source | What is read |
|---|---|
| Gateway | Kubernetes Ingress and Gateway API, Istio, Envoy, nginx, APISIX, Kong, Docker Compose ports |
| Serverless | Serverless Framework, AWS SAM and CloudFormation, Azure Functions |
| Services | Kubernetes services and workloads, their owner labels, and addresses of other services in their settings |
| Android app | Compiled code and web assets: Retrofit annotations, addresses, and paths joined from parts |

- Files are recognised by their content. A file that cannot be read becomes a gap instead of stopping the scan.
- Kubernetes Secrets are never read. From other settings, only addresses of services are kept.
- The app reader runs nothing, writes no unpacked files and has size limits. Path words that look like a key, number or name are replaced with a placeholder.
- Calls from an app to hosts outside the estate are listed as outbound.

### 3.7 Dependency graph

| Line | From | Source |
|---|---|---|
| calls | Users, partners and apps to an API | Traffic, Android app |
| served by | An API to its service | Code folder, gateway route, serverless definition |
| calls | A service to another service or an outside host | Service settings, outbound traffic |
| gives IDs to | An API to an API | ID links learned in section 4.2 |

Every line keeps the file or reason that shows it. Shadow and zombie APIs have a coloured border and their label in words.

### 3.8 Sensitive data detection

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

For each API and caller we count requests over 5 minutes, 1 hour, 24 hours and 7 days. Training stores the median, the median absolute deviation (MAD) and the largest count of any normal caller. A caller is far above normal when the count passes the highest of these:

```text
limit = max(floor, 3 * largest_normal, median + 6 * 1.4826 * MAD)
floor = 30 in 5 minutes, 60 in an hour, 200 in a day, 500 in a week
```

The floor stops a short training period from making ordinary use look extreme.

**Not built yet:** separate baselines for each user or role, and time gaps between requests.

### 4.6 Flow model

Every rule is learned from traffic. No route or field name of the protected app is written in the guard.

- **Order of steps.** When a response creates an object, such as an order, the learner follows that object through later writes. If a step always came after another (at least 98% of 20 or more objects, from 5 or more callers), skipping the first is abuse. If a step happens once per object, repeating it is abuse.
- **Pairs.** If at least 90% of calls to A are followed within 10 minutes by B with the same value, many unfinished A calls suggest flooding. This is how OTP sending is covered.
- **Sign-in and codes.** Any request with a password, OTP or similar field is watched. Different accounts failing from one source is credential stuffing. Repeated failures on one account is guessing, even when the attempts come from many addresses. Old and new versions of a route share one count.

**Approval.** A learned order rule stops at `alert` until a person approves it, under `approved_rules` in the estate file.

### 4.7 Contracts

One contract is written per API, to `contracts.json`. Example (values shortened):

```json
"GET /v2/admin/users": {
  "roles": ["admin"], "privileged": true, "state": "learning",
  "fields": ["users[].role", "users[].userId", "users[].username"],
  "records": {"users[].userId": 76},
  "sources": ["code", "traffic"], "conflicts": [], "confidence": 0.38
}
```

- **Roles:** a role counts only if at least 5% of its users call the API, so one curious customer does not open a staff API.
- **Privileged:** only staff or partner roles use it. Any other verified role is flagged.
- **Fields and records:** used to spot sensitive fields that never appeared before and unusually long lists. A new harmless field is not reported.
- **State:** `active` after 20 requests from 5 users, otherwise `learning`. Exposure is checked only on active contracts.
- **Conflicts:** fields seen in traffic but missing from the specification are listed for review.

### 4.8 New APIs and releases

1. A new API has no contract or order rules, so those detectors stay silent. BOLA on a learning route stops at `alert`, unless the answers prove it (5.3).
2. If at least 5 users, and at least half of those using a step, break the same order rule within 2 hours, it is treated as a likely release. The action stops at `alert` and the page shows one "possible release" finding instead of one per user.
3. After checking the change, train the model again.

An attacker controlling many accounts could imitate a release and stay at `alert`. See [ISS-31](ISSUES.md#iss-31-many-accounts-can-imitate-a-release).

### 4.9 Safe learning

Only low-risk events are learned. Training is a separate offline step that a person starts, and it skips every request the guard scored at alert level or above. Learning after a fixed delay is not built ([ISS-04](ISSUES.md#iss-04-an-attack-can-teach-false-ownership)).

## 5. Detection

### 5.1 Detectors

The guard runs every detector and keeps the result with the highest risk.

| Attack | Main signals | OWASP API Top 10 (2023) |
|---|---|---|
| Reading others' records | No ownership, another owner known, several objects, ID stepping | API1 Broken Object Level Authorization |
| Credential stuffing | One source, many accounts that never work, high failure share | API2 Broken Authentication |
| Password or OTP guessing | Many failures in a row for one account, from any address | API2 Broken Authentication |
| Excessive data exposure | Sensitive field never returned before, unusual record count | API3 Broken Object Property Level Authorization |
| Heavy use | Requests far above normal in any of four time windows | API4 Unrestricted Resource Consumption |
| Stolen partner key | Key used from an address where that partner has not worked before; stronger with a new program, a new API, or both places active at once | API2 Broken Authentication |
| Functions above role | Verified role outside a staff-only contract | API5 Broken Function Level Authorization |
| OTP flooding, coupon and checkout abuse | Many unfinished steps, skipped or repeated steps | API6 Unrestricted Access to Sensitive Business Flows |
| Shadow or zombie use | Shown in the inventory; adds a small amount to every other detector | API9 Improper Inventory Management |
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

**Limits on the action**

- The first event of most kinds stops at `alert`.
- `block` needs at least two signals.
- Data exposure and unsafe third-party replies stop at `alert`, because the user did not cause them.

Weights and thresholds are hand-set starting values. They are in `guard/engine.go` and `guard/abuse.go`.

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

**APIs without history.** Some IDs never appear in normal traffic, so nobody is known to own them. The guard then looks at the answer:

- It shows data that belongs to another user, such as their account number: alert. After two such records in 24 hours, the next one is judged like any other record without ownership and can be refused.
- It shows only the caller's own data: the record is remembered as theirs and keeps working. If the same own data comes back for a second record, it proves nothing, because some APIs add it to every answer.
- Staff and partners only cause alerts here. So does an API where at least 5 users, and half of all users opening such records, get such answers, because that looks like a new feature.
- APIs without ownership data are listed on the Enforcement page. A person can mark them in `private_routes`.

### 5.4 Multi-step incidents

Findings by the same user within 24 hours are linked. A sign-in attack has no user yet, so it is linked by network source to what that source does next. Sharing an address alone never links two users, because an office shares one.

The incident also shows where the attacker collected the IDs. For example: *read the community feed, opened profiles, collected account numbers from a customer API, then read accounts through a zombie API.* Steps are in time order, every OWASP category is listed, and the risk uses the same formula with duplicate signals counted once.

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
- Block needs at least two signals.
- Learning routes cannot exceed `alert`, unless the answers for two records showed data that belongs to other users.
- If a challenge is not possible (no step-up path, a partner, or nobody signed in), rate-limit is used instead.
- Each repeat within 24 hours doubles the duration. No automatic action lasts longer than 24 hours.
- A level is never lowered while its action is active. It ends at expiry, or when a person cancels it.
- A refused request teaches the guard nothing: no ownership, no counts.

**What the client sees**

| Level | Reply |
|---|---|
| Challenge | `401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication"` and the step-up path. A token issued after the user confirms again is accepted |
| Rate-limit | One request a minute passes, the rest get `429` with `Retry-After` |
| Block | `403` with `Retry-After` |

Every refusal has a reference number for support. None says what was detected.

### 6.2 Scope

The guard picks the smallest scope that stops the behaviour.

| Behaviour | Scope |
|---|---|
| Reading others' records | This user, this route, **only records without proof of ownership**. Their own records still work |
| Other abuse by a signed-in user | This user, this route |
| Password stuffing, or abuse without sign-in | This network address, old and new versions of this route |
| Any abuse with a partner key | This key at this network address on this route, so the real partner keeps working |
| Password or code guessing | This address and this target account. If the attempts come from many addresses, the target account is only slowed, never blocked, so the real owner is not locked out |

A whole-route restriction can only be made by an administrator.

**Turning it on.** Each API is in one of three modes: *watch* (default), *enforce*, or *strict*. The console first shows how many requests and people an API would have affected.

### 6.3 Action record

```json
{
  "id": "act_4be1...",
  "level": "block",
  "scope": {"identity": "k1.7f3a...", "route": "GET /v1/accounts/{}", "unowned": true},
  "reason": "object_access",
  "request_id": "req-000123",
  "risk": 0.86,
  "policy_version": 12,
  "created_at": "timestamp",
  "expires_at": "timestamp",
  "repeat": 0,
  "created_by": "system",
  "guard": "guard-1"
}
```

An action without an expiry is invalid. Expiry is checked when the action is used, so it works even if a cleanup job stops.

### 6.4 Override and rollback

Priority: kill switch, human override, active action, automatic decision.

- **Cancel:** ends an action and exempts that scope until the action would have expired. Otherwise the next request would simply create it again.
- **Override:** allow or restrict a scope, with a reason and an expiry. A whole route, or more than 24 hours, needs an administrator.
- **Rollback:** one step makes the previous policy version active and removes automatic actions created by the bad version. Human overrides stay. The model version is part of the policy, so it rolls back too.
- **Kill switch:** every route returns to observe mode. A file next to the guard does the same when Redis and PostgreSQL are both unavailable.
- **Learned rules:** the policy lists which rules are approved, and which routes are never treated as a release.

### 6.5 Decision log

Every request produces one record, including allowed and refused requests: request ID, time, pseudonymised identity, route, risk, signals, computed action, applied action, action ID and why it applied, versions and guard latency. "Computed" and "applied" differ in observe mode, which lets us see what would have happened before turning enforcement on.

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
| `POST /overrides` | Add a temporary exception or restriction | Analyst; administrator for a whole route or over 24 hours | S4 |
| `POST /overrides/{id}/end` | End an override early | Analyst | S4 |
| `GET /policy` | Policy versions, guards, preview and learned rules | Viewer | S4 |
| `POST /policy` | Create a new policy version | Administrator | S4 |
| `GET /audit` | Who changed what, when and why | Analyst | S4 |
| `POST /policy/rollback` | Return to the previous version | Administrator | S4 |
| `POST /policy/kill-switch` | Return everything to observe | Administrator | S4 |
| `GET /graph` | Dependency graph | Viewer | S5 |

## 9. Dashboard

| Page | Content | Stage |
|---|---|---|
| Inventory | Labels, owner, authentication, exposure, sensitivity, source evidence | S1 |
| Findings | Priority list, reason, timeline, OWASP category | S2 |
| Enforcement | Mode of each API, active actions, time left, cancel, override, rollback, kill switch, learned rules, audit | S4 |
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
- Keep some attack variants unseen until S6. Commit the detector before scoring them, publish the first score, and never score a set as unseen twice.
- Every attack needs a **benign twin**, such as a support agent opening many accounts or a user opening a shared link.
- A privacy test plants known fake tokens, PANs and Aadhaar-like numbers, then searches databases, logs, streams and snapshots. Any match fails the build.
