# Issues

Known design problems, risks and open questions. Most are design risks rather than software bugs. All are **open** unless marked otherwise.

- **High:** could make a main result wrong or block a stage.
- **Medium:** reduces quality or needs a workaround.
- **Low:** can wait.

| ID | Issue | Severity | Stage |
|---|---|---|---|
| [ISS-01](#iss-01-normal-responses-leak-other-users-ids) | Normal responses leak other users' IDs | High | S2 |
| [ISS-02](#iss-02-legitimate-ids-from-outside-the-api) | Legitimate IDs from outside the API | High | S2 |
| [ISS-03](#iss-03-support-and-admin-users-look-like-attackers) | Support and admin users look like attackers | High | S2 |
| [ISS-04](#iss-04-an-attack-can-teach-false-ownership) | An attack can teach false ownership | High | S2 |
| [ISS-05](#iss-05-hashing-hides-sequential-ids) | Hashing hides sequential IDs | Medium | S2 |
| [ISS-06](#iss-06-large-or-compressed-responses) | Large or compressed responses | High | S2 |
| [ISS-07](#iss-07-forged-or-shared-identities) | Forged or shared identities | High | S2 |
| [ISS-08](#iss-08-ambiguous-paths) | Ambiguous paths | Medium | S1 |
| [ISS-09](#iss-09-recall-needs-a-known-answer) | Recall needs a known answer | High | S0 |
| [ISS-10](#iss-10-shadow-and-zombie-can-be-confused) | Shadow and zombie can be confused | Medium | S1 |
| [ISS-11](#iss-11-apk-paths-may-be-hidden) | APK paths may be hidden | Medium | S5 |
| [ISS-12](#iss-12-a-challenge-needs-application-support) | A challenge needs application support | Medium | S4 |
| [ISS-13](#iss-13-state-across-several-guards) | State across several guards | Medium | S6 |
| [ISS-14](#iss-14-outbound-calls-may-be-invisible) | Outbound calls may be invisible | High | S3 |
| [ISS-15](#iss-15-pseudonymisation-key-risk) | Pseudonymisation key risk | High | S0 |
| [ISS-16](#iss-16-attacks-spread-across-accounts) | Attacks spread across accounts | Medium | S6 |
| [ISS-17](#iss-17-development-tools-are-missing) | Development tools are missing | High | S0 |
| [ISS-18](#iss-18-other-api-protocols) | Other API protocols | Medium | S5 |
| [ISS-19](#iss-19-organiser-data-format-is-unknown) | Organiser data format is unknown | High | S1 |
| [ISS-20](#iss-20-submission-wording-needs-a-correction) | Submission wording needs a correction | High | Now |
| [ISS-21](#iss-21-some-records-are-read-before-a-block) | Some records are read before a block | High | S4 |
| [ISS-22](#iss-22-logging-every-decision-under-load) | Logging every decision under load | Medium | S4 |
| [ISS-23](#iss-23-scope-is-larger-than-the-time-available) | Scope may be larger than the time available | High | All |
| [ISS-24](#iss-24-deadlines-and-scoring-are-unknown) | Deadlines and scoring are unknown | High | Now |
| [ISS-25](#iss-25-a-plain-word-in-a-path-can-be-personal) | A plain word in a path can be personal | High | S1 |
| [ISS-26](#iss-26-capture-does-not-run-inside-envoy-yet) | Capture does not run inside Envoy yet | Medium | S2 |
| [ISS-27](#iss-27-rare-routes-are-hard-to-name-without-code) | Rare routes are hard to name without code | High | S5 |
| [ISS-28](#iss-28-discovery-scores-come-from-our-own-app) | Discovery scores come from our own app | High | S1 |
| [ISS-29](#iss-29-slow-harvested-id-attacks-only-raise-alerts) | Slow harvested-ID attacks only raise alerts | High | S4 |
| [ISS-30](#iss-30-detection-needs-the-owner-in-training) | Detection needs the owner in training | High | S3 |
| [ISS-31](#iss-31-many-accounts-can-imitate-a-release) | Many accounts can imitate a release | Medium | S6 |
| [ISS-32](#iss-32-rare-behaviour-is-not-learned) | Rare behaviour is not learned | High | S6 |
| [ISS-33](#iss-33-attack-scores-come-from-scenarios-we-built-with) | Attack scores come from scenarios we built with | High | S6 |
| [ISS-34](#iss-34-a-limited-attacker-can-still-read-slowly) | A limited attacker can still read slowly | High | S6 |
| [ISS-35](#iss-35-blocking-an-address-can-affect-others-behind-it) | Blocking an address can affect others behind it | Medium | S6 |
| [ISS-36](#iss-36-a-crash-can-lose-the-last-moments-of-the-log) | A crash can lose the last moments of the log | Medium | S6 |
| [ISS-37](#iss-37-some-deployment-files-cannot-be-read) | Some deployment files cannot be read | Medium | S6 |
| [ISS-38](#iss-38-some-routes-exist-only-while-an-app-runs) | Some routes exist only while an app runs | Medium | S6 |
| [ISS-39](#iss-39-records-with-no-known-owner-are-only-reported) | Records with no known owner are only reported | High | After S6 |
| [ISS-40](#iss-40-a-stolen-partner-key-is-not-noticed) | A stolen partner key is not noticed | High | After S6 |
| [ISS-41](#iss-41-faults-found-in-review-and-not-fixed) | Faults found in review and not fixed | High | After S6 |

---

## Needs attention now

### ISS-20: Submission wording needs a correction

The drafted form answer says "A request for an object never issued to that user signals BOLA." This is incomplete because servers sometimes show users other people's IDs (ISS-01).

**Replace with:** "An object request without proof of ownership signals BOLA."

**Done when:** the submission is updated, or the team notes that it was already submitted and prepares to explain the improvement.

### ISS-24: Deadlines and scoring are unknown

The problem statement does not give deadlines, team rules or scoring weights. The available form screenshot is cut off after "Proposed Solution".

**Done when:** these are recorded here, the rest of the form is checked, and stages have dates.

### ISS-17: Development tools are missing

Go, Python and Docker now work on the first development machine. On Windows, Docker needs WSL, administrator rights and a restart.

**Done when:** every teammate's machine passes `python run_s0.py` and `python lab/crapi/check.py`.

## Discovery

### ISS-08: Ambiguous paths

`/users/me` and `/users/123` have the same shape but mean different things. Few requests make it hard to tell a fixed word from a parameter.

**Plan:** prefer templates from code and specs; keep low-confidence traffic templates separate.
**Done when:** a test set of difficult paths passes and uncertain cases are visible.

### ISS-09: Recall needs a known answer

Recall cannot be calculated without knowing every hidden API. We know of no official shadow and zombie list for crAPI.

**Plan:** add our own hidden APIs, with the answer list unavailable to the detector. Have a different team member create some of them.
**Done when:** the harness reports recall from a separate answer file.
**Progress:** done for PaisaBank. The hidden APIs were written by the same author as the harness, so a teammate should still add some.

### ISS-10: Shadow and zombie can be confused

An undocumented old API could be either. Our rule depends on evidence of retirement, and the organiser may use a slightly different definition.

**Plan:** show the reason and confidence; compare with development-set labels.
**Done when:** the rule agrees with the organiser's definition or the difference is documented.

### ISS-11: APK paths may be hidden

Apps can build URLs while running, obfuscate code or load settings remotely.

**Plan:** combine text strings, network-library annotations and simple constant joining. Report confidence and unresolved fragments.
**Done when:** supplied APKs are processed offline and limits are reported.
**Progress in S5:** the reader works offline on our own obfuscated test app. It found 22 APIs, 3 of them without the HTTP method, and reported one path that is only built while the app runs. It cannot read addresses inside native code, compiled React Native (Hermes) bundles or settings loaded later. It has not been tried on an app written by someone else, and our test app contains code only, so it cannot be installed.

### ISS-18: Other API protocols

GraphQL sends many operations to one path. gRPC and Thrift do not use normal REST paths, and some suggested microservice demos use such protocols internally.

**Plan:** support REST with JSON first. Check the development set, then add the protocol it actually needs.
**Done when:** unsupported traffic is counted and displayed instead of silently ignored.
**Progress in S5:** not solved. In Online Boutique, only the web service uses HTTP. The other services appear in the graph with their links, but their gRPC methods are not listed.

### ISS-19: Organiser data format is unknown

The development set is due at shortlisting. We do not know its log format, whether response bodies are included, or which serverless formats it uses. Without response bodies, ownership learning is much weaker.

**Plan:** keep import separate from analysis. If responses are missing, infer ownership from creation calls, repeated use and exclusivity, with lower confidence.
**Done when:** an adapter loads the set and reports any missing fields.
**Progress on 24 December 2026:** `cmd/capture -har` reads a HAR file, reports requests without a client address, and can read users from tokens when no key is supplied (`-claims`). `python -m eval --answers FILE --inventory FILE` scores an inventory against any answer list. Other log formats still need an adapter, and the organiser's format is still unknown.

## Behaviour and detection

### ISS-01: Normal responses leak other users' IDs

crAPI's community feed returns other users' vehicle IDs, so an ID's presence in a response cannot prove ownership.

**Plan:** classify relationships per response field ([D-03](DECISION.md#d-03-seeing-an-id-does-not-prove-ownership)).
**Done when:** the vehicle-location attack is detected and normal use of the feed is not.
**Closed on 23 December 2026:** both the PaisaBank and crAPI attacks are detected, and reading the feed raises nothing.

### ISS-02: Legitimate IDs from outside the API

A user may receive a record through an email link, QR code, notification or family account.

**Plan:** one event raises at most an alert; learn explicit share routes as `GRANTED`; let analysts mark share patterns.
**Done when:** the shared-link benign twin is never challenged, limited or blocked.
**Limit:** strict mode would refuse these users, so it must not be used on routes that support sharing.
**Progress in S2:** the shared-link twin passes, and an analyst can mark a finding as allowed access, which becomes `GRANTED` after the next training. Share routes are not learned automatically yet.

### ISS-03: Support and admin users look like attackers

Support staff legitimately open many customers' records.

**Plan:** compare with the same role, use contracts and require a trusted role source. Do not exempt staff fully, because their accounts can also be stolen.
**Done when:** normal support work passes and unusual bulk access by the same role is still detected.
**Closed on 23 December 2026:** normal support work raises no alert, and a unit test confirms that access beyond twice the role's usual day is flagged.

### ISS-04: An attack can teach false ownership

If a stolen record's response is learned normally, the attacker becomes its apparent owner.

**Plan:** ignore echoed IDs, quarantine suspicious responses and delay learning ([D-13](DECISION.md#d-13-learn-only-from-trusted-delayed-events)).
**Done when:** repeating an attack 100 times does not lower its score.
**Progress in S2:** 100 repeats do not lower the score, in the guard or in training. One gap remains: if the real owner never appears in training, an attacker who alone returns to the same one or two records can earn a weak ownership edge. Delayed learning is not built yet; training is a separate offline step.

### ISS-05: Hashing hides sequential IDs

After hashing, 1002 and 1003 no longer look related.

**Plan:** calculate a step category in memory, then discard the raw value.
**Done when:** ID stepping is detected and the leak test still passes.
**Closed on 23 December 2026:** steps are detected and the leak test passes.

### ISS-06: Large or compressed responses

Partial buffering can cut JSON short, and compressed bodies cannot be read directly.

**Plan:** use a parser that accepts incomplete JSON, handle common compression with strict size limits, and mark missing data unknown.
**Done when:** large and compressed responses reach the client unchanged and never create false evidence.
**Progress in S2:** cut-off and gzip bodies are read safely, and a cut-off list marks ownership as incomplete. Brotli and other encodings are marked unreadable. A large-response test through Envoy is still missing.

### ISS-07: Forged or shared identities

If a token's signature is not checked, an attacker can pretend to be the owner. crAPI includes a token-forging challenge. Shared accounts also mix behaviour.

**Plan:** verify signatures where keys are available; mark others unverified and prevent them from building ownership.
**Done when:** a forged token cannot gain ownership or damage the real user's baseline.
**Progress in S2:** signatures are checked for HS256 and RS256 tokens, and unverified users cannot build ownership. A forged token that the application accepts is recorded as unverified but raises no finding yet; that belongs to S3.

### ISS-14: Outbound calls may be invisible

An inbound gateway does not see the application calling third parties.

**Plan:** route lab outbound calls through an Envoy egress listener with a mock provider. Encrypted calls that bypass it show at most the destination, not the content.
**Done when:** unsafe mock responses are detected and the coverage limit is stated.
**Closed on 23 December 2026:** four kinds of unsafe reply from the mock provider are detected through the egress listener. The limit remains: only calls the app is configured to send through the listener are seen, and in the lab they are plain HTTP.

### ISS-16: Attacks spread across accounts

One hundred accounts reading one record each may look harmless individually.

**Plan:** group by route, target pattern, timing, client fingerprint and network. Shared networks are weak evidence, because many real users can share an address.
**Done when:** a coordinated scenario creates one incident and a shared-office twin does not.
**Progress in S6:** sign-in and one-time code attacks spread over many addresses now raise one finding, and the office and mobile network twins are not disrupted. It is an alert only. Five or more accounts reading a few records each on one API become one incident, but only a unit test covers that.

## Enforcement and operation

### ISS-12: A challenge needs application support

The gateway cannot create a complete OTP experience by itself, and API clients may not understand a challenge.

**Plan:** demonstrate with a small local step-up page and a documented response format. Use rate-limit where challenge is unsupported.
**Done when:** the supported client can complete a challenge and an unsupported client gets a clear response.
**Closed on 23 December 2026:** `run_s4.py` completes a challenge through Envoy: `401`, a new code, then access. Clients that cannot do this are slowed with `429` instead. PaisaBank has the step-up API but no web page for it, and the organiser's apps would each need such an API.

### ISS-13: State across several guards

Two guards may each see only half of an attack.

**Plan:** send one identity to the same guard where possible and share counters and actions through Redis. The raw step check stays local and may miss some cases.
**Done when:** a two-guard test detects the same scenarios as one guard, or differences are reported.
**Closed on 24 December 2026:** with each user always sent to the same guard, two guards match one exactly. With random routing they detect the same attacks, but 43 records are read instead of 27 and 19 normal requests are refused. Counters are not shared, so routing by user is required.

### ISS-21: Some records are read before a block

With the starting values, the worked example allows three records to be read before a block.

**Plan:** offer strict mode where ownership is reliable, tune on development data and report the number openly.
**Done when:** every BOLA result includes records read before the block.
**Closed on 23 December 2026:** `run_s4.py` reports the number for each attack. Attackers read 99 records when watching only, 27 with enforcement and 18 with strict mode on three APIs. The number is not zero, and slow reading is still possible ([ISS-34](#iss-34-a-limited-attacker-can-still-read-slowly)).

### ISS-22: Logging every decision under load

The problem statement requires every decision to be logged, but waiting for a database would slow requests.

**Plan:** use an asynchronous stream, a bounded local spool and a loss counter.
**Done when:** request and decision counts match during the load test, and a forced overflow raises an alert.
**Progress in S2:** the log never delays a request, counts any loss and alerts on it. All requests in the load test were logged. If the queue fills up, decisions are lost rather than spooled to disk.
**Closed on 23 December 2026:** counts match in the load test with enforcement on, and a test overflows the queue on purpose: every lost decision is counted, and any loss raises an alert. The planned spool to disk was not built.

## Privacy and delivery

### ISS-15: Pseudonymisation key risk

Someone with the key could guess short account numbers. Changing the key can break learned links.

**Plan:** separate the key from data, restrict access, version it, and support an overlap period.
**Done when:** rotation is tested and no key appears in code, logs or snapshots.

### ISS-23: Scope is larger than the time available

The full solution may be too large for a small team.

**Plan:** finish each exit gate first. Protect S0, S1, S2 and S4 as the minimum end-to-end product, then add S3 and S5 in small pieces.
**Done when:** the team has reviewed scope against real deadlines and assigned owners.

### ISS-25: A plain word in a path can be personal

Capture keeps lowercase words in paths, because `/accounts` must stay readable. A path such as `/users/ravi` would therefore store a name. Numbers, emails, long IDs and capitalised words are already replaced.

**Plan:** in S1, keep only words known from code, specs and configs, or seen from many different callers. Replace the rest.
**Done when:** the leak test includes a username in a path and still passes.
**Closed on 23 December 2026:** the leak test now requests `/v2/people/<nickname>` and passes ([D-18](DECISION.md#d-18-hide-unknown-path-words)).

### ISS-26: Capture does not run inside Envoy yet

Envoy passes crAPI traffic through, but capture is still a separate Go proxy used only with PaisaBank. It proves the event format and privacy rules but says nothing about Envoy's capture behaviour or latency.

**Plan:** keep the event format fixed and connect the same code to Envoy through `ext_proc` in S2. Publish no latency figure before then.
**Done when:** the same scenarios give the same events through Envoy.
**Closed on 23 December 2026:** events and decisions are identical through Envoy and the lab proxy.

### ISS-27: Rare routes are hard to name without code

Without source code, discovery found only 3 of 6 shadow APIs and 4 of 5 zombies by name. The others were called by fewer than five callers, so their words stayed hidden and some were grouped together. This matters if the organiser hides APIs in services whose code is not supplied.

**Plan:** use gateway, serverless and APK sources in S5 to learn more words, and let an analyst approve a hidden word.
**Done when:** the "without source code" score reaches 90% recall, or the remaining limit is reported.
**Progress in S5:** the new sources raised zombie recall without code from 4 of 7 to 7 of 7 in the wider estate, but shadow recall only from 4 of 9 to 5 of 9, with 62.5% precision. The APIs still missed are used only by staff and partners, and appear in no file. Letting an analyst approve a hidden word is not built yet.

### ISS-28: Discovery scores come from our own app

The same author wrote PaisaBank, its answers and the scanner. crAPI already exposed one bug that PaisaBank had hidden: an out-of-date specification made two documented routes look like shadow APIs.

**Plan:** a teammate adds hidden APIs without telling the author; test another application; use the development set when it arrives.
**Done when:** scores are reported on at least one estate the author did not write, with known answers.
**Progress in S5:** route finding was scored on three apps we did not write. Shadow and zombie labels were not, because those apps come with no answers for them.

### ISS-29: Slow harvested-ID attacks only raise alerts

In PaisaBank, users open their own profile without it first appearing in a self-only list. Only some of that traffic can be explained by ownership, so the route's privacy score is 0.58 and the risk stays below the challenge level. The attack is detected, but all 10 records would be read even with enforcement on.

**Plan:** use contracts from S3 to mark a route as private, or let an analyst do so.
**Done when:** the harvested-ID scenario reaches at least rate-limit without disrupting its benign twin.
**Closed on 23 December 2026:** a person can now mark a route as private in the estate file (`private_routes`). With that setting the scenario reaches rate-limit and no normal request is disrupted. Without it, the attack still only raises alerts. It never reaches block, so all 10 records would still be readable at a slower pace.

### ISS-30: Detection needs the owner in training

Training and test traffic contain the same synthetic users, because ownership can only be learned from users who have been seen. A new user's own records are learned live, but a victim who has never been seen has no known owner, which lowers the score. Detection quality therefore depends on how much normal traffic was recorded.

**Plan:** measure detection with part of the victims missing from training, and report the difference.
**Done when:** the evaluation includes unseen victims.
**Closed on 23 December 2026:** `run_s3.py` also trains with half the users missing. All BOLA scenarios are still detected. The cost is shown in [ISS-32](#iss-32-rare-behaviour-is-not-learned).

### ISS-31: Many accounts can imitate a release

When many users break the same order rule together, the guard assumes a new release and stops at `alert`. Someone controlling five or more accounts could use this to avoid being limited.

**Plan:** in S4, let an analyst reject a suspected release, and compare it with real deployment times where the organiser provides them.
**Done when:** a coordinated attack scenario is not hidden by the release rule.
**Progress in S6:** tested with six accounts skipping payment 48 times. Every request raised an alert and none was stopped.
**Progress in S4:** an administrator can press "Not a release" on the finding. After that, users of this API are judged one by one again. Until someone does, the attack is still not limited.

### ISS-32: Rare behaviour is not learned

With half the users missing from training, 14 of 17 attacks are detected instead of 17. The three missed are admin abuse, customer search abuse and coupon stacking. That half held all three staff accounts and two thirds of the coupon use, so no rule was learned. The guard says nothing when it has no rule.

**Plan:** use roles declared in code or specifications when traffic is thin, and list the APIs that have no rule yet.
**Done when:** the page shows which APIs are not covered, and admin abuse is detected without staff traffic in training.

### ISS-33: Attack scores come from scenarios we built with

The detectors were written while looking at the same development scenarios they are scored on, in an app we also wrote. Detecting all of them shows that the design works, not how well it handles unknown attacks.

**Plan:** score the reserved scenarios once, in S6, and ask a teammate to add attacks without telling the author.
**Done when:** results on unseen attacks are published next to the development score.
**Closed on 24 December 2026:** 10 of 11 unseen attacks and 1 of 3 reserved attacks on the first score, against 17 of 17 in development ([report](docs/EVALUATION.md)). The unseen set came from an automated author who knew the lab app. Attacks by a person outside the team would still be a stronger test.

### ISS-34: A limited attacker can still read slowly

Rate-limit lets one request a minute through, so an attacker who never reaches block can keep reading one record a minute. This happens on routes where ownership is less certain, such as harvested profile IDs.

**Plan:** use strict mode where ownership is reliable, and lower the limit for records without proof of ownership.
**Done when:** a slow attack over several hours is tested, and the number of records read is reported.
**Progress in S6:** measured, not solved. At one request a minute for six hours, 234 of 360 requests for contact details succeeded, covering all 26 records asked for. For accounts with a known owner, 2 of 72 succeeded.

### ISS-35: Blocking an address can affect others behind it

Before sign-in there is no user to block, so password stuffing is stopped by network address. Other people behind the same address, such as an office or a mobile network, cannot sign in until the action ends. Users who are already signed in are not affected.

**Plan:** use a challenge or a device signal before blocking a busy address, and show how many known users share it.
**Done when:** a test has real users and an attacker behind one address, and the effect on the users is reported.
**Progress in S6:** measured, not solved. 2 of 12 real sign-ins were refused during the attack. All 72 requests from people already signed in succeeded.

### ISS-36: A crash can lose the last moments of the log

The guard writes its log every 0.2 seconds so that requests never wait. If the process is killed, up to that much is lost, for both the decision record and what the guard remembers after a restart. A normal stop loses nothing.

**Plan:** measure the loss under load, and decide whether a second copy outside the process is worth its cost.
**Done when:** the loss after a crash under load is reported.
**Closed on 24 December 2026:** at 1,000 requests a second, 7 to 21 decisions were lost in seventeen tries, and traffic continued. A second copy outside the process is not worth its cost for the lab.

### ISS-37: Some deployment files cannot be read

Helm charts, Kustomize patches and Terraform must be rendered before their routes are known. Templates are listed as gaps; Terraform files are not noticed at all. When traffic passes through two gateways, only one rename is applied.

**Plan:** ask for rendered files (`helm template`, `kubectl get -o yaml`), and list unsupported file types as gaps.
**Done when:** every deployment file in an estate is either read or listed as a gap.

### ISS-38: Some routes exist only while an app runs

Some libraries make routes when the app starts. In OWASP Juice Shop, 32 routes are made from a list of database tables, so reading the code finds 118 of 150. Traffic would show them once they are used, but an unused one stays unknown and is not reported as a gap.

**Plan:** ask the app framework for its route list in a local test run, or recognise the most common libraries.
**Done when:** such routes are found, or the file that makes them is listed as a gap.

### ISS-39: Records with no known owner are only reported

Some IDs never appear in a normal user's own lists, so the guard cannot learn who owns them. In the unseen attacks, someone guessed 16 customer IDs. The guard raised an alert after 6.6 minutes, and all 16 records were read.

**Plan:** list the APIs whose records have no learned owner, so that a person can name the owner field or mark the route as private.
**Done when:** such routes are shown on the page, and a new unseen attack of this kind is stopped.
**Mostly fixed on 24 December 2026:** the guard now checks whose data is in the answers ([how](DESIGN.md#53-worked-example-ravi)). The same attack is stopped after 2 of 16 records, three new ones after 2 or 3, and no normal request is refused. The Enforcement page lists the APIs without ownership data. What remains:
- We wrote the new attacks together with the fix. **This stays open until an unseen attack of this kind is stopped.**
- If the answers contain nothing with a known owner, for example only a name, the guard still only alerts. Marking the API as private helps.
- Someone who is already blocked and opens their own page there for the first time is refused until the block ends.
- Staff who misuse such an API are reported, not stopped.

### ISS-40: A stolen partner key is not noticed

A partner is known only by its key. Someone who steals the key and calls the partner's API at a normal pace looks like the partner. This is the one unseen attack that was missed.

**Plan:** learn the usual addresses and client program of each partner key, and raise an alert when a key is used from somewhere new.
**Done when:** a stolen key raises an alert and a partner that changes its server does not get blocked.
**Closed on 24 December 2026:** three stolen-key attacks and the one missed before all raise an alert on the first request, and three harmless changes by a partner are never refused. What remains:
- With normal enforcement a slow thief can keep reading (12 of 12 requests), and bulk use is slowed at the thief's address only (41 of 90). In strict mode nothing is read, but a partner that moves is refused too, until someone adds an exemption or allows the address and trains again.
- A thief inside the partner's own network, or a partner without fixed addresses, is not noticed.
- A key needs at least 10 normal calls in training before it is watched.

### ISS-41: Faults found in review and not fixed

A review of all the code on 24 December 2026 found these. Each one is real and none is fixed yet.

- **Bodies the guard cannot read.** A sign-in sent as a form and not as JSON, or with more than 1 MB of padding in front, is not inspected, so password and code guessing there is not counted.
- **Many requests at once.** Counters are updated when a request finishes. Several hundred guesses sent at the same moment all pass before the first one is counted.
- **Five accounts working together** on a quiet API look like a new release and hold the action at alert ([ISS-31](#iss-31-many-accounts-can-imitate-a-release)).
- **A value a user saved themselves** can be learned as their own. If an app lets a user store another person's record ID and shows it back to them, the guard may take that ID as theirs.
- **Very busy APIs.** Only the last 2,000 requests of a counter are kept, so a volume limit above that can never be reached.
- **IDs that are words** such as `/users/alice`, and numbers under names such as `accountID`, are not followed, so reading other people's records through them is not detected.
- **A path word used by five callers is written as it is** to `words.jsonl`. If that word is a username, it is personal data ([ISS-25](#iss-25-a-plain-word-in-a-path-can-be-personal)).
- **Client address.** The lab trusts one proxy in front of Envoy. Without that proxy a client could choose its own address in `X-Forwarded-For`.
- **Inventory.** An undocumented fixed path such as `/accounts/export` can be merged into a documented `/accounts/{id}` when both belong to one service. A serverless function with sign-in set once for the whole provider is reported as deployed without sign-in.
- **Findings.** A finding marked as a false alarm stays closed while the same user carries on within 24 hours.
- **Scoring.** "Records read before a block" counts up to the first block only. An attack that goes on after the block ends would be undercounted. None of our scenarios does that.

**Plan:** the first two matter most for stopping guessing attacks. Count a request when it starts, and read form bodies.
**Done when:** each point has a test that fails today and passes after the fix.

## Adding an issue

```markdown
### ISS-NN: Short title

What is wrong and why it matters.

**Plan:** proposed approach.
**Done when:** a result someone can check.
```

Add it to the table with severity and stage. When closing an issue, keep it here with the date and evidence.
