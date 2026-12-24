# Final evaluation

Measured on 23 and 24 December 2026 with `python run_s6.py`; the Akto part used `--akto`. The same numbers are on the dashboard's Evaluation page. The saved files are in `eval/results/`.

## Result in short

- **Attacks the detector had never seen:** 10 of 11 detected on the first and only scoring, with no normal request disrupted out of 1,049.
- **Stopping is weaker than detecting:** in those attacks, 49 of 99 private records were still read with enforcement on.
- **Added delay:** about 0.6 ms at p50 and 0.5 to 1.5 ms at p99, up to 3,000 requests a second. An earlier run showed 2.8 ms at p99 for the lowest rate, so short tests on a laptop vary.
- **Against Akto:** a tie on finding APIs from traffic, 33 of 33 each. Akto's attack detection was not tested.

Everything here uses synthetic people in an app we wrote. It shows how the design behaves, not how accurate it would be in a real bank.

## How it was tested

1. The detector was committed first. Then each set was scored once, and that first score is kept in `eval/results/first.json`.
2. Each set has its own synthetic people. The model learns from their normal traffic, never from the attacks being scored.
3. "Detected" means at least one request of the attack raised an alert or more. "Disrupted" means a normal request would be challenged, slowed or blocked.

| Set | Who wrote it | Used while building? |
|---|---|---|
| Development, 17 attacks | We did | Yes |
| Reserved, 3 attacks | We did, in S0 | Not until S6 |
| Unseen, 11 attacks and 11 harmless look-alikes | A separate automated author who could read the lab app and the development scenarios, but not the detector | No |
| Known limits, 4 attacks | We did, in S6, to measure weak spots | No tuning followed |

## First scores

| Set | Detector | Attacks detected | Normal requests disrupted | Records read: watching / enforcing / strict |
|---|---|---|---|---|
| Reserved, wrong setup | `cc0c33a` | 1 of 3 | 21 of 988 | 10 / 2 / 0 |
| Reserved | `cc0c33a` | 1 of 3 | 0 of 988 | 10 / 2 / 0 |
| **Unseen** | `3537e20` | **10 of 11** | **0 of 1,049** | 99 / 49 / 44 |

- The first reserved run was our mistake: the model had learned from other people whose account numbers overlap. It is shown because it happened.
- The two reserved attacks that were missed each came from many network addresses, with one try per address. We then added detection for that. The reserved set now scores 3 of 3, but that is **no longer an unseen result**.
- The unseen set was scored after that change. The detector was not changed before that score. Two changes followed, described under [stolen partner keys](#after-the-evaluation-stolen-partner-keys) and [guessed IDs](#after-the-evaluation-guessed-ids).

## The unseen attacks one by one

| Attack | Detected | Records read: watching / enforcing |
|---|---|---|
| Reading accounts through the old API, one every three minutes | yes | 40 / 2 |
| Guessing customer IDs | yes, after 6.6 minutes | 16 / **16** |
| Contact details with a hidden parameter | yes | 12 / 8 |
| Customer search, then their accounts | yes | 10 / 9 |
| Staff APIs used by a customer | yes | 11 / 4 |
| **Stolen partner key** | **missed** | 10 / **10** |
| Support API probing | yes | none readable |
| One password tried on many accounts | yes | none readable |
| Guessing one-time codes | yes | none readable |
| Many codes sent to one phone | yes, after 5 minutes | none readable |
| Coupons used again and again, payment skipped | yes | none readable |

## Known failures

1. **A stolen partner key was missed**, because nothing compared where a key is used from. It now raises an alert, but is not blocked by default ([ISS-40](../ISSUES.md#iss-40-a-stolen-partner-key-is-not-noticed)).
2. **Records with no known owner were only reported.** Normal traffic never showed who owns these IDs, so the guard stopped at an alert and all 16 customer records were read. It now stops after 2, if the answers show other people's data ([ISS-39](../ISSUES.md#iss-39-records-with-no-known-owner-are-only-reported)).
3. **A patient attacker keeps reading.** At one request a minute for six hours, 234 of 360 requests succeeded, reading all 26 records they asked for ([ISS-34](../ISSUES.md#iss-34-a-limited-attacker-can-still-read-slowly)).
4. **People can share an address with an attacker.** 2 of 12 real sign-ins from an office were refused while someone tried stolen passwords from the same address. People already signed in were not affected ([ISS-35](../ISSUES.md#iss-35-blocking-an-address-can-affect-others-behind-it)).
5. **Six accounts can imitate a release.** They were reported but not stopped until an administrator says it is not a release ([ISS-31](../ISSUES.md#iss-31-many-accounts-can-imitate-a-release)).
6. **Attacks from many addresses are only reported**, because there is no single user or address to block.

## After the evaluation: stolen partner keys

The guard now learns the usual addresses of each partner key and raises an alert when it is used from a new one. We wrote these scenarios together with the fix, so they show that it works as designed, not how it handles surprises.

| Attack or change | Alert | Records read: watching / enforcing / strict |
|---|---|---|
| Stolen key, different program | first request | 12 / 12 / 0 |
| Stolen key, same program name as the partner | first request | 12 / 12 / 0 |
| Stolen key, 90 fast requests | first request | 90 / 41 / 0 |
| Partner updates its program | none | not an attack |
| Partner moves its server, 2 cases | one finding each | not an attack; 0 of 16 calls refused, but all 16 in strict mode |

- **Why it is not blocked by default:** at first, a partner that moves looks exactly like a thief. Wrongly cutting off a partner can stop payments, so an administrator chooses strict mode for each API.
- **The real partner is not affected:** limits on a partner key now apply only at the address that caused them. Before, slowing a thief would have slowed the partner too.
- **Our own gap:** the training traffic had no partner calls, so the model could not have learned this. It has them now. No other attack score changed.
- The unseen set now scores 11 of 11. **That is not an unseen result.** The honest number stays 10 of 11.

## After the evaluation: guessed IDs

On an API without history, the guard now checks whose data is in the answers. We wrote these scenarios together with the fix as well.

| Attack or normal use | Alert | Records read: watching / enforcing |
|---|---|---|
| The unseen attack that was only reported | first request | 16 / 2 |
| 20 customers, one every 90 seconds | first request | 20 / 2 |
| 12 customers, one every 30 minutes | first request | 12 / 3 |
| 12 customers, mixed with the attacker's own page | first request | 12 / 2; their own page keeps working |
| One wrong customer, then their own page | one alert | not an attack, nothing refused |
| Support staff opening 10 customers | alerts only | not an attack, nothing refused |
| 8 customers opening their own page | none | not an attack |

- **Our own mistake on the way:** the first version also refused the attacker's own page. We found it because those requests are labelled harmless.
- **Still only reported:** answers that contain nothing with a known owner ([ISS-39](../ISSUES.md#iss-39-records-with-no-known-owner-are-only-reported)).
- With both fixes, attackers in the first unseen set read 34 of 99 records instead of 49. **That is not an unseen result either.**

## Speed, failure and several guards

The load tool, Envoy, guard and app shared one Windows laptop with 16 processors. Volume limits were off, because 30 test users at this speed look like heavy use.

| Requests a second | Envoy alone p50 / p99 | With the guard p50 / p99 | Failed |
|---|---|---|---|
| 300 | 0.45 / 0.91 ms | 0.97 / 1.41 ms | 0 of 1,200 |
| 1,000 | 0.35 / 0.66 ms | 0.96 / 2.03 ms | 0 of 4,000 |
| 3,000 | 0.32 / 0.57 ms | 0.98 / 2.04 ms | 0 of 12,000 |

- **Log under load:** every request had one logged decision.
- **Guard killed at 1,000 requests a second:** traffic continued. The three saved tries lost 16, 18 and 19 decisions; across all tries during development the range was 7 to 21.
- **Two guards:** the same result as one guard when each user always reaches the same guard. With random routing, attackers read 43 records instead of 27 and 19 normal requests were refused, so routing by user is **required**.
- **Database stopped:** the final rerun found that the control service could take over 10 seconds to say its database was down. Requests to the app were not affected. Waiting callers now share one failure instead of each trying again.
- **Privacy:** no planted name, number, password or token was found in any output of any set.

## Code review after the scores

On 24 December 2026 the whole code base was reviewed and the faults below were fixed. None of the fixes was chosen by looking at an attack set. Every set was scored again afterwards and **every score is unchanged**, so the tables above still hold.

| Fault found | Fix |
|---|---|
| A control message that could not be read turned the kill switch off | The kill switch keeps its last readable value |
| An attacker's own successful sign-in, with a victim's ID added to the body, cleared the victim's count of wrong codes | Only a request about one account can clear that count |
| A very large body of IDs made the guard slow and grow | At most 64 IDs are judged in one request |
| A useless `Authorization` header hid a valid partner key, and `bearer` in small letters was not read | The key is still read, and the scheme is read in any case |
| A cut-off request body made a user's ownership proofs count as incomplete for good | Only a cut-off answer does that |
| A probe answered with 401, 403 or an error became a shadow API | It is labelled unconfirmed until one request is really answered |
| Two inventory entries for one API could hide a wrong label from the precision score | Every entry is scored |
| One specification that could not be read stopped the whole scan | It is reported as a gap |

Faults found and **not** fixed are listed as [ISS-41](../ISSUES.md#iss-41-faults-found-in-review-and-not-fixed).

## Recorded traffic

`cmd/capture -har` reads a recorded traffic file (HAR) instead of live traffic, and can judge it with a trained model. The same 1,584 development requests gave the same events and the same decisions both ways: 16 of 17 attacks in the built-in lab, with or without the file. The seventeenth is the unsafe third-party reply, which is found from outgoing calls and those are not in the file. If a file has no client addresses, checks that count by address see one address; the command says so.

## Compared with Akto

Both systems were given the same 1,584 recorded requests.

| From traffic alone | Akto 2.55.6 (local) | PramaanAPI |
|---|---|---|
| APIs found, of 33 in the traffic | 33 | 33 |
| Wrong extra APIs | 0 | 0 |

Finding APIs from traffic is a tie. This comparison does **not** show that PramaanAPI detects attacks better than Akto, because Akto's attack detection was not run:

- Its active security tests send their own requests to an app, which is a different job from watching traffic.
- Its threat-detection service is a separate part that needs live traffic through Kafka.
- It ran without internet, so data types it normally downloads were missing.
- It was given traffic only, so shadow and zombie labels were not compared.

Settings: local mode with default settings, import through its own API, fixed image versions in `lab/akto/docker-compose.yml`, and a network with no internet access.
