# Demo script

```text
python run_demo.py              the whole demo, about 40 seconds, from an empty database
python run_demo.py --twice      two runs in a row, as a rehearsal
python run_demo.py --pause=4    wait 4 seconds at each step, for talking over it
python run_demo.py --keep       leave the dashboard open afterwards
```

It needs Docker and Node.js. Each step checks its own result and stops the run with an error if something is wrong. **Backup:** [demo.webm](demo.webm) is a recording of the dashboard during the demo; it opens in any browser. It lasts about a minute and a half and shows all ten steps. The recorder adds the captions, outlines the partner key finding and shortens the wait for traffic in step 1.

To follow along, open `http://127.0.0.1:8930` and sign in with a key from `.lab/access-keys.json`.

| Step | What happens | What to say |
|---|---|---|
| 1 | Inventory from seven kinds of source | Six hidden APIs are still in use, and six old ones were never switched off. |
| 2 | Dependency graph | This shows who calls each API and what it calls next. |
| 3 | Twelve customers use the app | Normal use raises nothing. |
| 4 | One customer reads nine accounts that belong to others | Every request is valid. Only ownership shows the attack. We start by watching only. |
| 5 | Seven other kinds of abuse | Leaked passwords, code flooding, coupons, a staff API, a hidden parameter, an unsafe third party and a stolen partner key. |
| 6 | Community feed, contact, customer, account | Four valid calls, shown as one attack in order. |
| 7 | Enforcement for one API | The attacker is blocked in under a second, keeps their own account, and twelve others notice nothing. |
| 8 | Cancel, roll back, kill switch, audit | Every action has an end time and can be undone. Every change has a name and a reason. |
| 9 | Evaluation page | 10 of 11 unseen attacks detected on the first score. The miss was a stolen partner key, which we fixed afterwards. |
| 10 | Privacy search | We planted fake personal data and search every store for it. |

## Every requirement

| Problem statement asks for | Shown in | Gap |
|---|---|---|
| Find APIs in code, specifications, gateway and Kubernetes files, serverless, Android apps and traffic | Step 1, `run_s5.py` | gRPC, GraphQL, Terraform and unrendered Helm are not read |
| One inventory with labels | Step 1 | Without source code, 4 of 9 shadow APIs are missed |
| Owner, sign-in type, exposure, sensitivity | Step 1 | None known |
| Normal behaviour per user and API | Steps 3 and 4 | Rare features may get no rule |
| New releases and new APIs | `run_s3.py` | Several accounts can imitate a release |
| BOLA | Steps 4 and 7 | Only an alert when the owner is unknown |
| Role abuse | Step 5 | Needs some normal staff traffic to learn from |
| OTP, coupon and checkout abuse | Step 5, `run_s3.py` for skipped payment | Skipped payment only raises an alert until a person approves the rule |
| Credential stuffing | Step 5 | Alert only when spread over many addresses |
| Excessive data exposure | Step 5 | Alert only, because the reply is the app's mistake |
| Unsafe third-party replies | Step 5 | Only calls sent through our listener are seen |
| Attacks made of several valid calls | Step 6 | None known |
| Observe, alert, challenge, rate-limit, block | Step 7, `run_s4.py` for challenge | A challenge needs support in the app |
| Narrow scope, expiry, override, rollback | Steps 7 and 8 | None known |
| Inventory, graph and recall | Steps 1 and 2, `run_s5.py` | We wrote the answers for our own lab |
| OWASP names, normal traffic untouched | Steps 6, 7 and 9 | 2 of 12 sign-ins refused behind an attacker's address |
| Latency, and every decision logged | Steps 9 and 10 | A crash can lose the last few decisions |
| Findings ranked by risk, with evidence | Steps 4 to 6 | None known |
| Compare with Akto | Step 9 | Only API discovery was compared |
| Never store tokens, secrets or personal data | Step 10 | None known |
| **Attack missed on the first score** | Step 5 | A stolen partner key now raises an alert; blocking it needs strict mode |
