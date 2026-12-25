# Enterprise Security Guardrail Auditor

Ten slides, separated by lines. Speaker notes are under each slide.

---

## 1. The problem

- Cloud setups are now written as code: Terraform and CloudFormation
- One wrong line can open a database or a server to the whole internet
- These mistakes are cheapest to fix **before** deployment

> **Speaker notes:** Companies describe their cloud in text files. A small mistake in one of those files can expose real data. If we find it while it is still text, the fix is one line.

---

## 2. What the app does

- Upload files, get a risk score from 0 to 100
- 30 rules, in five areas:
  - **Network:** open SSH, RDP, database and old-service ports, public EKS endpoints
  - **Access:** full-access IAM, roles anyone can assume, hardcoded secrets, public Lambda, SNS and SQS
  - **Data:** public S3, public or unencrypted databases, disks, file systems and caches
  - **Recovery and logs:** S3 versioning, RDS backups and deletion protection, key rotation, CloudTrail validation
  - **Web:** plain HTTP on load balancers and CloudFront, old instance metadata
- Every finding shows the file, the line and the fix
- Also checks settings passed into four popular Terraform Registry modules
- Only reads files: no AWS account, no AWS credentials, no deployment
- Optional AI review of unknown results: off by default, never part of the score

> **Speaker notes:** You drop in your files and get a score and a to-do list. The app never connects to a cloud account. No cloud resources were created for this project, so there is nothing to decommission.

---

## 3. Architecture

```text
Dashboard or curl ──> FastAPI ──> upload checks ──> scan process ──> SQLite

Scan process: parsers ──> one shared model ──> 30 rules ──> score
```

- Two formats, and four Registry modules, become one model, so each rule is written once
- Each scan runs in its own process, with time and memory limits
- The dashboard uses only the public API
- Optional: after the result is saved, redacted settings go to Claude for advice

> **Speaker notes:** Terraform and CloudFormation look different, but we turn both into the same shape first. If one file is very hard to read, only its own process stops. The server keeps working. The AI review comes last and is stored apart from the findings, so it cannot change them.

---

## 4. Demo

![Dashboard with the insecure sample](docs/dashboard.png)

1. Start: `.venv/bin/python main.py`, then open `http://127.0.0.1:8000`
2. Drop in the three files from `samples/terraform/insecure`: score **100**
3. Filter the findings by severity High: five results
4. Scan `samples/terraform/secure`: score **0**, no failures found
5. Open the first scan again from the history

> **Speaker notes:** Start with the bad sample and show the score. Pick one finding and read out its line and its fix. Point at the "Incomplete" note: the app tells us what it could not check. Then scan the good sample to show the difference.

---

## 5. Risk scoring

| Severity | Points each | In the sample | Points |
|---|---|---|---|
| Critical | 25 | 6 | 150 |
| High | 15 | 5 | 75 |
| Medium | 7 | 4 | 28 |
| Low | 2 | 2 | 4 |

- Total 257, capped at **100**
- "Unknown" adds no points, but is never shown as safe

> **Speaker notes:** The score is simple addition, so anyone can check it. We stop at 100 but still show the real total. If the app cannot tell, it says so. A zero with gaps is called Unknown, not green.

---

## 6. Safe by design

- Uploads stay in memory and are never saved or run
- Refuses path traversal, zip bombs, symbolic links, encrypted and nested zips
- Secret values are always shown as `[redacted]`
- Uploaded text is shown as plain text, and inline scripts are blocked
- Other websites cannot send requests to it
- AI review: secrets, secret-like settings and free text are removed first. The files are never sent

> **Speaker notes:** A security tool must not become a security problem. We treat every upload as hostile. When we find a password, we say where it is, but never what it is. The AI review is used only if the server allows it and the user ticks a box. Resource names and account IDs are sent, so it should not be used where those are confidential.

---

## 7. AI workflow

- All code was written by Claude Code from my prompts
- A second Claude Code session gave advice, did extra testing and helped draft prompts
- Small milestones: build, test, show real output, wait for approval
- Every development prompt is saved word for word in `prompts.md`. Short chat messages are left out
- Reported time: rules working at 0h 56m, dashboard at 1h 36m, documents at 1h 51m, Registry modules at 2h 49m, all 30 rules at 3h 49m, optional AI review at 4h 57m

> **Speaker notes:** I decided what to build and approved each step. Claude Code wrote the code. Reviews between steps found real bugs, such as a corrected file not replacing the old one. For each bug, I asked for a test or a check, not just a fix.

---

## 8. Testing

- **1,164 tests** pass on Python 3.11 and 3.14, 36 of them in a real browser
- These tests use a fake AI service. The AI review was also tried with the real one on a small number of files, and it worked
- **13,473** changed files with a planted secret: no leaks
- **20,609** corrupted zip files: no crashes
- We broke the code on purpose to check that the tests notice. In the dashboard, this found one weak test, now fixed

> **Speaker notes:** Passing tests only help if they can fail. So we damaged the code on purpose and checked that a test complained. When one did not, we made the test stronger.

---

## 9. Limitations

- Not read: `.tfvars` and `.tf.json` files, and all Terraform modules except four from the Registry
- For those four, only the settings passed in are checked, not the module's own code
- Not reported: IAM `NotAction`, an EC2 instance with no disk settings, and Redshift Serverless
- Most policy conditions are "unknown", even if they are safe
- Account-wide EBS default encryption is not considered, so some findings may be false alarms
- AI answers can be wrong. Its extra risks can differ between runs, and it often says "cannot tell" when a value is not in the files
- A full-size AI review costs about $0.26 (an estimate, not measured)
- No login: for local use only. `/docs` needs internet
- Tested only on Linux and in Chromium

> **Speaker notes:** It is important to be honest here. A clean result means these 30 rules found nothing. It does not mean everything is secure.

---

## 10. Next steps

- Try the AI review on many more files, and measure its quality and cost
- Read local Terraform modules, `.tfvars` and `.tf.json`
- Support more Registry modules, and use the `version` setting to settle defaults that changed
- Add rules for `NotAction`, and judge more policy conditions
- Add login, so a team can share one server
- Run it automatically on every code change

> **Speaker notes:** The AI review has only had a small trial, so it needs a larger one. For the audit itself, the next step is reading more files, because that removes most of the unknowns. After that, login and automatic checks would make it useful for a whole team. None of this is built yet.
