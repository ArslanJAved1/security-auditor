# Enterprise Security Guardrail Auditor

Checks Terraform and CloudFormation files for 30 common AWS security mistakes **before** anything is deployed. You upload files and get a risk score from 0 to 100, with the file, line and fix for each problem.

- It only reads files. It needs no AWS account, and it never runs, deploys or stores what you upload.
- It has a web dashboard and a REST API.
- If it cannot tell whether something is safe, it says "unknown" instead of passing it.
- An optional [AI review](#ai-review-optional) can comment on unknown results. It is off by default.

![Dashboard showing the insecure Terraform sample: score 100, Critical risk, 257 points before the cap](docs/dashboard.png)

## Setup and run

You need Python 3.11 or newer. Run this in the project folder:

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
# Start the server
.venv/bin/python main.py
```

Open <http://127.0.0.1:8000>, drop in the files from `samples/terraform/insecure`, and press **Scan files**. Press Ctrl+C in the terminal to stop the server.

To change settings, run `cp -n .env.example .env`, edit `.env`, and restart the server.

| Setting | Default | Meaning |
|---|---|---|
| `AUDITOR_PORT` | `8000` | Port |
| `AUDITOR_DATABASE_URL` | `sqlite:///…/data/auditor.db` | Where results are saved |
| `AUDITOR_AI_REVIEW` | off | `on` offers the AI review. The example file turns it on |

`app/config.py` lists the rest. A variable set in the terminal wins over `.env`. Git ignores `.env`: never share it, because it can hold your key.

## The 30 rules

| Rule | Severity | Finds |
|---|---|---|
| GR-01 | Critical | S3 bucket that is, or can be made, public |
| GR-02 | Critical | SSH (port 22) open to the internet |
| GR-03 | Critical | RDP (port 3389) open to the internet |
| GR-04 | Critical | All ports open to the internet |
| GR-05 | Critical | IAM policy with full access (`Action "*"` on `Resource "*"`, or AdministratorAccess) |
| GR-06 | High | RDS database with a public address |
| GR-07 | Critical | Hardcoded secret. The value is always shown as `[redacted]` |
| GR-08 | High | RDS storage that is not encrypted |
| GR-09 | Medium | EBS volume that is not encrypted |
| GR-10 | Low | S3 bucket without versioning |
| GR-11 | High | Database port (3306, 5432, 1433, 27017 or 6379) open to the internet |
| GR-12 | High | Telnet (23), FTP (21) or SMB (445) open to the internet |
| GR-13 | High | IAM policy that allows a whole service, such as `s3:*`, on `Resource "*"` |
| GR-14 | Critical | IAM role that anyone can assume |
| GR-15 | Medium | EC2 instance, launch template or launch configuration that does not require IMDSv2 |
| GR-16 | Medium | RDS automated backups are off |
| GR-17 | Low | RDS deletion protection is off |
| GR-18 | Medium | EFS file system that is not encrypted |
| GR-19 | Medium | ElastiCache not encrypted at rest |
| GR-20 | Medium | ElastiCache not encrypted in transit |
| GR-21 | High | Redshift cluster with a public address |
| GR-22 | High | Redshift cluster that is not encrypted |
| GR-23 | Medium | KMS key without automatic rotation (symmetric keys only) |
| GR-24 | Low | CloudTrail log file validation is off |
| GR-25 | High | EKS public endpoint open to the internet |
| GR-26 | High | Lambda function that anyone can invoke |
| GR-27 | High | Lambda function URL without authentication |
| GR-28 | High | SNS topic or SQS queue open to everyone |
| GR-29 | Medium | Load balancer listener that uses HTTP and does not redirect to HTTPS, including classic load balancers |
| GR-30 | Medium | CloudFront allows plain HTTP |

Each check ends as **pass**, **fail** or **unknown**. For example, `encrypted = var.x` is unknown if the variable has no default. A missing setting is judged by the AWS default.

The rules also check settings passed into four Terraform Registry modules: `s3-bucket`, `rds`, `security-group` and `ec2-instance`, all from `terraform-aws-modules`.

## Score

Each failed finding adds points: Critical 25, High 15, Medium 7, Low 2. The total is capped at 100. Higher is worse.

| Score | 75 to 100 | 50 to 74 | 25 to 49 | 1 to 24 | 0 |
|---|---|---|---|---|---|
| Band | Critical | High | Medium | Low | None, or **Unknown** if something could not be checked |

Unknown adds no points, because nothing was proven wrong. The result is marked "Incomplete" instead, so a score of 0 with gaps is never shown as safe.

## AI review (optional)

Claude gives a second opinion on unknown findings and suggests up to 5 risks the rules do not cover. **It only advises:** it cannot change a finding or the score. If it fails, the scan still succeeds.

It has been tried with the real service on a small number of files, and it worked. **Answers can be wrong, so check them.** The extra risks can differ between runs, and it often answers "cannot tell" when a value is not in the files.

To turn it on, set `AUDITOR_AI_REVIEW=on` in `.env`, and sign in or put your key in `.env`:

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

Then restart the server and tick **Ask AI to review** before a scan. Nothing is sent unless you tick it.

- **Sent to Anthropic:** names, types and settings of AWS resources, and the unknown findings with what they depend on.
- **Not sent:** the uploaded files, detected secrets, values with a secret-like name, and free text such as scripts, comments, descriptions and tags.
- **Resource names, IP addresses and AWS account IDs may be sent.** Do not use the review if these are confidential.
- A password that is an ordinary word under a harmless name, such as `mode = "sunshine"`, is not recognised and would be sent.
- The model, Claude Opus 5.6, requires 30-day data retention at Anthropic.
- A large review costs about $0.26, and a small one less. This is an estimate from list prices, not a measurement. A retry or a fallback to another Claude model can add to it.

## API

| Request | What it does |
|---|---|
| `POST /api/v1/scans` | Scan files (`files`; optional `name` and `ai_review=true`) |
| `GET /api/v1/scans` | List scans, newest first |
| `GET /api/v1/scans/{id}` | One scan with its score |
| `GET /api/v1/scans/{id}/findings` | Findings; filter with `severity`, `rule`, `status` |
| `GET /api/v1/scans/{id}/ai-review` | The AI review, or `null` if none was asked for |
| `DELETE /api/v1/scans/{id}` | Delete a scan and its AI review |
| `GET /api/v1/rules` | The 30 rules |
| `GET /api/v1/stats` | Totals and score trend |
| `GET /api/v1/ai-review` | Does this server offer the AI review? |
| `GET /health` | Is the server working? |

With the server running, scan a file from a second terminal. `/docs` has the full reference.

```bash
curl -s -F files=@samples/terraform/insecure/main.tf http://127.0.0.1:8000/api/v1/scans
```

## Architecture

```text
Dashboard or curl ──> FastAPI ──> upload checks ──> scan process ──> SQLite
Scan process: parsers ──> one shared model ──> 30 rules ──> score
AI review, only if asked: redacted settings ──> Anthropic ──> checked answer ──> SQLite
```

| Folder | Job |
|---|---|
| `app/api` | The endpoints |
| `app/ingest` | Reads uploads and zips safely, in memory only |
| `app/parsers` | Reads Terraform and CloudFormation |
| `app/core` | Shared resource model, Registry modules, rule engine, score |
| `app/rules` | The 30 rules |
| `app/ai` | The optional AI review: removes private data, asks, checks the answer |
| `app/static` | The dashboard |
| `samples` | Secure and insecure examples. Any password in them is made up |

- **One model, two formats.** Terraform and CloudFormation become the same kind of resource, so each rule is written once.
- **Each scan has its own process,** with time and memory limits. A difficult file cannot crash the server.
- **Uploads are treated as hostile.** Unsafe zips are refused, uploaded text is shown as plain text only, and a secret's value is always shown as `[redacted]`.
- **The AI review comes last.** Private data is removed first, and the findings are saved before the AI is asked.

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m playwright install chromium
.venv/bin/python -m pytest
```

There are 1,256 tests, 36 of them in a real browser. Without the first two commands, the browser tests are skipped. The tests use a fake AI service, so they need no key.

## Limitations

- **A clean result does not mean secure.** It only means these 30 rules found nothing.
- **There is no login, so use it only on your own computer.** Do not put it on a network.
- Not read: `.tfvars` files, `.tf.json` files, and all Terraform modules except the four above.
- For those four modules, only the main settings passed in are checked, not the module's own code or `version`. A newer version may behave differently.
- Not reported: Redshift Serverless, an IAM statement that uses both `NotAction` and `NotResource`, and a Lambda permission for an AWS service with no source ARN or account.
- Most policy conditions are "unknown", even if they are safe.
- Possible false alarms: a load balancer that redirects to HTTPS in a separate listener rule, and an EBS volume that your account encrypts by default.
- A file can contain text meant to mislead the AI. It cannot change a finding or the score, but it could affect the advice.
- Tested only on Linux with Python 3.11 and 3.14, and in Chromium. The memory limit does not work on Windows.

## Cloud resources

No cloud resources were created for this project, so there is nothing to decommission.

## How this was built

All code was written by Claude Code from my prompts. I did not edit the code by hand. A second Claude Code session gave advice, did extra testing and helped draft prompts. Every development prompt is in [prompts.md](prompts.md), word for word; short chat messages, such as status questions, are left out. [PRESENTATION.md](PRESENTATION.md) is a 10-slide summary.

Each milestone ended with a full test run and my approval. Times are what Claude Code reported, counted from the start of the session:

| Milestone | Elapsed time | Tests passing |
|---|---|---|
| 1. Foundation | 0h 15m | 10 |
| 2. Parsers and shared model | 0h 37m | 127 |
| 3. Rules and risk score | 0h 56m | 391 |
| Five fixes after review | 1h 9m | 472 |
| 4. Scan API and upload safety | 1h 23m | 537 |
| 5. Dashboard | 1h 36m | 573 |
| Fix for files with the same name | 1h 42m | 576 |
| 6. Documentation and final check | 1h 51m | 576 |
| Extra test: a failure outranks an unknown | 2h 9m | 578 |
| 7. Four Terraform Registry modules | 2h 49m | 687 |
| 8. Rules 11 to 20 | 3h 16m | 855 |
| 9. Rules 21 to 30 | 3h 49m | 1,030 |
| Classic load balancers added to GR-29 | 3h 58m | 1,045 |
| 10. Optional AI review | 4h 57m | 1,145 |
| Settings from a `.env` file | 5h 12m | 1,164 |
| Root disks and `NotAction` reported as unknown | 5h 55m | 1,256 |
