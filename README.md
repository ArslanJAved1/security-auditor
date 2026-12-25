# Enterprise Security Guardrail Auditor

Checks Terraform and CloudFormation files for 30 common AWS security mistakes **before** anything is deployed. You upload files, and it gives you a risk score from 0 to 100, a list of findings with the file and line, and a fix for each one.

- It only reads files. It needs no AWS account or credentials, and it never runs or deploys what you upload.
- It has a REST API, and a web dashboard that uses only that API.
- When it cannot tell whether something is safe, it says "unknown" instead of passing it.
- It understands settings passed into four popular Terraform Registry modules (see [Terraform modules](#terraform-modules)).
- It never stores uploaded files. It never shows the value of a secret it finds.
- An optional AI review can comment on unknown results. It is **off by default**, and it never changes a finding or the score (see [AI review](#ai-review-optional)).

![Dashboard showing the insecure Terraform sample: score 100, Critical risk, 257 points before the cap](docs/dashboard.png)

*The dashboard after scanning `samples/terraform/insecure`.*

## Setup

You need Python 3.11 or newer. It was tested on Linux with Python 3.11 and 3.14.

Run these commands in the project folder. If you have a newer Python, use its name instead of `python3.11`.

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### Settings file (optional)

Settings can be kept in a file named `.env` in the project folder, so you do not have to type them each time. Without this file, the app uses its defaults and the AI review is off.

To make one, copy the example and open `.env` in an editor. `-n` keeps a `.env` you already have:

```bash
cp -n .env.example .env
```

- It can hold `ANTHROPIC_API_KEY` and every `AUDITOR_*` setting listed below. Other names in it are not used.
- The example turns on the AI review checkbox. Delete that line, or change `on` to `off`, if you do not want it.
- A variable already set in the terminal wins over the file. Empty values in the file are ignored.
- Only `python main.py` reads it, from any folder. Restart the server after changing it.
- Git ignores `.env`. **Never commit or share it, because it can hold your key.**

## Run it

```bash
.venv/bin/python main.py
```

Open <http://127.0.0.1:8000>, drop in the files from `samples/terraform/insecure`, and press **Scan files**. The first line in the terminal says whether the AI review is on or off. Press Ctrl+C there to stop the server.

Results are saved in a SQLite file, `data/auditor.db`. Settings can be changed in `.env` or with environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `AUDITOR_PORT` | `8000` | Port |
| `AUDITOR_DATABASE_URL` | `sqlite:///…/data/auditor.db` | Where results are saved |
| `AUDITOR_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1]` | Host names the server answers to |
| `AUDITOR_MAX_UPLOAD_BYTES` | 5 MB | Largest upload |
| `AUDITOR_MAX_UNZIPPED_BYTES` | 5 MB | Most text to scan after unzipping |
| `AUDITOR_MAX_FILES` | `50` | Most files in one upload |
| `AUDITOR_MAX_SCAN_SECONDS` | `120` | Longest scan |
| `AUDITOR_AI_REVIEW` | off | `on` offers the AI review. Any other value keeps it off |

`app/config.py` has the full list. The dashboard also checks 5 MB and 50 files itself, so raising those two limits affects only direct API use.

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

Each check ends as **pass**, **fail** or **unknown**. For example, `encrypted = var.x` is unknown when the variable has no default.

A missing setting is judged by the AWS default. If that default depends on something outside the files, such as the Terraform provider version, the result is unknown. To avoid reporting one problem twice, GR-04 replaces GR-11 and GR-12 when all ports are open, and GR-05 replaces GR-13 when a policy has full access.

## Terraform modules

The settings passed into these four modules are checked with the rules that apply to them:

| Module | What is read |
|---|---|
| `terraform-aws-modules/s3-bucket/aws` | `acl`, `grant`, `policy` (when `attach_policy = true`), `versioning`, the four public access block flags, `attach_public_policy` |
| `terraform-aws-modules/rds/aws` | `publicly_accessible`, `storage_encrypted`, `backup_retention_period`, `deletion_protection` |
| `terraform-aws-modules/security-group/aws` | `ingress_rules` (names or a map), `ingress_with_cidr_blocks`, `ingress_with_ipv6_cidr_blocks`, `ingress_cidr_blocks`, `ingress_ipv6_cidr_blocks`, `rules` |
| `terraform-aws-modules/ec2-instance/aws` | `root_block_device`, `ebs_block_device`, `ebs_volumes`, `metadata_options`, `security_group_ingress_rules`, `create_security_group` |

- **Only the settings passed in are checked, not the module's own code.** Nothing is downloaded.
- The source may start with `registry.terraform.io/`.
- Some module defaults changed between versions. If such a setting is missing, the result is "unknown". Examples are `storage_encrypted` and the S3 public access block flags.
- A module that is switched off (`create`, `create_bucket` or `create_db_instance` is false) is not reported. A secret written in it still is, because it is in the file.
- Every other module, including local modules and submodules, is not followed and gives a warning.

## AI review (optional)

The AI review gives a second opinion on unknown findings, and can point out up to 5 possible risks that the 30 rules do not cover. **It only advises.** It cannot change a finding, a status, the score, the risk band or the "Incomplete" note.

**AI answers can be wrong, and can differ between runs. Check them before you act on them.**

It was tested with a fake AI service only. **It has not been tested with the real service**, so the quality of real answers, their cost and their speed were not measured.

### Turn it on

1. Make a `.env` file from the example (see [Settings file](#settings-file-optional)). It contains `AUDITOR_AI_REVIEW=on`.
2. Sign in, or put your key after `ANTHROPIC_API_KEY=` in `.env`:

   ```bash
   ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
   ```

3. Start the server with `.venv/bin/python main.py`. It prints `AI review: on`.

Then tick **Ask AI to review** before a scan. The box is never ticked for you. Without it, no AI request is made.

- The app never stores, logs or shows the key. A key in `.env` is passed only to the Anthropic SDK, which can also find a sign-in itself. The separate process that reads uploaded files does not get it.
- The app uses Claude Opus 5.6. Anthropic requires 30-day data retention for this model, so an organization with zero data retention may be refused.
- If the model declines, Anthropic may answer with another Claude model ("server-side fallback", a beta feature). The dashboard shows which model answered.

### What is sent

| Sent to Anthropic | Never sent |
|---|---|
| Names and types of AWS resources | The uploaded files, their names and line numbers |
| Their parsed settings, such as `"port": 80` | Every secret the app detects, also where the same text appears again |
| Settings passed into Registry modules | Every value with a secret-like name, such as `password` or `api_token` |
| For unknown findings: rule, title, message, resource, and what the value depends on | Free text: user data, scripts, commands, comments, descriptions, tags and environment variables |
| | Text with spaces, and text that looks random, such as a key |

- Removed values are sent as `[removed]`. A resource whose name is not safe to send is left out, and the dashboard says so.
- **Resource names, bucket names, IP addresses and AWS account IDs in settings are sent.** Do not use the review if these are confidential.
- An ordinary word used as a password under a harmless name, such as `mode = "sunshine"`, cannot be recognised as a secret and would be sent.

### Limits and cost

- One AI request per scan, after the result is saved. It has 60 seconds in total, including at most one retry. The scan request waits for it.
- At most 60,000 characters of data and 20 unknown findings are sent. If something is left out because of this, the dashboard says how much.
- If the value is not in the files, the answer is always "cannot tell". The app enforces this. Answers about findings or resources that do not exist are discarded.
- If anything goes wrong, the scan still succeeds and shows "AI review unavailable" with a general reason.
- **Cost (an estimate, not measured):** at $4 per million input tokens and $20 per million output tokens (Anthropic's list price in December 2026), one request at the size limits costs about $0.26. Small uploads cost less. A retry or a fallback can add to this.

## How the score works

Each failed finding adds points: Critical 25, High 15, Medium 7, Low 2. The score is the total, up to 100. Higher is worse.

| Score | Band |
|---|---|
| 75 to 100 | Critical |
| 50 to 74 | High |
| 25 to 49 | Medium |
| 1 to 24 | Low |
| 0 | None, or **Unknown** if anything could not be checked |

Unknown checks add no points, because nothing was proven wrong. Instead, the result carries a note such as "Incomplete: 1 unknown check". A score of 0 with gaps is never shown as safe.

Example, the insecure Terraform sample: 6 × 25 + 5 × 15 + 4 × 7 + 2 × 2 = 257 points, so the score is 100.

## API

| Request | What it does |
|---|---|
| `POST /api/v1/scans` | Scan files (form field `files`, repeatable; optional `name`, and `ai_review=true` to ask for an AI review) |
| `GET /api/v1/scans` | List scans, newest first |
| `GET /api/v1/scans/{id}` | One scan with its score |
| `GET /api/v1/scans/{id}/findings` | Findings; filter with `severity`, `rule`, `status` |
| `GET /api/v1/scans/{id}/ai-review` | The AI review, separate from the findings. `null` if none was asked for |
| `DELETE /api/v1/scans/{id}` | Delete a scan and its AI review |
| `GET /api/v1/rules` | The 30 rules |
| `GET /api/v1/stats` | Totals and score trend |
| `GET /api/v1/ai-review` | Does this server offer the AI review? |
| `GET /health` | Is the server working? |

`/docs` has the full reference. With the server running, open a second terminal in the project folder:

```bash
# Is it running?
curl -s http://127.0.0.1:8000/health

# Scan three files and keep the scan's id
curl -s -F name=demo \
  -F files=@samples/terraform/insecure/main.tf \
  -F files=@samples/terraform/insecure/variables.tf \
  -F files=@samples/terraform/insecure/companions.tf \
  http://127.0.0.1:8000/api/v1/scans -o scan.json
ID=$(.venv/bin/python -c "import json; print(json.load(open('scan.json'))['id'])")
rm scan.json

# Read the score, then only the High findings that failed
curl -s "http://127.0.0.1:8000/api/v1/scans/$ID"
curl -s "http://127.0.0.1:8000/api/v1/scans/$ID/findings?severity=High&status=fail"

# List scans, rules and totals
curl -s http://127.0.0.1:8000/api/v1/scans
curl -s http://127.0.0.1:8000/api/v1/rules
curl -s http://127.0.0.1:8000/api/v1/stats

# Delete the scan
curl -s -X DELETE "http://127.0.0.1:8000/api/v1/scans/$ID"
```

You can also upload one `.zip`. Every error has the same shape:

```json
{"error": {"code": "upload_too_large", "message": "Uploads are limited to 5 MB.", "details": []}}
```

## Architecture

```text
Browser dashboard ──┐
                    ├──> FastAPI ──> upload checks ──> scan process ──> SQLite
curl or a script ───┘    (app/api)   (app/ingest)      (app/worker.py)  (results only)

Inside the scan process:
files ──> parsers ──> one shared resource model ──> 30 rules ──> risk score

Only when asked, after the result is saved:
redacted settings ──> Anthropic ──> checked answer ──> SQLite (its own table)
```

| Folder | Job |
|---|---|
| `app/api` | The endpoints |
| `app/ingest` | Reads uploads and zips safely, in memory only |
| `app/parsers` | Reads Terraform (HCL) and CloudFormation (YAML, JSON) |
| `app/core` | Shared resource model, Registry modules, rule engine, score |
| `app/rules` | The 30 rules |
| `app/ai` | The optional AI review: removes private data, asks, checks the answer |
| `app/static` | Dashboard: plain HTML, CSS and JavaScript, with Chart.js included |
| `samples` | Secure and insecure examples. Any password in them is made up |

- **One model, two formats.** Both formats become the same kind of resource, so each rule is written once.
- **Each scan has its own process,** with a time and memory limit. A difficult file cannot freeze or crash the server.
- **The AI review sits outside the audit.** Private data is removed inside the scan process, and the findings are saved before the AI is asked.
- **Unsafe uploads are refused:** path traversal, zip bombs, symbolic links, encrypted zips and zips inside zips.
- **Other websites cannot use the server through your browser.** It checks the `Origin` and `Host` headers.
- **Uploaded text is shown as plain text only,** and a Content-Security-Policy blocks inline scripts.

## Tests

```bash
.venv/bin/python -m pytest
```

The dashboard is also tested in a real browser. Those tests are skipped unless you install Playwright and have Chrome or Chromium:

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m playwright install chromium
.venv/bin/python -m pytest
```

There are 1,164 tests, 36 of them in a real browser. A full run takes about 3 minutes on the development computer. The AI review is tested with a fake AI service, so no test needs a key or internet.

## Limitations

**Files that are not read**
- Terraform modules are not followed, except the four Registry modules above. Each one gives a warning.
- `.tfvars` files are not read, so a value set there may differ from the default that was checked. In a zip, they give a warning.
- Terraform JSON files (`.tf.json`) are not read. They are listed as errors.

**Registry modules**
- For the four supported modules, only the settings passed in are checked, not the module's own code. What the app knows about them (setting names, defaults and named port rules) is written into it, so a future module version may differ.
- The `version` setting is not used, so a default that changed between versions is "unknown" even when a version is given.
- Settings not listed above are not read, for example `computed_ingress_rules` in the security group module.
- A security group rule name the app does not know is "unknown" when it is open to the internet.

**Risks that are not reported**
- IAM statements that use `NotAction`.
- An EC2 instance with no disk settings, even though its disk may be unencrypted.
- A Lambda permission for an AWS service with no source ARN or account. Only a permission for everyone is reported.
- Redshift Serverless.

**Results that stay unknown**
- Conditions in role trust, SNS and SQS policies pass only when they name exact organizations, accounts or sources. Any other condition is "unknown", even if it is safe.
- For a public S3 bucket policy, every condition is "unknown".

**Possible false alarms**
- A load balancer listener is judged by its default action. A separate listener rule that redirects to HTTPS is not considered.
- Account-wide EBS default encryption is not considered. A volume that does not set encryption is reported even if the account encrypts it by default.

**AI review**
- It has not been tested with the real service. Answers can be wrong and can differ between runs.
- A file can contain text written to mislead the AI. Such text is treated as data and cannot change a finding or the score, but it could still influence the advice.
- Redaction is strict, so the AI sees less than the rules do and may miss the context it needs.

**Running it**
- There is no login, so it is for local use only. It listens on `127.0.0.1`. Do not put it on a network.
- `/docs` needs internet, because its viewer comes from a CDN. The dashboard and the API work offline, except for the AI review.
- Large files need time and memory: 1 MB of Terraform took 4 to 8 seconds and 271 to 430 MB of memory across our measurements.
- It was tested only on Linux, and the dashboard only in Chromium. The memory limit for scans does not work on Windows.
- It is run from its folder. It is not set up to be installed as a package.

A clean result means these 30 rules found nothing. It does not mean the setup is secure.

## Cloud resources

No cloud resources were created for this project, so there is nothing to decommission. The samples were only read as text and never deployed.

## How this was built

All code was written by Claude Code from my prompts. I did not edit the code by hand. A second Claude Code session was used for advice, extra testing and help drafting prompts. Every prompt given to the building session is in [prompts.md](prompts.md), word for word.

The work was split into milestones. Each one ended with a full test run, and the next one started only after I approved it. These are the elapsed times Claude Code reported, counted from the start of the session:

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

There is a 10-slide summary in [PRESENTATION.md](PRESENTATION.md).
