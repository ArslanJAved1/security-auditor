# Prompt Audit Log

Every user prompt, verbatim, in order. Session start: 2026-12-24T23:54:39Z

## Prompt 1 (2026-12-25, finished at 0h 6m)

```text
Lead Architect mode: ON. We are building a Python-based, API-first Enterprise Security Guardrail Auditor using a free database and a dashboard.
Rules:
● No Manual Edits: You provide all logic and fixes. I will not edit any code.
● Audit Log: You must maintain a file named prompts.md. After every turn, update that file (or provide the text block) with the prompt I just used.
● Time-Check: Start a timer. Goal is an MVP in 4-6 hours (Max window: 16h). Report 'Elapsed Time' at the end of every response. Acknowledge and let's start.
```

## Prompt 2 (2026-12-25, finished at 0h 13m)

```text
Build the MVP to this spec. Log every prompt verbatim in prompts.md, including the first one. Use real clock time for Elapsed Time.

GOAL
Audit Terraform and CloudFormation files against a security baseline, flag high-risk patterns, and show a visual Risk Score dashboard. Static analysis only: no cloud account, credentials or deployment.

STACK
Python 3.11+, FastAPI, SQLAlchemy, SQLite, python-hcl2, a CloudFormation-safe YAML/JSON parser, pytest. Dashboard: HTML/JS with Chart.js, served by FastAPI and using only the public API.

INPUT
- Accept .tf, .yaml, .yml, .json and .zip uploads.
- Normalize both formats into one resource model so rules are not tied to a parser.
- Handle CloudFormation intrinsics (!Ref, !Sub, !GetAtt).
- Report unresolved variables as "unknown", never as a pass.

BASELINE RULES
Each rule has an ID, title, severity, rationale and remediation:
1. Public S3 bucket (ACL, policy or disabled public access block) - Critical
2. SSH port 22 open to 0.0.0.0/0 or ::/0 - Critical
3. RDP port 3389 open to the world - Critical
4. All ports open to the world - Critical
5. IAM policy allowing Action "*" on Resource "*" - Critical
6. Publicly accessible RDS instance - High
7. Hardcoded secrets - Critical; always redact the value
8. Unencrypted RDS storage - High
9. Unencrypted EBS volume - Medium
10. S3 versioning disabled - Low
Check port ranges, not just exact ports. Handle both inline and standalone security group rules.

RISK SCORE
0-100, higher is worse. Points: Critical 25, High 15, Medium 7, Low 2, capped at 100. Bands: 0 None, 1-24 Low, 25-49 Medium, 50-74 High, 75-100 Critical. Return the breakdown so the score is explainable.

API
POST   /api/v1/scans
GET    /api/v1/scans
GET    /api/v1/scans/{id}
GET    /api/v1/scans/{id}/findings (filter by severity and rule)
DELETE /api/v1/scans/{id}
GET    /api/v1/rules
GET    /api/v1/stats
GET    /health
Provide OpenAPI docs and consistent error responses.

DASHBOARD
Upload form, risk gauge, severity chart, score trend, scan history, and a filterable findings table showing file, resource, line number where available, and the fix.

SAFETY
Limit upload size and file count. Prevent zip path traversal and zip bombs. Use safe YAML loading. Never execute uploaded content. Escape uploaded text in the dashboard. Return clear errors for malformed files without crashing.

TESTS AND SAMPLES
Include secure and insecure samples for both formats. Test each rule with a passing and a failing case, plus parsing, scoring, API endpoints and malformed input. Run the tests and show me the real results.

DELIVERABLES
README.md with setup, architecture and limitations; requirements.txt; .gitignore; prompts.md; and PRESENTATION.md, a 10-slide deck covering problem, architecture, demo, risk scoring, AI workflow, testing, limitations and next steps.

WORKFLOW
First show me the architecture, folder structure and milestones, then stop for my approval. After that, build one milestone at a time, running the tests at the end of each. Do not claim something works unless you ran it.
```

## Prompt 3 (2026-12-25, finished at 0h 15m)

```text
yes
```

## Prompt 4 (2026-12-25, finished at 0h 37m)

```text
Approved. Start Milestone 2. Include these requirements and test each one:

1. Keep two kinds of unknown: a plain reference to another resource (such as aws_iam_role.x.arn or random_password.x.result), and a value that could be anything (a variable or parameter with no default, or an unresolved function). Only the first may be treated as safe by a rule that looks for "*" or a hardcoded secret.
2. A conditional or function that could return a literal, and an unresolved Fn::FindInMap, are the second kind.
3. Use variable and parameter defaults, but remember that the value came from a default so the finding can say so.
4. Read policies written with jsonencode, heredocs and aws_iam_policy_document.
5. Link S3 companion resources and standalone security group rules to their parent, including across files.
6. Terraform modules are not followed. Show a warning for each one, so a score of 0 is never misleading.
7. One bad file must not stop the others from being scanned. Report its name and line.

Run the full test suite and show me the real output, then stop for my approval.
```

## Prompt 5 (2026-12-25, finished at 0h 56m)

```text
Approved. First fix these three parser gaps, with a failing test for each:

a. A Terraform "for" expression with "=>" on a new line makes the whole file fail to parse. Keep line numbers correct after the fix.
b. Read the disks in aws_launch_template, aws_launch_configuration and AWS::EC2::LaunchTemplate for the EBS encryption rule.
c. A conditional whose branches are only plain references or null should count as a plain reference.

Then start Milestone 3: the 10 rules and the risk score. Include these requirements and write tests for each one:

1. Secrets inside JSON text, heredocs and !Sub: a reference to another resource passes, a variable or parameter with no default is "unknown", and a literal value fails.
2. Also detect secrets in: aws_ssm_parameter with a name like /prod/db/password, keys like db_pass, one-line connection strings containing Password=..., and numeric CloudFormation passwords.
3. Do not flag store paths ("/argocd/github/api_key"), booleans, time units ("minutes"), placeholders ("<API_TOKEN>") or code such as "Token: event.resultToken" inside ZipFile. Weak real passwords such as "wordpress" must still fail.
4. aws_rds_cluster with engine_mode = "serverless" is always encrypted, so it passes. An RDS instance or cluster restored from a snapshot with no encryption setting is "unknown".
5. Address ranges that together cover the whole internet, such as 0.0.0.0/1 plus 128.0.0.0/1, count as open to the world.
6. When all ports are open, report it once, not again as SSH and RDP.
7. aws_s3_account_public_access_block with a disabled setting fails the public S3 rule.
8. If a finding relies on a variable or parameter default, say so in the evidence.
9. Unknown results add no points. Return a note such as "Incomplete: 2 unknown checks" with the score, and never describe such a scan as having no risk.
10. Never include any part of a secret's value in a finding, log or error.
11. Judge text that mixes literals and references by its literal parts. "${aws_s3_bucket.b.arn}/*" can never equal "*", so it passes the IAM rule. "postgres://user:${random_password.db.result}@host" passes the secrets rule, but "postgres://user:Secret123@${aws_db_instance.db.address}" fails.

Run the full test suite and show me the real output, then stop for my approval.
```

## Prompt 6 (2026-12-25, finished at 1h 9m)

```text
Milestone 3 and all five choices are approved. Do not start Milestone 4 yet. First fix these issues, with a failing test for each:

1. Do not report these as hardcoded secrets:
   - CloudFormation parameter labels in Metadata, AWS::CloudFormation::Interface, such as "default: DB Master Password".
   - Kubernetes quotas such as "secrets" = "20".
   - Names that point to a secret: "prod/db/credentials", "admin/db_password", "$slack-token", "NO_TOKEN", or a variable whose description says it is the name or key of a secret.
   - Shell and Ruby substitutions, such as --password $(command) and '#{$conf['password']}'.
   Weak real passwords such as "wordpress" and "secretpassword", and passwords containing a slash such as "abc/def/Gh1", must still fail.
2. Detect unquoted shell passwords that contain dots, such as export DB_PASSWORD=hunter22.Prod.x9 in user_data.
3. Attaching the AWS managed AdministratorAccess policy to a role, user or group fails the IAM rule in both formats, including managed_policy_arns and ManagedPolicyArns. AdministratorAccess-Amplify must pass.
4. For the secrets rule, treat an empty string like null in a conditional.
5. one(), try(), coalesce(), element() and nonsensitive() count as a plain reference when every argument is a plain reference, null or an empty string. An index argument does not matter. A literal fallback must not pass.

Run the full test suite and show me the real output, then stop for my approval.
```

## Prompt 7 (2026-12-25, finished at 1h 23m)

```text
The fixes and trade-offs are approved. First correct one message: "Whether sSH (port 22) is open to the internet" should say "SSH". Check the other rule messages for the same mistake.

Then start Milestone 4: the scan API and upload safety. Include these requirements and test each one:

1. All endpoints in the spec, with consistent errors and OpenAPI docs.
2. Upload limits: 5 MB per upload, 50 files, and a limit on unzipped size that is checked while reading, not from the zip header.
3. Reject path traversal, absolute paths, symlinks, encrypted zips and nested zips. Ignore __MACOSX and .DS_Store.
4. If some files are bad, scan the rest and list the errors. If no file can be read, return a clear 4xx error and save nothing.
5. A long scan must not block other requests.
6. Refuse POST and DELETE requests from other websites by checking the Origin header.
7. Return the score, total points before the cap, band, breakdown, note, warnings and file errors.
8. Never store uploaded source or show it in errors or logs.

Run the full test suite, try the real server with uploads, show me the real output, then stop for my approval.
```

## Prompt 8 (2026-12-25, finished at 1h 36m)

```text
Milestone 4 and all five choices are approved. Start Milestone 5: the dashboard. Include these requirements and test each one:

HTML, CSS and JavaScript served by FastAPI, using only the public API. Bundle Chart.js so it works offline.
Upload form with drag and drop and an optional label. Show progress while scanning, and show API errors clearly.
Risk gauge with the score, band and total points before the cap, plus a table explaining how the score was calculated.
Show the “Incomplete” note next to the score. A scan with band “Unknown” must never look safe or green.
Severity chart, score trend and scan history. A past scan can be opened, and deleted after a confirmation.
Findings table with severity, status, rule, file, resource, line, evidence and fix. Filter by severity, rule and status, and make sure long lists can be fully viewed.
Show warnings, file errors and skipped files.
Insert uploaded text as plain text, never as HTML. Add a Content-Security-Policy that blocks inline scripts.
Handle the empty state, work on a phone-sized screen, support the keyboard, and do not rely on color alone.

Test it in a real browser, including a file and a label that contain HTML. Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 9 (2026-12-25, finished at 1h 42m)

```text
Milestone 5 and all four choices are approved. Do not start Milestone 6 yet. First fix this bug, with a failing browser test:

After a failed upload, the chosen files stay in the list. Choosing a corrected file with the same name adds a second copy, and the scan fails with "Two files in the upload have the same name." A newly chosen file must replace the one in the list with the same name.

Run the full test suite and show me the real output, then stop for my approval.
```

## Prompt 10 (2026-12-25, finished at 1h 51m)

```text
Approved. Start Milestone 6: the README, the presentation and a final check.

1. README.md: what the app does, a dashboard screenshot using the insecure Terraform sample, setup, how to run it, architecture, the 10 rules, how the score works, API examples, how to run the tests, and limitations.
2. Limitations must include: Terraform modules, .tfvars and .tf.json files are not read; IAM NotAction and service wildcards such as s3:* are not reported; an EC2 instance with no disk settings is not reported; account-wide EBS default encryption is not considered; /docs needs internet; there is no login, so it is for local use.
3. PRESENTATION.md: 10 slides covering problem, architecture, demo, risk scoring, AI workflow, testing, limitations and next steps, with short speaker notes in simple language.
4. Add a "How this was built" section: all code was written by Claude Code from my prompts, and a second Claude Code session was used for advice, extra testing and help drafting prompts. Include the elapsed time you reported at each milestone.
5. State that no cloud resources were created, so there is nothing to decommission.
6. Follow the README from scratch in a clean folder and confirm that every command works. Use only numbers you measured.
7. Check that prompts.md contains every prompt word for word, and that no secrets, databases or cache files would be committed.

Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 11 (2026-12-25, finished at 2h 9m)

```text
Milestone 6 is approved. Do not stage, commit or push anything, now or later. I will do that myself.

Add one missing test: when a resource has both a definite failure and an unknown check for the same rule, the result must be "fail" with its points counted, not "unknown". For example, an S3 public access block with one setting false and another set from a variable with no default. Cover Terraform and CloudFormation.

Swap the order in merge() in app/rules/base.py temporarily to prove the new test fails, then restore it. Update the test totals in README.md and PRESENTATION.md. Run the full test suite and show me the real output.
```

## Prompt 12 (2026-12-25, finished at 2h 49m)

```text
Add support for settings passed directly into four popular Terraform Registry modules: terraform-aws-modules/s3-bucket/aws, rds/aws, security-group/aws and ec2-instance/aws. Convert them to the existing shared resource model so the current 10 rules apply unchanged. Do not download anything. Also accept the registry.terraform.io/ prefix.

1. S3: read acl, policy, versioning and the four public access block flags. policy only counts when attach_policy = true. With attach_public_policy = false, the module creates no access block. A missing access block flag is "unknown", because it was off before v3.9.0 and is on since. Missing versioning means disabled.
2. RDS: read publicly_accessible, which is false by default, and storage_encrypted. If storage_encrypted is missing it is "unknown", because it was off before v4 and is on since.
3. Security group: read ingress_with_cidr_blocks and ingress_with_ipv6_cidr_blocks, where one string can hold several addresses separated by commas, and ingress_rules used with ingress_cidr_blocks and ingress_ipv6_cidr_blocks. Know the module's named rules, at least ssh-tcp, rdp-tcp, rdp-udp and all-all; a name you do not know is "unknown". From v6, ingress_rules is a map with from_port, to_port, ip_protocol (default "tcp"), cidr_ipv4 and cidr_ipv6. Read both forms.
4. EC2: read root_block_device, ebs_block_device and ebs_volumes. A disk with no encrypted setting is "unknown". Read security_group_ingress_rules, which uses the same map form, unless create_security_group = false.
5. If create, create_bucket or create_db_instance is false for its module, do not report that module's resources.
6. Report the module name and line. Never report a secret twice. Settings from variables, locals and defaults must behave as they do for normal resources.
7. These four modules must not count as "not followed". Keep the warning for every other module, including submodules and local modules. Say in the README that only the settings passed in are checked, not the module's own code.

Write failing tests first: a passing, a failing and an unknown case for each module. Results for files without modules must not change. Update README.md and PRESENTATION.md, including limitations, next steps, milestone times and test totals. Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 13 (2026-12-25, finished at 3h 16m)

```text
The module support is approved, including all five choices.

Now extend the baseline from 10 to 30 rules, in two parts. This is part 1, with 10 rules. Use the existing shared model, both file formats and the pass, fail and unknown logic.

Network and IAM:
- GR-11 (High): database ports 3306, 5432, 1433, 27017 or 6379 open to the internet
- GR-12 (High): Telnet 23, FTP 21 or SMB 445 open to the internet
- GR-13 (High): IAM Allow with a whole-service wildcard such as "s3:*" on Resource "*"
- GR-14 (Critical): a role trust policy lets anyone assume the role, with no condition limiting it
- GR-15 (Medium): IMDSv2 is not required on an instance, launch template or launch configuration

Databases and storage:
- GR-16 (Medium): RDS automated backups are off
- GR-17 (Low): RDS deletion protection is off
- GR-18 (Medium): EFS is not encrypted
- GR-19 (Medium): ElastiCache is not encrypted at rest
- GR-20 (Medium): ElastiCache is not encrypted in transit

Details:
1. A missing setting follows the AWS default. If the default depends on the Terraform provider version, the machine image or anything else outside the files, the result is "unknown".
2. If all ports are open, report only GR-04, not GR-11 or GR-12. If a policy has full access, report only GR-05, not GR-13.
3. IMDSv2: missing http_tokens is "unknown" on instances and launch templates, and a failure on launch configurations. A disabled metadata endpoint passes.
4. Backups: a missing period is 0 days for a Terraform aws_db_instance and 1 day in CloudFormation and for clusters. It is "unknown" for a replica or a restored copy. Instances in a cluster take backups and deletion protection from the cluster, so do not report them.
5. EFS: missing encryption is "unknown". ElastiCache: a cluster that belongs to a replication group is not reported, because the group decides.
6. The four Registry modules: the security group rules apply to them too, so add the named rule mongodb-27017-tcp. Read backup_retention_period and deletion_protection for RDS, and metadata_options for EC2. If one is missing, the result is "unknown".

For each group of five, write failing tests first: fail, pass and unknown, in Terraform and CloudFormation. Then implement it and run the full suite. Results of GR-01 to GR-10 must not change. The secure samples must still score 0 with nothing unknown.

Leave the insecure samples' content, the screenshot and the "10 rules" wording for part 2, but keep every test passing. Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 14 (2026-12-25, finished at 3h 48m)

```text
Part 1 is approved, including all six choices. This is part 2, with the last 10 rules. Work the same way: groups of five, failing tests first, both formats.

Data and logging:
- GR-21 (High): Redshift is publicly accessible
- GR-22 (High): Redshift is not encrypted
- GR-23 (Medium): rotation is off for a symmetric customer managed KMS key
- GR-24 (Low): CloudTrail log file validation is off
- GR-25 (High): the EKS public endpoint is open to the internet

Applications and web:
- GR-26 (High): anyone can invoke a Lambda function
- GR-27 (High): a Lambda function URL has no authentication
- GR-28 (High): an SNS or SQS policy allows everyone, with no condition limiting it
- GR-29 (Medium): a load balancer listener uses HTTP without redirecting to HTTPS
- GR-30 (Medium): CloudFront allows plain HTTP

Details:
1. Redshift: a missing setting is "unknown" in Terraform, because the defaults changed in provider version 6, and safe in CloudFormation. Encryption is "unknown" for a cluster restored from a snapshot.
2. KMS: do not report asymmetric or HMAC keys, or keys with imported or external key material.
3. EKS: the public endpoint is on by default and open to 0.0.0.0/0 unless public_access_cidrs limits it.
4. Lambda: a source ARN, source account or organization on the permission counts as a limit.
5. SNS and SQS: judge conditions the same way as GR-14. aws:SourceOwner and a specific aws:SourceArn also count as limits, including an S3 bucket ARN, which has no account number.
6. CloudFront: check the default behavior and every other cache behavior.

Results of GR-01 to GR-20 must not change. The secure samples must still score 0 with nothing unknown. Add a few of the new problems to the insecure samples.

Update every mention of "10 rules" in the dashboard, README.md and PRESENTATION.md, plus the rule table, scoring example, demo numbers, limitations, milestone times and test totals. Remove the limitation about IAM service wildcards. Check that 30 rules display well in the dashboard on desktop and phone, and retake docs/dashboard.png. Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 15 (2026-12-25, finished at 3h 58m)

```text
Part 2 is approved, including all six choices. Two small changes:

1. GR-29: also check classic load balancers, aws_elb and AWS::ElasticLoadBalancing::LoadBalancer. A listener whose load balancer protocol is HTTP is a failure, because classic load balancers cannot redirect to HTTPS. HTTPS, SSL and TCP pass, and an unresolved protocol is "unknown". Check every listener, but report each load balancer once. Write failing tests first: fail, pass and unknown, in Terraform and CloudFormation. Remove this limitation from the README, but keep the one about Redshift Serverless.
2. Retake docs/dashboard.png.
```

## Prompt 16 (2026-12-25, finished at 5h 0m)

```text
Add an optional AI review that helps with unknown results and points out possible risks the 30 rules do not cover. It only advises. It must never change a finding, a status, the score, the risk band or the "Incomplete" note.

1. Off by default. It is available only when AUDITOR_AI_REVIEW=on, and runs only when the user ticks "Ask AI to review" for that scan. Beside the checkbox, say that redacted settings will be sent to Anthropic. With it off, make no AI network calls, and all results must be exactly as now.
2. Use the official anthropic Python SDK with claude-opus-5-6, structured output, medium effort, and server-side fallbacks set to "default". Let the SDK find the credentials. Never store, log or show them. Check the current SDK documentation instead of guessing.
3. Make at most one AI request per scan, after the scan result is saved. Limit the input size, the wait to 60 seconds and retries to 1. If something was left out because of the size limit, say so.
4. Never send the uploaded files. Send only parsed settings of AWS resources, plus the unknown findings. Remove every detected secret, every value with a secret-like name, and all free text such as user data, scripts and comments. If something cannot be safely redacted, leave it out.
5. For each unknown finding, return "likely risky", "likely safe" or "cannot tell", a short reason, and what the user should check. If the value is not in the files, the answer must be "cannot tell". Also return up to 5 possible extra risks, each naming a resource. Discard any answer about a finding or resource that does not exist.
6. Treat uploaded content as data, never as instructions. Show AI text as plain text only.
7. If the request fails, times out, is refused, is cut off or does not match the schema, the scan must still succeed and show "AI review unavailable" with a safe, general reason.
8. Save the review with the scan and return it in the API separately from the findings. Existing databases must keep working. In the dashboard, show it in its own section labelled "AI suggestions, not part of the score. Please check them."

Write failing tests first, using a fake AI client so tests need no key and no internet. Cover: off by default, no change to findings or score, no secret in the outgoing request, text in a file that tries to give the AI instructions, each failure in point 7, invented resources, an existing database, and the dashboard section on desktop and phone.

Update README.md and PRESENTATION.md: setup, exactly what is sent, cost, limitations, milestone times and test totals. In the README setup, write: ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
Say clearly that AI answers can be wrong and can differ between runs. Do not claim it was tested with the real service unless it was. Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 17 (2026-12-25, finished at 5h 14m)

```text
Make "python main.py" load settings from a .env file in the project folder, so I don't need to type them before the command.

1. Use python-dotenv, pinned in requirements.txt. Load the file only when main.py starts the server, and find it even when the command is run from another folder. Importing the app or running the tests must never read my .env.
2. It must work for ANTHROPIC_API_KEY and every AUDITOR_* setting. A variable already set in the terminal wins over .env. Ignore empty values. If there is no .env, everything must work exactly as now, with the AI review off.
3. With AUDITOR_AI_REVIEW=on in .env, the "Ask AI to review" checkbox must appear after a normal "python main.py". It must stay unticked until the user ticks it.
4. Never print, log, store or return the key. Do not pass it to the separate process that reads uploaded files.
5. Add a .env.example with AUDITOR_AI_REVIEW=on and an empty ANTHROPIC_API_KEY. Keep .env ignored by Git and make sure .env.example is not ignored. Never open, show or change my real .env.
6. When the server starts, print one line saying whether the AI review is on or off. Do not mention the key.

Write failing tests first, using temporary .env files with fake values. Update the README setup and the AI review section. Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 18 (2026-12-25, finished at 5h 32m)

```text
GitHub blocked my push because two fake AWS keys in tests/test_secrets.py, near lines 111 and 155, look real. Build each one from joined strings, so the complete key never appears in the file but the tested value stays exactly the same. Do the same for the fake "ghp_" tokens in tests/test_ai_review.py, near lines 275 and 278. Never write a complete fake key in prompts.md or any other file. Do not change the app or weaken any test.

Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 19 (2026-12-25, finished at 5h 45m)

```text
Clean up README.md and fix the numbering in prompts.md. Change only README.md, PRESENTATION.md and prompts.md, not the app or tests.

A. README.md is too long. Aim for about 170 lines in simple English, so a new reader can understand and run the project within a few minutes.

Keep, but shorten:
- Introduction and screenshot.
- Setup and Run it: the commands, a short .env section, and only the port, database and AI review settings. Point to app/config.py for the rest.
- The table of 30 rules, and one short paragraph about pass, fail and unknown.
- Score: the points, the bands, and why unknown adds no points.
- AI review: what it does, how to turn it on (keep the sign-in command and its link), what is and is not sent, that names, IP addresses and AWS account IDs may be sent, the 30-day data retention, and the estimated cost.
- API: the endpoint table and one short curl example.
- Architecture: the diagram, the folder table and at most four design points.
- Tests: the commands and the current total.
- Limitations: at most 12 short bullets. Keep every risk the rules can miss, possible false alarms, files that are not read, no login so local use only, and that a clean result does not mean secure.
- Cloud resources, and How this was built with the full milestone table and the links to prompts.md and PRESENTATION.md.

Remove: repeated statements, the list of settings read from each Terraform module (just name the four modules), the detailed AI limits, memory measurements, and the long curl walkthrough.

B. Correct one fact in README.md and PRESENTATION.md: the AI review has now been tried with the real service on a small number of files, and it works. Its extra risks can differ between runs, and it often answers "cannot tell" when a value is not in the files. The automated tests still use a fake service.

C. In prompts.md, the last heading jumps from "Prompt 17" to "Prompt 20". Renumber it to "Prompt 18" and continue from 19 with no gaps. Do not change the text or date of any prompt. Four short chat messages are not in the log, so change its first line to: "Every development prompt, verbatim, in order. Short chat messages, such as status questions, are left out." Make the same correction wherever README.md or PRESENTATION.md says that every prompt is logged.
```

## Prompt 20 (2026-12-25, finished at 5h 57m)

```text
Fix two cases where the app says nothing about a possible risk. Both must become "unknown", not "fail", because the files do not prove a problem.

1. GR-09: an EC2 instance, launch template, launch configuration or the ec2-instance module with no root disk settings. Whether that disk is encrypted depends on the machine image and the account's default. Cover Terraform and CloudFormation. If an instance uses a launch template in the same files, do not report the same disk twice.
2. GR-05: an IAM Allow statement that uses NotAction on Resource "*", or Action "*" with NotResource. Say in the message why it may give very wide access. Do not report Deny statements.

Write failing tests first, with fail, pass and unknown cases for each. No other result may change: compare all samples and test files before and after, and show me every difference.

In README.md and PRESENTATION.md, remove these two limitations but keep Redshift Serverless. Update the milestone table, test totals, sample numbers and screenshot if they changed. Do not change the first line of prompts.md. Run the full test suite, show me the real output, then stop for my approval.
```

## Prompt 21 (2026-12-25, finished at 6h 1m)

```text
Change only prompts.md.

In prompts.md, add the elapsed time to each prompt heading, like this: “## Prompt 4 (2026-12-25, finished at 0h 37m)“. Use the Elapsed Time you reported at the end of your final reply to that prompt. Take it from the real session record. If you cannot find it, leave that heading as it is and tell me. Never estimate or invent a time. Do the same for every new prompt from now on.
```
