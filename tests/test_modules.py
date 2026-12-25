"""Settings passed into the four supported Terraform Registry modules."""

from textwrap import indent

import pytest

from app.core.engine import audit
from tests.helpers import by_address, tf

FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
CLOSED = "\n".join(f"{flag} = true" for flag in FLAGS)
VERSIONED = "versioning = { enabled = true }"
OPEN_POLICY = """policy = jsonencode({ Statement = [
  { Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "*" }] })"""


def module(kind, body, name="m", source="terraform-aws-modules/{}/aws"):
    return f'module "{name}" {{\n  source = "{source.format(kind)}"\n{indent(body, "  ")}\n}}\n'


def run(text):
    result = audit({"main.tf": text.encode()})
    assert result.parsed.errors == []
    return result


FIRST_TEN = tuple(f"GR-{n:02}" for n in range(1, 11))  # later rules have their own tests


def found(text, *rules):
    """(rule, status) of the findings of the rules named, or of the first ten."""
    return [(f.rule_id, f.status) for f in run(text).findings if f.rule_id in (rules or FIRST_TEN)]


def s3(body, *rules, extra=""):
    return found(extra + module("s3-bucket", body), *rules)


def rds(body, *rules, extra=""):
    return found(extra + module("rds", body), *rules)


def sg(body, *rules, extra=""):
    return found(extra + module("security-group", body), *rules)


def ec2(body, *rules, extra=""):
    return found(extra + module("ec2-instance", body), *rules)


V = 'variable "v" {}\n'
ROOT_DISK = "root_block_device = [{ encrypted = true }]\n"  # without it, GR-09 is unknown


def default(value):
    return f'variable "v" {{\n  default = {value}\n}}\n'


# --- a passing, a failing and an unknown case for each module ---

CASES = {
    "s3 pass": ("s3-bucket", f"{CLOSED}\n{VERSIONED}", []),
    "s3 fail": ("s3-bucket", CLOSED.replace("true", "false", 1), [("GR-01", "fail"), ("GR-10", "fail")]),
    "s3 unknown": ("s3-bucket", VERSIONED, [("GR-01", "unknown")]),
    "rds pass": ("rds", "storage_encrypted = true", []),
    "rds fail": ("rds", "publicly_accessible = true\nstorage_encrypted = false",
                 [("GR-06", "fail"), ("GR-08", "fail")]),
    "rds unknown": ("rds", 'identifier = "db"', [("GR-08", "unknown")]),
    "sg pass": ("security-group", 'ingress_rules = ["ssh-tcp"]\ningress_cidr_blocks = ["10.0.0.0/8"]', []),
    "sg fail": ("security-group", 'ingress_rules = ["ssh-tcp"]\ningress_cidr_blocks = ["0.0.0.0/0"]',
                [("GR-02", "fail")]),
    "sg unknown": ("security-group", 'ingress_rules = ["ssh-tcp"]\ningress_cidr_blocks = [var.v]',
                   [("GR-02", "unknown")]),
    "ec2 pass": ("ec2-instance", "root_block_device = [{ encrypted = true }]", []),
    "ec2 fail": ("ec2-instance", "root_block_device = [{ encrypted = false }]", [("GR-09", "fail")]),
    "ec2 unknown": ("ec2-instance", "root_block_device = [{ volume_size = 8 }]", [("GR-09", "unknown")]),
}


@pytest.mark.parametrize("case", CASES)
def test_pass_fail_and_unknown(case):
    kind, body, expected = CASES[case]
    result = run(V + module(kind, body))
    assert found(V + module(kind, body)) == expected
    assert result.parsed.warnings == []  # not "not followed"
    assert result.passed > 0 or expected


# --- 1. S3 ---

@pytest.mark.parametrize("flag", FLAGS)
def test_s3_each_flag(flag):
    assert s3(CLOSED.replace(f"{flag} = true", f"{flag} = false"), "GR-01") == [("GR-01", "fail")]
    assert s3(CLOSED.replace(f"{flag} = true", f"{flag} = var.v"), "GR-01", extra=V) == [("GR-01", "unknown")]
    assert s3(CLOSED.replace(f"{flag} = true", ""), "GR-01") == [("GR-01", "unknown")]


def test_s3_acl():
    no_block = "attach_public_policy = false\n"
    assert s3(no_block + 'acl = "public-read"', "GR-01") == [("GR-01", "fail")]
    assert s3(no_block + 'acl = "private"', "GR-01") == []
    assert s3(no_block + "acl = var.v", "GR-01", extra=V) == [("GR-01", "unknown")]
    assert s3(CLOSED + '\nacl = "public-read"', "GR-01") == []  # the block neutralises it


def test_s3_policy_counts_only_when_attached():
    no_block = "attach_public_policy = false\n" + OPEN_POLICY
    assert s3(no_block, "GR-01") == []
    assert s3(no_block + "\nattach_policy = false", "GR-01") == []
    assert s3(no_block + "\nattach_policy = true", "GR-01") == [("GR-01", "fail")]
    assert s3(no_block + "\nattach_policy = var.v", "GR-01", extra=V) == [("GR-01", "unknown")]
    denied = no_block.replace('"Allow"', '"Deny"')
    assert s3(denied + "\nattach_policy = var.v", "GR-01", extra=V) == []


def test_s3_policy_from_a_policy_document():
    document = """
data "aws_iam_policy_document" "p" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}
"""
    body = "attach_public_policy = false\nattach_policy = true\npolicy = data.aws_iam_policy_document.p.json"
    assert s3(body, "GR-01", extra=document) == [("GR-01", "fail")]


def test_s3_without_an_access_block():
    off = "\nattach_public_policy = false"
    assert s3(off, "GR-01") == []  # like a normal bucket that has none
    assert s3(CLOSED.replace("true", "false") + off, "GR-01") == []  # flags that are not used
    assert s3(CLOSED + "\nattach_public_policy = var.v", "GR-01", extra=V) == [("GR-01", "unknown")]


@pytest.mark.parametrize(("versioning", "expected"), [
    ("", [("GR-10", "fail")]),
    ("versioning = {}", [("GR-10", "fail")]),
    ("versioning = { enabled = false }", [("GR-10", "fail")]),
    ('versioning = { status = "Suspended" }', [("GR-10", "fail")]),
    ("versioning = { enabled = true, mfa_delete = false }", []),
    ('versioning = { enabled = "true" }', []),
    ('versioning = { status = "Enabled" }', []),
    ("versioning = { status = true }", []),
    ("versioning = { enabled = var.v }", [("GR-10", "unknown")]),
    ("versioning = var.v", [("GR-10", "unknown")]),
    ("versioning = merge({ enabled = true }, var.v)", [("GR-10", "unknown")]),
])
def test_s3_versioning(versioning, expected):
    assert s3(versioning, "GR-10", extra=V) == expected


@pytest.mark.parametrize("bucket", ["module.m.s3_bucket_id", '"logs"', "local.id"])
def test_s3_settings_made_beside_the_module_count(bucket):
    beside = f"""
locals {{
  id = module.m.s3_bucket_id
}}
resource "aws_s3_bucket_versioning" "x" {{
  bucket = {bucket}
  versioning_configuration {{
    status = "Enabled"
  }}
}}
"""
    assert s3(f'bucket = "logs"\n{CLOSED}', extra=beside) == []


# --- 2. RDS ---

def test_rds_settings():
    assert rds("storage_encrypted = true\npublicly_accessible = false") == []
    assert rds("storage_encrypted = true\npublicly_accessible = var.v", extra=V) == [("GR-06", "unknown")]
    assert rds("storage_encrypted = var.v", extra=V) == [("GR-08", "unknown")]
    message = run(module("rds", "")).findings[0].evidence
    assert "module version" in message


# --- 3. security group ---

@pytest.mark.parametrize(("name", "expected"), [
    ("ssh-tcp", [("GR-02", "fail")]),
    ("rdp-tcp", [("GR-03", "fail")]),
    ("rdp-udp", [("GR-03", "fail")]),
    ("all-all", [("GR-04", "fail")]),
    ("all-tcp", [("GR-04", "fail")]),
    ("https-443-tcp", []),
    ("all-icmp", []),
])
@pytest.mark.parametrize("source", ['ingress_cidr_blocks = ["0.0.0.0/0"]', 'ingress_ipv6_cidr_blocks = ["::/0"]'])
def test_sg_named_rules(name, expected, source):
    assert sg(f'ingress_rules = ["{name}"]\n{source}') == expected


def test_sg_unknown_name_is_unknown_only_when_open():
    body = 'ingress_rules = ["made-up"]\ningress_cidr_blocks = ["{}"]'
    result = sg(body.format("0.0.0.0/0"))
    assert ("GR-02", "unknown") in result and {s for _, s in result} == {"unknown"}
    assert sg(body.format("10.0.0.0/8")) == []


def test_sg_names_without_addresses_open_nothing():
    assert sg('ingress_rules = ["all-all"]') == []


def test_sg_custom_rules_replace_the_named_ones():
    custom = 'rules = { web = [22, 22, "tcp", "x"], ssh-tcp = [443, 443, "tcp", "x"] }\n'
    open_to_all = '\ningress_cidr_blocks = ["0.0.0.0/0"]'
    assert sg(custom + 'ingress_rules = ["web"]' + open_to_all) == [("GR-02", "fail")]
    assert sg(custom + 'ingress_rules = ["ssh-tcp"]' + open_to_all) == []


@pytest.mark.parametrize(("item", "expected"), [
    ('from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "0.0.0.0/0"', [("GR-02", "fail")]),
    ('from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "10.0.0.0/8,0.0.0.0/0"', [("GR-02", "fail")]),
    ('from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "10.0.0.0/8, 192.168.0.0/16"', []),
    ('from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "0.0.0.0/1,128.0.0.0/1"', [("GR-02", "fail")]),
    ('from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "10.0.0.0/8,${var.v}"', [("GR-02", "unknown")]),
    ('from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "${var.v}/32,0.0.0.0/0"', [("GR-02", "fail")]),
    ('from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "10.0.0.0/8,${var.v}/32"', []),
    ('rule = "ssh-tcp", cidr_blocks = "0.0.0.0/0"', [("GR-02", "fail")]),
    ('rule = "all-all", cidr_blocks = "0.0.0.0/0"', [("GR-04", "fail")]),
    ('rule = "ssh-tcp", from_port = 443, to_port = 443, cidr_blocks = "0.0.0.0/0"', []),
    ('rule = "ssh-tcp"', [("GR-02", "fail")]),  # falls back to ingress_cidr_blocks
])
def test_sg_ingress_with_cidr_blocks(item, expected):
    body = f'ingress_with_cidr_blocks = [{{ {item} }}]\ningress_cidr_blocks = ["0.0.0.0/0"]'
    assert sg(body, extra=V) == expected


def test_sg_ingress_with_ipv6_cidr_blocks():
    body = 'ingress_with_ipv6_cidr_blocks = [{ rule = "rdp-tcp", ipv6_cidr_blocks = "fd00::/8,::/0" }]'
    assert sg(body) == [("GR-03", "fail")]
    assert sg(body.replace(",::/0", "")) == []


UNREADABLE = [("GR-02", "unknown"), ("GR-03", "unknown")]


def test_sg_lists_from_variables():
    listed = 'ingress_with_cidr_blocks = var.v'
    assert sg(listed, "GR-02", extra=default('[{ rule = "ssh-tcp", cidr_blocks = "0.0.0.0/0" }]')) == [("GR-02", "fail")]
    assert sg(listed, extra=V) == UNREADABLE
    assert sg('ingress_rules = var.v\ningress_cidr_blocks = ["10.0.0.0/8"]', extra=V) == []
    assert sg("ingress_rules = var.v", extra=V) == UNREADABLE
    # the same as for a normal security group
    normal = 'resource "aws_security_group" "g" {\n  ingress = var.v\n}\n'
    assert found(V + normal) == UNREADABLE


MAP_RULES = [
    ('from_port = 22, to_port = 22, cidr_ipv4 = "0.0.0.0/0"', [("GR-02", "fail")]),  # tcp by default
    ('from_port = 22, cidr_ipv4 = "0.0.0.0/0"', [("GR-02", "fail")]),  # one port
    ('from_port = 3389, to_port = 3389, ip_protocol = "udp", cidr_ipv6 = "::/0"', [("GR-03", "fail")]),
    ('ip_protocol = "-1", cidr_ipv4 = "0.0.0.0/0"', [("GR-04", "fail")]),
    ('from_port = 22, to_port = 22, cidr_ipv4 = "10.0.0.0/8"', []),
    ('from_port = 22, to_port = 22, cidr_ipv4 = var.v', [("GR-02", "unknown")]),
    ('from_port = 22, to_port = 22, referenced_security_group_id = "sg-1"', []),
]


@pytest.mark.parametrize(("rule", "expected"), MAP_RULES)
def test_map_form_in_both_modules(rule, expected):
    assert sg(f"ingress_rules = {{ a = {{ {rule} }} }}", extra=V) == expected
    body = f"security_group_ingress_rules = {{ a = {{ {rule} }} }}\n{ROOT_DISK}"
    assert ec2(body, extra=V) == expected


def test_a_rule_made_beside_the_module_joins_its_group():
    beside = """
resource "aws_security_group_rule" "x" {
  type              = "ingress"
  security_group_id = module.m.security_group_id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["128.0.0.0/1"]
}
"""
    half = 'ingress_with_cidr_blocks = [{ rule = "ssh-tcp", cidr_blocks = "0.0.0.0/1" }]'
    assert sg(half, extra=beside) == [("GR-02", "fail")]


# --- 4. EC2 ---

@pytest.mark.parametrize("disk", [
    "root_block_device = [{{ {} }}]",
    "root_block_device = {{ {} }}",
    'ebs_block_device = [{{ device_name = "/dev/sdf", {} }}]',
    'ebs_volumes = {{ "/dev/sdf" = {{ {} }} }}',
])
def test_ec2_disks(disk):
    if "root_block_device" not in disk:  # a missing root disk is "unknown" by itself
        disk = "root_block_device = [{{ encrypted = true }}]\n" + disk
    assert ec2(disk.format("encrypted = true")) == []
    assert ec2(disk.format("encrypted = false")) == [("GR-09", "fail")]
    assert ec2(disk.format("encrypted = var.v"), extra=V) == [("GR-09", "unknown")]
    assert ec2(disk.format("volume_size = 8")) == [("GR-09", "unknown")]
    assert ec2(disk.format("volume_size = 8").replace("{ volume_size = 8 }", "var.v"), extra=V) == [("GR-09", "unknown")]


def test_ec2_one_open_disk_among_good_ones():
    body = 'root_block_device = [{ encrypted = true }]\nebs_volumes = { a = { encrypted = true }, b = { encrypted = false } }'
    assert ec2(body) == [("GR-09", "fail")]


def test_ec2_without_disk_settings_is_unknown():
    assert ec2('instance_type = "t3.micro"') == [("GR-09", "unknown")]


def test_ec2_security_group_switch():
    body = 'security_group_ingress_rules = { a = { from_port = 22, cidr_ipv4 = "0.0.0.0/0" } }\n' + ROOT_DISK
    assert ec2(body + "create_security_group = true") == [("GR-02", "fail")]
    assert ec2(body + "create_security_group = false") == []
    assert ec2(body + "create_security_group = var.v", extra=V) == [("GR-02", "fail")]


# --- 5. switched off ---

BAD = {
    "s3-bucket": ("create_bucket", CLOSED.replace("true", "false")),
    "rds": ("create_db_instance", "publicly_accessible = true"),
    "security-group": ("create", 'ingress_rules = ["ssh-tcp"]\ningress_cidr_blocks = ["0.0.0.0/0"]'),
    "ec2-instance": ("create", 'root_block_device = [{ encrypted = false }]\n'
                     'security_group_ingress_rules = { a = { from_port = 22, cidr_ipv4 = "0.0.0.0/0" } }'),
}


@pytest.mark.parametrize("kind", BAD)
def test_switched_off_modules_are_not_reported(kind):
    switch, body = BAD[kind]
    assert found(module(kind, body))
    result = run(module(kind, f"{body}\n{switch} = false"))
    assert result.findings == [] and result.parsed.resources == [] and result.parsed.warnings == []
    assert found(default("false") + module(kind, f"{body}\n{switch} = var.v")) == []
    # a switch that cannot be known does not hide anything
    assert found(V + module(kind, f"{body}\n{switch} = var.v")) == found(module(kind, body))


def test_only_the_modules_own_switch_counts():
    assert s3("create = false", "GR-10") == [("GR-10", "fail")]


# --- 6. names, lines, secrets, variables ---

def test_findings_name_the_module_and_the_line():
    text = (
        'module "db" {\n'
        '  source              = "terraform-aws-modules/rds/aws"\n'
        '  version             = "6.0.0"\n'
        "  publicly_accessible = true\n"
        "}\n"
    )
    findings = [f for f in run(text).findings if f.rule_id in FIRST_TEN]
    assert [(f.rule_id, f.resource, f.file, f.line) for f in findings] == [
        ("GR-06", "module.db", "main.tf", 4),  # where it is written
        ("GR-08", "module.db", "main.tf", 1),  # not written: the module itself
    ]


def test_network_findings_name_the_module_and_the_line():
    text = module("security-group", 'ingress_cidr_blocks = ["0.0.0.0/0"]\ningress_rules = [\n  "ssh-tcp",\n]', "web")
    finding = run(text).findings[0]
    assert (finding.resource, finding.line) == ("module.web", 5)
    assert "module.web" in finding.evidence


SECRET = "Zq7Xw9Kp2Lm4Vt"


@pytest.mark.parametrize("text", [
    module("rds", f'storage_encrypted = true\npassword = "{SECRET}"'),
    module("rds", f'create_db_instance = false\npassword = "{SECRET}"'),  # still in the file
    f'variable "password" {{\n  default = "{SECRET}"\n}}\n' + module("rds", "storage_encrypted = true\npassword = var.password"),
    module("rds", "storage_encrypted = true\npassword = var.password") + f'variable "password" {{\n  default = "{SECRET}"\n}}\n',
    f'locals {{\n  password = "{SECRET}"\n}}\n' + module("rds", "storage_encrypted = true\npassword = local.password"),
    module("ec2-instance", f'root_block_device = [{{ encrypted = true }}]\nuser_data = "export DB_PASSWORD={SECRET}"'),
    f'variable "password" {{\n  default = "{SECRET}"\n}}\n' + 'module "m" {\n  source = "./m"\n  password = var.password\n}\n',
])
def test_a_secret_is_reported_once_and_never_shown(text):
    result = run(text)
    secrets = [f for f in result.findings if f.rule_id == "GR-07"]
    assert [(f.rule_id, f.status, f.resource) for f in secrets] == [("GR-07", "fail", "module.m")]
    assert SECRET not in repr(result.findings)


def test_defaults_and_locals_behave_as_for_normal_resources():
    for text in (
        default("false") + module("rds", "storage_encrypted = var.v"),
        default("false") + 'locals {\n  e = var.v\n}\n' + module("rds", "storage_encrypted = local.e"),
    ):
        finding, = [f for f in run(text).findings if f.rule_id in FIRST_TEN]
        assert (finding.rule_id, finding.status) == ("GR-08", "fail")
        assert "Relies on the default of variable v" in finding.evidence
    assert rds("storage_encrypted = local.e", extra="locals {\n  e = true\n}\n") == []


# --- 7. which modules are followed ---

@pytest.mark.parametrize("kind", BAD)
def test_registry_prefix_is_accepted(kind):
    body = BAD[kind][1]
    text = module(kind, body, source="registry.terraform.io/terraform-aws-modules/{}/aws")
    assert found(text) == found(module(kind, body)) != []
    assert run(text).parsed.warnings == []


@pytest.mark.parametrize("source", [
    "./modules/s3-bucket",
    "terraform-aws-modules/vpc/aws",
    "terraform-aws-modules/s3-bucket/aws//modules/notification",
    "terraform-aws-modules/security-group/aws//modules/ssh",
    "someone-else/s3-bucket/aws",
    "example.com/terraform-aws-modules/s3-bucket/aws",
    "git::https://github.com/terraform-aws-modules/terraform-aws-s3-bucket",
    "${var.v}/s3-bucket/aws",
])
def test_every_other_module_still_gives_a_warning(source):
    result = run(V + module("", BAD["s3-bucket"][1], source=source.replace("{", "{{").replace("}", "}}")))
    assert [(w.code, w.line) for w in result.parsed.warnings] == [("module_not_followed", 2)]
    assert result.findings == []


def test_a_followed_module_is_a_complete_scan():
    body = "storage_encrypted = true\nbackup_retention_period = 7\ndeletion_protection = true"
    risk = run(module("rds", body)).risk
    assert (risk.score, risk.band, risk.note) == (0, "None", None)


def test_modules_become_ordinary_resources():
    resources = by_address(tf(module("s3-bucket", CLOSED, "a") + module("security-group", "", "b")))
    assert resources["module.a"].kind == "s3_bucket"
    assert resources["module.b"].kind == "security_group"
