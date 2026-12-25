"""Every rule, in both formats: a failing, an unknown and a passing case."""

import pytest

from app.rules import RULES
from tests.helpers import audit_cfn, audit_tf, statuses

BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\nvariable "v" {}\n'


def acl(value):
    return BUCKET + f'resource "aws_s3_bucket_acl" "a" {{\n bucket = aws_s3_bucket.b.id\n acl = {value}\n}}'


def access_block(value, kind="aws_s3_bucket_public_access_block"):
    flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    return f'variable "v" {{}}\nresource "{kind}" "x" {{\n' + "".join(f"  {f} = {value}\n" for f in flags) + "}"


def bucket_policy(principal, extra=""):
    return BUCKET + f"""
resource "aws_s3_bucket_policy" "p" {{
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({{ Statement = [
    {{ Effect = "Allow", Principal = {principal}, Action = "s3:GetObject", Resource = "*"{extra} }}
  ] }})
}}"""


def ingress(start, end, *cidrs, protocol='"tcp"'):
    listed = ", ".join(c if c.startswith("var.") or "${" in c else f'"{c}"' for c in cidrs)
    return f"""
      ingress {{
        from_port   = {start}
        to_port     = {end}
        protocol    = {protocol}
        cidr_blocks = [{listed}]
      }}"""


def group(*rules):
    return 'variable "v" {}\nvariable "w" {}\nresource "aws_security_group" "g" {' + "".join(rules) + "\n}"


def iam(action, resource, effect='"Allow"'):
    return f"""
variable "v" {{}}
resource "aws_iam_policy" "p" {{
  policy = jsonencode({{ Statement = [
    {{ Effect = {effect}, Action = {action}, Resource = {resource} }}
  ] }})
}}"""


def resource(kind, *settings):
    return f'variable "v" {{}}\nresource "{kind}" "x" {{\n' + "\n".join(settings) + "\n}"


ANY = "0.0.0.0/0"
TERRAFORM = [
    ("GR-01", acl('"public-read"'), "fail"),
    ("GR-01", acl('"authenticated-read"'), "fail"),
    ("GR-01", acl("var.v"), "unknown"),
    ("GR-01", acl('"private"'), None),
    ("GR-01", BUCKET, None),
    ("GR-01", access_block("false"), "fail"),
    ("GR-01", access_block("var.v"), "unknown"),
    ("GR-01", access_block("true"), None),
    ("GR-01", bucket_policy('"*"'), "fail"),
    ("GR-01", bucket_policy('{ AWS = ["*"] }'), "fail"),
    ("GR-01", bucket_policy('"*"', ", Condition = { }"), "unknown"),
    ("GR-01", bucket_policy("var.v"), "unknown"),
    ("GR-01", bucket_policy('{ AWS = "arn:aws:iam::1:root" }'), None),
    ("GR-02", group(ingress(22, 22, ANY)), "fail"),
    ("GR-02", group(ingress(20, 25, ANY)), "fail"),
    ("GR-02", group(ingress(22, 22, "10.0.0.0/8", ANY)), "fail"),
    ("GR-02", group(ingress(22, 22, "var.v")), "unknown"),
    ("GR-02", group(ingress("var.v", "var.v", ANY)), "unknown"),
    ("GR-02", group(ingress(22, 22, ANY, protocol="var.v")), "unknown"),
    ("GR-02", group(ingress(23, "var.v", ANY)), None),
    ("GR-02", group(ingress(22, 22, "10.0.0.0/8")), None),
    ("GR-02", group(ingress(22, 22, '"${var.v}/32"')), None),
    ("GR-02", group(ingress(22, 22, ANY, protocol='"udp"')), None),
    ("GR-02", group(ingress(443, 443, ANY)), None),
    ("GR-03", group(ingress(3389, 3389, ANY)), "fail"),
    ("GR-03", group(ingress(3000, 4000, ANY)), "fail"),
    ("GR-03", group(ingress(3389, 3389, "var.v")), "unknown"),
    ("GR-03", group(ingress(3389, 3389, "10.0.0.0/8")), None),
    ("GR-04", group(ingress(0, 0, ANY, protocol='"-1"')), "fail"),
    ("GR-04", group(ingress(0, 65535, ANY)), "fail"),
    ("GR-04", group(ingress(1, 40000, ANY), ingress(40001, 65535, ANY)), "fail"),
    ("GR-04", group(ingress(0, 0, "var.v", protocol='"-1"')), "unknown"),
    ("GR-04", group(ingress("var.v", "var.w", ANY)), "unknown"),
    ("GR-04", group(ingress("var.v", "var.v", ANY)), None),
    ("GR-04", group(ingress(1024, 65535, ANY)), None),
    ("GR-05", iam('"*"', '"*"'), "fail"),
    ("GR-05", iam('["s3:Get*", "*"]', '["*"]'), "fail"),
    ("GR-05", iam("var.v", '"*"'), "unknown"),
    ("GR-05", iam('var.v ? "*" : "s3:*"', '"*"'), "unknown"),
    ("GR-05", iam('"*"', '"*"', "var.v"), "unknown"),
    ("GR-05", iam('"*"', '"*"', '"Deny"'), None),
    ("GR-05", iam('"s3:*"', "var.v"), None),
    ("GR-05", iam('"*"', "aws_s3_bucket.b.arn"), None),
    ("GR-06", resource("aws_db_instance", "publicly_accessible = true"), "fail"),
    ("GR-06", resource("aws_db_instance", "publicly_accessible = var.v"), "unknown"),
    ("GR-06", resource("aws_db_instance", "publicly_accessible = false"), None),
    ("GR-06", resource("aws_db_instance"), None),
    ("GR-07", resource("aws_db_instance", 'password = "wordpress"'), "fail"),
    ("GR-07", resource("aws_db_instance", "password = var.v"), "unknown"),
    ("GR-07", resource("aws_db_instance", "password = random_password.p.result"), None),
    ("GR-08", resource("aws_db_instance", "storage_encrypted = false"), "fail"),
    ("GR-08", resource("aws_rds_cluster"), "fail"),
    ("GR-08", resource("aws_db_instance", "storage_encrypted = var.v"), "unknown"),
    ("GR-08", resource("aws_db_instance", "storage_encrypted = true"), None),
    ("GR-09", resource("aws_ebs_volume"), "fail"),
    ("GR-09", resource("aws_launch_template", "block_device_mappings {\n ebs {\n encrypted = false\n }\n}"), "fail"),
    ("GR-09", resource("aws_ebs_volume", "encrypted = var.v"), "unknown"),
    ("GR-09", resource("aws_ebs_volume", 'snapshot_id = "snap-1"'), "unknown"),
    ("GR-09", resource("aws_ebs_volume", "encrypted = true"), None),
    ("GR-10", BUCKET, "fail"),
    ("GR-10", BUCKET.replace('"b"\n', '"b"\n  versioning {\n    enabled = var.v\n  }\n'), "unknown"),
    ("GR-10", BUCKET.replace('"b"\n', '"b"\n  versioning {\n    enabled = true\n  }\n'), None),
]


@pytest.mark.parametrize(("rule", "source", "expected"), TERRAFORM)
def test_terraform(rule, source, expected):
    assert statuses(audit_tf(source, rule)) == ([expected] if expected else [])


def template(kind, properties):
    return (
        "Parameters:\n  P: {Type: String}\n"
        f"Resources:\n  X:\n    Type: {kind}\n    Properties: {properties}\n"
    )


def cfn_ingress(rule):
    return template("AWS::EC2::SecurityGroup", f"{{SecurityGroupIngress: [{rule}]}}")


def cfn_policy(statement):
    return template("AWS::IAM::ManagedPolicy", f"{{PolicyDocument: {{Statement: [{statement}]}}}}")


ALL_OFF = "{BlockPublicAcls: false, BlockPublicPolicy: false, IgnorePublicAcls: false, RestrictPublicBuckets: false}"
CLOUDFORMATION = [
    ("GR-01", template("AWS::S3::Bucket", "{AccessControl: PublicReadWrite}"), "fail"),
    ("GR-01", template("AWS::S3::Bucket", f"{{PublicAccessBlockConfiguration: {ALL_OFF}}}"), "fail"),
    ("GR-01", template("AWS::S3::Bucket", "{AccessControl: !Ref P}"), "unknown"),
    ("GR-01", template("AWS::S3::Bucket", "{AccessControl: Private}"), None),
    ("GR-02", cfn_ingress('{IpProtocol: tcp, FromPort: "22", ToPort: "22", CidrIp: 0.0.0.0/0}'), "fail"),
    ("GR-02", cfn_ingress("{IpProtocol: 6, FromPort: 0, ToPort: 1024, CidrIpv6: '::/0'}"), "fail"),
    ("GR-02", cfn_ingress("{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: !Ref P}"), "unknown"),
    ("GR-02", cfn_ingress("{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 10.0.0.0/8}"), None),
    ("GR-03", cfn_ingress("{IpProtocol: tcp, FromPort: 3389, ToPort: 3389, CidrIp: 0.0.0.0/0}"), "fail"),
    ("GR-03", cfn_ingress("{IpProtocol: tcp, FromPort: 3389, ToPort: 3389, CidrIp: !Ref P}"), "unknown"),
    ("GR-03", cfn_ingress("{IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}"), None),
    ("GR-04", cfn_ingress("{IpProtocol: -1, CidrIp: 0.0.0.0/0}"), "fail"),
    ("GR-04", cfn_ingress("{IpProtocol: -1, CidrIp: !Ref P}"), "unknown"),
    ("GR-04", cfn_ingress("{IpProtocol: -1, CidrIp: 10.0.0.0/8}"), None),
    ("GR-05", cfn_policy('{Effect: Allow, Action: "*", Resource: "*"}'), "fail"),
    ("GR-05", cfn_policy('{Effect: Allow, Action: !Ref P, Resource: "*"}'), "unknown"),
    ("GR-05", cfn_policy('{Effect: Allow, Action: "s3:*", Resource: "*"}'), None),
    ("GR-06", template("AWS::RDS::DBInstance", "{PubliclyAccessible: true}"), "fail"),
    ("GR-06", template("AWS::RDS::DBInstance", "{Engine: mysql}"), "unknown"),
    ("GR-06", template("AWS::RDS::DBInstance", "{PubliclyAccessible: false}"), None),
    ("GR-07", template("AWS::RDS::DBInstance", "{MasterUserPassword: wordpress}"), "fail"),
    ("GR-07", template("AWS::RDS::DBInstance", "{MasterUserPassword: !Ref P}"), "unknown"),
    ("GR-07", template("AWS::RDS::DBInstance", "{MasterUserPassword: '{{resolve:secretsmanager:s}}'}"), None),
    ("GR-08", template("AWS::RDS::DBCluster", "{Engine: aurora}"), "fail"),
    ("GR-08", template("AWS::RDS::DBInstance", "{StorageEncrypted: !Ref P}"), "unknown"),
    ("GR-08", template("AWS::RDS::DBInstance", "{StorageEncrypted: true}"), None),
    ("GR-09", template("AWS::EC2::Volume", "{Encrypted: false}"), "fail"),
    ("GR-09", template("AWS::EC2::LaunchTemplate", "{LaunchTemplateData: {BlockDeviceMappings: [{Ebs: {VolumeSize: 1}}]}}"), "fail"),
    ("GR-09", template("AWS::EC2::Volume", "{Encrypted: !Ref P}"), "unknown"),
    ("GR-09", template("AWS::EC2::Volume", "{Encrypted: true}"), None),
    ("GR-10", template("AWS::S3::Bucket", "{VersioningConfiguration: {Status: Suspended}}"), "fail"),
    ("GR-10", template("AWS::S3::Bucket", "{VersioningConfiguration: {Status: !Ref P}}"), "unknown"),
    ("GR-10", template("AWS::S3::Bucket", "{VersioningConfiguration: {Status: Enabled}}"), None),
]


@pytest.mark.parametrize(("rule", "source", "expected"), CLOUDFORMATION)
def test_cloudformation(rule, source, expected):
    assert statuses(audit_cfn(source, rule)) == ([expected] if expected else [])


def test_every_rule_has_every_kind_of_case():
    from tests import test_rules_11_to_20 as second, test_rules_21_to_30 as third

    for cases in (
        TERRAFORM + second.TERRAFORM + third.TERRAFORM,
        CLOUDFORMATION + second.CLOUDFORMATION + third.CLOUDFORMATION,
    ):
        for rule in RULES:
            assert {c[2] for c in cases if c[0] == rule.id} == {"fail", "unknown", None}


def test_rules_are_documented():
    assert [r.id for r in RULES] == [f"GR-{n:02}" for n in range(1, len(RULES) + 1)]
    assert [r.severity.value for r in RULES] == [
        "Critical", "Critical", "Critical", "Critical", "Critical",
        "High", "Critical", "High", "Medium", "Low",
        "High", "High", "High", "Critical", "Medium",
        "Medium", "Low", "Medium", "Medium", "Medium",
        "High", "High", "Medium", "Low", "High",
        "High", "High", "High", "Medium", "Medium",
    ]
    for rule in RULES:
        assert rule.title and rule.rationale and rule.remediation


# --- requirement 4 ---


@pytest.mark.parametrize(("settings", "expected"), [
    ('engine_mode = "serverless"', []),
    ('engine_mode = "serverless"\nstorage_encrypted = false', []),
    ('engine_mode = "provisioned"', ["fail"]),
    ("engine_mode = var.v", ["unknown"]),
    ('snapshot_identifier = "s"', ["unknown"]),
    ("snapshot_identifier = var.v", ["unknown"]),
    ("snapshot_identifier = null", ["fail"]),
    ('snapshot_identifier = "s"\nstorage_encrypted = false', ["fail"]),
    ('snapshot_identifier = "s"\nstorage_encrypted = true', []),
])
def test_cluster_encryption_special_cases(settings, expected):
    assert statuses(audit_tf(resource("aws_rds_cluster", settings), "GR-08")) == expected


def test_instance_restored_from_a_snapshot_is_unknown():
    source = resource("aws_db_instance", 'snapshot_identifier = "s"')
    assert statuses(audit_tf(source, "GR-08")) == ["unknown"]
    source = template("AWS::RDS::DBInstance", "{DBSnapshotIdentifier: s}")
    assert statuses(audit_cfn(source, "GR-08")) == ["unknown"]


# --- requirement 5 ---


@pytest.mark.parametrize(("cidrs", "expected"), [
    (("0.0.0.0/1", "128.0.0.0/1"), ["fail"]),
    (("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"), ["fail"]),
    (("0.0.0.0/1",), []),
    (("0.0.0.0/1", "128.0.0.0/2"), []),
])
def test_ranges_that_add_up_to_the_internet(cidrs, expected):
    assert statuses(audit_tf(group(ingress(22, 22, *cidrs)), "GR-02")) == expected
    # The same when each range is in its own rule.
    split = group(*(ingress(22, 22, c) for c in cidrs))
    assert statuses(audit_tf(split, "GR-02")) == expected


def test_ipv6_ranges_that_add_up_to_the_internet():
    rules = "{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIpv6: '%s'}"
    both = ", ".join(rules % c for c in ("::/1", "8000::/1"))
    assert statuses(audit_cfn(cfn_ingress(both), "GR-02")) == ["fail"]
    assert statuses(audit_cfn(cfn_ingress(rules % "2000::/3"), "GR-02")) == ["fail"]


def test_split_ranges_on_different_ports_do_not_add_up():
    source = group(ingress(22, 22, "0.0.0.0/1"), ingress(23, 23, "128.0.0.0/1"))
    assert audit_tf(source, "GR-02") == []


# --- requirement 6 ---


@pytest.mark.parametrize("rules", [
    [ingress(0, 0, ANY, protocol='"-1"')],
    [ingress(0, 65535, ANY)],
    [ingress(0, 0, ANY, protocol='"-1"'), ingress(22, 22, ANY)],
    [ingress(0, 0, "0.0.0.0/1", "128.0.0.0/1", protocol='"-1"')],
])
def test_all_ports_are_reported_once(rules):
    assert [f.rule_id for f in audit_tf(group(*rules))] == ["GR-04"]


def test_all_ports_from_an_unknown_address_are_reported_once():
    findings = audit_tf(group(ingress(0, 0, "var.v", protocol='"-1"')))
    assert [(f.rule_id, f.status) for f in findings] == [("GR-04", "unknown")]


def test_known_ssh_is_kept_beside_an_unknown_for_all_ports():
    source = group(ingress(22, 22, ANY), ingress(0, 0, "var.v", protocol='"-1"'))
    assert [(f.rule_id, f.status) for f in audit_tf(source)] == [
        ("GR-02", "fail"), ("GR-04", "unknown"),
    ]
    assert "Also not known: All traffic from variable v" in audit_tf(source, "GR-02")[0].evidence


# --- requirement 7 ---


def test_account_access_block():
    kind = "aws_s3_account_public_access_block"
    [finding] = audit_tf(access_block("false", kind))
    assert (finding.rule_id, finding.status) == ("GR-01", "fail")
    partly = access_block("true", kind).replace("ignore_public_acls = true", "ignore_public_acls = false")
    [finding] = audit_tf(partly)
    assert finding.evidence == "Public access block settings are off: ignore_public_acls."
    assert audit_tf(access_block("true", kind)) == []


def test_access_block_neutralises_a_public_acl():
    source = acl('"public-read"') + access_block("true").replace(
        'variable "v" {}', ""
    ).replace('"x" {', '"x" {\n  bucket = aws_s3_bucket.b.id')
    assert audit_tf(source, "GR-01") == []


# --- requirement 8 ---


@pytest.mark.parametrize(("rule", "default", "source"), [
    ("GR-01", '"public-read"', acl("var.d")),
    ("GR-02", '"0.0.0.0/0"', group(ingress(22, 22, "var.d"))),
    ("GR-02", "22", group(ingress("var.d", "var.d", ANY))),
    ("GR-05", '"*"', iam("var.d", '"*"')),
    ("GR-06", "true", resource("aws_db_instance", "publicly_accessible = var.d")),
    ("GR-07", '"wordpress"', resource("aws_db_instance", "password = var.d")),
    ("GR-08", "false", resource("aws_db_instance", "storage_encrypted = var.d")),
    ("GR-09", "false", resource("aws_ebs_volume", "encrypted = var.d")),
])
def test_evidence_names_the_default_it_relies_on(rule, default, source):
    source += f'\nvariable "d" {{\n  default = {default}\n}}\n'
    [finding] = audit_tf(source, rule)
    assert finding.status == "fail"
    assert "Relies on the default of variable d." in finding.evidence


def test_evidence_names_a_parameter_default_only_when_used():
    source = cfn_ingress("{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: %s}")
    source = source.replace("P: {Type: String}", "P: {Type: String, Default: 0.0.0.0/0}")
    [finding] = audit_cfn(source % "!Ref P")
    assert "Relies on the default of parameter P." in finding.evidence
    [finding] = audit_cfn(source % "0.0.0.0/0")
    assert "default" not in finding.evidence


# --- requirement 11, IAM ---


@pytest.mark.parametrize(("resource_text", "expected"), [
    ('"${aws_s3_bucket.b.arn}/*"', []),
    ('"arn:aws:s3:::${var.v}/*"', []),
    ('"${var.v}"', ["unknown"]),
    ('"${var.v}*"', ["unknown"]),
])
def test_mixed_text_is_judged_by_its_literal_parts(resource_text, expected):
    assert statuses(audit_tf(iam('"*"', resource_text), "GR-05")) == expected


def test_a_rule_that_crashes_is_unknown_not_a_pass(monkeypatch, caplog):
    from dataclasses import replace

    from app.core import engine

    def crash(_target):
        raise ValueError("hunter2")

    broken = replace(RULES[0], check=crash)
    monkeypatch.setattr(engine, "RULES", (broken,))
    [finding] = audit_tf(BUCKET)
    assert finding.status == "unknown"
    assert "hunter2" not in caplog.text and "ValueError" in caplog.text
