"""GR-11 to GR-20: a failing, a passing and an unknown case each, in both
formats, and the special cases of the specification."""

import pytest

from app.core.engine import audit
from tests.helpers import audit_cfn, audit_tf, statuses

ANY = "0.0.0.0/0"


def tf_block(kind, body="", name="x"):
    return f'variable "v" {{}}\nresource "{kind}" "{name}" {{\n{body}\n}}\n'


def cfn_block(kind, properties="{}"):
    return (
        "Parameters:\n  P: {Type: String}\n"
        f"Resources:\n  X:\n    Type: {kind}\n    Properties: {properties}\n"
    )


def tf_group(*rules):
    """Rules as (from, to, cidr), all TCP."""
    blocks = "".join(
        f'  ingress {{\n    from_port = {a}\n    to_port = {b}\n    protocol = "tcp"\n'
        f'    cidr_blocks = [{c if c.startswith("var.") else chr(34) + c + chr(34)}]\n  }}\n'
        for a, b, c in rules
    )
    return tf_block("aws_security_group", blocks)


def cfn_group(*rules):
    listed = ", ".join(
        f'{{IpProtocol: tcp, FromPort: {a}, ToPort: {b}, CidrIp: {c}}}' for a, b, c in rules
    )
    return cfn_block("AWS::EC2::SecurityGroup", f"{{SecurityGroupIngress: [{listed}]}}")


def tf_policy(action, resource='"*"', effect='"Allow"', extra=""):
    return tf_block("aws_iam_policy", (
        f"policy = jsonencode({{ Statement = [{{ Effect = {effect}, Action = {action}, "
        f"Resource = {resource}{extra} }}] }})"
    ))


def cfn_policy(action, resource="'*'"):
    return cfn_block("AWS::IAM::ManagedPolicy", (
        f"{{PolicyDocument: {{Statement: [{{Effect: Allow, Action: {action}, Resource: {resource}}}]}}}}"
    ))


def tf_role(principal, extra="", action='"sts:AssumeRole"', effect='"Allow"'):
    return tf_block("aws_iam_role", (
        f"assume_role_policy = jsonencode({{ Statement = [{{ Effect = {effect}, "
        f"Principal = {principal}, Action = {action}{extra} }}] }})"
    ))


def cfn_role(principal, extra=""):
    return cfn_block("AWS::IAM::Role", (
        "{AssumeRolePolicyDocument: {Statement: [{Effect: Allow, "
        f"Principal: {principal}, Action: 'sts:AssumeRole'{extra}}}]}}}}"
    ))


def tf_tokens(kind, value):
    return tf_block(kind, f"metadata_options {{\n  http_tokens = {value}\n}}")


GROUP_ONE_TF = [
    ("GR-11", tf_group((3306, 3306, ANY)), "fail"),
    ("GR-11", tf_group((3306, 3306, "10.0.0.0/8")), None),
    ("GR-11", tf_group((3306, 3306, "var.v")), "unknown"),
    ("GR-12", tf_group((23, 23, ANY)), "fail"),
    ("GR-12", tf_group((23, 23, "10.0.0.0/8")), None),
    ("GR-12", tf_group((23, 23, "var.v")), "unknown"),
    ("GR-13", tf_policy('"s3:*"'), "fail"),
    ("GR-13", tf_policy('["s3:Get*", "ec2:DescribeInstances"]'), None),
    ("GR-13", tf_policy('"s3:*"', "var.v"), "unknown"),
    ("GR-14", tf_role('"*"'), "fail"),
    ("GR-14", tf_role('{ Service = "ec2.amazonaws.com" }'), None),
    ("GR-14", tf_role("{ AWS = var.v }"), "unknown"),
    ("GR-15", tf_tokens("aws_instance", '"optional"'), "fail"),
    ("GR-15", tf_tokens("aws_instance", '"required"'), None),
    ("GR-15", tf_tokens("aws_instance", "var.v"), "unknown"),
]
GROUP_ONE_CFN = [
    ("GR-11", cfn_group((5432, 5432, ANY)), "fail"),
    ("GR-11", cfn_group((5432, 5432, "10.0.0.0/8")), None),
    ("GR-11", cfn_group((5432, 5432, "!Ref P")), "unknown"),
    ("GR-12", cfn_group((445, 445, ANY)), "fail"),
    ("GR-12", cfn_group((445, 445, "10.0.0.0/8")), None),
    ("GR-12", cfn_group((445, 445, "!Ref P")), "unknown"),
    ("GR-13", cfn_policy("'dynamodb:*'"), "fail"),
    ("GR-13", cfn_policy("'dynamodb:GetItem'"), None),
    ("GR-13", cfn_policy("!Ref P"), "unknown"),
    ("GR-14", cfn_role("{AWS: '*'}"), "fail"),
    ("GR-14", cfn_role("{AWS: 'arn:aws:iam::123456789012:root'}"), None),
    ("GR-14", cfn_role("{AWS: !Ref P}"), "unknown"),
    ("GR-15", cfn_block("AWS::EC2::LaunchTemplate", "{LaunchTemplateData: {MetadataOptions: {HttpTokens: optional}}}"), "fail"),
    ("GR-15", cfn_block("AWS::EC2::LaunchTemplate", "{LaunchTemplateData: {MetadataOptions: {HttpTokens: required}}}"), None),
    ("GR-15", cfn_block("AWS::EC2::LaunchTemplate", "{LaunchTemplateData: {MetadataOptions: {HttpTokens: !Ref P}}}"), "unknown"),
]


GROUP_TWO_TF = [
    ("GR-16", tf_block("aws_db_instance", "backup_retention_period = 0"), "fail"),
    ("GR-16", tf_block("aws_db_instance", "backup_retention_period = 7"), None),
    ("GR-16", tf_block("aws_db_instance", "backup_retention_period = var.v"), "unknown"),
    ("GR-17", tf_block("aws_db_instance", "deletion_protection = false"), "fail"),
    ("GR-17", tf_block("aws_db_instance", "deletion_protection = true"), None),
    ("GR-17", tf_block("aws_db_instance", "deletion_protection = var.v"), "unknown"),
    ("GR-18", tf_block("aws_efs_file_system", "encrypted = false"), "fail"),
    ("GR-18", tf_block("aws_efs_file_system", "encrypted = true"), None),
    ("GR-18", tf_block("aws_efs_file_system"), "unknown"),
    ("GR-19", tf_block("aws_elasticache_replication_group", "at_rest_encryption_enabled = false"), "fail"),
    ("GR-19", tf_block("aws_elasticache_replication_group", "at_rest_encryption_enabled = true"), None),
    ("GR-19", tf_block("aws_elasticache_replication_group", "at_rest_encryption_enabled = var.v"), "unknown"),
    ("GR-20", tf_block("aws_elasticache_replication_group", "transit_encryption_enabled = false"), "fail"),
    ("GR-20", tf_block("aws_elasticache_replication_group", "transit_encryption_enabled = true"), None),
    ("GR-20", tf_block("aws_elasticache_replication_group", "transit_encryption_enabled = var.v"), "unknown"),
]
RDS, EFS = "AWS::RDS::DBInstance", "AWS::EFS::FileSystem"
CACHE_GROUP = "AWS::ElastiCache::ReplicationGroup"
GROUP_TWO_CFN = [
    ("GR-16", cfn_block(RDS, "{BackupRetentionPeriod: 0}"), "fail"),
    ("GR-16", cfn_block(RDS, "{BackupRetentionPeriod: '7'}"), None),
    ("GR-16", cfn_block(RDS, "{BackupRetentionPeriod: !Ref P}"), "unknown"),
    ("GR-17", cfn_block(RDS, "{DeletionProtection: false}"), "fail"),
    ("GR-17", cfn_block(RDS, "{DeletionProtection: true}"), None),
    ("GR-17", cfn_block(RDS, "{DeletionProtection: !Ref P}"), "unknown"),
    ("GR-18", cfn_block(EFS, "{Encrypted: false}"), "fail"),
    ("GR-18", cfn_block(EFS, "{Encrypted: true}"), None),
    ("GR-18", cfn_block(EFS), "unknown"),
    ("GR-19", cfn_block(CACHE_GROUP, "{AtRestEncryptionEnabled: false}"), "fail"),
    ("GR-19", cfn_block(CACHE_GROUP, "{AtRestEncryptionEnabled: true}"), None),
    ("GR-19", cfn_block(CACHE_GROUP, "{AtRestEncryptionEnabled: !Ref P}"), "unknown"),
    ("GR-20", cfn_block(CACHE_GROUP, "{TransitEncryptionEnabled: false}"), "fail"),
    ("GR-20", cfn_block(CACHE_GROUP, "{TransitEncryptionEnabled: true}"), None),
    ("GR-20", cfn_block(CACHE_GROUP, "{TransitEncryptionEnabled: !Ref P}"), "unknown"),
]
TERRAFORM = GROUP_ONE_TF + GROUP_TWO_TF
CLOUDFORMATION = GROUP_ONE_CFN + GROUP_TWO_CFN


@pytest.mark.parametrize(("rule", "source", "expected"), TERRAFORM)
def test_terraform(rule, source, expected):
    assert statuses(audit_tf(source, rule)) == ([expected] if expected else [])


@pytest.mark.parametrize(("rule", "source", "expected"), CLOUDFORMATION)
def test_cloudformation(rule, source, expected):
    assert statuses(audit_cfn(source, rule)) == ([expected] if expected else [])


# --- GR-11 and GR-12: ports ---

DATABASES, OLD_SERVICES = (3306, 5432, 1433, 27017, 6379), (23, 21, 445)


@pytest.mark.parametrize(("rule", "port"), [
    *(("GR-11", p) for p in DATABASES), *(("GR-12", p) for p in OLD_SERVICES),
])
def test_each_port(rule, port):
    for source, run in ((tf_group((port, port, ANY)), audit_tf), (cfn_group((port, port, ANY)), audit_cfn)):
        found = [(f.rule_id, f.status) for f in run(source)]
        assert found == [(rule, "fail")]
        assert str(port) in run(source)[0].message


def test_several_ports_are_one_finding():
    finding, = audit_tf(tf_group((3306, 3306, ANY), (6379, 6379, ANY), (443, 443, ANY)))
    assert finding.message == "MySQL (port 3306) and Redis (port 6379) are open to the internet."
    assert "443" not in finding.evidence


def test_open_port_beside_an_unknown_one_fails():
    finding, = audit_tf(tf_group((3306, 3306, ANY), (5432, 5432, "var.v")), "GR-11")
    assert finding.status == "fail"
    assert "MySQL" in finding.message and "PostgreSQL" not in finding.message
    assert "Also not known: tcp port 5432" in finding.evidence


def test_all_ports_open_is_only_gr_04():
    for source in (tf_group((0, 65535, ANY)), tf_group((0, 65535, "var.v"))):
        assert {f.rule_id for f in audit_tf(source)} == {"GR-04"}
    assert {f.rule_id for f in audit_cfn(cfn_group((0, 65535, ANY)))} == {"GR-04"}


def test_udp_is_not_a_database_port():
    assert audit_tf(tf_group((3306, 3306, ANY)).replace('"tcp"', '"udp"')) == []


# --- GR-13: service wildcards ---

@pytest.mark.parametrize(("action", "resource", "expected"), [
    ('["logs:PutLogEvents", "iam:*"]', '"*"', ["fail"]),
    ('"S3:*"', '["*"]', ["fail"]),
    ('"s3:*"', '"arn:aws:s3:::logs/*"', []),
    ('"s3:*"', "aws_s3_bucket.b.arn", []),
    ('"s3:*Object"', '"*"', []),
    ('"${var.v}:*"', '"*"', ["fail"]),  # some whole service, whichever it is
    ('"s3:${var.v}"', '"*"', ["unknown"]),
    ('"s3:Get${var.v}"', '"*"', []),
    ("var.v", '"*"', ["unknown"]),
])
def test_service_wildcards(action, resource, expected):
    assert statuses(audit_tf(tf_policy(action, resource), "GR-13")) == expected


def test_service_wildcard_effect_and_condition():
    assert audit_tf(tf_policy('"s3:*"', effect='"Deny"')) == []
    assert statuses(audit_tf(tf_policy('"s3:*"', effect="var.v"), "GR-13")) == ["unknown"]
    finding, = audit_tf(tf_policy('"s3:*"', extra=', Condition = { Bool = { "aws:SecureTransport" = "true" } }'))
    assert finding.status == "fail" and "condition" in finding.evidence


def test_full_access_is_only_gr_05():
    assert [f.rule_id for f in audit_tf(tf_policy('["*", "s3:*"]'))] == ["GR-05"]
    assert [f.rule_id for f in audit_cfn(cfn_policy("['*', 's3:*']"))] == ["GR-05"]
    separate = tf_block("aws_iam_policy", """policy = jsonencode({ Statement = [
      { Effect = "Allow", Action = "s3:*", Resource = "*" },
      { Effect = "Allow", Action = "*", Resource = "*" },
    ] })""")
    assert [f.rule_id for f in audit_tf(separate)] == ["GR-05"]


# --- GR-14: trust policies ---

def condition(operator, key, value):
    return f', Condition = {{ {operator} = {{ "{key}" = {value} }} }}'


@pytest.mark.parametrize(("extra", "expected"), [
    (condition("StringEquals", "aws:PrincipalOrgID", '"o-abc123"'), []),
    (condition("StringEquals", "aws:PrincipalAccount", '["123456789012"]'), []),
    (condition("ArnLike", "aws:PrincipalArn", '"arn:aws:iam::123456789012:role/app-*"'), []),
    (condition("StringEquals", "aws:PrincipalOrgID", "data.aws_organizations_organization.o.id"), []),
    (condition("StringLike", "aws:PrincipalOrgID", '"*"'), ["unknown"]),
    (condition("StringEquals", "aws:PrincipalAccount", '["123456789012", "*"]'), ["unknown"]),
    (condition("ArnLike", "aws:PrincipalArn", '"arn:aws:iam::*:role/app"'), ["unknown"]),
    (condition("StringNotEquals", "aws:PrincipalOrgID", '"o-abc123"'), ["unknown"]),
    (condition("StringEqualsIfExists", "aws:PrincipalOrgID", '"o-abc123"'), ["unknown"]),
    (condition("StringEquals", "sts:ExternalId", '"x"'), ["unknown"]),
    (condition("StringEquals", "aws:PrincipalOrgID", "var.v"), ["unknown"]),
    (", Condition = var.v", ["unknown"]),
    (", Condition = {}", ["unknown"]),
])
def test_trust_conditions(extra, expected):
    assert statuses(audit_tf(tf_role('{ AWS = "*" }', extra), "GR-14")) == expected


def test_trust_condition_in_cloudformation():
    limited = ", Condition: {StringEquals: {'aws:PrincipalOrgID': o-abc123}}"
    assert audit_cfn(cfn_role("'*'", limited), "GR-14") == []


def test_trust_statement_details():
    assert statuses(audit_tf(tf_role('{ AWS = ["arn:aws:iam::1:root", "*"] }'), "GR-14")) == ["fail"]
    assert audit_tf(tf_role('"*"', effect='"Deny"'), "GR-14") == []
    assert audit_tf(tf_role('"*"', action='"sts:TagSession"'), "GR-14") == []
    assert statuses(audit_tf(tf_role('"*"', action='["sts:TagSession", "sts:*"]'), "GR-14")) == ["fail"]
    assert statuses(audit_tf(tf_role('"*"', action="var.v"), "GR-14")) == ["unknown"]
    federated = tf_role('{ Federated = "arn:aws:iam::1:oidc-provider/x" }', action='"sts:AssumeRoleWithWebIdentity"')
    assert audit_tf(federated, "GR-14") == []
    assert statuses(audit_tf(tf_block("aws_iam_role", "assume_role_policy = var.v"), "GR-14")) == ["unknown"]


def test_trust_policy_from_a_policy_document():
    def role(extra=""):
        return f"""
data "aws_iam_policy_document" "t" {{
  statement {{
    actions = ["sts:AssumeRole"]
    principals {{
      type        = "AWS"
      identifiers = ["*"]
    }}
    {extra}
  }}
}}
resource "aws_iam_role" "r" {{
  assume_role_policy = data.aws_iam_policy_document.t.json
}}
"""
    limited = 'condition {\n test = "StringEquals"\n variable = "aws:PrincipalOrgID"\n values = ["o-abc123"]\n }'
    assert statuses(audit_tf(role(), "GR-14")) == ["fail"]
    assert audit_tf(role(limited), "GR-14") == []


# --- GR-15: instance metadata ---

@pytest.mark.parametrize(("kind", "missing"), [
    ("aws_instance", ["unknown"]),
    ("aws_launch_template", ["unknown"]),
    ("aws_launch_configuration", ["fail"]),
])
def test_metadata_defaults_in_terraform(kind, missing):
    assert statuses(audit_tf(tf_block(kind), "GR-15")) == missing
    assert statuses(audit_tf(tf_block(kind, 'metadata_options {\n http_endpoint = "enabled"\n}'), "GR-15")) == missing
    assert audit_tf(tf_block(kind, 'metadata_options {\n http_endpoint = "disabled"\n}'), "GR-15") == []
    assert statuses(audit_tf(tf_tokens(kind, '"optional"'), "GR-15")) == ["fail"]
    assert audit_tf(tf_tokens(kind, '"required"'), "GR-15") == []
    maybe_off = 'metadata_options {\n http_endpoint = var.v\n http_tokens = "optional"\n}'
    assert statuses(audit_tf(tf_block(kind, maybe_off), "GR-15")) == ["unknown"]


@pytest.mark.parametrize(("kind", "wrap", "missing"), [
    ("AWS::EC2::Instance", "{}", ["unknown"]),
    ("AWS::EC2::LaunchTemplate", "{{LaunchTemplateData: {}}}", ["unknown"]),
    ("AWS::AutoScaling::LaunchConfiguration", "{}", ["fail"]),
])
def test_metadata_defaults_in_cloudformation(kind, wrap, missing):
    def run(options):
        return statuses(audit_cfn(cfn_block(kind, wrap.format(options)), "GR-15"))

    assert run("{ImageId: ami-1}") == missing
    assert run("{MetadataOptions: {HttpEndpoint: disabled}}") == []
    assert run("{MetadataOptions: {HttpTokens: optional}}") == ["fail"]
    assert run("{MetadataOptions: {HttpTokens: required}}") == []


def test_volumes_have_no_metadata_check():
    assert audit_tf(tf_block("aws_ebs_volume", "encrypted = true")) == []


# --- Registry modules ---

def tf_module(kind, body):
    return f'variable "v" {{}}\nmodule "m" {{\n  source = "terraform-aws-modules/{kind}/aws"\n{body}\n}}\n'


@pytest.mark.parametrize(("name", "expected"), [
    ("mongodb-27017-tcp", ["GR-11"]), ("mysql-tcp", ["GR-11"]), ("postgresql-tcp", ["GR-11"]),
    ("mssql-tcp", ["GR-11"]), ("redis-tcp", ["GR-11"]), ("https-443-tcp", []),
])
def test_named_module_rules(name, expected):
    body = f'ingress_rules = ["{name}"]\ningress_cidr_blocks = ["0.0.0.0/0"]'
    findings = audit_tf(tf_module("security-group", body))
    assert [f.rule_id for f in findings] == expected and set(statuses(findings)) <= {"fail"}


def test_old_services_in_a_module():
    body = 'ingress_with_cidr_blocks = [{ from_port = 21, to_port = 23, protocol = "tcp", cidr_blocks = "0.0.0.0/0" }]'
    assert [f.rule_id for f in audit_tf(tf_module("security-group", body))] == ["GR-02", "GR-12"]


@pytest.mark.parametrize(("options", "expected"), [
    ("", ["unknown"]),
    ('metadata_options = { http_endpoint = "enabled" }', ["unknown"]),
    ("metadata_options = var.v", ["unknown"]),
    ("metadata_options = { http_tokens = var.v }", ["unknown"]),
    ('metadata_options = { http_tokens = "optional" }', ["fail"]),
    ('metadata_options = { http_tokens = "required" }', []),
    ('metadata_options = { http_endpoint = "disabled" }', []),
])
def test_module_metadata_options(options, expected):
    assert statuses(audit_tf(tf_module("ec2-instance", options), "GR-15")) == expected


@pytest.mark.parametrize(("settings", "expected"), [
    ("", ["unknown", "unknown"]),
    ("backup_retention_period = 0\ndeletion_protection = false", ["fail", "fail"]),
    ("backup_retention_period = 7\ndeletion_protection = true", []),
    ("backup_retention_period = var.v\ndeletion_protection = var.v", ["unknown", "unknown"]),
])
def test_module_backups_and_deletion_protection(settings, expected):
    findings = [f for f in audit_tf(tf_module("rds", settings)) if f.rule_id in ("GR-16", "GR-17")]
    assert statuses(findings) == expected


# --- GR-16: backups ---

@pytest.mark.parametrize(("kind", "expected"), [
    ("aws_db_instance", ["fail"]),  # 0 days
    ("aws_rds_cluster", []),  # 1 day
    ("aws_rds_cluster_instance", []),  # the cluster decides
])
def test_missing_backup_period_in_terraform(kind, expected):
    assert statuses(audit_tf(tf_block(kind), "GR-16")) == expected
    assert statuses(audit_tf(tf_block(kind, "backup_retention_period = null"), "GR-16")) == expected


@pytest.mark.parametrize("kind", ["AWS::RDS::DBInstance", "AWS::RDS::DBCluster"])
def test_missing_backup_period_in_cloudformation(kind):
    assert audit_cfn(cfn_block(kind), "GR-16") == []


@pytest.mark.parametrize(("kind", "source"), [
    ("aws_db_instance", 'replicate_source_db = "main"'),
    ("aws_db_instance", 'snapshot_identifier = "s"'),
    ("aws_db_instance", "snapshot_identifier = var.v"),
    ("aws_db_instance", 'restore_to_point_in_time {\n source_db_instance_identifier = "main"\n}'),
    ("aws_rds_cluster", 'snapshot_identifier = "s"'),
    ("aws_rds_cluster", 'replication_source_identifier = "arn:x"'),
])
def test_copies_have_an_unknown_backup_period(kind, source):
    assert statuses(audit_tf(tf_block(kind, source), "GR-16")) == ["unknown"]
    assert audit_tf(tf_block(kind, source + "\nbackup_retention_period = 7"), "GR-16") == []
    assert statuses(audit_tf(tf_block(kind, source + "\nbackup_retention_period = 0"), "GR-16")) == ["fail"]


@pytest.mark.parametrize(("kind", "source"), [
    ("AWS::RDS::DBInstance", "SourceDBInstanceIdentifier: main"),
    ("AWS::RDS::DBInstance", "DBSnapshotIdentifier: s"),
    ("AWS::RDS::DBInstance", "SourceDbiResourceId: db-1"),
    ("AWS::RDS::DBInstance", "SourceDBInstanceAutomatedBackupsArn: arn"),
    ("AWS::RDS::DBCluster", "SnapshotIdentifier: s"),
    ("AWS::RDS::DBCluster", "SourceDBClusterIdentifier: c"),
])
def test_copies_in_cloudformation(kind, source):
    assert statuses(audit_cfn(cfn_block(kind, f"{{{source}}}"), "GR-16")) == ["unknown"]


def test_missing_snapshot_is_not_a_copy():
    assert statuses(audit_tf(tf_block("aws_db_instance", "snapshot_identifier = null"), "GR-16")) == ["fail"]


def test_period_from_a_default_says_so():
    source = tf_block("aws_db_instance", "backup_retention_period = var.v").replace("{}", "{\n default = 0\n}")
    finding, = audit_tf(source, "GR-16")
    assert finding.status == "fail" and "default of variable v" in finding.evidence


# --- GR-17: deletion protection ---

def test_missing_deletion_protection_is_off():
    for kind in ("aws_db_instance", "aws_rds_cluster"):
        assert statuses(audit_tf(tf_block(kind), "GR-17")) == ["fail"]
    for kind in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
        assert statuses(audit_cfn(cfn_block(kind), "GR-17")) == ["fail"]


def test_instances_in_a_cluster_are_not_reported():
    rules = {"GR-16", "GR-17"}
    member = "{DBClusterIdentifier: c, BackupRetentionPeriod: 0, DeletionProtection: false}"
    assert not rules & {f.rule_id for f in audit_cfn(cfn_block("AWS::RDS::DBInstance", member))}
    assert not rules & {f.rule_id for f in audit_tf(tf_block("aws_rds_cluster_instance"))}


# --- GR-18: EFS ---

def test_file_system_from_a_variable():
    assert statuses(audit_tf(tf_block("aws_efs_file_system", "encrypted = var.v"), "GR-18")) == ["unknown"]
    assert statuses(audit_cfn(cfn_block("AWS::EFS::FileSystem", "{Encrypted: !Ref P}"), "GR-18")) == ["unknown"]


# --- GR-19 and GR-20: ElastiCache ---

def cache(source, run=audit_tf):
    return {f.rule_id: f.status for f in run(source) if f.rule_id in ("GR-19", "GR-20")}


@pytest.mark.parametrize(("settings", "expected"), [
    ("", {"GR-19": "fail", "GR-20": "fail"}),
    ('engine = "redis"', {"GR-19": "fail", "GR-20": "fail"}),
    ('engine = "valkey"', {"GR-20": "fail"}),  # encrypted at rest by default
    ("engine = var.v", {"GR-19": "unknown", "GR-20": "fail"}),
    ('engine = "valkey"\nat_rest_encryption_enabled = false', {"GR-19": "fail", "GR-20": "fail"}),
    ('global_replication_group_id = "g"', {"GR-19": "unknown", "GR-20": "unknown"}),
])
def test_missing_cache_settings_in_terraform(settings, expected):
    assert cache(tf_block("aws_elasticache_replication_group", settings)) == expected


@pytest.mark.parametrize(("settings", "expected"), [
    ("{}", {"GR-19": "fail", "GR-20": "fail"}),
    ("{Engine: redis}", {"GR-19": "fail", "GR-20": "fail"}),
    ("{Engine: valkey}", {"GR-19": "unknown", "GR-20": "fail"}),  # AWS's own pages disagree
    ("{GlobalReplicationGroupId: g}", {"GR-19": "unknown", "GR-20": "unknown"}),
])
def test_missing_cache_settings_in_cloudformation(settings, expected):
    assert cache(cfn_block("AWS::ElastiCache::ReplicationGroup", settings), audit_cfn) == expected


@pytest.mark.parametrize(("settings", "expected"), [
    ('engine = "redis"', {"GR-19": "fail", "GR-20": "fail"}),
    ('engine = "memcached"', {"GR-20": "fail"}),  # keeps nothing on disk
    ('engine = "memcached"\ntransit_encryption_enabled = true', {}),
    ('engine = "memcached"\ntransit_encryption_enabled = var.v', {"GR-20": "unknown"}),
    ("engine = var.v\ntransit_encryption_enabled = true", {"GR-19": "unknown"}),
    ('replication_group_id = "g"', {}),
    ("replication_group_id = aws_elasticache_replication_group.g.id", {}),
    ("replication_group_id = null\nengine = \"redis\"", {"GR-19": "fail", "GR-20": "fail"}),
    ('replication_group_id = var.v\nengine = "redis"', {"GR-19": "unknown", "GR-20": "unknown"}),
])
def test_single_cache_clusters(settings, expected):
    assert cache(tf_block("aws_elasticache_cluster", settings)) == expected


def test_single_cache_clusters_in_cloudformation():
    kind = "AWS::ElastiCache::CacheCluster"
    assert cache(cfn_block(kind, "{Engine: redis}"), audit_cfn) == {"GR-19": "fail", "GR-20": "fail"}
    assert cache(cfn_block(kind, "{Engine: memcached, TransitEncryptionEnabled: true}"), audit_cfn) == {}


# --- the samples ---

@pytest.mark.parametrize("folder", ["terraform", "cloudformation"])
def test_secure_samples_are_clean(folder):
    from pathlib import Path

    root = Path(__file__).parent.parent / "samples" / folder / "secure"
    result = audit({p.name: p.read_bytes() for p in root.iterdir()})
    assert result.findings == []
    assert (result.risk.score, result.risk.band, result.risk.note) == (0, "None", None)
