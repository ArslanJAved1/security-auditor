"""Two risks that used to be passed over in silence, and are now "unknown":
a root disk without settings (GR-09), and wide access through NotAction or
NotResource (GR-05)."""

import pytest

from app.ai.redact import prepare
from app.core.engine import audit
from tests.helpers import audit_cfn, audit_tf, statuses
from tests.test_modules import module

FAIL, UNKNOWN, PASS = ["fail"], ["unknown"], []

# --- GR-09: root disks ----------------------------------------------------


def instance(body="", kind="aws_instance", name="i"):
    return f'resource "{kind}" "{name}" {{\n{body}\n}}\n'


def template(body="", name="t"):
    return instance(body, "aws_launch_template", name)


def root(value):
    return f"root_block_device {{\n  encrypted = {value}\n}}\n"


def disk(value, name='"/dev/sdf"'):
    return f"ebs_block_device {{\n  device_name = {name}\n  encrypted = {value}\n}}\n"


def mapping(value, name='"/dev/xvda"'):
    return f"block_device_mappings {{\n  device_name = {name}\n  ebs {{\n    encrypted = {value}\n  }}\n}}\n"


V = 'variable "v" {}\n'
AMI = 'data "aws_ami" "a" {}\n'
CONFIGURATION = "aws_launch_configuration"
EC2 = "ec2-instance"

TERRAFORM_DISKS = {
    "instance, nothing": (instance(), UNKNOWN),
    "instance, root on": (instance(root("true")), PASS),
    "instance, root off": (instance(root("false")), FAIL),
    "instance, root not known": (V + instance(root("var.v")), UNKNOWN),
    "instance, only another disk": (instance(disk("true")), UNKNOWN),
    "instance, another disk is open": (instance(disk("false")), FAIL),
    "instance, root and another disk": (instance(root("true") + disk("true")), PASS),
    "instance, root by its device name": (instance(disk("true", '"/dev/sda1"')), PASS),
    "configuration, nothing": (instance("", CONFIGURATION), UNKNOWN),
    "configuration, root on": (instance(root("true"), CONFIGURATION), PASS),
    "configuration, root off": (instance(root("false"), CONFIGURATION), FAIL),
    "template, nothing": (template(), UNKNOWN),
    "template, root on": (template(mapping("true")), PASS),
    "template, root off": (template(mapping("false")), FAIL),
    "template, only another disk": (template(mapping("true", '"/dev/sdf"')), UNKNOWN),
    "template, root name of the image": (AMI + template(mapping("true", "data.aws_ami.a.root_device_name")), PASS),
    "template, name not known": (V + template(mapping("true", "var.v")), UNKNOWN),
    "template, root without disk settings": (template('block_device_mappings {\n device_name = "/dev/xvda"\n}'), UNKNOWN),
    "module, nothing": (module(EC2, 'name = "x"'), UNKNOWN),
    "module, empty list": (module(EC2, "root_block_device = []"), UNKNOWN),
    "module, root on": (module(EC2, "root_block_device = { encrypted = true }"), PASS),
    "module, root off": (module(EC2, "root_block_device = [{ encrypted = false }]"), FAIL),
    "module, only another disk": (module(EC2, 'ebs_volumes = { "/dev/sdf" = { encrypted = true } }'), UNKNOWN),
    "module, switched off": (module(EC2, "create = false"), PASS),
    "volume alone has no root": (instance("encrypted = true", "aws_ebs_volume"), PASS),
}


@pytest.mark.parametrize("case", TERRAFORM_DISKS)
def test_terraform_root_disks(case):
    source, expected = TERRAFORM_DISKS[case]
    assert statuses(audit_tf(source, "GR-09")) == expected


def cfn(**resources):
    parts = "".join(f"  {name}: {{Type: {kind}, Properties: {body}}}\n" for name, (kind, body) in resources.items())
    return f"Parameters:\n  P: {{Type: String}}\nResources:\n{parts}"


def mapped(value, name="/dev/xvda"):
    return f"BlockDeviceMappings: [{{DeviceName: {name}, Ebs: {{Encrypted: {value}}}}}]"


CFN_INSTANCE, CFN_TEMPLATE = "AWS::EC2::Instance", "AWS::EC2::LaunchTemplate"
CFN_CONFIGURATION = "AWS::AutoScaling::LaunchConfiguration"


@pytest.mark.parametrize("kind", [CFN_INSTANCE, CFN_TEMPLATE, CFN_CONFIGURATION])
@pytest.mark.parametrize("settings, expected", [
    ("", UNKNOWN),
    (mapped("true"), PASS),
    (mapped("true", "/dev/sda1"), PASS),
    (mapped("false"), FAIL),
    (mapped("!Ref P"), UNKNOWN),
    (mapped("true", "/dev/sdf"), UNKNOWN),
    ("BlockDeviceMappings: [{DeviceName: /dev/sdb, VirtualName: ephemeral0}]", UNKNOWN),
])
def test_cloudformation_root_disks(kind, settings, expected):
    body = f"{{LaunchTemplateData: {{{settings}}}}}" if kind == CFN_TEMPLATE else f"{{{settings}}}"
    assert statuses(audit_cfn(cfn(X=(kind, body)), "GR-09")) == expected


BY_ID = "launch_template {\n  id = aws_launch_template.t.id\n}\n"
BY_NAME = 'launch_template {\n  name = "web"\n}\n'


def where(findings):
    return [(f.resource, f.status) for f in findings]


@pytest.mark.parametrize("source, expected", [
    # The template is reported, once, however many instances use it.
    (template() + instance(BY_ID), [("aws_launch_template.t", "unknown")]),
    (template() + instance(BY_ID) + instance(BY_ID, name="j"), [("aws_launch_template.t", "unknown")]),
    (template('name = "web"') + instance(BY_NAME), [("aws_launch_template.t", "unknown")]),
    (template() + module(EC2, "launch_template = { id = aws_launch_template.t.id }"), [("aws_launch_template.t", "unknown")]),
    (template(mapping("false")) + instance(BY_ID), [("aws_launch_template.t", "fail")]),
    (template(mapping("true")) + instance(BY_ID), []),
    # The instance's own settings are still checked.
    (template(mapping("true")) + instance(BY_ID + root("false")), [("aws_instance.i", "fail")]),
    (template(mapping("true")) + instance(BY_ID + disk("false")), [("aws_instance.i", "fail")]),
    # A template that is not in the files.
    (template(mapping("true")) + instance('launch_template {\n  name = "other"\n}'), [("aws_instance.i", "unknown")]),
    (V + instance("launch_template {\n  id = var.v\n}"), [("aws_instance.i", "unknown")]),
    (V + instance("launch_template {\n  id = var.v\n}\n" + root("true")), []),
])
def test_a_disk_of_a_launch_template_is_reported_once(source, expected):
    assert where(audit_tf(source, "GR-09")) == expected


@pytest.mark.parametrize("target, expected", [
    ("LaunchTemplateId: !Ref T", ["T"]),
    ("LaunchTemplateId: !GetAtt T.LaunchTemplateId", ["T"]),
    ("LaunchTemplateName: web", ["T"]),
    ("LaunchTemplateName: other", ["I", "T"]),
    ("LaunchTemplateId: !Ref P", ["I", "T"]),
])
def test_cloudformation_launch_template_is_reported_once(target, expected):
    source = cfn(
        T=(CFN_TEMPLATE, "{LaunchTemplateName: web, LaunchTemplateData: {}}"),
        I=(CFN_INSTANCE, f"{{LaunchTemplate: {{{target}, Version: '1'}}}}"),
    )
    assert sorted(f.resource for f in audit_cfn(source, "GR-09")) == expected


def test_a_template_in_another_folder_is_not_the_same_one():
    files = {"a/main.tf": template(mapping("true")).encode(), "b/main.tf": instance(BY_ID).encode()}
    found = [f for f in audit(files).findings if f.rule_id == "GR-09"]
    assert where(found) == [("aws_instance.i", "unknown")]


def test_the_root_disk_finding_says_what_decides():
    [finding] = audit_tf(instance('ami = "ami-1"'), "GR-09")
    assert "machine image" in finding.evidence and "account" in finding.evidence and "root disk" in finding.evidence
    assert finding.line == 1
    [finding] = audit_tf(V + instance("launch_template {\n  id = var.v\n}"), "GR-09")
    assert "launch template" in finding.evidence


# --- GR-05: NotAction and NotResource --------------------------------------


def policy(statement):
    return V + f'resource "aws_iam_policy" "p" {{\n  policy = jsonencode({{ Statement = [{{ {statement} }}] }})\n}}\n'


STATEMENTS = {
    "NotAction on everything": ('Effect = "Allow", NotAction = "iam:*", Resource = "*"', UNKNOWN),
    "NotAction list": ('Effect = "Allow", NotAction = ["iam:*", "sts:*"], Resource = ["*"]', UNKNOWN),
    "NotAction on one bucket": ('Effect = "Allow", NotAction = "s3:DeleteBucket", Resource = "arn:aws:s3:::b"', PASS),
    "NotAction that excludes all": ('Effect = "Allow", NotAction = "*", Resource = "*"', PASS),
    "NotAction, resource not known": ('Effect = "Allow", NotAction = "iam:*", Resource = var.v', UNKNOWN),
    "NotAction, effect not known": ('Effect = var.v, NotAction = "iam:*", Resource = "*"', UNKNOWN),
    "NotAction not known": ('Effect = "Allow", NotAction = var.v, Resource = "*"', UNKNOWN),
    "NotAction with a condition": ('Effect = "Allow", NotAction = "iam:*", Resource = "*", Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }', UNKNOWN),
    "deny NotAction": ('Effect = "Deny", NotAction = "iam:*", Resource = "*"', PASS),
    "NotResource with every action": ('Effect = "Allow", Action = "*", NotResource = "arn:aws:s3:::b"', UNKNOWN),
    "NotResource with some actions": ('Effect = "Allow", Action = "s3:GetObject", NotResource = "arn:aws:s3:::b"', PASS),
    "NotResource that excludes all": ('Effect = "Allow", Action = "*", NotResource = "*"', PASS),
    "NotResource, action not known": ('Effect = "Allow", Action = var.v, NotResource = "arn:aws:s3:::b"', UNKNOWN),
    "deny NotResource": ('Effect = "Deny", Action = "*", NotResource = "arn:aws:s3:::b"', PASS),
    "full access": ('Effect = "Allow", Action = "*", Resource = "*"', FAIL),
}


@pytest.mark.parametrize("case", STATEMENTS)
def test_wide_statements(case):
    statement, expected = STATEMENTS[case]
    assert statuses(audit_tf(policy(statement), "GR-05")) == expected


@pytest.mark.parametrize("statement, expected", [
    ("{Effect: Allow, NotAction: 'iam:*', Resource: '*'}", UNKNOWN),
    ("{Effect: Allow, Action: '*', NotResource: 'arn:aws:s3:::b'}", UNKNOWN),
    ("{Effect: Deny, NotAction: 'iam:*', Resource: '*'}", PASS),
    ("{Effect: Deny, Action: '*', NotResource: 'arn:aws:s3:::b'}", PASS),
    ("{Effect: Allow, NotAction: 'iam:*', Resource: 'arn:aws:s3:::b'}", PASS),
    ("{Effect: Allow, Action: '*', Resource: '*'}", FAIL),
])
def test_wide_statements_in_cloudformation(statement, expected):
    body = f"{{PolicyDocument: {{Statement: [{statement}]}}}}"
    assert statuses(audit_cfn(cfn(X=("AWS::IAM::ManagedPolicy", body)), "GR-05")) == expected


def test_a_policy_document_with_not_actions():
    source = """
data "aws_iam_policy_document" "d" {
  statement {
    not_actions = ["iam:*"]
    resources   = ["*"]
  }
}
resource "aws_iam_role_policy" "p" {
  policy = data.aws_iam_policy_document.d.json
}
"""
    assert statuses(audit_tf(source, "GR-05")) == UNKNOWN


def test_the_message_says_why_access_may_be_wide():
    [first] = audit_tf(policy(STATEMENTS["NotAction on everything"][0]), "GR-05")
    assert "very wide access" in first.message and "NotAction allows every action that it does not list" in first.message
    [second] = audit_tf(policy(STATEMENTS["NotResource with every action"][0]), "GR-05")
    assert "very wide access" in second.message and "NotResource allows every resource that it does not list" in second.message


def test_a_proven_problem_comes_first():
    both = policy('Effect = "Allow", NotAction = "iam:*", Resource = "*" }, { Effect = "Allow", Action = "*", Resource = "*"')
    assert statuses(audit_tf(both, "GR-05")) == FAIL


def test_unknown_adds_no_points():
    result = audit({"main.tf": (policy(STATEMENTS["NotAction on everything"][0]) + instance('metadata_options {\n  http_tokens = "required"\n}')).encode()})
    assert [(f.rule_id, f.status) for f in result.findings] == [("GR-05", "unknown"), ("GR-09", "unknown")]
    assert result.risk.score == 0 and "2 unknown checks" in result.risk.note


@pytest.mark.parametrize("source, in_files", [
    (policy(STATEMENTS["NotAction on everything"][0]), True),  # the whole statement can be read
    (policy(STATEMENTS["NotAction, resource not known"][0]), False),
    (instance(), False),
])
def test_the_ai_is_told_whether_the_files_can_settle_it(source, in_files):
    prepared = prepare(audit({"main.tf": source.encode()}))
    assert [f["in_files"] for f in prepared["findings"].values()][0] is in_files
