"""GR-21 to GR-30: a failing, a passing and an unknown case each, in both
formats, and the special cases of the specification."""

import pytest

from tests.helpers import audit_cfn, audit_tf, statuses
from tests.test_rules_11_to_20 import cfn_block, tf_block

REDSHIFT, KEY, TRAIL, EKS = (
    "AWS::Redshift::Cluster", "AWS::KMS::Key", "AWS::CloudTrail::Trail", "AWS::EKS::Cluster",
)


def tf_eks(settings):
    return tf_block("aws_eks_cluster", f"vpc_config {{\n{settings}\n}}")


def cfn_eks(settings):
    return cfn_block(EKS, f"{{ResourcesVpcConfig: {{{settings}}}}}")


GROUP_ONE_TF = [
    ("GR-21", tf_block("aws_redshift_cluster", "publicly_accessible = true"), "fail"),
    ("GR-21", tf_block("aws_redshift_cluster", "publicly_accessible = false"), None),
    ("GR-21", tf_block("aws_redshift_cluster"), "unknown"),
    ("GR-22", tf_block("aws_redshift_cluster", "encrypted = false"), "fail"),
    ("GR-22", tf_block("aws_redshift_cluster", "encrypted = true"), None),
    ("GR-22", tf_block("aws_redshift_cluster"), "unknown"),
    ("GR-23", tf_block("aws_kms_key"), "fail"),
    ("GR-23", tf_block("aws_kms_key", "enable_key_rotation = true"), None),
    ("GR-23", tf_block("aws_kms_key", "enable_key_rotation = var.v"), "unknown"),
    ("GR-24", tf_block("aws_cloudtrail"), "fail"),
    ("GR-24", tf_block("aws_cloudtrail", "enable_log_file_validation = true"), None),
    ("GR-24", tf_block("aws_cloudtrail", "enable_log_file_validation = var.v"), "unknown"),
    ("GR-25", tf_eks('public_access_cidrs = ["0.0.0.0/0"]'), "fail"),
    ("GR-25", tf_eks('public_access_cidrs = ["203.0.113.0/24"]'), None),
    ("GR-25", tf_eks("public_access_cidrs = [var.v]"), "unknown"),
]
GROUP_ONE_CFN = [
    ("GR-21", cfn_block(REDSHIFT, "{PubliclyAccessible: true}"), "fail"),
    ("GR-21", cfn_block(REDSHIFT), None),
    ("GR-21", cfn_block(REDSHIFT, "{PubliclyAccessible: !Ref P}"), "unknown"),
    ("GR-22", cfn_block(REDSHIFT, "{Encrypted: false}"), "fail"),
    ("GR-22", cfn_block(REDSHIFT), None),
    ("GR-22", cfn_block(REDSHIFT, "{Encrypted: !Ref P}"), "unknown"),
    ("GR-23", cfn_block(KEY), "fail"),
    ("GR-23", cfn_block(KEY, "{EnableKeyRotation: true}"), None),
    ("GR-23", cfn_block(KEY, "{EnableKeyRotation: !Ref P}"), "unknown"),
    ("GR-24", cfn_block(TRAIL), "fail"),
    ("GR-24", cfn_block(TRAIL, "{EnableLogFileValidation: true}"), None),
    ("GR-24", cfn_block(TRAIL, "{EnableLogFileValidation: !Ref P}"), "unknown"),
    ("GR-25", cfn_eks("PublicAccessCidrs: ['0.0.0.0/0']"), "fail"),
    ("GR-25", cfn_eks("PublicAccessCidrs: ['203.0.113.0/24']"), None),
    ("GR-25", cfn_eks("PublicAccessCidrs: [!Ref P]"), "unknown"),
]


def tf_permission(principal='"*"', extra="", action='"lambda:InvokeFunction"'):
    return tf_block("aws_lambda_permission", f"principal = {principal}\naction = {action}\n{extra}")


def cfn_permission(principal="'*'", extra=""):
    return cfn_block(
        "AWS::Lambda::Permission",
        f"{{Principal: {principal}, Action: 'lambda:InvokeFunction'{extra}}}",
    )


def tf_topic(principal='"*"', extra="", kind="aws_sns_topic_policy", effect='"Allow"'):
    return tf_block(kind, (
        f"policy = jsonencode({{ Statement = [{{ Effect = {effect}, Principal = {principal}, "
        f'Action = "sns:Publish", Resource = "*"{extra} }}] }})'
    ))


def cfn_queue(principal="'*'", extra="", kind="AWS::SQS::QueuePolicy"):
    return cfn_block(kind, (
        "{PolicyDocument: {Statement: [{Effect: Allow, "
        f"Principal: {principal}, Action: 'sqs:SendMessage', Resource: '*'{extra}}}]}}}}"
    ))


def tf_listener(protocol='"HTTP"', action='type = "forward"'):
    return tf_block("aws_lb_listener", (
        f"port = 80\nprotocol = {protocol}\ndefault_action {{\n{action}\n}}"
    ))


def redirect(protocol):
    return f'type = "redirect"\nredirect {{\n protocol = {protocol}\n status_code = "HTTP_301"\n}}'


LISTENER = "AWS::ElasticLoadBalancingV2::Listener"


def cfn_listener(protocol="HTTP", action="{Type: forward}"):
    return cfn_block(LISTENER, f"{{Port: 80, Protocol: {protocol}, DefaultActions: [{action}]}}")


def cfn_redirect(protocol):
    return f"{{Type: redirect, RedirectConfig: {{Protocol: {protocol}, StatusCode: HTTP_301}}}}"


def tf_cdn(default, *others):
    blocks = "".join(
        f"ordered_cache_behavior {{\n viewer_protocol_policy = {o}\n}}\n" for o in others
    )
    return tf_block("aws_cloudfront_distribution", (
        f"default_cache_behavior {{\n viewer_protocol_policy = {default}\n}}\n{blocks}"
    ))


def cfn_cdn(default, *others):
    listed = ", ".join(f"{{ViewerProtocolPolicy: {o}}}" for o in others)
    return cfn_block("AWS::CloudFront::Distribution", (
        f"{{DistributionConfig: {{DefaultCacheBehavior: {{ViewerProtocolPolicy: {default}}}, "
        f"CacheBehaviors: [{listed}]}}}}"
    ))


URL = "AWS::Lambda::Url"
GROUP_TWO_TF = [
    ("GR-26", tf_permission(), "fail"),
    ("GR-26", tf_permission('"s3.amazonaws.com"'), None),
    ("GR-26", tf_permission("var.v"), "unknown"),
    ("GR-27", tf_block("aws_lambda_function_url", 'authorization_type = "NONE"'), "fail"),
    ("GR-27", tf_block("aws_lambda_function_url", 'authorization_type = "AWS_IAM"'), None),
    ("GR-27", tf_block("aws_lambda_function_url", "authorization_type = var.v"), "unknown"),
    ("GR-28", tf_topic(), "fail"),
    ("GR-28", tf_topic('{ Service = "s3.amazonaws.com" }'), None),
    ("GR-28", tf_topic("{ AWS = var.v }"), "unknown"),
    ("GR-29", tf_listener(), "fail"),
    ("GR-29", tf_listener(action=redirect('"HTTPS"')), None),
    ("GR-29", tf_listener("var.v"), "unknown"),
    ("GR-30", tf_cdn('"allow-all"'), "fail"),
    ("GR-30", tf_cdn('"redirect-to-https"', '"https-only"'), None),
    ("GR-30", tf_cdn("var.v"), "unknown"),
]
GROUP_TWO_CFN = [
    ("GR-26", cfn_permission(), "fail"),
    ("GR-26", cfn_permission("sns.amazonaws.com"), None),
    ("GR-26", cfn_permission("!Ref P"), "unknown"),
    ("GR-27", cfn_block(URL, "{AuthType: NONE}"), "fail"),
    ("GR-27", cfn_block(URL, "{AuthType: AWS_IAM}"), None),
    ("GR-27", cfn_block(URL, "{AuthType: !Ref P}"), "unknown"),
    ("GR-28", cfn_queue(), "fail"),
    ("GR-28", cfn_queue("{AWS: 'arn:aws:iam::123456789012:root'}"), None),
    ("GR-28", cfn_queue("{AWS: !Ref P}"), "unknown"),
    ("GR-29", cfn_listener(), "fail"),
    ("GR-29", cfn_listener(action=cfn_redirect("HTTPS")), None),
    ("GR-29", cfn_listener("!Ref P"), "unknown"),
    ("GR-30", cfn_cdn("allow-all"), "fail"),
    ("GR-30", cfn_cdn("https-only", "redirect-to-https"), None),
    ("GR-30", cfn_cdn("!Ref P"), "unknown"),
]
TERRAFORM = GROUP_ONE_TF + GROUP_TWO_TF
CLOUDFORMATION = GROUP_ONE_CFN + GROUP_TWO_CFN


@pytest.mark.parametrize(("rule", "source", "expected"), TERRAFORM)
def test_terraform(rule, source, expected):
    assert statuses(audit_tf(source, rule)) == ([expected] if expected else [])


@pytest.mark.parametrize(("rule", "source", "expected"), CLOUDFORMATION)
def test_cloudformation(rule, source, expected):
    assert statuses(audit_cfn(source, rule)) == ([expected] if expected else [])


# --- GR-21 and GR-22: Redshift ---

@pytest.mark.parametrize("source", [
    'snapshot_identifier = "s"', 'snapshot_arn = "arn:s"', "snapshot_identifier = var.v",
])
def test_restored_redshift_in_terraform(source):
    def run(more=""):
        return statuses(audit_tf(tf_block("aws_redshift_cluster", source + "\n" + more), "GR-22"))

    assert run() == ["unknown"]
    assert run("encrypted = false") == ["fail"]
    assert run("encrypted = true") == []


def test_restored_redshift_in_cloudformation():
    def run(settings, rule="GR-22"):
        return statuses(audit_cfn(cfn_block(REDSHIFT, settings), rule))

    assert run("{SnapshotIdentifier: s}") == ["unknown"]
    assert run("{SnapshotIdentifier: !Ref P}") == ["unknown"]
    assert run("{SnapshotIdentifier: s, Encrypted: false}") == ["fail"]
    assert run("{SnapshotIdentifier: s, Encrypted: true}") == []
    assert run("{SnapshotIdentifier: ''}") == []
    assert run("{SnapshotIdentifier: s}", "GR-21") == []


def test_redshift_evidence_names_the_provider_version():
    for rule in ("GR-21", "GR-22"):
        finding, = audit_tf(tf_block("aws_redshift_cluster"), rule)
        assert "provider version" in finding.evidence


# --- GR-23: KMS rotation ---

@pytest.mark.parametrize("settings", [
    'customer_master_key_spec = "RSA_2048"', 'customer_master_key_spec = "HMAC_256"',
    'customer_master_key_spec = "ECC_NIST_P256"\nkey_usage = "SIGN_VERIFY"',
    'key_usage = "GENERATE_VERIFY_MAC"',
    'custom_key_store_id = "cks-1"', "custom_key_store_id = aws_kms_custom_key_store.s.id",
    'xks_key_id = "k"',
])
def test_keys_that_cannot_rotate_in_terraform(settings):
    assert audit_tf(tf_block("aws_kms_key", settings)) == []


@pytest.mark.parametrize("settings", [
    "{KeySpec: RSA_2048}", "{KeySpec: HMAC_256}", "{KeyUsage: SIGN_VERIFY}",
    "{Origin: EXTERNAL}", "{Origin: AWS_CLOUDHSM}", "{Origin: EXTERNAL_KEY_STORE}",
])
def test_keys_that_cannot_rotate_in_cloudformation(settings):
    assert audit_cfn(cfn_block(KEY, settings)) == []


@pytest.mark.parametrize(("settings", "expected"), [
    ('customer_master_key_spec = "SYMMETRIC_DEFAULT"\nkey_usage = "ENCRYPT_DECRYPT"', ["fail"]),
    ("enable_key_rotation = false", ["fail"]),
    ("customer_master_key_spec = var.v", ["unknown"]),
    ("key_usage = var.v", ["unknown"]),
    ("custom_key_store_id = var.v", ["unknown"]),
    ("custom_key_store_id = null", ["fail"]),
    ("customer_master_key_spec = var.v\nenable_key_rotation = true", []),
])
def test_kind_of_key(settings, expected):
    assert statuses(audit_tf(tf_block("aws_kms_key", settings), "GR-23")) == expected


def test_kind_of_key_in_cloudformation():
    for settings in ("{KeySpec: !Ref P}", "{Origin: !Ref P}"):
        assert statuses(audit_cfn(cfn_block(KEY, settings), "GR-23")) == ["unknown"]
    assert statuses(audit_cfn(cfn_block(KEY, "{Origin: AWS_KMS}"), "GR-23")) == ["fail"]


def test_imported_and_replica_keys_are_not_reported():
    for kind in ("aws_kms_external_key", "aws_kms_replica_key"):
        assert audit_tf(tf_block(kind)) == []
    assert audit_cfn(cfn_block("AWS::KMS::ReplicaKey")) == []


# --- GR-25: EKS ---

@pytest.mark.parametrize(("settings", "expected"), [
    ("", ["fail"]),
    ("endpoint_public_access = true", ["fail"]),
    ("public_access_cidrs = []", ["fail"]),
    ("public_access_cidrs = null", ["fail"]),
    ("endpoint_public_access = false", []),
    ('endpoint_public_access = false\npublic_access_cidrs = ["0.0.0.0/0"]', []),
    ("endpoint_public_access = var.v", ["unknown"]),
    ('endpoint_public_access = var.v\npublic_access_cidrs = ["203.0.113.0/24"]', []),
    ("public_access_cidrs = var.v", ["unknown"]),
    ('public_access_cidrs = ["203.0.113.0/24", "0.0.0.0/0"]', ["fail"]),
    ('public_access_cidrs = ["0.0.0.0/0", var.v]', ["fail"]),
    ('public_access_cidrs = ["0.0.0.0/1", "128.0.0.0/1"]', ["fail"]),
    ('public_access_cidrs = ["::/0"]', ["fail"]),
    ('public_access_cidrs = ["${var.v}/32"]', []),
])
def test_eks_endpoint(settings, expected):
    assert statuses(audit_tf(tf_eks(settings), "GR-25")) == expected


def test_eks_endpoint_in_cloudformation():
    assert statuses(audit_cfn(cfn_eks("SubnetIds: [a]"), "GR-25")) == ["fail"]
    assert audit_cfn(cfn_eks("EndpointPublicAccess: false"), "GR-25") == []
    assert statuses(audit_cfn(cfn_eks("EndpointPublicAccess: !Ref P"), "GR-25")) == ["unknown"]
    assert statuses(audit_cfn(cfn_block(EKS, "{ResourcesVpcConfig: !Ref P}"), "GR-25")) == ["unknown"]


def test_eks_evidence_explains_the_default():
    finding, = audit_tf(tf_eks(""), "GR-25")
    assert "not set" in finding.evidence and "0.0.0.0/0" in finding.evidence


# --- GR-26: Lambda permissions ---

@pytest.mark.parametrize(("extra", "expected"), [
    ('source_arn = "arn:aws:s3:::my-bucket"', []),
    ('source_arn = "arn:aws:execute-api:eu-west-1:123456789012:abc/*"', []),
    ("source_arn = aws_sns_topic.t.arn", []),
    ('source_account = "123456789012"', []),
    ('principal_org_id = "o-abc1234567"', []),
    ('source_arn = "*"', ["unknown"]),
    ('source_arn = "arn:aws:s3:::*"', ["unknown"]),
    ("source_arn = var.v", ["unknown"]),
    ("source_account = var.v", ["unknown"]),
    ("source_arn = null", ["fail"]),
    ('source_arn = ""\nsource_account = ""', ["fail"]),
    ('source_arn = "*"\nsource_account = "123456789012"', []),
    ('function_url_auth_type = "NONE"', ["fail"]),
])
def test_permission_limits(extra, expected):
    assert statuses(audit_tf(tf_permission(extra=extra), "GR-26")) == expected


@pytest.mark.parametrize(("extra", "expected"), [
    (", SourceArn: 'arn:aws:s3:::my-bucket'", []),
    (", SourceAccount: '123456789012'", []),
    (", PrincipalOrgID: o-abc1234567", []),
    (", SourceAccount: !Ref P", ["unknown"]),
])
def test_permission_limits_in_cloudformation(extra, expected):
    assert statuses(audit_cfn(cfn_permission(extra=extra), "GR-26")) == expected


@pytest.mark.parametrize(("action", "expected"), [
    ('"lambda:InvokeFunctionUrl"', ["fail"]), ('"lambda:*"', ["fail"]), ('"*"', ["fail"]),
    ('"lambda:GetFunction"', []), ("var.v", ["unknown"]),
])
def test_permission_actions(action, expected):
    assert statuses(audit_tf(tf_permission(action=action), "GR-26")) == expected


# --- GR-28: SNS and SQS policies ---

def condition(operator, key, value):
    return f', Condition = {{ {operator} = {{ "{key}" = {value} }} }}'


@pytest.mark.parametrize(("extra", "expected"), [
    # the same as for role trust policies
    (condition("StringEquals", "aws:PrincipalOrgID", '"o-abc123"'), []),
    (condition("StringEquals", "aws:SourceAccount", '"123456789012"'), []),
    (condition("ArnLike", "aws:PrincipalArn", '"arn:aws:iam::123456789012:role/app-*"'), []),
    (condition("StringLike", "aws:PrincipalOrgID", '"*"'), ["unknown"]),
    (condition("StringNotEquals", "aws:PrincipalOrgID", '"o-abc123"'), ["unknown"]),
    (condition("Bool", "aws:SecureTransport", '"true"'), ["unknown"]),
    (", Condition = var.v", ["unknown"]),
    # also limits here
    (condition("StringEquals", "aws:SourceOwner", '"123456789012"'), []),
    (condition("StringEquals", "AWS:SourceOwner", '["123456789012"]'), []),
    (condition("StringEquals", "aws:SourceOwner", "var.v"), ["unknown"]),
    (condition("ArnEquals", "aws:SourceArn", '"arn:aws:s3:::my-bucket"'), []),
    (condition("ArnLike", "aws:SourceArn", '"arn:aws:s3:*:*:my-bucket"'), []),
    (condition("ArnLike", "aws:SourceArn", "aws_s3_bucket.b.arn"), []),
    (condition("ArnLike", "aws:SourceArn", '"arn:aws:sns:eu-west-1:123456789012:t"'), []),
    (condition("ArnLike", "aws:SourceArn", '"arn:aws:s3:::*"'), ["unknown"]),
    (condition("ArnLike", "aws:SourceArn", '"arn:aws:s3:::my-*"'), ["unknown"]),
    (condition("ArnLike", "aws:SourceArn", '"arn:aws:sns:*:*:t"'), ["unknown"]),
    (condition("ArnLike", "aws:SourceArn", '"*"'), ["unknown"]),
    (condition("ArnLike", "aws:SourceArn", '["arn:aws:s3:::my-bucket", "*"]'), ["unknown"]),
])
def test_topic_and_queue_conditions(extra, expected):
    for kind in ("aws_sns_topic_policy", "aws_sqs_queue_policy"):
        assert statuses(audit_tf(tf_topic(extra=extra, kind=kind), "GR-28")) == expected


def test_role_trust_does_not_use_the_extra_limits():
    from tests.test_rules_11_to_20 import tf_role

    for key, value in (("aws:SourceOwner", "123456789012"), ("aws:SourceArn", "arn:aws:s3:::b")):
        source = tf_role('"*"', condition("StringEquals", key, f'"{value}"'))
        assert statuses(audit_tf(source, "GR-14")) == ["unknown"]


@pytest.mark.parametrize("kind", [
    "aws_sns_topic", "aws_sns_topic_policy", "aws_sqs_queue", "aws_sqs_queue_policy",
])
def test_every_terraform_place_for_a_policy(kind):
    assert statuses(audit_tf(tf_topic(kind=kind), "GR-28")) == ["fail"]
    assert audit_tf(tf_topic(kind=kind, effect='"Deny"'), "GR-28") == []


@pytest.mark.parametrize("kind", [
    "AWS::SNS::TopicPolicy", "AWS::SNS::TopicInlinePolicy",
    "AWS::SQS::QueuePolicy", "AWS::SQS::QueueInlinePolicy",
])
def test_every_cloudformation_place_for_a_policy(kind):
    assert statuses(audit_cfn(cfn_queue(kind=kind), "GR-28")) == ["fail"]
    limit = ", Condition: {ArnLike: {'aws:SourceArn': 'arn:aws:s3:::my-bucket'}}"
    assert audit_cfn(cfn_queue(kind=kind, extra=limit), "GR-28") == []


def test_topics_and_queues_without_a_policy():
    for kind in ("aws_sns_topic", "aws_sqs_queue"):
        assert audit_tf(tf_block(kind)) == []


def test_not_principal_is_everyone():
    source = tf_topic().replace("Principal =", "NotPrincipal =").replace('"*", Action', '{ AWS = "1" }, Action')
    assert statuses(audit_tf(source, "GR-28")) == ["fail"]


# --- GR-29: listeners ---

@pytest.mark.parametrize(("protocol", "action", "expected"), [
    ('"HTTPS"', 'type = "forward"', []),
    ('"TCP"', 'type = "forward"', []),
    ("null", 'type = "forward"', ["fail"]),  # HTTP is the default
    ('"HTTP"', 'type = "fixed-response"', ["fail"]),
    ('"HTTP"', redirect('"HTTP"'), ["fail"]),
    ('"HTTP"', redirect('"#{protocol}"'), ["fail"]),
    ('"HTTP"', redirect("null"), ["fail"]),  # keeps the protocol
    ('"HTTP"', redirect("var.v"), ["unknown"]),
    ('"HTTP"', "type = var.v", ["unknown"]),
    ("var.v", redirect('"HTTPS"'), []),
])
def test_listeners(protocol, action, expected):
    assert statuses(audit_tf(tf_listener(protocol, action), "GR-29")) == expected


def test_listener_names_and_gateways():
    source = tf_listener().replace("aws_lb_listener", "aws_alb_listener")
    assert statuses(audit_tf(source, "GR-29")) == ["fail"]
    gateway = 'default_action {\n type = "forward"\n}'  # neither port nor protocol
    assert audit_tf(tf_block("aws_lb_listener", gateway), "GR-29") == []
    assert audit_cfn(cfn_block(LISTENER, "{DefaultActions: [{Type: forward}]}"), "GR-29") == []


def test_listeners_in_cloudformation():
    def run(source):
        return statuses(audit_cfn(source, "GR-29"))

    assert run(cfn_listener("HTTPS")) == []
    assert run(cfn_listener(action=cfn_redirect("HTTP"))) == ["fail"]
    assert run(cfn_listener(action=cfn_redirect("!Ref P"))) == ["unknown"]
    assert run(cfn_block(LISTENER, "{Port: 80, DefaultActions: [{Type: forward}]}")) == ["unknown"]


# --- GR-30: CloudFront ---

@pytest.mark.parametrize(("policies", "expected"), [
    (('"https-only"', '"allow-all"'), ["fail"]),
    (('"https-only"', '"https-only"', '"allow-all"'), ["fail"]),
    (('"https-only"', "var.v"), ["unknown"]),
    (("var.v", '"allow-all"'), ["fail"]),
    (("null",), ["unknown"]),
])
def test_every_cache_behavior(policies, expected):
    assert statuses(audit_tf(tf_cdn(*policies), "GR-30")) == expected
    in_cfn = [p.strip('"').replace("var.v", "!Ref P").replace("null", "!Ref AWS::NoValue") for p in policies]
    assert statuses(audit_cfn(cfn_cdn(*in_cfn), "GR-30")) == expected


def test_cloudfront_finding_points_to_the_behavior():
    finding, = audit_tf(tf_cdn('"https-only"', '"allow-all"'), "GR-30")
    assert finding.line == 7


# --- GR-29: classic load balancers ---

def tf_classic(*protocols):
    return tf_block("aws_elb", "".join(
        f'listener {{\n lb_port = 80\n lb_protocol = {p}\n instance_port = 80\n'
        ' instance_protocol = "http"\n}\n' for p in protocols
    ))


def cfn_classic(*protocols):
    listed = ", ".join(
        f"{{LoadBalancerPort: '80', Protocol: {p}, InstancePort: '80', InstanceProtocol: HTTP}}"
        for p in protocols
    )
    return cfn_block("AWS::ElasticLoadBalancing::LoadBalancer", f"{{Listeners: [{listed}]}}")


@pytest.mark.parametrize(("protocols", "expected"), [
    (("HTTP",), ["fail"]),
    (("http",), ["fail"]),
    (("HTTPS",), []),
    (("SSL",), []),
    (("TCP",), []),
    (("https", "ssl", "tcp"), []),
    (("?",), ["unknown"]),
    ((None,), ["unknown"]),  # required, so there is no default
    (("HTTPS", "HTTP"), ["fail"]),  # every listener is checked
    (("HTTPS", "?"), ["unknown"]),
    (("?", "HTTP"), ["fail"]),
    (("HTTP", "HTTP"), ["fail"]),  # reported once
    ((), []),
])
def test_classic_load_balancers(protocols, expected):
    in_tf = [{"?": "var.v", None: "null"}.get(p, f'"{p}"') for p in protocols]
    in_cfn = [{"?": "!Ref P", None: "!Ref AWS::NoValue"}.get(p, p) for p in protocols]
    assert statuses(audit_tf(tf_classic(*in_tf), "GR-29")) == expected
    assert statuses(audit_cfn(cfn_classic(*in_cfn), "GR-29")) == expected


def test_classic_listeners_that_cannot_be_read():
    assert statuses(audit_cfn(
        cfn_block("AWS::ElasticLoadBalancing::LoadBalancer", "{Listeners: !Ref P}"), "GR-29"
    )) == ["unknown"]


def test_classic_finding_points_to_the_listener():
    finding, = audit_tf(tf_classic('"HTTPS"', '"HTTP"'), "GR-29")
    assert finding.line == 11
    assert "cannot redirect" in finding.evidence
