"""Reads databases, keys, logs, clusters, functions, messaging and web resources
into the shared model."""

from app.core.policies import flatten
from app.core.reading import boolean, is_set, pick, scalar, values
from app.core.resources import RawResource
from app.core.values import Tree, Value, unresolved


def _read(raw: RawResource, name: str, cfn_name: str) -> Value:
    key = cfn_name if raw.format == "cloudformation" else name
    return scalar(pick(raw.attributes, key, at=raw.at), raw.at)


def _redshift(raw: RawResource) -> dict:
    public = boolean(_read(raw, "publicly_accessible", "PubliclyAccessible"))
    encrypted = boolean(_read(raw, "encrypted", "Encrypted"))
    restored = any(
        is_set(raw.attributes.get(key))
        for key in ("snapshot_identifier", "snapshot_arn", "SnapshotIdentifier")
    )
    if raw.format == "cloudformation":
        public_default, encrypted_default = Value(False, raw.at), Value(True, raw.at)
    else:  # both changed in version 6 of the provider
        public_default = encrypted_default = unresolved(
            "the provider version, because it is not set", raw.at
        )
    if restored:
        encrypted_default = unresolved("the snapshot it is restored from", raw.at)
    return {
        "publicly_accessible": public_default if public.is_absent else public,
        "encrypted": encrypted_default if encrypted.is_absent else encrypted,
    }


def _kms_key(raw: RawResource) -> dict:
    """No field for a key that AWS cannot rotate by itself."""
    rotation = boolean(_read(raw, "enable_key_rotation", "EnableKeyRotation"))
    unclear = None
    for name, cfn_name, wanted in (
        ("customer_master_key_spec", "KeySpec", "SYMMETRIC_DEFAULT"),
        ("key_usage", "KeyUsage", "ENCRYPT_DECRYPT"),
        ("origin", "Origin", "AWS_KMS"),  # CloudFormation only
    ):
        value = _read(raw, name, cfn_name)
        if value.is_known and value.data != wanted:
            return {}
        unclear = value if value.unknown else unclear
    if raw.format == "terraform":
        for name in ("custom_key_store_id", "xks_key_id"):
            value = _read(raw, name, "")
            if value.is_unresolved:
                unclear = value
            elif is_set(value):
                return {}
    if unclear and rotation.data is not True:
        rotation = unresolved("the kind of key, which could not be determined", unclear.at)
    return {"rotation": rotation}


def _cloudtrail(raw: RawResource) -> dict:
    return {
        "validation": boolean(
            _read(raw, "enable_log_file_validation", "EnableLogFileValidation")
        )
    }


def _eks(raw: RawResource) -> dict:
    cfn = raw.format == "cloudformation"
    network = pick(raw.attributes, "ResourcesVpcConfig" if cfn else "vpc_config", at=raw.at)
    public = boolean(
        scalar(pick(network, "EndpointPublicAccess" if cfn else "endpoint_public_access", at=raw.at), raw.at)
    )
    cidrs = pick(network, "PublicAccessCidrs" if cfn else "public_access_cidrs", at=raw.at)
    return {
        "endpoint_public": Value(True, raw.at) if public.is_absent else public,
        "endpoint_cidrs": values(cidrs, raw.at),
    }


def _lambda_permission(raw: RawResource) -> dict:
    def limit(name: str, cfn_name: str) -> Value:
        value = _read(raw, name, cfn_name)
        return value if is_set(value) else Value(None, value.at)  # "" limits nothing

    return {
        "principal": _read(raw, "principal", "Principal"),
        "action": _read(raw, "action", "Action"),
        "source_arn": limit("source_arn", "SourceArn"),
        "source_ids": [
            limit("source_account", "SourceAccount"),
            limit("principal_org_id", "PrincipalOrgID"),
        ],
    }


def _lambda_url(raw: RawResource) -> dict:
    return {"authentication": _read(raw, "authorization_type", "AuthType")}


def _listener(raw: RawResource) -> dict:
    a, at = raw.attributes, raw.at
    cfn = raw.format == "cloudformation"
    protocol = _read(raw, "protocol", "Protocol")
    if protocol.is_absent:
        if _read(raw, "port", "Port").is_absent:
            return {}  # a gateway load balancer, which has neither
        protocol = (
            unresolved("the protocol, which is not set", at) if cfn else Value("HTTP", at)
        )

    def target(action: Tree) -> Value:
        """The protocol this action redirects to. Absent if it does not."""
        if isinstance(action, Value):
            return action
        kind = scalar(pick(action, "Type" if cfn else "type", at=action.at), action.at)
        if kind.unknown:
            return kind
        if str(kind.data).lower() != "redirect":
            return Value(None, action.at)
        path = ("RedirectConfig", "Protocol") if cfn else ("redirect", "protocol")
        return scalar(pick(action, *path, at=action.at), action.at)

    actions = flatten(a.get("DefaultActions" if cfn else "default_action"))
    return {"protocol": protocol, "redirects": [target(action) for action in actions]}


def _classic_balancer(raw: RawResource) -> dict:
    cfn = raw.format == "cloudformation"
    listeners = flatten(raw.attributes.get("Listeners" if cfn else "listener"))
    name = "Protocol" if cfn else "lb_protocol"
    return {"protocols": [scalar(pick(item, name, at=item.at), item.at) for item in listeners]}


def _cloudfront(raw: RawResource) -> dict:
    if raw.format == "cloudformation":
        config = pick(raw.attributes, "DistributionConfig", at=raw.at)
        names = ("DefaultCacheBehavior", "CacheBehaviors", "ViewerProtocolPolicy")
    else:
        config = raw.attributes
        names = ("default_cache_behavior", "ordered_cache_behavior", "viewer_protocol_policy")
    if isinstance(config, Value):
        return {"behaviors": [config]}
    default, others, setting = names
    behaviors = [config.get(default, Value(None, raw.at)), *flatten(config.get(others))]
    return {
        "behaviors": [
            scalar(pick(b, setting, at=at), at)
            for b in behaviors for at in [getattr(b, "at", raw.at)]
        ]
    }


# Resource type: its kind in the shared model, and what reads its fields.
SERVICES = {
    "aws_redshift_cluster": ("redshift", _redshift),
    "AWS::Redshift::Cluster": ("redshift", _redshift),
    "aws_kms_key": ("kms_key", _kms_key),
    "AWS::KMS::Key": ("kms_key", _kms_key),
    "aws_cloudtrail": ("cloudtrail", _cloudtrail),
    "AWS::CloudTrail::Trail": ("cloudtrail", _cloudtrail),
    "aws_eks_cluster": ("eks", _eks),
    "AWS::EKS::Cluster": ("eks", _eks),
    "aws_lambda_permission": ("lambda_permission", _lambda_permission),
    "AWS::Lambda::Permission": ("lambda_permission", _lambda_permission),
    "aws_lambda_function_url": ("lambda_url", _lambda_url),
    "AWS::Lambda::Url": ("lambda_url", _lambda_url),
    "aws_lb_listener": ("listener", _listener),
    "aws_alb_listener": ("listener", _listener),
    "AWS::ElasticLoadBalancingV2::Listener": ("listener", _listener),
    "aws_elb": ("classic_balancer", _classic_balancer),
    "AWS::ElasticLoadBalancing::LoadBalancer": ("classic_balancer", _classic_balancer),
    "aws_cloudfront_distribution": ("cloudfront", _cloudfront),
    "AWS::CloudFront::Distribution": ("cloudfront", _cloudfront),
}
