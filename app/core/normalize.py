"""Raw resources from either format to the shared model, with parents linked."""

from collections.abc import Sequence
from dataclasses import replace

from app.core.policies import flatten, parse_policy
from app.core.reading import boolean, is_set, number, pick, scalar, values
from app.core.resources import NetworkRule, RawResource, Resource
from app.core.services import SERVICES
from app.core.values import Block, Budget, Location, Tree, Value, unresolved

ACCESS_BLOCK = {
    "block_public_acls": "BlockPublicAcls",
    "block_public_policy": "BlockPublicPolicy",
    "ignore_public_acls": "IgnorePublicAcls",
    "restrict_public_buckets": "RestrictPublicBuckets",
}
CANNED_ACLS = {
    "Private": "private",
    "PublicRead": "public-read",
    "PublicReadWrite": "public-read-write",
    "AuthenticatedRead": "authenticated-read",
}
# Where each identity type keeps its policies, as a path of settings.
IAM_POLICIES = {
    "aws_iam_policy": ("policy",),
    "aws_iam_role_policy": ("policy",),
    "aws_iam_user_policy": ("policy",),
    "aws_iam_group_policy": ("policy",),
    "aws_iam_role": ("inline_policy", "policy"),
    "aws_ssoadmin_permission_set_inline_policy": ("inline_policy",),
    "AWS::IAM::Policy": ("PolicyDocument",),
    "AWS::IAM::ManagedPolicy": ("PolicyDocument",),
    "AWS::IAM::RolePolicy": ("PolicyDocument",),
    "AWS::IAM::UserPolicy": ("PolicyDocument",),
    "AWS::IAM::GroupPolicy": ("PolicyDocument",),
    "AWS::IAM::Role": ("Policies", "PolicyDocument"),
    "AWS::IAM::User": ("Policies", "PolicyDocument"),
    "AWS::IAM::Group": ("Policies", "PolicyDocument"),
}
# Where existing policies are attached by ARN.
IAM_ATTACHMENTS = {
    "aws_iam_role_policy_attachment": "policy_arn",
    "aws_iam_user_policy_attachment": "policy_arn",
    "aws_iam_group_policy_attachment": "policy_arn",
    "aws_iam_policy_attachment": "policy_arn",
    "aws_iam_role_policy_attachments_exclusive": "policy_arns",
    "aws_iam_role": "managed_policy_arns",
    "aws_ssoadmin_managed_policy_attachment": "managed_policy_arn",
    "AWS::IAM::Role": "ManagedPolicyArns",
    "AWS::IAM::User": "ManagedPolicyArns",
    "AWS::IAM::Group": "ManagedPolicyArns",
    "AWS::SSO::PermissionSet": "ManagedPolicies",
}
# Topics and queues, and the resources that only hold a policy for one.
MESSAGING_POLICIES = {
    "aws_sns_topic": "policy",
    "aws_sns_topic_policy": "policy",
    "aws_sqs_queue": "policy",
    "aws_sqs_queue_policy": "policy",
    "AWS::SNS::TopicPolicy": "PolicyDocument",
    "AWS::SNS::TopicInlinePolicy": "PolicyDocument",
    "AWS::SQS::QueuePolicy": "PolicyDocument",
    "AWS::SQS::QueueInlinePolicy": "PolicyDocument",
}
TRUST_POLICIES = {
    "aws_iam_role": "assume_role_policy",
    "AWS::IAM::Role": "AssumeRolePolicyDocument",
}
# For each companion: the settings that may name its parent.
S3_COMPANIONS = {
    "aws_s3_bucket_acl": ("bucket",),
    "aws_s3_bucket_policy": ("bucket",),
    "aws_s3_bucket_public_access_block": ("bucket",),
    "aws_s3_bucket_versioning": ("bucket",),
    "AWS::S3::BucketPolicy": ("Bucket",),
}
NETWORK_COMPANIONS = {
    "aws_security_group_rule": ("security_group_id",),
    "aws_vpc_security_group_ingress_rule": ("security_group_id",),
    "AWS::EC2::SecurityGroupIngress": ("GroupId", "GroupName"),
}
COMPANIONS = {**S3_COMPANIONS, **NETWORK_COMPANIONS}
PARENTS = {
    "aws_s3_bucket": "bucket",
    "AWS::S3::Bucket": "BucketName",
    "aws_security_group": "name",
    "aws_default_security_group": None,
    "AWS::EC2::SecurityGroup": "GroupName",
}


# --- one resource at a time -----------------------------------------------


def _policies(raw: RawResource, path: tuple[str, ...], budget: Budget) -> list:
    trees: list[Tree] = [raw.attributes]
    for key in path:
        items = [item for tree in trees for item in flatten(tree)]
        trees = [
            item if isinstance(item, Value) else item[key]
            for item in items
            if isinstance(item, Value) or key in item
        ]
    documents = [parse_policy(tree, raw.address, budget) for tree in trees]
    return [d for d in documents if d]


def _versioning(tree: Tree, at: Location) -> Value:
    value = scalar(tree, at)
    if isinstance(value.data, str):
        return replace(value, data=value.data == "Enabled")
    return value


def _access_block(tree: Tree, at: Location, cloudformation: bool) -> dict[str, Value]:
    result = {}
    for name, cfn_name in ACCESS_BLOCK.items():
        value = boolean(scalar(pick(tree, cfn_name if cloudformation else name, at=at), at))
        # Both formats leave an unwritten flag off.
        result[name] = replace(value, data=False) if value.is_absent else value
    return result


def grantees(tree: Tree, at: Location) -> list[Value]:
    """Group URIs that an access control list grants to."""
    found = []
    for grant in flatten(tree):
        if isinstance(grant, Value):
            found.append(grant)
            continue
        uri = grant.get("uri", pick(grant, "grantee", "uri", at=at))
        found += values(uri, at)
    return found


def _s3_fields(raw: RawResource, budget: Budget) -> dict:
    """Only the fields this resource sets: a bucket sets all, a companion some."""
    a, at = raw.attributes, raw.at

    def policies(key: str) -> list:
        return _policies(raw, (key,), budget)

    match raw.type:
        case "aws_s3_bucket":
            return {
                "acl": scalar(pick(a, "acl", at=at), at),
                "grants": grantees(a.get("grant", []), at),
                "policies": policies("policy"),
                "public_access_block": None,
                "versioning": boolean(scalar(pick(a, "versioning", "enabled", at=at), at)),
            }
        case "AWS::S3::Bucket":
            acl = scalar(pick(a, "AccessControl", at=at), at)
            block = a.get("PublicAccessBlockConfiguration")
            return {
                "acl": replace(acl, data=CANNED_ACLS.get(acl.data, acl.data))
                if isinstance(acl.data, str) else acl,
                "grants": [],
                "policies": [],
                "public_access_block": None if block is None
                else _access_block(block, at, cloudformation=True),
                "versioning": _versioning(
                    pick(a, "VersioningConfiguration", "Status", at=at), at
                ),
            }
        case "aws_s3_bucket_acl":
            return {
                "acl": scalar(pick(a, "acl", at=at), at),
                "grants": grantees(pick(a, "access_control_policy", "grant", at=at), at),
            }
        case "aws_s3_bucket_policy":
            return {"policies": policies("policy")}
        case "AWS::S3::BucketPolicy":
            return {"policies": policies("PolicyDocument")}
        case "aws_s3_bucket_public_access_block" | "aws_s3_account_public_access_block":
            return {"public_access_block": _access_block(a, at, cloudformation=False)}
        case _:  # aws_s3_bucket_versioning
            status = pick(a, "versioning_configuration", "status", at=at)
            return {"versioning": _versioning(status, at)}


NETWORK_NAMES = {
    # settings:        protocol, from, to, CIDR settings
    "inline": ("protocol", "from_port", "to_port", ("cidr_blocks", "ipv6_cidr_blocks")),
    "aws_vpc_security_group_ingress_rule": (
        "ip_protocol", "from_port", "to_port", ("cidr_ipv4", "cidr_ipv6"),
    ),
    "cloudformation": ("IpProtocol", "FromPort", "ToPort", ("CidrIp", "CidrIpv6")),
}


def _network_rule(raw: RawResource, tree: Tree) -> NetworkRule:
    if isinstance(tree, Value):
        unknown = tree if tree.unknown else unresolved("an invalid rule", tree.at)
        return NetworkRule(
            tree.at, raw.address, Value("ingress", tree.at),
            unknown, unknown, unknown, [unknown],
        )
    style = "cloudformation" if raw.format == "cloudformation" else "inline"
    protocol, start, end, cidrs = NETWORK_NAMES.get(raw.type, NETWORK_NAMES[style])
    at = tree.at
    direction = Value("ingress", at)
    if raw.type == "aws_security_group_rule":
        direction = scalar(pick(tree, "type", at=at), at)
    name = scalar(pick(tree, protocol, at=at), at)
    if name.is_known:
        name = replace(name, data=str(name.data).lower())
    return NetworkRule(
        at, raw.address, direction, name,
        number(scalar(pick(tree, start, at=at), at)),
        number(scalar(pick(tree, end, at=at), at)),
        [v for key in cidrs for v in values(tree.get(key, []), at)],
    )


def _network_fields(raw: RawResource) -> dict:
    if raw.type in NETWORK_COMPANIONS:
        rules = [_network_rule(raw, raw.attributes)]
    else:
        key = "SecurityGroupIngress" if raw.format == "cloudformation" else "ingress"
        rules = [_network_rule(raw, item) for item in flatten(raw.attributes.get(key))]
    return {
        "rules": [
            r for r in rules if not (r.direction.is_known and r.direction.data != "ingress")
        ]
    }


def _rds_fields(raw: RawResource) -> dict:
    cfn = raw.format == "cloudformation"
    names = {
        "publicly_accessible": "PubliclyAccessible" if cfn else "publicly_accessible",
        "storage_encrypted": "StorageEncrypted" if cfn else "storage_encrypted",
    }
    if raw.type in ("aws_rds_cluster", "AWS::RDS::DBCluster"):
        del names["publicly_accessible"]  # set on each instance
    elif raw.type == "aws_rds_cluster_instance" or "DBClusterIdentifier" in raw.attributes:
        del names["storage_encrypted"]  # set on the cluster
    a, at = raw.attributes, raw.at
    fields = {
        field: boolean(scalar(pick(a, name, at=at), at)) for field, name in names.items()
    }
    if raw.type == "AWS::RDS::DBInstance" and fields["publicly_accessible"].is_absent:
        # Unlike Terraform, which defaults to false.
        fields["publicly_accessible"] = unresolved(
            "PubliclyAccessible, which is not set: AWS decides from the network", at
        )
    if "storage_encrypted" in fields:
        written = fields["storage_encrypted"]
        mode = scalar(pick(a, "EngineMode" if cfn else "engine_mode", at=at), at)
        is_cluster = raw.type in ("aws_rds_cluster", "AWS::RDS::DBCluster")
        if is_cluster and mode.data == "serverless":
            fields["storage_encrypted"] = Value(True, mode.at, mode.origins)
        elif is_cluster and mode.is_unresolved and written.data is not True:
            fields["storage_encrypted"] = unresolved("the engine mode", mode.at)
        elif written.is_absent and any(is_set(a.get(key)) for key in RDS_SOURCES):
            fields["storage_encrypted"] = unresolved(
                "a snapshot or source database, which decides the encryption", at
            )
    return {**fields, **_protection_fields(raw)}


def _protection_fields(raw: RawResource) -> dict:
    """Backups and deletion protection. In a cluster, only the cluster has them."""
    a, at = raw.attributes, raw.at
    if raw.type == "aws_rds_cluster_instance" or "DBClusterIdentifier" in a:
        return {}
    cfn = raw.format == "cloudformation"
    days = number(scalar(
        pick(a, "BackupRetentionPeriod" if cfn else "backup_retention_period", at=at), at
    ))
    if days.is_absent:
        if any(is_set(a.get(key)) for key in BACKUP_SOURCES):
            days = unresolved("the source it is copied or restored from", at)
        elif raw.type != "aws_db_instance":
            days = Value(1, at)  # the default everywhere else
    protection = scalar(
        pick(a, "DeletionProtection" if cfn else "deletion_protection", at=at), at
    )
    return {"backup_days": days, "deletion_protection": boolean(protection)}


def _file_system_fields(raw: RawResource) -> dict:
    a, at = raw.attributes, raw.at
    name = "Encrypted" if raw.format == "cloudformation" else "encrypted"
    encrypted = boolean(scalar(pick(a, name, at=at), at))
    if encrypted.is_absent:
        encrypted = unresolved("a default outside the files, because it is not set", at)
    return {"encrypted": encrypted}


def _cache_fields(raw: RawResource) -> dict:
    a, at = raw.attributes, raw.at
    cfn = raw.format == "cloudformation"

    def read(name: str, cfn_name: str) -> Value:
        return scalar(pick(a, cfn_name if cfn else name, at=at), at)

    in_transit = boolean(read("transit_encryption_enabled", "TransitEncryptionEnabled"))
    engine = read("engine", "Engine")
    engine_name = str(engine.data).lower() if engine.is_known else ""

    if raw.type in CACHE_CLUSTERS:
        # It has no setting for encryption at rest: only a replication group does.
        at_rest = unresolved("the engine", engine.at) if engine.unknown else Value(None, at)
        group = read("replication_group_id", "ReplicationGroupId")
        if group.is_unresolved:
            reason = "the replication group it may belong to"
            at_rest = unresolved(reason, group.at)
            if in_transit.data is not True:
                in_transit = unresolved(reason, group.at)
        elif is_set(group):
            return {}  # the group decides
        if engine_name == "memcached":
            return {"in_transit": in_transit}  # keeps nothing on disk
        return {"at_rest": at_rest, "in_transit": in_transit}

    at_rest = boolean(read("at_rest_encryption_enabled", "AtRestEncryptionEnabled"))
    if is_set(read("global_replication_group_id", "GlobalReplicationGroupId")):
        primary = unresolved("the primary group of its global datastore", at)
        at_rest = primary if at_rest.is_absent else at_rest
        in_transit = primary if in_transit.is_absent else in_transit
    elif at_rest.is_absent and engine.unknown:
        at_rest = unresolved("the engine, which decides the default", engine.at)
    elif at_rest.is_absent and engine_name == "valkey":
        # On by default. AWS's CloudFormation reference says otherwise.
        at_rest = (
            unresolved("the default for Valkey, because it is not set", at)
            if cfn else Value(True, at)
        )
    return {"at_rest": at_rest, "in_transit": in_transit}


def _ebs_fields(raw: RawResource) -> dict:
    a, at = raw.attributes, raw.at
    template: Tree = Value(None, at)
    root = Value(None, at)  # absent: there is none, or it has settings
    match raw.type:
        case "aws_ebs_volume":
            disks, key = [a], "encrypted"
        case "AWS::EC2::Volume":
            disks, key = [a], "Encrypted"
        case "aws_instance" | "aws_launch_configuration":
            disks = [
                *flatten(a.get("root_block_device")), *flatten(a.get("ebs_block_device"))
            ]
            key = "encrypted"
            root = missing_root(a.get("ebs_block_device"), at, a.get("root_block_device"))
            template = pick(a, "launch_template", at=at)
        case "aws_launch_template":
            mappings = a.get("block_device_mappings")
            disks, key = _mapped(mappings, "ebs"), "encrypted"
            root = missing_root(mappings, at, name="device_name", holder="ebs")
        case "AWS::EC2::LaunchTemplate":
            data = pick(a, "LaunchTemplateData", at=at)
            mappings = data if isinstance(data, Value) else data.get("BlockDeviceMappings")
            disks, key = _mapped(mappings, "Ebs"), "Encrypted"
            root = missing_root(mappings, at, name="DeviceName", holder="Ebs")
        case _:  # AWS::EC2::Instance, AWS::AutoScaling::LaunchConfiguration
            mappings = a.get("BlockDeviceMappings")
            disks, key = _mapped(mappings, "Ebs"), "Encrypted"
            root = missing_root(mappings, at, name="DeviceName", holder="Ebs")
            template = pick(a, "LaunchTemplate", at=at)
    return {
        "encrypted": [_disk(disk, key) for disk in disks],
        **root_fields(root, template, at),
    }


# The usual names of the root disk. Which one it is depends on the image.
ROOT_NAMES = {"/dev/xvda", "/dev/sda1", "/dev/sda"}


def missing_root(
    devices: Tree | None, at: Location, own: Tree | None = None,
    name: str = "device_name", holder: str | None = None,
) -> Value:
    """Why the encryption of a root disk without settings is unknown.

    Absent if the root disk has settings: in a block of its ``own``, or as one of
    the ``devices``, whose disk settings may be inside a ``holder``.
    """
    if flatten(own):
        return Value(None, at)
    unnamed = False
    for device in flatten(devices):
        if isinstance(device, Value):
            return Value(None, at)  # could be any disk, and is reported as unknown
        if holder and not flatten(device.get(holder)):
            continue
        called = scalar(pick(device, name, at=at), at)
        if called.data in ROOT_NAMES or (
            called.unknown and called.unknown.reason.endswith(".root_device_name")
        ):
            return Value(None, at)
        unnamed = unnamed or not called.is_known
    if unnamed:
        return unresolved("the name of a disk, which decides if it is the root disk", at)
    return unresolved(
        "the machine image and the default of the account, because the root disk has no "
        "settings", at,
    )


def root_fields(root: Value, template: Tree, at: Location) -> dict:
    """Kept until launch templates are linked, and only if there is a question."""
    if root.is_absent:
        return {}
    named = [
        scalar(pick(template, key, at=at), at)
        for key in ("id", "name", "LaunchTemplateId", "LaunchTemplateName")
    ]
    used = next((v for v in named if not v.is_absent), Value(None, at))
    return {"root": root, "template": used}


# Where each type keeps its instance metadata options.
METADATA = {
    "aws_instance": ("metadata_options",),
    "aws_launch_template": ("metadata_options",),
    "aws_launch_configuration": ("metadata_options",),
    "AWS::EC2::Instance": ("MetadataOptions",),
    "AWS::EC2::LaunchTemplate": ("LaunchTemplateData", "MetadataOptions"),
    "AWS::AutoScaling::LaunchConfiguration": ("MetadataOptions",),
}
LAUNCH_CONFIGURATIONS = {"aws_launch_configuration", "AWS::AutoScaling::LaunchConfiguration"}


def _metadata_fields(raw: RawResource) -> dict:
    if raw.type not in METADATA:
        return {}
    cfn = raw.format == "cloudformation"
    options = pick(raw.attributes, *METADATA[raw.type], at=raw.at)
    tokens, endpoint = (
        scalar(pick(options, name, at=raw.at), raw.at)
        for name in (("HttpTokens", "HttpEndpoint") if cfn else ("http_tokens", "http_endpoint"))
    )
    if tokens.is_absent and raw.type not in LAUNCH_CONFIGURATIONS:
        tokens = unresolved(
            "the machine image and the account, because the setting is missing", raw.at
        )
    return {"metadata": {"tokens": tokens, "endpoint": endpoint}}


def _mapped(mappings: Tree | None, key: str) -> list[Value | Block]:
    """The EBS disks among device mappings; others are temporary storage."""
    return [
        disk
        for mapping in flatten(mappings)
        for disk in flatten(mapping if isinstance(mapping, Value) else mapping.get(key))
    ]


def _disk(disk: Value | Block, key: str) -> Value:
    encrypted = boolean(scalar(pick(disk, key, at=disk.at), disk.at))
    if encrypted.is_absent and isinstance(disk, Block):
        snapshot = "SnapshotId" if key == "Encrypted" else "snapshot_id"
        if not scalar(pick(disk, snapshot, at=disk.at), disk.at).is_absent:
            return unresolved("a snapshot, which decides the encryption", disk.at)
    return encrypted


RDS_TYPES = {
    "aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance",
    "AWS::RDS::DBInstance", "AWS::RDS::DBCluster",
}
EBS_TYPES = {
    "aws_ebs_volume", "aws_instance", "aws_launch_template", "aws_launch_configuration",
    "AWS::EC2::Volume", "AWS::EC2::Instance", "AWS::EC2::LaunchTemplate",
    "AWS::AutoScaling::LaunchConfiguration",
}
# A restored or replicated database takes its encryption from the source.
RDS_SOURCES = (
    "snapshot_identifier", "replicate_source_db", "restore_to_point_in_time",
    "replication_source_identifier", "DBSnapshotIdentifier", "SnapshotIdentifier",
    "DBClusterSnapshotIdentifier", "SourceDBInstanceIdentifier",
    "SourceDBClusterIdentifier",
)
BACKUP_SOURCES = (
    *RDS_SOURCES, "SourceDbiResourceId", "SourceDBInstanceAutomatedBackupsArn",
    "SourceDbClusterResourceId",
)
FILE_SYSTEMS = {"aws_efs_file_system", "AWS::EFS::FileSystem"}
CACHE_CLUSTERS = {"aws_elasticache_cluster", "AWS::ElastiCache::CacheCluster"}
CACHE_GROUPS = {"aws_elasticache_replication_group", "AWS::ElastiCache::ReplicationGroup"}
S3_ACCOUNT = "aws_s3_account_public_access_block"


def _describe(raw: RawResource, budget: Budget) -> tuple[str, dict]:
    if raw.type in S3_COMPANIONS or raw.type in (
        "aws_s3_bucket", "AWS::S3::Bucket", S3_ACCOUNT,
    ):
        return "s3_bucket", _s3_fields(raw, budget)
    if raw.type in NETWORK_COMPANIONS or raw.type in PARENTS:
        return "security_group", _network_fields(raw)
    if raw.type in IAM_POLICIES or raw.type in IAM_ATTACHMENTS:
        path = IAM_POLICIES.get(raw.type)
        attached = raw.attributes.get(IAM_ATTACHMENTS.get(raw.type, ""), [])
        fields = {
            "policies": _policies(raw, path, budget) if path else [],
            "attached": values(attached, raw.at),
        }
        if raw.type in TRUST_POLICIES:
            fields["trust"] = _policies(raw, (TRUST_POLICIES[raw.type],), budget)
        return "iam_policy", fields
    if raw.type in RDS_TYPES:
        return "rds_instance", _rds_fields(raw)
    if raw.type in EBS_TYPES:
        return "ebs_volume", {**_ebs_fields(raw), **_metadata_fields(raw)}
    if raw.type in FILE_SYSTEMS:
        return "file_system", _file_system_fields(raw)
    if raw.type in CACHE_CLUSTERS or raw.type in CACHE_GROUPS:
        return "cache", _cache_fields(raw)
    if raw.type in MESSAGING_POLICIES:
        path = (MESSAGING_POLICIES[raw.type],)
        return "messaging", {"policies": _policies(raw, path, budget)}
    if raw.type in SERVICES:
        kind, read = SERVICES[raw.type]
        return kind, read(raw)
    return "other", {}


# --- linking --------------------------------------------------------------


def _own_name(parent: Resource) -> Value:
    if "name" in parent.fields:  # a module's bucket
        return parent.fields["name"]
    key = PARENTS.get(parent.type)
    return scalar(pick(parent.attributes, key, at=parent.at), parent.at) if key else Value(None, parent.at)


def _matches(target: Value, companion: Resource, parent: Resource) -> bool:
    if parent.format != companion.format or parent.kind != companion.kind:
        return False
    same_scope = parent.scope == companion.scope
    if target.refs:
        return same_scope and parent.address in target.refs
    name = _own_name(parent)
    if target.is_known and name.is_known:
        # Bucket names are global; security group names only make sense locally.
        return target.data == name.data and (same_scope or parent.kind == "s3_bucket")
    return bool(
        same_scope and target.unknown and name.unknown
        and target.unknown.symbol and target.unknown.symbol == name.unknown.symbol
    )


def _could_match(target: Value, companion: Resource, parent: Resource) -> bool:
    """The companion may configure this parent, but the files do not say so."""
    if parent.format != companion.format or parent.scope != companion.scope:
        return False
    if target.refs or target.is_absent:
        return False
    return target.unknown is not None or _own_name(parent).is_unresolved


def _merge(parent: Resource, companion: Resource) -> None:
    for name, value in companion.fields.items():
        if name in ("policies", "rules", "grants"):
            parent.fields[name] = parent.fields[name] + value
        elif not (isinstance(value, Value) and value.is_absent):
            parent.fields[name] = value
    parent.companions.append(companion.address)


TEMPLATES = {"aws_launch_template": "name", "AWS::EC2::LaunchTemplate": "LaunchTemplateName"}


def _uses(target: Value, user: Resource, template: Resource) -> bool:
    if (user.format, user.scope) != (template.format, template.scope):
        return False
    if target.refs:
        return template.address in target.refs
    name = scalar(pick(template.attributes, TEMPLATES[template.type], at=template.at), template.at)
    return target.is_known and name.is_known and target.data == name.data


def _settle_root_disks(resources: list[Resource]) -> None:
    """Adds each root disk without settings to the disks of its resource.

    An instance that uses a launch template in the same files gets its root disk
    from there, so the template alone answers for it.
    """
    templates = [r for r in resources if r.type in TEMPLATES]
    for resource in resources:
        root, target = (resource.fields.pop(key, None) for key in ("root", "template"))
        if root is None or any(_uses(target, resource, t) for t in templates):
            continue
        if not target.is_absent:
            root = unresolved("the launch template, which could not be found in the files", root.at)
        resource.fields["encrypted"].append(root)


def normalize(
    raws: list[RawResource], budget: Budget, from_modules: Sequence[Resource] = ()
) -> list[Resource]:
    """Describe every resource, then join each companion to what it configures."""
    resources = []
    for raw in raws:
        kind, fields = _describe(raw, budget)
        resources.append(
            Resource(
                raw.format, raw.scope, raw.address, raw.type, kind, raw.at,
                raw.attributes, fields,
            )
        )

    parents = [r for r in resources if r.type in PARENTS] + list(from_modules)
    loose = []
    for companion in resources:
        if companion.type not in COMPANIONS:
            continue
        targets = [
            scalar(companion.attributes[key], companion.at)
            for key in COMPANIONS[companion.type] if key in companion.attributes
        ]
        target = targets[0] if targets else Value(None, companion.at)
        linked = [p for p in parents if _matches(target, companion, p)]
        for parent in linked:
            _merge(parent, companion)
        if linked:
            companion.kind, companion.fields = "companion", {}
        else:
            # Still audited, on its own.
            loose.append((target, companion))

    for target, companion in loose:
        if companion.type != "aws_s3_bucket_versioning":
            continue
        for parent in parents:
            if (
                parent.kind == "s3_bucket"
                and parent.fields["versioning"].is_absent
                and _could_match(target, companion, parent)
            ):
                parent.fields["versioning"] = unresolved(
                    f"{companion.address}, whose bucket could not be determined",
                    parent.at,
                )
    everything = resources + list(from_modules)
    _settle_root_disks(everything)
    return everything
