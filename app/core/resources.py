"""The resource model shared by both formats. Rules see only this."""

from dataclasses import dataclass, field

from app.core.values import Block, Location, Tree, Value


@dataclass(frozen=True)
class Issue:
    """Something the reader must know about a file: an error or a warning."""

    code: str
    file: str
    line: int | None
    message: str


@dataclass
class RawResource:
    """A declaration straight from a parser, with its expressions evaluated."""

    format: str  # "terraform" or "cloudformation"
    scope: str  # names resolve within this: a Terraform directory or one template
    address: str
    type: str
    at: Location
    attributes: Block


@dataclass
class Statement:
    at: Location
    effect: Value
    actions: list[Value]
    not_actions: list[Value]
    resources: list[Value]
    not_resources: list[Value]
    principals: list[Value]
    has_condition: bool
    has_not_principal: bool = False
    condition: Tree | None = None


@dataclass
class PolicyDocument:
    at: Location
    address: str  # the resource that declares it
    statements: list[Statement] = field(default_factory=list)
    unknowns: list[Value] = field(default_factory=list)  # parts we could not read


@dataclass
class NetworkRule:
    """An inbound rule, inline or standalone."""

    at: Location
    address: str  # the resource that declares it
    direction: Value
    protocol: Value
    from_port: Value
    to_port: Value
    cidrs: list[Value]


@dataclass
class Resource:
    """``fields`` by ``kind``. A field that does not apply is missing; one that
    applies but was not written is a Value whose ``is_absent`` is true.

    s3_bucket       acl, grants, policies, public_access_block, versioning
                    (an account-wide access block sets only that field);
                    name, only for a bucket made by a Registry module
    security_group  rules
    iam_policy      policies, attached (ARNs of existing policies),
                    trust (roles only: who may assume it)
    rds_instance    publicly_accessible, storage_encrypted, backup_days,
                    deletion_protection
    file_system     encrypted
    cache           at_rest, in_transit
    redshift        publicly_accessible, encrypted
    kms_key         rotation (missing for a key that cannot rotate)
    cloudtrail      validation
    eks             endpoint_public, endpoint_cidrs (empty means the default)
    lambda_permission  principal, action, source_arn, source_ids
    lambda_url      authentication
    messaging       policies (of an SNS topic or SQS queue)
    listener        protocol, redirects (one per action: the protocol it redirects
                    to, absent if it does not)
    classic_balancer  protocols (one per listener)
    cloudfront      behaviors (the viewer protocol policy of each, default first)
    ebs_volume      encrypted (one Value per volume, and one for a root disk
                    without settings); for an instance, template
                    or launch configuration also metadata: tokens, endpoint
    companion       none: merged into the parent it configures
    other           none: still searched for secrets through ``attributes``
    """

    format: str
    scope: str
    address: str
    type: str
    kind: str
    at: Location
    attributes: Block
    fields: dict = field(default_factory=dict)
    companions: list[str] = field(default_factory=list)


@dataclass
class ParseResult:
    resources: list[Resource] = field(default_factory=list)
    # Variables, providers, module arguments and so on: searched for secrets only.
    config: list[RawResource] = field(default_factory=list)
    warnings: list[Issue] = field(default_factory=list)
    errors: list[Issue] = field(default_factory=list)
    files_read: int = 0
