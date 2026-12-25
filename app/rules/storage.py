"""S3, RDS and EBS rules."""

from collections.abc import Iterable

from app.core.resources import ParseResult, PolicyDocument, Resource
from app.core.values import Value
from app.rules.base import (
    PASSED, Outcome, Rule, Severity, Status, any_star, defaults_note, describe, having, merge,
    must_be,
)

PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
PUBLIC_GROUPS = ("/AllUsers", "/AuthenticatedUsers")
PUBLIC_MESSAGE = "The bucket is, or can be made, public."


def _acl(resource: Resource) -> Iterable[Outcome]:
    acl = resource.fields.get("acl")
    if acl is not None and acl.is_known and acl.data in PUBLIC_ACLS:
        evidence = f"The ACL is {acl.data}.{defaults_note(acl)}"
        yield Outcome(Status.FAIL, acl.at, PUBLIC_MESSAGE, evidence)
    elif acl is not None and acl.unknown:
        evidence = f"The ACL depends on {describe(acl)}."
        yield Outcome(Status.UNKNOWN, acl.at, "The ACL could not be determined.", evidence)
    for grantee in resource.fields.get("grants", []):
        if grantee.is_known and str(grantee.data).endswith(PUBLIC_GROUPS):
            evidence = f"The ACL grants access to a public group.{defaults_note(grantee)}"
            yield Outcome(Status.FAIL, grantee.at, PUBLIC_MESSAGE, evidence)
        elif grantee.is_unresolved:
            evidence = f"An ACL grantee depends on {describe(grantee)}."
            yield Outcome(
                Status.UNKNOWN, grantee.at, "The ACL could not be determined.", evidence
            )


def _policy(policy: PolicyDocument) -> Iterable[Outcome]:
    unclear = "The bucket policy could not be fully determined."
    for unknown in policy.unknowns:
        evidence = f"The policy depends on {describe(unknown)}."
        yield Outcome(Status.UNKNOWN, unknown.at, unclear, evidence)
    for statement in policy.statements:
        if statement.effect.is_known and statement.effect.data != "Allow":
            continue
        public, deciding = any_star(statement.principals)
        if statement.has_not_principal:
            public = True  # everyone except those listed
        if public is False:
            continue
        if public is None or statement.effect.unknown:
            reasons = ", ".join(describe(v) for v in [statement.effect, *deciding] if v.unknown)
            evidence = f"The principal or effect depends on {reasons}."
            yield Outcome(Status.UNKNOWN, statement.at, unclear, evidence)
        elif statement.has_condition:
            evidence = "The policy allows everyone, limited by a condition that is not evaluated."
            yield Outcome(Status.UNKNOWN, statement.at, unclear, evidence)
        else:
            evidence = f"The policy allows everyone.{defaults_note(*deciding)}"
            yield Outcome(Status.FAIL, statement.at, PUBLIC_MESSAGE, evidence)


def check_public_bucket(resource: Resource) -> list[Outcome]:
    outcomes = [PASSED]
    block: dict[str, Value] = resource.fields.get("public_access_block") or {}
    disabled = [name for name, value in block.items() if value.data is False]
    unknown = [name for name, value in block.items() if value.unknown]
    if disabled:
        used = [block[name] for name in disabled]
        outcomes.append(
            Outcome(
                Status.FAIL, used[0].at,
                "The public access block is disabled."
                if resource.kind == "s3_bucket" and "acl" not in resource.fields
                else PUBLIC_MESSAGE,
                f"Public access block settings are off: {', '.join(disabled)}."
                + defaults_note(*used),
            )
        )
    for name in unknown:
        outcomes.append(
            Outcome(
                Status.UNKNOWN, block[name].at,
                "The public access block could not be determined.",
                f"{name} depends on {describe(block[name])}.",
            )
        )

    def on(name: str) -> bool:
        return name in block and block[name].data is True

    # AWS ignores public ACLs and policies while these settings are on.
    if not on("ignore_public_acls"):
        outcomes += _acl(resource)
    if not on("restrict_public_buckets"):
        for policy in resource.fields.get("policies", []):
            outcomes += _policy(policy)
    return merge(outcomes)


def check_versioning(resource: Resource) -> list[Outcome]:
    return [
        must_be(
            resource.fields["versioning"], True, "Versioning",
            "Overwritten or deleted objects cannot be recovered.",
        )
    ]


def check_public_database(resource: Resource) -> list[Outcome]:
    return [
        must_be(
            resource.fields["publicly_accessible"], False, "Public accessibility",
            "The database has a public address.",
        )
    ]


def check_database_encryption(resource: Resource) -> list[Outcome]:
    return [
        must_be(
            resource.fields["storage_encrypted"], True, "Storage encryption",
            "The database storage is not encrypted.",
        )
    ]


def check_volume_encryption(resource: Resource) -> list[Outcome]:
    return merge(
        [
            must_be(
                value, True, "Volume encryption", "An EBS volume is not encrypted."
            )
            for value in resource.fields["encrypted"]
        ]
    )


def _public_targets(result: ParseResult) -> list[Resource]:
    # Companions that are audited on their own set only one of these.
    wanted = {"public_access_block", "acl", "policies"}
    return [
        r for r in result.resources if r.kind == "s3_bucket" and r.fields.keys() & wanted
    ]


S3_PUBLIC = Rule(
    "GR-01", "Public S3 bucket", Severity.CRITICAL,
    "Anyone on the internet may be able to read or change the bucket's data.",
    "Turn on all four public access block settings, use a private ACL, and name "
    "specific principals in the bucket policy.",
    _public_targets, check_public_bucket,
)
RDS_PUBLIC = Rule(
    "GR-06", "Publicly accessible RDS instance", Severity.HIGH,
    "A database with a public address can be attacked directly from the internet.",
    "Set publicly_accessible (PubliclyAccessible) to false and reach the database "
    "through private subnets.",
    having("rds_instance", "publicly_accessible"), check_public_database,
)
RDS_ENCRYPTION = Rule(
    "GR-08", "Unencrypted RDS storage", Severity.HIGH,
    "Data, backups and snapshots are readable by anyone who obtains the storage.",
    "Set storage_encrypted (StorageEncrypted) to true. An existing database must be "
    "restored from an encrypted copy of a snapshot.",
    having("rds_instance", "storage_encrypted"), check_database_encryption,
)
EBS_ENCRYPTION = Rule(
    "GR-09", "Unencrypted EBS volume", Severity.MEDIUM,
    "Data on the volume and its snapshots is stored in the clear.",
    "Set encrypted (Encrypted) to true on every volume and device mapping.",
    having("ebs_volume", "encrypted"), check_volume_encryption,
)
S3_VERSIONING = Rule(
    "GR-10", "S3 versioning disabled", Severity.LOW,
    "Accidental deletion, overwriting or ransomware cannot be undone.",
    "Enable versioning on the bucket.",
    having("s3_bucket", "versioning"), check_versioning,
)
