"""Redshift, KMS, CloudTrail and EKS rules."""

from app.core.resources import Resource
from app.rules.base import (
    PASSED, Outcome, Rule, Severity, Status, defaults_note, describe, having, switch,
)
from app.rules.network import is_world, networks_of


def check_eks_endpoint(resource: Resource) -> list[Outcome]:
    public, cidrs = resource.fields["endpoint_public"], resource.fields["endpoint_cidrs"]
    if public.data is False:
        return [PASSED]

    def world(assume_worst: bool) -> bool:
        return not cidrs or is_world(set().union(*(networks_of(c, assume_worst) for c in cidrs)))

    if not world(assume_worst=True):
        return [PASSED]
    if public.unknown or not world(assume_worst=False):
        unknown = [v for v in (public, *cidrs) if v.unknown]
        reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
        return [
            Outcome(
                Status.UNKNOWN, unknown[0].at,
                "Whether the cluster endpoint is open to the internet could not be determined.",
                f"The endpoint access depends on {reasons}.",
            )
        ]
    if cidrs:
        listed = ", ".join(describe(c) for c in cidrs[:10])
        evidence = f"The public endpoint accepts {listed}."
    else:
        evidence = "The allowed addresses are not set, so the public endpoint accepts 0.0.0.0/0."
    return [
        Outcome(
            Status.FAIL, cidrs[0].at if cidrs else public.at,
            "The cluster endpoint is open to the internet.",
            evidence + defaults_note(public, *cidrs),
        )
    ]


REDSHIFT_PUBLIC = Rule(
    "GR-21", "Publicly accessible Redshift cluster", Severity.HIGH,
    "A data warehouse with a public address can be attacked directly from the internet.",
    "Set publicly_accessible (PubliclyAccessible) to false and reach the cluster through "
    "private subnets.",
    having("redshift", "publicly_accessible"),
    switch(
        "publicly_accessible", "Public accessibility", "The cluster has a public address.",
        wanted=False,
    ),
)
REDSHIFT_ENCRYPTION = Rule(
    "GR-22", "Unencrypted Redshift cluster", Severity.HIGH,
    "Data and snapshots are readable by anyone who obtains the storage.",
    "Set encrypted (Encrypted) to true.",
    having("redshift", "encrypted"),
    switch("encrypted", "Cluster encryption", "The cluster is not encrypted."),
)
KMS_ROTATION = Rule(
    "GR-23", "KMS key rotation is off", Severity.MEDIUM,
    "The longer one key is used, the more data is exposed if it is ever misused.",
    "Set enable_key_rotation (EnableKeyRotation) to true.",
    having("kms_key", "rotation"),
    switch("rotation", "Key rotation", "The key is never rotated automatically."),
)
CLOUDTRAIL_VALIDATION = Rule(
    "GR-24", "CloudTrail log validation is off", Severity.LOW,
    "Someone who changes or deletes log files to hide an attack may go unnoticed.",
    "Set enable_log_file_validation (EnableLogFileValidation) to true.",
    having("cloudtrail", "validation"),
    switch("validation", "Log file validation", "Changes to the log files cannot be detected."),
)
EKS_PUBLIC = Rule(
    "GR-25", "EKS endpoint open to the world", Severity.HIGH,
    "Anyone on the internet can reach the cluster's control API and try to break in.",
    "Turn off endpoint_public_access (EndpointPublicAccess), or list only your own addresses "
    "in public_access_cidrs (PublicAccessCidrs).",
    having("eks", "endpoint_public"), check_eks_endpoint,
)
