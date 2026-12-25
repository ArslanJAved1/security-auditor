"""Database backups and deletion protection, and encryption of EFS and ElastiCache."""

from app.core.resources import Resource
from app.rules.base import (
    PASSED, Outcome, Rule, Severity, Status, defaults_note, describe, having, switch,
)


def check_backups(resource: Resource) -> list[Outcome]:
    days = resource.fields["backup_days"]
    if days.unknown:
        return [
            Outcome(
                Status.UNKNOWN, days.at, "Whether backups are on could not be determined.",
                f"The backup period depends on {describe(days)}.",
            )
        ]
    if days.data:
        return [PASSED]
    state = "is not set, which means 0 days" if days.is_absent else "is 0 days"
    return [
        Outcome(
            Status.FAIL, days.at, "Automated backups are off.",
            f"The backup period {state}.{defaults_note(days)}",
        )
    ]


RDS_BACKUPS = Rule(
    "GR-16", "RDS backups are off", Severity.MEDIUM,
    "Lost or damaged data cannot be restored to an earlier point in time.",
    "Set backup_retention_period (BackupRetentionPeriod) to at least 1 day, and 7 or more "
    "for important data.",
    having("rds_instance", "backup_days"), check_backups,
)
RDS_DELETION = Rule(
    "GR-17", "RDS deletion protection is off", Severity.LOW,
    "One mistaken command or change can delete the whole database.",
    "Set deletion_protection (DeletionProtection) to true.",
    having("rds_instance", "deletion_protection"),
    switch(
        "deletion_protection", "Deletion protection", "The database can be deleted by mistake."
    ),
)
EFS_ENCRYPTION = Rule(
    "GR-18", "Unencrypted EFS file system", Severity.MEDIUM,
    "Files are stored in the clear for anyone who obtains the storage.",
    "Set encrypted (Encrypted) to true. An existing file system must be replaced.",
    having("file_system", "encrypted"),
    switch("encrypted", "File system encryption", "The file system is not encrypted."),
)
CACHE_AT_REST = Rule(
    "GR-19", "ElastiCache not encrypted at rest", Severity.MEDIUM,
    "Cached data and its backups are stored in the clear.",
    "Use a replication group with at_rest_encryption_enabled (AtRestEncryptionEnabled) set "
    "to true. An existing group must be replaced.",
    having("cache", "at_rest"),
    switch("at_rest", "Encryption at rest", "The cache is not encrypted at rest."),
)
CACHE_IN_TRANSIT = Rule(
    "GR-20", "ElastiCache not encrypted in transit", Severity.MEDIUM,
    "Anyone who can see the network traffic can read cached data and passwords.",
    "Set transit_encryption_enabled (TransitEncryptionEnabled) to true, and connect with TLS.",
    having("cache", "in_transit"),
    switch("in_transit", "Encryption in transit", "Traffic to the cache is not encrypted."),
)
