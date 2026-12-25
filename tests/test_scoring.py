"""The risk score, and requirement 9."""

from pathlib import Path

import pytest

from app.core.engine import audit
from app.core.scoring import score
from app.rules.base import Severity

C, H, M, L = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW


@pytest.mark.parametrize(("failed", "value", "band"), [
    ([], 0, "None"),
    ([L], 2, "Low"),
    ([L, M, H], 24, "Low"),
    ([C], 25, "Medium"),
    ([C, H, M, L], 49, "Medium"),
    ([C, C], 50, "High"),
    ([C, C, M, M, M, L], 73, "High"),
    ([C, C, C], 75, "Critical"),
    ([C] * 5, 100, "Critical"),
])
def test_points_and_bands(failed, value, band):
    risk = score(failed)
    assert (risk.score, risk.band, risk.note) == (value, band, None)


def test_breakdown_explains_the_score():
    risk = score([C] * 5 + [M])
    assert [(l.severity, l.findings, l.points_each, l.points) for l in risk.breakdown] == [
        ("Critical", 5, 25, 125), ("High", 0, 15, 0), ("Medium", 1, 7, 7), ("Low", 0, 2, 0),
    ]
    assert (risk.total_points, risk.score) == (132, 100)


def test_gaps_are_noted_and_never_called_no_risk():
    risk = score([], unknown=2)
    assert (risk.score, risk.band, risk.note) == (0, "Unknown", "Incomplete: 2 unknown checks")
    assert score([], unknown=1).note == "Incomplete: 1 unknown check"
    assert score([], not_followed=1).band == "Unknown"
    assert score([], unread=1).band == "Unknown"
    assert score([], resources=0).band == "Unknown"
    risk = score([C], unknown=2, not_followed=1, unread=1)
    assert (risk.score, risk.band) == (25, "Medium")
    assert risk.note == "Incomplete: 2 unknown checks, 1 part not followed, 1 error"


FAILED_AND_UNKNOWN = {
    # One access block setting is off, and one cannot be known. Versioning is on,
    # so that GR-01 is the only source of points.
    "main.tf": b"""
variable "block" {}
resource "aws_s3_bucket" "b" {
  versioning {
    enabled = true
  }
}
resource "aws_s3_bucket_public_access_block" "b" {
  bucket                  = aws_s3_bucket.b.id
  block_public_acls       = var.block
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}
""",
    "template.yaml": b"""
Parameters:
  Block:
    Type: String
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
      PublicAccessBlockConfiguration:
        BlockPublicAcls: !Ref Block
        BlockPublicPolicy: false
        IgnorePublicAcls: true
        RestrictPublicBuckets: true
""",
}


@pytest.mark.parametrize("file", FAILED_AND_UNKNOWN)
def test_a_failure_outranks_an_unknown_and_its_points_count(file):
    result = audit({file: FAILED_AND_UNKNOWN[file]})
    assert result.parsed.errors == []
    assert [(f.rule_id, f.status) for f in result.findings] == [("GR-01", "fail")]
    # the finding still mentions what could not be determined
    assert "settings are off" in result.findings[0].evidence
    assert "Also not known" in result.findings[0].evidence
    risk = result.risk
    assert (risk.score, risk.total_points, risk.band) == (25, 25, "Medium")
    assert risk.unknown_checks == 0


def test_unknowns_in_a_real_audit_add_no_points():
    source = b'variable "v" {}\nresource "aws_db_instance" "d" {\n  storage_encrypted = var.v\n  password = var.v\n  backup_retention_period = 7\n  deletion_protection = true\n}'
    risk = audit({"a.tf": source}).risk
    assert (risk.score, risk.band, risk.note) == (0, "Unknown", "Incomplete: 2 unknown checks")


def test_modules_and_bad_files_make_a_clean_result_incomplete():
    good = b'resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n'
    assert audit({"a.tf": good}).risk.band == "None"
    assert audit({"a.tf": good + b'module "m" {\n  source = "./m"\n}'}).risk.band == "Unknown"
    assert audit({"a.tf": good, "b.tf": b"!!"}).risk.band == "Unknown"
    assert audit({"a.tf": b""}).risk.band == "Unknown"


NEWEST = [("GR-23", "fail"), ("GR-27", "fail"), ("GR-28", "fail"), ("GR-29", "fail")]


@pytest.mark.parametrize(("folder", "later", "total"), [
    ("terraform", [("GR-12", "fail"), ("GR-16", "fail"), ("GR-17", "fail"), *NEWEST], 257),
    ("cloudformation", [("GR-12", "fail"), ("GR-17", "fail"), *NEWEST], 250),
])
def test_samples(folder, later, total):
    def run(level):
        root = Path(__file__).parent.parent / "samples" / folder / level
        return audit({p.name: p.read_bytes() for p in root.iterdir()})

    insecure, secure = run("insecure"), run("secure")
    assert [(f.rule_id, f.status) for f in insecure.findings] == [
        ("GR-01", "fail"), ("GR-02", "fail"), ("GR-02", "unknown"), ("GR-03", "fail"),
        ("GR-04", "fail"), ("GR-05", "fail"), ("GR-06", "fail"), ("GR-07", "fail"),
        ("GR-08", "fail"), ("GR-09", "fail"), ("GR-10", "fail"), *later,
    ]
    assert (insecure.risk.total_points, insecure.risk.score) == (total, 100)
    assert insecure.risk.note == "Incomplete: 1 unknown check, 1 part not followed"
    assert secure.findings == []
    assert (secure.risk.score, secure.risk.band, secure.risk.note) == (0, "None", None)
