"""Requirement 5: companions and standalone rules join their parent."""

from tests.helpers import by_address, cfn, parse, tf

BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "my-bucket"\n}\n'


def versioning(bucket: str, status: str = "Enabled") -> str:
    return (
        f'resource "aws_s3_bucket_versioning" "v" {{\n  bucket = {bucket}\n'
        f'  versioning_configuration {{\n    status = "{status}"\n  }}\n}}\n'
    )


def test_all_s3_companions_link_across_files():
    result = tf(BUCKET, other=versioning("aws_s3_bucket.b.id") + """
        resource "aws_s3_bucket_acl" "a" {
          bucket = aws_s3_bucket.b.bucket
          acl    = "public-read"
        }
        resource "aws_s3_bucket_policy" "p" {
          bucket = "my-bucket"
          policy = jsonencode({ Statement = [
            { Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "*" }
          ] })
        }
        resource "aws_s3_bucket_public_access_block" "x" {
          bucket            = aws_s3_bucket.b.id
          block_public_acls = true
        }
    """)
    bucket = by_address(result)["aws_s3_bucket.b"]
    assert len(bucket.companions) == 4
    assert bucket.fields["versioning"].data is True
    assert bucket.fields["acl"].data == "public-read"
    # The finding must point at the companion's file, not the bucket's.
    assert bucket.fields["acl"].at.file == "other.tf"
    assert bucket.fields["policies"][0].statements[0].principals[0].data == "*"
    block = bucket.fields["public_access_block"]
    assert block["block_public_acls"].data is True
    assert block["block_public_policy"].data is False
    assert {r.kind for r in result.resources} == {"s3_bucket", "companion"}


def test_link_through_the_same_variable():
    source = BUCKET.replace('"my-bucket"', "var.n") + versioning("var.n")
    bucket = by_address(tf('variable "n" {}\n' + source))["aws_s3_bucket.b"]
    assert bucket.fields["versioning"].data is True


def test_missing_settings_are_absent():
    fields = by_address(tf(BUCKET))["aws_s3_bucket.b"].fields
    assert fields["versioning"].is_absent
    assert fields["public_access_block"] is None


def test_undetermined_companion_makes_the_setting_unknown():
    result = tf('variable "n" {}\n' + BUCKET + versioning("var.n"))
    assert by_address(result)["aws_s3_bucket.b"].fields["versioning"].is_unresolved


def test_companion_of_another_bucket_is_not_linked_but_still_audited():
    result = by_address(tf(BUCKET + versioning('"someone-elses"', "Suspended")))
    assert result["aws_s3_bucket.b"].fields["versioning"].is_absent
    loose = result["aws_s3_bucket_versioning.v"]
    assert loose.kind == "s3_bucket"
    assert loose.fields["versioning"].data is False


def test_same_names_in_different_directories_do_not_link():
    result = parse({"a/main.tf": BUCKET, "b/main.tf": versioning("aws_s3_bucket.b.id")})
    assert by_address(result)["aws_s3_bucket.b"].companions == []


def test_standalone_security_group_rules_link_across_files():
    result = tf('resource "aws_security_group" "g" {}', rules="""
        resource "aws_security_group_rule" "old" {
          type              = "ingress"
          security_group_id = aws_security_group.g.id
          protocol          = "tcp"
          from_port         = 0
          to_port           = 1024
          cidr_blocks       = ["0.0.0.0/0"]
        }
        resource "aws_security_group_rule" "out" {
          type              = "egress"
          security_group_id = aws_security_group.g.id
          protocol          = "-1"
          from_port         = 0
          to_port           = 0
          cidr_blocks       = ["0.0.0.0/0"]
        }
        resource "aws_vpc_security_group_ingress_rule" "new" {
          security_group_id = aws_security_group.g.id
          ip_protocol       = -1
          cidr_ipv6         = "::/0"
        }
    """)
    rules = by_address(result)["aws_security_group.g"].fields["rules"]
    assert [
        (r.address, r.at.file, r.protocol.data, r.from_port.data, r.to_port.data,
         [c.data for c in r.cidrs])
        for r in rules
    ] == [
        ("aws_security_group_rule.old", "rules.tf", "tcp", 0, 1024, ["0.0.0.0/0"]),
        ("aws_vpc_security_group_ingress_rule.new", "rules.tf", "-1", None, None, ["::/0"]),
    ]


def test_standalone_rule_for_an_unknown_group_is_still_audited():
    result = tf("""
        variable "g" {}
        resource "aws_vpc_security_group_ingress_rule" "r" {
          security_group_id = var.g
          ip_protocol = "tcp"
          from_port = 22
          to_port = 22
          cidr_ipv4 = "0.0.0.0/0"
        }
    """)
    rule = by_address(result)["aws_vpc_security_group_ingress_rule.r"]
    assert rule.kind == "security_group" and len(rule.fields["rules"]) == 1


def test_cloudformation_companions_link():
    result = by_address(cfn("""
        Resources:
          B:
            Type: AWS::S3::Bucket
          BP:
            Type: AWS::S3::BucketPolicy
            Properties:
              Bucket: !Ref B
              PolicyDocument:
                Statement:
                  - {Effect: Allow, Principal: {AWS: "*"}, Action: "s3:*", Resource: "*"}
          G:
            Type: AWS::EC2::SecurityGroup
          R:
            Type: AWS::EC2::SecurityGroupIngress
            Properties: {GroupId: !GetAtt G.GroupId, IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}
    """))
    [policy] = result["B"].fields["policies"]
    assert policy.address == "BP"
    assert policy.statements[0].principals[0].data == "*"
    assert result["G"].fields["rules"][0].from_port.data == 22


def test_dynamic_blocks_are_not_missed():
    known = tf("""
        variable "ports" { default = [22, 443] }
        resource "aws_security_group" "g" {
          dynamic "ingress" {
            for_each = var.ports
            content {
              protocol    = "tcp"
              from_port   = ingress.value
              to_port     = ingress.value
              cidr_blocks = ["0.0.0.0/0"]
            }
          }
        }
    """)
    rules = by_address(known)["aws_security_group.g"].fields["rules"]
    assert [r.from_port.data for r in rules] == [22, 443]
    assert rules[0].from_port.origins == ("variable ports",)

    unknown = tf("""
        variable "ports" {}
        resource "aws_security_group" "g" {
          dynamic "ingress" {
            for_each = var.ports
            iterator = p
            content {
              protocol    = "tcp"
              from_port   = p.value
              to_port     = p.value
              cidr_blocks = ["0.0.0.0/0"]
            }
          }
        }
    """)
    [rule] = by_address(unknown)["aws_security_group.g"].fields["rules"]
    assert rule.from_port.is_unresolved
    assert rule.cidrs[0].data == "0.0.0.0/0"
