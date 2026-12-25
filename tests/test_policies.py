"""Requirement 4: policies written with jsonencode, heredocs and data sources."""

import pytest

from tests.helpers import by_address, cfn, tf

JSONENCODE = """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
"""
HEREDOC = """
resource "aws_iam_policy" "p" {
  policy = <<POLICY
{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
POLICY
}
"""
INDENTED_HEREDOC = """
resource "aws_iam_policy" "p" {
  policy = <<-POLICY
    {
      "Statement": {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}
    }
  POLICY
}
"""
QUOTED = r"""
resource "aws_iam_policy" "p" {
  policy = "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}
"""
DOCUMENT = """
data "aws_iam_policy_document" "d" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
resource "aws_iam_policy" "p" {
  policy = data.aws_iam_policy_document.d.json
}
"""
VIA_LOCAL = """
locals {
  admin = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
resource "aws_iam_policy" "p" { policy = local.admin }
"""


def only_statement(result, address="aws_iam_policy.p"):
    [policy] = by_address(result)[address].fields["policies"]
    assert policy.unknowns == []
    [statement] = policy.statements
    return statement


@pytest.mark.parametrize(
    "source", [JSONENCODE, HEREDOC, INDENTED_HEREDOC, QUOTED, DOCUMENT, VIA_LOCAL],
    ids=["jsonencode", "heredoc", "indented", "quoted", "document", "local"],
)
def test_every_way_of_writing_a_policy_gives_the_same_statement(source):
    statement = only_statement(tf(source))
    assert statement.effect.data == "Allow"
    assert [a.data for a in statement.actions] == ["*"]
    assert [r.data for r in statement.resources] == ["*"]


def test_heredoc_keeps_the_kind_of_unknown():
    statement = only_statement(tf("""
        variable "r" {}
        variable "a" { default = "*" }
        resource "aws_iam_policy" "p" {
          policy = <<-POLICY
            {"Statement": [{"Effect": "Allow", "Action": "${var.a}", "Resource":
              ["${aws_iam_role.x.arn}", "${var.r}", "${aws_s3_bucket.b.arn}/*"]}]}
          POLICY
        }
    """))
    assert statement.actions[0].data == "*"
    assert statement.actions[0].origins == ("variable a",)
    plain, variable, mixed = statement.resources
    assert plain.is_reference
    assert variable.is_unresolved
    assert mixed.is_unresolved and mixed.literals() == ("/*",)


def test_policy_document_in_another_file_with_source_documents():
    result = tf(
        'resource "aws_iam_role_policy" "p" {\n  role = "r"\n'
        "  policy = data.aws_iam_policy_document.outer.json\n}",
        documents="""
            data "aws_iam_policy_document" "inner" {
              statement {
                effect    = "Deny"
                actions   = ["*"]
                resources = ["*"]
              }
            }
            data "aws_iam_policy_document" "outer" {
              source_policy_documents = [data.aws_iam_policy_document.inner.json]
              statement {
                actions   = ["s3:*"]
                resources = ["*"]
              }
            }
        """,
    )
    [policy] = by_address(result)["aws_iam_role_policy.p"].fields["policies"]
    assert [(s.effect.data, s.actions[0].data) for s in policy.statements] == [
        ("Deny", "*"), ("Allow", "s3:*"),
    ]
    # Reported where the policy is used.
    assert policy.statements[0].at == ("main.tf", 3)


@pytest.mark.parametrize("policy", [
    'file("policy.json")', "var.p", '"not json"',
    'jsonencode({ Statement = var.p })', 'var.p ? "{}" : "{}"',
])
def test_unreadable_policy_is_unknown_not_empty(policy):
    result = tf(f'variable "p" {{}}\nresource "aws_iam_policy" "p" {{\n policy = {policy}\n}}')
    [document] = by_address(result)["aws_iam_policy.p"].fields["policies"]
    assert document.unknowns and document.unknowns[0].is_unresolved


def test_inline_role_policies_in_both_formats():
    terraform = tf("""
        resource "aws_iam_role" "r" {
          inline_policy {
            name   = "a"
            policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
          }
        }
    """)
    template = cfn("""
        Resources:
          R:
            Type: AWS::IAM::Role
            Properties:
              Policies:
                - PolicyName: a
                  PolicyDocument:
                    Statement: {Effect: Allow, Action: "*", Resource: "*"}
    """)
    for statement in (only_statement(terraform, "aws_iam_role.r"), only_statement(template, "R")):
        assert statement.actions[0].data == statement.resources[0].data == "*"
