"""Requirements 1-3: two kinds of unknown, and where defaults came from."""

import pytest

from tests.helpers import cfn_value, tf_value

VARIABLES = """
variable "none" {}
variable "open" { default = "*" }
variable "nothing" { default = null }
variable "ports" { default = [22, 80] }
"""
PARAMETERS = """
  Role:
    Type: AWS::IAM::Role
  Lookup:
    Type: Custom::Lookup
Parameters:
  None:
    Type: String
  Open:
    Type: String
    Default: "*"
  Cidrs:
    Type: CommaDelimitedList
    Default: 10.0.0.0/8, 0.0.0.0/0
  FromSsm:
    Type: AWS::SSM::Parameter::Value<String>
    Default: /app/password
Conditions:
  Prod: !Equals [a, b]
Mappings:
  Env:
    prod:
      Action: "*"
"""


@pytest.mark.parametrize("expression", [
    "aws_iam_role.x.arn",
    "random_password.x.result",
    '"${aws_iam_role.x.arn}"',
    "(aws_iam_role.x.arn)",
    "aws_iam_role.x[0].arn",
    'aws_iam_role.x["a"].arn',
    "aws_iam_role.x[*].arn",
    "data.aws_caller_identity.current.account_id",
    "var.none ? aws_iam_role.a.arn : aws_iam_role.b.arn",
])
def test_terraform_plain_reference(expression):
    assert tf_value(expression, VARIABLES).is_reference


@pytest.mark.parametrize("expression", [
    "var.none",
    "var.not_declared",
    "local.not_declared",
    "module.m.secret",
    "each.value",
    "data.terraform_remote_state.x.outputs.y",
    'var.none ? "*" : aws_iam_role.x.arn',
    'true ? aws_iam_role.x.arn : "*"',
    'file("secret.txt")',
    'lower("*")',
    "join(\"\", [aws_iam_role.x.arn])",
    "[for a in var.none : a][0]",
    "1 + 1",
    '"prefix-${var.none}"',
    '"user:hunter2@${aws_db_instance.x.endpoint}"',
    '"%{ if var.none }*%{ endif }"',
])
def test_terraform_could_be_anything(expression):
    value = tf_value(expression, VARIABLES)
    assert value.is_unresolved
    assert not value.is_reference


@pytest.mark.parametrize("expression", [
    "!Ref Role", "!GetAtt Role.Arn", "{'Fn::GetAtt': [Role, Arn]}",
    '!Sub "${Role.Arn}"', '!Sub "${Role}"', "!Ref AWS::AccountId",
    '"{{resolve:secretsmanager:db:SecretString:password}}"',
    '!Sub "{{resolve:secretsmanager:${Role}:SecretString:password}}"',
    "!If [Prod, !Ref Role, !GetAtt Role.Arn]",
])
def test_cloudformation_plain_reference(expression):
    assert cfn_value(expression, PARAMETERS).is_reference


@pytest.mark.parametrize("expression", [
    "!Ref None", "!Ref NotDeclared", '!Sub "${None}"', '!Sub "${NotDeclared.Arn}"',
    "!Ref FromSsm",
    "!GetAtt Lookup.Password",
    '!If [Prod, "*", !Ref Role]',
    "!FindInMap [Env, !Ref None, Action]",
    "!FindInMap [Env, staging, Action]",
    "!ImportValue shared",
    "!GetAZs us-east-1",
    '!Sub "user:hunter2@${Role}"',
    '"{{resolve:ssm:/app/password}}"',
])
def test_cloudformation_could_be_anything(expression):
    value = cfn_value(expression, PARAMETERS)
    assert value.is_unresolved
    assert not value.is_reference


def test_possible_literals_are_kept_for_the_rules():
    assert "*" in tf_value('var.none ? "*" : aws_x.y.z', VARIABLES).literals()
    assert "hunter2" in tf_value('lower("hunter2")').literals()
    assert "*" in cfn_value("!FindInMap [Env, !Ref None, Action]", PARAMETERS).literals()
    assert "user:hunter2@" in cfn_value('!Sub "user:hunter2@${Role}"', PARAMETERS).literals()


def test_resolvable_find_in_map_is_known():
    assert cfn_value("!FindInMap [Env, prod, Action]", PARAMETERS).data == "*"


def test_reference_to_a_literal_setting_is_that_literal():
    """aws_ssm_parameter.p.value is not safe when the files say what it is."""
    extra = 'resource "aws_ssm_parameter" "p" { value = "hunter2" }'
    assert tf_value("aws_ssm_parameter.p.value", extra).data == "hunter2"
    extra = 'variable "v" {}\nresource "aws_ssm_parameter" "p" { value = var.v }'
    assert tf_value("aws_ssm_parameter.p.value", extra).is_unresolved


def test_terraform_default_is_used_and_remembered():
    value = tf_value("var.open", VARIABLES)
    assert (value.data, value.origins) == ("*", ("variable open",))
    literal = tf_value('"*"')
    assert (literal.data, literal.origins) == ("*", ())


def test_default_is_remembered_through_locals_text_and_lists():
    extra = VARIABLES + 'locals { a = "x${var.open}" }'
    value = tf_value("local.a", extra)
    assert (value.data, value.origins) == ("x*", ("variable open",))
    ports = tf_value("var.ports", VARIABLES)
    assert [(p.data, p.origins) for p in ports] == [
        (22, ("variable ports",)), (80, ("variable ports",)),
    ]


def test_null_default_means_not_set():
    assert tf_value("var.nothing", VARIABLES).is_absent


def test_cloudformation_default_is_used_and_remembered():
    value = cfn_value("!Ref Open", PARAMETERS)
    assert (value.data, value.origins) == ("*", ("parameter Open",))
    value = cfn_value('!Sub "a${Open}"', PARAMETERS)
    assert (value.data, value.origins) == ("a*", ("parameter Open",))
    cidrs = cfn_value("!Ref Cidrs", PARAMETERS)
    assert [c.data for c in cidrs] == ["10.0.0.0/8", "0.0.0.0/0"]
    assert cidrs[1].origins == ("parameter Cidrs",)


def test_cloudformation_text_functions():
    assert cfn_value('!Join ["-", [a, b]]').data == "a-b"
    assert cfn_value('!Sub "${!Keep}-x"').data == "${Keep}-x"
    assert cfn_value('!Sub ["${A}-x", {A: b}]').data == "b-x"
    assert cfn_value("!Select [1, [a, b]]").data == "b"


def test_reasons_never_contain_source_text():
    for expression in ('lower("hunter2")', 'var.none ? "hunter2" : "b"'):
        assert "hunter2" not in tf_value(expression, VARIABLES).unknown.reason


def test_reference_into_a_nested_block_is_followed():
    extra = """
        resource "test_z" "z" {
          settings {
            v = "*"
          }
        }
    """
    assert tf_value("test_z.z.settings[0].v", extra).data == "*"


@pytest.mark.parametrize("expression", [
    'aws_cloudformation_stack.s.outputs["Password"]',
    "data.aws_cloudformation_stack.s.outputs.Password",
    "data.tfe_outputs.o.values.password",
])
def test_outputs_of_other_stacks_could_be_anything(expression):
    assert tf_value(expression).is_unresolved
