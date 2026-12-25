"""Issues found after Milestone 3."""

import pytest

from tests.helpers import audit_cfn, audit_tf, statuses, tf_value

TF = 'variable "none" {}\nresource "test_x" "y" {\n  %s\n}\n'


def secrets(setting):
    return statuses(audit_tf(TF % setting, "GR-07"))


# --- 1. not hardcoded secrets ---


def test_parameter_labels_are_not_secrets():
    source = """
        Metadata:
          AWS::CloudFormation::Interface:
            ParameterGroups:
              - Label: {default: Database password}
                Parameters: [DBPassword]
            ParameterLabels:
              DBPassword:
                default: DB Master Password
          %s
        Resources: {}
    """
    assert audit_cfn(source % "Other: {a: b}", "GR-07") == []
    assert statuses(audit_cfn(source % "Other: {DBPassword: wordpress}", "GR-07")) == ["fail"]


def test_kubernetes_quotas_are_not_secrets():
    assert secrets('hard = {\n    pods = "10"\n    secrets = "20"\n    "count/secrets" = 20\n  }') == []
    assert secrets('secrets = "wordpress"') == ["fail"]
    assert secrets('password = "20"') == ["fail"]


@pytest.mark.parametrize("name", [
    "prod/db/credentials", "admin/db_password", "$slack-token", "NO_TOKEN",
    "${var.none}/db/password",
])
def test_names_that_point_to_a_secret(name):
    assert secrets(f'token = "{name}"') == []
    assert secrets(f'password = "{name}"') == []


@pytest.mark.parametrize("password", [
    "wordpress", "secretpassword", "abc/def/Gh1", "db_password", "$ecret1", "$ecret-9",
    "Token/9xQ", "NOTOKEN",
])
def test_real_passwords_still_fail(password):
    assert secrets(f'password = "{password}"') == ["fail"]


@pytest.mark.parametrize("description", [
    "Name of the secret", "The name of the Secrets Manager secret holding the password",
    "Key in the secret that has the password", "The key of the Kubernetes secret",
    "Secret name for the database",
])
def test_variable_described_as_the_name_of_a_secret(description):
    variable = f'variable "db_password" {{\n  description = "{description}"\n  default = "app-db"\n}}\n'
    use = 'resource "test_x" "y" {\n  password = %s\n}'
    assert audit_tf(variable, "GR-07") == []
    assert audit_tf(variable + use % "var.db_password", "GR-07") == []
    # Only the name itself is excused, not what is added to it.
    assert statuses(audit_tf(variable + use % '"Secret123${var.db_password}"', "GR-07")) == ["fail"]
    parameter = f"""
        Parameters:
          DbPassword: {{Type: String, Description: "{description}", Default: app-db}}
        Resources:
          X: {{Type: T, Properties: {{Password: !Ref DbPassword}}}}
    """
    assert audit_cfn(parameter, "GR-07") == []


@pytest.mark.parametrize("description", [
    "Database password", "Secret key for the API", "The API key", "Name of the user and password",
    "Secret access key of the secret service",
])
def test_other_descriptions_do_not_excuse_a_default(description):
    source = f'variable "db_password" {{\n  description = "{description}"\n  default = "wordpress"\n}}'
    assert statuses(audit_tf(source, "GR-07")) == ["fail"]


def script(line):
    return f"user_data = <<-EOT\n    #!/bin/sh\n    {line}\n  EOT"


@pytest.mark.parametrize("line", [
    "mysql --password $(command)", "mysql --password $(aws ssm get-parameter --name x)",
    'mysql --password "$(aws ssm get --name "x")"', "mysql --password=$(command)",
    "mysql --password `command`", "mysql --password $DB_PASSWORD",
    "password = '#{$conf['password']}'", "mysql --password '#{$conf['password']}'",
])
def test_substitutions_are_not_secrets(line):
    assert secrets(script(line)) == []


def test_substitutions_as_whole_values():
    assert secrets("password = \"'#{$conf['password']}'\"") == []
    assert secrets('password = "$(command)"') == []
    assert secrets('password = "#{x}Secret9"') == ["fail"]
    assert secrets(script("mysql --password 'wordpress'")) == ["fail"]


# --- 2. shell passwords with dots ---


@pytest.mark.parametrize("line", [
    "export DB_PASSWORD=hunter22.Prod.x9", "DB_PASSWORD=hunter22.Prod.x9",
    "DB_PASSWORD=my.pass.word ./run", "docker run -e DB_PASSWORD=hunter22.Prod.x9 app",
    "mysql --password=hunter22.Prod.x9", "x=1; export DB_PASSWORD=hunter22.Prod.x9",
    "password: hunter22.Prod.x9",
])
def test_unquoted_passwords_with_dots(line):
    found = audit_tf(TF % script(line), "GR-07")
    assert statuses(found) == ["fail"]
    assert "Prod" not in repr(found) and "my.pass" not in repr(found)


@pytest.mark.parametrize("line", [
    "connect(password=config.password)", "password = settings.db.password",
    "password=getpass.getpass()", "password=config.password", "Token: event.resultToken",
])
def test_code_in_a_script_is_not_a_password(line):
    assert secrets(script(line)) == []


# --- 3. AdministratorAccess ---

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
ATTACHMENTS = [
    ("aws_iam_role_policy_attachment", "policy_arn = {}"),
    ("aws_iam_user_policy_attachment", "policy_arn = {}"),
    ("aws_iam_group_policy_attachment", "policy_arn = {}"),
    ("aws_iam_policy_attachment", "policy_arn = {}"),
    ("aws_iam_role", "managed_policy_arns = [aws_iam_policy.x.arn, {}]"),
    ("aws_iam_role_policy_attachments_exclusive", "policy_arns = [{}]"),
    ("aws_ssoadmin_managed_policy_attachment", "managed_policy_arn = {}"),
]


def attach(kind, setting, arn, extra=""):
    source = f'variable "v" {{}}\nresource "{kind}" "a" {{\n  {setting.format(arn)}\n}}\n{extra}'
    return statuses(audit_tf(source, "GR-05"))


@pytest.mark.parametrize(("kind", "setting"), ATTACHMENTS)
def test_terraform_administrator_access(kind, setting):
    assert attach(kind, setting, f'"{ADMIN}"') == ["fail"]
    assert attach(kind, setting, '"arn:${data.aws_partition.c.partition}:iam::aws:policy/AdministratorAccess"') == ["fail"]
    assert attach(kind, setting, f'"{ADMIN}-Amplify"') == []
    assert attach(kind, setting, '"arn:aws:iam::123456789012:policy/AdministratorAccess"') == []
    assert attach(kind, setting, "aws_iam_policy.mine.arn") == []
    assert attach(kind, setting, "var.v") == ["unknown"]
    assert attach(kind, setting, '"arn:aws:iam::aws:policy/${var.v}"') == ["unknown"]
    assert attach(kind, setting, '"arn:aws:iam::aws:policy/service-role/${var.v}"') == []


def test_administrator_access_by_other_routes():
    kind, setting = ATTACHMENTS[0]
    data = 'data "aws_iam_policy" "p" {\n  name = "%s"\n}'
    arn = "data.aws_iam_policy.p.arn"
    assert attach(kind, setting, arn, data % "AdministratorAccess") == ["fail"]
    assert attach(kind, setting, arn, data % "ReadOnlyAccess") == []
    for_each = 'for_each = toset(["%s", "arn:aws:iam::aws:policy/ReadOnlyAccess"])\n  policy_arn = {}'
    assert attach(kind, for_each % ADMIN, "each.value") == ["fail"]
    assert attach(kind, for_each % (ADMIN + "-Amplify"), "each.value") == []
    assert attach(kind, setting, f'var.v ? "{ADMIN}" : null') == ["unknown"]


def test_administrator_access_from_a_default_says_so():
    [finding] = audit_tf(
        f'variable "arn" {{\n  default = "{ADMIN}"\n}}\n'
        'resource "aws_iam_user_policy_attachment" "a" {\n  policy_arn = var.arn\n}', "GR-05",
    )
    assert "Relies on the default of variable arn." in finding.evidence


@pytest.mark.parametrize("kind", ["AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"])
def test_cloudformation_administrator_access(kind):
    source = "Parameters: {P: {Type: String}}\nResources: {R: {Type: '%s', Properties: {ManagedPolicyArns: [%s]}}}"

    def run(arn):
        return statuses(audit_cfn(source % (kind, arn), "GR-05"))

    assert run(f"'{ADMIN}'") == ["fail"]
    assert run("!Sub 'arn:${AWS::Partition}:iam::aws:policy/AdministratorAccess'") == ["fail"]
    assert run("!Join [':', [arn, !Ref 'AWS::Partition', 'iam::aws:policy/AdministratorAccess']]") == ["fail"]
    assert run(f"'{ADMIN}-Amplify'") == []
    assert run("!Ref P") == ["unknown"]


# --- 4. empty string in a conditional ---


def test_empty_string_in_a_conditional():
    assert secrets('password = var.none ? random_password.p.result : ""') == []
    assert secrets('password = var.none ? "" : null') == []
    assert secrets('password = var.none ? (var.none ? "" : aws_a.b.c) : null') == []
    assert secrets('password = var.none ? "" : var.none') == ["unknown"]
    assert secrets('password = var.none ? "" : "wordpress"') == ["unknown"]
    source = (
        "Resources: {R: {Type: T}, X: {Type: T, Properties: "
        "{Password: !If [C, !GetAtt R.V, '']}}}"
    )
    assert audit_cfn(source, "GR-07") == []


def test_empty_string_is_special_for_the_secrets_rule_only():
    assert tf_value('var.x ? aws_a.b.c : ""').is_unresolved


# --- 5. functions that pass a reference through ---

REF = "random_password.p.result"


@pytest.mark.parametrize("expression", [
    f"one({REF})", "one(random_password.p[*].result)", f"one([{REF}])",
    f"try({REF}, null)", f'try({REF}, "")', f"try({REF}, aws_a.b.c)",
    f'coalesce("", null, {REF})', f"element([{REF}, aws_a.b.c], 1)",
    "element(random_password.p[*].result, count.index)", "element(random_password.p[*].result, var.none)",
    f"nonsensitive({REF})", f'nonsensitive(try(one({REF}), ""))',
])
def test_functions_of_references_are_references(expression):
    assert tf_value(expression).is_reference
    assert secrets(f"password = {expression}") == []


@pytest.mark.parametrize(("expression", "expected"), [
    (f'try({REF}, "wordpress")', "unknown"), (f'coalesce({REF}, "wordpress")', "unknown"),
    ('one(["wordpress"])', "unknown"), (f'element([{REF}, "wordpress"], 0)', "unknown"),
    (f"try({REF}, var.none)", "unknown"), ("element(var.none, 0)", "unknown"),
    ('nonsensitive("wordpress")', "fail"), (f"lower({REF})", "unknown"),
])
def test_functions_with_a_literal_or_variable_do_not_pass(expression, expected):
    assert not tf_value(expression).is_reference
    assert secrets(f"password = {expression}") == [expected]


def test_single_quotes_make_a_dollar_literal_in_a_shell():
    assert secrets(script("mysql --password '$ecret-9'")) == ["fail"]
    assert secrets(script('mysql --password "$db_pw"')) == []


def test_messages_are_written_correctly():
    """Every message the rule cases can produce, in both formats."""
    import re

    from tests import test_rules, test_rules_11_to_20 as second, test_rules_21_to_30 as third

    sets = (test_rules, second, third)

    messages = {f.message for cases in sets for _, source, _ in cases.TERRAFORM for f in audit_tf(source)}
    messages |= {f.message for cases in sets for _, source, _ in cases.CLOUDFORMATION for f in audit_cfn(source)}
    assert "Whether SSH (port 22) is open to the internet could not be determined." in messages
    assert "Whether RDP (port 3389) is open to the internet could not be determined." in messages
    assert "Whether all ports are open to the internet could not be determined." in messages
    for message in messages:
        assert message[0].isupper() and message.endswith("."), message
        assert not re.search(r"\b[a-z]+[A-Z]", message), message  # sSH, rDP
