"""The secrets rule: requirements 1-3, 10 and 11."""

import json

import pytest

from tests.helpers import audit_cfn, audit_tf, statuses

SECRET = "S3cr3t-Value-9"
TF = 'variable "none" {}\nresource "test_x" "y" {\n  %s\n}\n'
CFN = """Parameters:
  None: {Type: String}
Resources:
  Ref: {Type: "AWS::IAM::Role"}
  X:
    Type: Test::X::Y
    Properties: %s
"""


def in_tf(setting):
    return statuses(audit_tf(TF % setting, "GR-07"))


def in_cfn(properties):
    return statuses(audit_cfn(CFN % properties, "GR-07"))


# --- requirement 1 ---

KINDS = [("${random_password.p.result}", []), ("${var.none}", ["unknown"]), (SECRET, ["fail"])]


@pytest.mark.parametrize(("value", "expected"), KINDS)
def test_inside_json_and_heredocs(value, expected):
    heredoc = 'text = <<-EOT\n    {"db": [{"username": "app", "password": "%s"}]}\n  EOT' % value
    assert in_tf(heredoc) == expected
    quoted = r'text = "{\"password\": \"%s\"}"' % value
    assert in_tf(quoted) == expected
    encoded = 'text = jsonencode([{ name = "DB_PASSWORD", value = "%s" }])' % value
    assert in_tf(encoded) == expected
    script = "user_data = <<-EOT\n    #!/bin/sh\n    export DB_PASSWORD=%s\n    run\n  EOT" % value
    assert in_tf(script) == expected
    yaml = "user_data = <<-EOT\n    db:\n      password: %s\n  EOT" % value
    assert in_tf(yaml) == expected


@pytest.mark.parametrize(("value", "expected"), [
    ("${Ref.Arn}", []), ("${None}", ["unknown"]), (SECRET, ["fail"]),
])
def test_inside_sub(value, expected):
    assert in_cfn("{Text: !Sub '{\"password\": \"%s\"}'}" % value) == expected
    assert in_cfn("{Text: !Sub 'export DB_PASSWORD=%s'}" % value) == expected
    assert in_cfn("{Password: !Sub '%s'}" % value) == expected


# --- requirement 2 ---


@pytest.mark.parametrize("name", ['"/prod/db/password"', '"/${var.none}/db/password"', '"db_pass"'])
def test_ssm_parameter_named_like_a_secret(name):
    source = 'variable "none" {}\nresource "aws_ssm_parameter" "p" {\n  name = %s\n  value = "%s"\n}'
    assert statuses(audit_tf(source % (name, SECRET), "GR-07")) == ["fail"]


def test_ssm_parameters_in_general():
    source = 'resource "aws_ssm_parameter" "p" {\n  name = "/app/x"\n  type = "%s"\n  value = "%s"\n}'
    assert statuses(audit_tf(source % ("String", SECRET), "GR-07")) == []
    assert statuses(audit_tf(source % ("SecureString", SECRET), "GR-07")) == ["fail"]
    assert in_cfn("{Name: /prod/db/password, Value: hunter2}") == ["fail"]


@pytest.mark.parametrize("key", [
    "password", "db_pass", "DB_PASS", "dbPass", "MasterUserPassword", "auth_token", "api_key",
    "apiKey", "secret_string", "SECRET_KEY_BASE", "client_secret", "pwd", "password_wo",
    "AWS_SECRET_ACCESS_KEY", "dbpassword",
])
def test_names_that_hold_secrets(key):
    assert in_tf(f'{key} = "{SECRET}"') == ["fail"]


@pytest.mark.parametrize("key", [
    "password_length", "secret_arn", "secret_id", "secret_name", "token_type", "kms_key_id",
    "key_name", "bypass", "compass", "http_tokens", "public_key", "username", "tokenizer",
])
def test_names_that_do_not(key):
    assert in_tf(f'{key} = "something-else"') == []


@pytest.mark.parametrize("text", [
    f"Server=db;User Id=sa;Password={SECRET};",
    f"Server=db;User Id=sa;Pwd={SECRET}",
    "Server=db;Password=my long pass;Timeout=5",
    "Server=db;Password=my.pass.word;Timeout=5",  # not mistaken for code
    "Server=db;Password=$ecret-9;Timeout=5",  # nor for a shell variable
    f"postgres://user:{SECRET}@host/db",
    f"mysql --user=root --password={SECRET}",
    f"mysql --password {SECRET}",
])
def test_one_line_connection_strings(text):
    assert in_tf(f'connection = "{text}"') == ["fail"]
    assert in_cfn(f"{{Connection: '{text}'}}") == ["fail"]


@pytest.mark.parametrize("password", ["12345678", "01234567", "0"])
def test_numeric_cloudformation_passwords(password):
    assert in_cfn(f"{{MasterUserPassword: {password}}}") == ["fail"]


# Joined, so that secret scanners do not take these made-up keys for real ones.
@pytest.mark.parametrize("text", [
    "-----BEGIN RSA PRIVATE KEY-----abc", "AKIA" + "IOSFODNN7ABCDEFG", "ghp_" + "a1" * 18,
])
def test_well_known_tokens_anywhere(text):
    assert in_tf(f'anything = "{text}"') == ["fail"]
    assert in_tf(f'anything = "x-${{var.none}}-{text}"'.replace("}-", "} ")) == ["fail"]


def test_secrets_outside_resources():
    for source in (
        f'provider "x" {{\n  api_key = "{SECRET}"\n}}',
        f'variable "db_password" {{\n  default = "{SECRET}"\n}}',
        f'locals {{\n  db_password = "{SECRET}"\n}}',
        f'module "m" {{\n  source = "./m"\n  password = "{SECRET}"\n}}',
    ):
        assert statuses(audit_tf(source, "GR-07")) == ["fail"]
    source = f"Parameters: {{DbPassword: {{Type: String, Default: {SECRET}}}}}\nResources: {{}}"
    [finding] = audit_cfn(source, "GR-07")
    assert finding.resource == "Parameters.DbPassword"


def test_a_default_is_reported_once_where_it_is_used():
    source = (
        f'variable "db_password" {{\n  default = "{SECRET}"\n}}\n'
        'resource "aws_db_instance" "d" {\n  password = var.db_password\n}'
    )
    [finding] = audit_tf(source, "GR-07")
    assert (finding.resource, finding.line) == ("aws_db_instance.d", 5)


# --- requirement 3 ---


@pytest.mark.parametrize("value", [
    '"/argocd/github/api_key"', "true", '"false"', '"minutes"', '"days"', '"<API_TOKEN>"', '""',
    '"${DB_PASSWORD}"'.replace("$", "$$"), '"$DB_PASSWORD"', '"********"', '"REPLACE_ME"',
    '"your-token-here"', '"arn:aws:secretsmanager:us-east-1:1:secret:x"', "3600",
    '"/${var.none}/db/password"', "null",
])
def test_values_that_are_not_secrets(value):
    assert in_tf(f"refresh_token = {value}") == []


@pytest.mark.parametrize("value", [
    "wordpress", "password", "admin", "changeme", "123456",
    "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYzzzzzzzzzz", "/K7MDENGbPxRfiCYab12/xyz",
])
def test_weak_and_odd_passwords_still_fail(value):
    assert in_tf(f'password = "{value}"') == ["fail"]


CODE = """
    exports.handler = async (event) => {
      const params = { Token: event.resultToken, Password: process.env.DB_PASSWORD };
      const token = getToken(event);
      if (token == "x") return;
      %s
    };
"""


def test_code_in_zipfile():
    source = (
        "Resources:\n  F:\n    Type: AWS::Lambda::Function\n    Properties:\n"
        "      Code:\n        ZipFile: |\n" + "\n".join("      " + l for l in CODE.splitlines())
    )
    assert statuses(audit_cfn(source % "", "GR-07")) == []
    assert statuses(audit_cfn(source % f'const password = "{SECRET}";', "GR-07")) == ["fail"]
    one_line = "{Code: {ZipFile: 'return { Token: event.resultToken };'}}"
    assert in_cfn(one_line) == []


def test_ordinary_text_is_not_flagged():
    assert in_tf('description = "Password: must be 12 characters; token=required"') == []
    assert in_tf('text = "Rotate the password every month"') == []
    assert in_tf('url = "https://example.com:8443/token"') == []
    assert in_tf("user_data = <<-EOT\n    TOKEN=$(curl -s http://x)\n    PASSWORD=$TOKEN\n  EOT") == []


# --- requirement 11 ---


@pytest.mark.parametrize(("text", "expected"), [
    ("postgres://user:${random_password.db.result}@host", []),
    ("postgres://user:Secret123@${aws_db_instance.db.address}", ["fail"]),
    ("postgres://user:${var.none}@host", ["unknown"]),
    ("postgres://user:Secret123@${var.none}", ["fail"]),
    ("Server=${aws_db_instance.db.address};Password=Secret123;", ["fail"]),
    ("Server=${aws_db_instance.db.address};Password=${random_password.db.result};", []),
])
def test_mixed_text_is_judged_by_its_literal_parts(text, expected):
    assert in_tf(f'url = "{text}"') == expected


def test_mixed_text_in_a_password_setting():
    assert in_tf('password = "Secret123${aws_db_instance.db.address}"') == ["fail"]
    assert in_tf('password = "pre-${random_password.db.result}"') == []


# --- requirement 10 ---

PLACES = [
    f'password = "{SECRET}"',
    f'password = "{SECRET}${{var.none}}"',
    f'password = var.none ? "{SECRET}" : "x"',
    f'password = lower("{SECRET}")',
    f'text = "Password={SECRET};"',
    f'text = "x://u:{SECRET}@${{var.none}}"',
    f'text = jsonencode({{ password = "{SECRET}" }})',
    f'text = "{{\\"password\\": \\"{SECRET}\\", broken"',
    f'"{SECRET}" = {{ password = "{SECRET}" }}',
    f'item {{\n    name  = "{SECRET}-password"\n    value = "{SECRET}"\n  }}',
    f'engine = "{SECRET}"\n  cidr_blocks = ["{SECRET}"]',
]


@pytest.mark.parametrize("place", PLACES)
def test_no_part_of_a_secret_is_in_findings_errors_or_logs(place, caplog):
    from app.core.engine import audit

    result = audit({"a.tf": (TF % place).encode()})
    shown = json.dumps([vars(f) for f in result.findings]) + repr(result.risk)
    shown += repr(result.parsed.errors) + repr(result.parsed.warnings) + caplog.text
    for start in range(len(SECRET) - 3):
        assert SECRET[start : start + 4].lower() not in shown.lower()


def test_other_rules_do_not_quote_a_misplaced_secret():
    source = f"""
        resource "aws_security_group" "g" {{
          ingress {{
            protocol    = "tcp"
            from_port   = 22
            to_port     = 22
            cidr_blocks = ["{SECRET}"]
          }}
        }}
    """
    [finding] = audit_tf(source)
    assert finding.status == "unknown" and SECRET not in repr(finding)


# --- text that is only partly readable must not hide a secret ---


@pytest.mark.parametrize("setting", [
    'text = <<-EOT\n    [{"port": ${var.none}, "env": [{"name": "DB_PASSWORD", "value": "%s"}]}]\n  EOT',
    'text = base64encode("export DB_PASSWORD=%s")',
    'text = base64encode(jsonencode({ password = "%s" }))',
    'text = merge({ DB_PASS = "%s" }, var.none)',
    "text = <<-EOT\n    %%{ if var.none }\n    export DB_PASSWORD=%s\n    %%{ endif }\n  EOT",
    'text = var.none ? "Server=x;Password=%s;" : null',
    'text = trimspace("postgres://u:%s@host")',
])
def test_partly_readable_text(setting):
    assert in_tf(setting % SECRET) == ["fail"]


def test_partly_readable_text_without_a_secret():
    assert in_tf('text = base64encode("export DB_PASSWORD=${random_password.p.result}")') == []
    assert in_tf('text = merge({ a = "b" }, var.none)') == []
    assert in_tf('text = file("secrets/db_password")') == []
