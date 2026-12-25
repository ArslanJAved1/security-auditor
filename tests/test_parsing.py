"""Requirements 6-7, line numbers, format equivalence and hostile input."""

from pathlib import Path

import pytest

from app.parsers import parse_files
from tests.helpers import by_address, cfn, parse, tf

SAMPLES = Path(__file__).parent.parent / "samples"


def sample(name: str):
    folder = SAMPLES / name
    files = {p.name: p.read_bytes() for p in folder.iterdir()}
    return parse_files(files)


# --- requirement 6 ---


def test_each_module_gives_a_warning_even_with_no_resources():
    result = tf('module "a" {\n  source = "./a"\n}\n\nmodule "b" {\n  source = "x/y"\n}\n')
    assert result.resources == []
    assert [(w.code, w.file, w.line) for w in result.warnings] == [
        ("module_not_followed", "main.tf", 1), ("module_not_followed", "main.tf", 5),
    ]
    assert '"a"' in result.warnings[0].message and '"b"' in result.warnings[1].message


def test_warning_does_not_repeat_credentials_in_a_module_source():
    result = tf('module "a" {\n  source = "git::https://u:hunter2@example.com/x"\n}')
    assert "hunter2" not in result.warnings[0].message


def test_cloudformation_parts_that_are_not_followed_give_warnings():
    result = cfn("""
        Transform: AWS::Serverless-2016-10-31
        Resources:
          Nested:
            Type: AWS::CloudFormation::Stack
          Fn::ForEach::Topics: [T, [a], {}]
    """)
    assert [(w.code, w.line) for w in result.warnings] == [
        ("transform_not_applied", 2), ("nested_stack_not_followed", 4),
        ("loop_not_expanded", 6),
    ]


# --- requirement 7 ---

GOOD_TF = 'resource "aws_ebs_volume" "ok" {\n  size = 1\n}\n'
GOOD_CFN = "Resources:\n  Ok:\n    Type: AWS::EC2::Volume\n"


@pytest.mark.parametrize(("name", "content", "line"), [
    ("bad.tf", b'resource "a" "b" {\n  x = 1\n  !!\n}\n', 3),
    ("bad.tf", b'resource "a" "b" {\n  x = 1\n', 3),
    ("bad.yaml", b"Resources:\n  A:\n    Type: [x\n  B: y\n", 4),
    ("bad.yml", b"Resources:\n  A: 1\n  A: 2\n", 3),
    ("bad.yaml", b"a: &x 1\nb: *x\n", 2),
    ("bad.yaml", b"Resources:\n  A: !!python/object/apply:os.system [id]\n", 2),
    ("bad.yaml", b"Resources:\n  A: \x07\n", 2),
    ("bad.json", b'{\n  "Resources": {\n    "A": }\n}\n', 3),
    ("bad.json", b'{"a": 1, "a": 2}', None),
    ("bad.json", b'{"a": NaN}', None),
    ("list.yaml", b"- 1\n", None),
    ("empty.yaml", b"", None),
    ("k8s.yaml", b"kind: Pod\n", None),
    ("latin.tf", b"# ok\n# \xff\n", 2),
    ("x.tf.json", b"{}", None),
    ("notes.txt", b"hello", None),
])
def test_bad_file_is_named_and_the_others_are_scanned(name, content, line):
    result = parse_files(
        {"a.tf": GOOD_TF.encode(), name: content, "z.yaml": GOOD_CFN.encode()}
    )
    assert [r.address for r in result.resources] == ["aws_ebs_volume.ok", "Ok"]
    [error] = result.errors
    assert (error.file, error.line) == (name, line)
    assert error.message


def test_error_messages_do_not_quote_the_source():
    result = parse({
        "a.tf": 'password = "hunter2" "hunter2"\n',
        "b.yaml": 'password: "hunter2" hunter2\n',
        "c.json": '{"password": "hunter2" "hunter2"}',
    })
    assert len(result.errors) == 3
    assert "hunter2" not in repr(result.errors)


def test_deep_nesting_does_not_crash():
    result = parse_files({
        "ok.tf": GOOD_TF.encode(),
        "deep.tf": b"locals {\n a = " + b"[" * 5000 + b"]" * 5000 + b"\n}\n",
        "deep.yaml": b"Resources: " + b"[" * 5000 + b"]" * 5000,
        "deep.json": b'{"Resources": ' + b"[" * 200_000 + b"]" * 200_000 + b"}",
    })
    assert [r.address for r in result.resources] == ["aws_ebs_volume.ok"]
    assert {e.file for e in result.errors} == {"deep.tf", "deep.yaml", "deep.json"}


def test_exponential_expansion_is_stopped():
    lines = ['locals {', '  a0 = ["x", "x"]']
    lines += [f"  a{i} = [local.a{i - 1}, local.a{i - 1}]" for i in range(1, 60)]
    source = "\n".join(lines) + '\n}\nresource "test_x" "y" {\n  v = local.a59\n}\n'
    result = parse({"bomb.tf": source})
    assert any(e.code == "too_complex" for e in result.errors)


def test_references_in_a_circle_are_unknown():
    result = tf('locals {\n  a = local.b\n  b = local.a\n}\nresource "test_x" "y" {\n  v = local.a\n}')
    assert by_address(result)["test_x.y"].attributes["v"].is_unresolved


def test_unpaired_surrogates_are_replaced():
    result = parse({"a.json": '{"Resources": {"A": {"Type": "T", "Properties": {"v": "\\ud800"}}}}'})
    by_address(result)["A"].attributes["v"].data.encode("utf-8")


# --- structure ---


def test_line_numbers():
    terraform = by_address(tf('\nresource "aws_ebs_volume" "v" {\n  size = 1\n  encrypted = false\n}'))
    [encrypted] = terraform["aws_ebs_volume.v"].fields["encrypted"]
    assert terraform["aws_ebs_volume.v"].at == ("main.tf", 2)
    assert encrypted.at == ("main.tf", 4)

    json_text = '{"Resources": {\n"V": {\n\t"Type": "AWS::EC2::Volume",\n"Properties": {\n"Encrypted": false}}}}'
    volume = by_address(parse({"t.json": json_text}))["V"]
    assert volume.at.line == 2
    assert volume.fields["encrypted"][0].at.line == 5


def test_yaml_dates_stay_text():
    result = cfn("Resources: {A: {Type: T, Properties: {Version: 2012-10-17}}}")
    assert by_address(result)["A"].attributes["Version"].data == "2012-10-17"


def test_no_value_removes_a_setting():
    result = cfn("Resources: {V: {Type: 'AWS::EC2::Volume', Properties: {Encrypted: !Ref 'AWS::NoValue'}}}")
    assert by_address(result)["V"].fields["encrypted"][0].is_absent


def test_unknown_booleans_and_ports_stay_unknown():
    result = by_address(tf("""
        variable "e" {}
        resource "aws_db_instance" "d" {
          storage_encrypted   = var.e
          publicly_accessible = "true"
        }
    """))["aws_db_instance.d"]
    assert result.fields["storage_encrypted"].is_unresolved
    assert result.fields["publicly_accessible"].data is True


def test_encryption_of_cluster_members_belongs_to_the_cluster():
    result = by_address(cfn("""
        Resources:
          C: {Type: "AWS::RDS::DBCluster", Properties: {StorageEncrypted: true}}
          I: {Type: "AWS::RDS::DBInstance", Properties: {DBClusterIdentifier: !Ref C}}
    """))
    assert set(result["C"].fields) == {"storage_encrypted", "backup_days", "deletion_protection"}
    assert set(result["I"].fields) == {"publicly_accessible"}


def test_secret_locations_outside_resources_are_kept():
    result = tf("""
        provider "aws" { secret_key = "abc" }
        variable "p" { default = "def" }
        module "m" {
          source   = "./m"
          password = "ghi"
        }
    """)
    literals = {c.address: c.attributes for c in result.config}
    assert literals["provider.aws"]["secret_key"].data == "abc"
    assert literals["variable.p"]["default"].data == "def"
    assert literals["module.m"]["password"].data == "ghi"


# --- both formats, one model ---


def facts(result) -> dict:
    """Security facts by kind, without names, formats or locations."""
    def show(value):
        if value.is_absent:
            return False
        return value.data if value.is_known else value.unknown.kind.value

    found: dict = {}
    for resource in result.resources:
        f = resource.fields
        match resource.kind:
            case "s3_bucket":
                block = f["public_access_block"]
                fact = (show(f["acl"]), show(f["versioning"]),
                        {k: show(v) for k, v in block.items()})
            case "security_group":
                # -1 means all ports, whether or not ports are also written.
                fact = sorted(
                    (r.protocol.data,
                     *((0, 0) if r.protocol.data == "-1" else (r.from_port.data, r.to_port.data)),
                     show(c), bool(c.origins))
                    for r in f["rules"] for c in r.cidrs
                )
            case "iam_policy":
                fact = [(show(s.effect), [show(a) for a in s.actions], [show(r) for r in s.resources])
                        for p in f["policies"] for s in p.statements]
            case "rds_instance":
                # A missing backup period means 0 days in Terraform and 1 in CloudFormation.
                written = {"backup_retention_period", "BackupRetentionPeriod"} & resource.attributes.keys()
                fact = {k: show(v) for k, v in f.items() if k != "backup_days" or written}
            case "ebs_volume":
                fact = [show(v) for v in f["encrypted"]]
            case _:
                continue
        found.setdefault(resource.kind, []).append(fact)
    return {kind: sorted(group, key=repr) for kind, group in found.items()}


@pytest.mark.parametrize("level", ["secure", "insecure"])
def test_samples_give_equivalent_resources_in_both_formats(level):
    terraform, template = sample(f"terraform/{level}"), sample(f"cloudformation/{level}")
    assert terraform.errors == template.errors == []
    assert facts(terraform) == facts(template)
    assert set(facts(terraform)) == {
        "s3_bucket", "security_group", "iam_policy", "rds_instance", "ebs_volume",
    }


def test_sample_passwords():
    for name, address, key in (
        ("terraform", "aws_db_instance.main", "password"),
        ("cloudformation", "Database", "MasterUserPassword"),
    ):
        insecure = by_address(sample(f"{name}/insecure"))[address].attributes[key]
        secure = by_address(sample(f"{name}/secure"))[address].attributes[key]
        assert insecure.data == "NotARealPassword-123"
        assert secure.is_reference
