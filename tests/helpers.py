from textwrap import dedent

from app.core.engine import audit
from app.parsers import parse_files


def parse(files: dict[str, str]):
    return parse_files({name: dedent(text).encode() for name, text in files.items()})


def tf(text: str, **more: str):
    """Parse main.tf, plus extra files given as name="..." for name.tf."""
    files = {"main.tf": text, **{f"{name}.tf": body for name, body in more.items()}}
    result = parse(files)
    assert result.errors == []
    return result


def cfn(text: str):
    result = parse({"template.yaml": text})
    assert result.errors == []
    return result


def by_address(result) -> dict:
    return {r.address: r for r in result.resources}


def tf_value(expression: str, extra: str = ""):
    """Evaluate one Terraform expression, as the setting x.y.v."""
    result = tf(f'resource "test_x" "y" {{\n  v = {expression}\n}}\n{dedent(extra)}')
    return by_address(result)["test_x.y"].attributes["v"]


def cfn_value(expression: str, extra: str = ""):
    """Evaluate one CloudFormation expression, as property V of X."""
    result = cfn(
        "Resources:\n  X:\n    Type: Test::X::Y\n    Properties:\n"
        f"      V: {expression}\n{dedent(extra)}"
    )
    return by_address(result)["X"].attributes["V"]


def audit_tf(text: str, rule: str | None = None):
    """Findings of an audit of one Terraform file, optionally for one rule."""
    return _findings({"main.tf": text}, rule)


def audit_cfn(text: str, rule: str | None = None):
    return _findings({"template.yaml": text}, rule)


def _findings(files: dict[str, str], rule: str | None):
    result = audit({name: dedent(text).encode() for name, text in files.items()})
    assert result.parsed.errors == []
    return [f for f in result.findings if rule in (None, f.rule_id)]


def statuses(findings) -> list[str]:
    return [f.status for f in findings]
