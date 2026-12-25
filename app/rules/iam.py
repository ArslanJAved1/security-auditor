"""IAM rules: full access, whole services, and who may assume a role."""

import re
from collections.abc import Iterable
from fnmatch import fnmatchcase

from app.core.policies import flatten
from app.core.resources import PolicyDocument, Resource, Statement
from app.core.values import Block, Tree, Value, leaves
from app.rules.base import (
    PASSED, Outcome, Rule, Severity, Status, any_star, defaults_note, describe, having, merge,
)

UNCLEAR = "The policy could not be fully determined."


def _all_but(statement: Statement) -> Outcome | None:
    """Allowing everything except a list may give nearly full access."""
    every_action, actions = any_star(statement.actions)
    every_resource, resources = any_star(statement.resources)
    if statement.not_actions and every_resource is not False:
        listed, deciding = statement.not_actions, resources
        why = "NotAction allows every action that it does not list"
        allowed = 'every action that NotAction does not list, on Resource "*"'
    elif statement.not_resources and every_action is not False:
        listed, deciding = statement.not_resources, actions
        why = "NotResource allows every resource that it does not list"
        allowed = 'Action "*" on every resource that NotResource does not list'
    else:
        return None
    if any_star(listed)[0]:
        return None  # it lists everything, so nothing is allowed
    unknown = [v for v in (statement.effect, *deciding, *listed) if v.is_unresolved]
    if unknown:
        reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
        evidence = f"What the statement allows depends on {reasons}."
    else:
        limited = " A condition limits when it applies." if statement.has_condition else ""
        evidence = (
            f"A statement allows {allowed}.{limited}"
            f"{defaults_note(statement.effect, *deciding, *listed)}"
        )
    return Outcome(
        Status.UNKNOWN, statement.at,
        f"The policy may give very wide access, because {why}.", evidence,
    )


def _policy(policy: PolicyDocument) -> Iterable[Outcome]:
    for unknown in policy.unknowns:
        evidence = f"The policy depends on {describe(unknown)}."
        yield Outcome(Status.UNKNOWN, unknown.at, UNCLEAR, evidence)
    for statement in policy.statements:
        if statement.effect.is_known and statement.effect.data != "Allow":
            continue
        action, actions = any_star(statement.actions)
        resource, resources = any_star(statement.resources)
        if action is False or resource is False:
            if outcome := _all_but(statement):
                yield outcome
            continue
        deciding = [statement.effect, *actions, *resources]
        unknown = [v for v in deciding if v.unknown]
        if unknown:
            reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
            evidence = f"The effect, action or resource depends on {reasons}."
            yield Outcome(Status.UNKNOWN, statement.at, UNCLEAR, evidence)
            continue
        limited = " A condition limits when it applies." if statement.has_condition else ""
        yield Outcome(
            Status.FAIL, statement.at, "The policy grants full administrator access.",
            f'A statement allows Action "*" on Resource "*".{limited}{defaults_note(*deciding)}',
        )


# Any partition (aws, aws-cn...), but only AWS's own policy of exactly this name.
ADMIN_ARN = re.compile(r"arn:[^:]*:iam::aws:policy/AdministratorAccess")


def _attached(arn: Value) -> Outcome:
    failed = Outcome(
        Status.FAIL, arn.at, "Full administrator access is attached.",
        f"The AWS managed policy AdministratorAccess is attached.{defaults_note(arn)}",
    )
    if arn.is_known:
        return failed if ADMIN_ARN.fullmatch(str(arn.data).strip()) else PASSED
    if arn.is_absent or arn.is_reference:
        return PASSED
    unknown = arn.unknown
    if unknown.template:
        # Any text for the unknown pieces: can the whole still be the ARN?
        shape = "".join(p if isinstance(p, str) else "\0" for p in unknown.template)
        if ADMIN_ARN.fullmatch(shape):
            return failed  # only the partition is unknown
        pieces = [p for p in shape.split("\0") if p]
        pattern = ".*".join(re.escape(p) for p in shape.split("\0"))
        if pieces and not re.fullmatch(pattern, "arn:aws:iam::aws:policy/AdministratorAccess"):
            return PASSED
    elif unknown.reason.startswith("each "):
        # for_each uses every one of its values, so what is listed is attached.
        if any(ADMIN_ARN.fullmatch(c) for c in unknown.candidates):
            return failed
        if unknown.candidates and all(c.startswith("arn:") for c in unknown.candidates):
            return PASSED
    return Outcome(
        Status.UNKNOWN, arn.at, "Which policy is attached could not be determined.",
        f"The policy ARN depends on {describe(arn)}.",
    )


def check_admin_policy(resource: Resource) -> list[Outcome]:
    policies, attached = resource.fields["policies"], resource.fields["attached"]
    outcomes = [outcome for policy in policies for outcome in _policy(policy)]
    outcomes += [_attached(arn) for arn in attached]
    return merge([PASSED, *outcomes]) if policies or attached else []


IAM_ADMIN = Rule(
    "GR-05", "IAM policy with full access", Severity.CRITICAL,
    "Whoever holds this policy, or steals its credentials, controls the whole account.",
    "List only the actions and resources that are needed, and attach no "
    "AdministratorAccess policy.",
    having("iam_policy", "policies"), check_admin_policy,
)


# --- whole services -------------------------------------------------------


def _whole_service(action: Value) -> bool | None:
    """Is this every action of one service, such as "s3:*"? None if unclear."""
    if action.is_known:
        return bool(re.fullmatch(r"[\w-]+:\*+", str(action.data).strip()))
    if action.is_absent or action.is_reference:
        return False
    if not action.unknown.template:
        return None
    shape = "".join(p if isinstance(p, str) else "\0" for p in action.unknown.template)
    if re.fullmatch(r"[\w\0-]+:\*+", shape):
        return True  # whichever service it is
    return None if re.fullmatch(r"[\w\0-]+(:[*\0]*)?", shape) else False


def _service_policy(policy: PolicyDocument) -> Iterable[Outcome]:
    for unknown in policy.unknowns:
        evidence = f"The policy depends on {describe(unknown)}."
        yield Outcome(Status.UNKNOWN, unknown.at, UNCLEAR, evidence)
    for statement in policy.statements:
        if statement.effect.is_known and statement.effect.data != "Allow":
            continue
        resource, resources = any_star(statement.resources)
        whole = [a for a in statement.actions if _whole_service(a)]
        actions = whole or [a for a in statement.actions if _whole_service(a) is None]
        if resource is False or not actions:
            continue
        unknown = [v for v in (statement.effect, *resources) if v.unknown]
        if not whole:
            unknown += actions
        if unknown:
            reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
            evidence = f"The effect, action or resource depends on {reasons}."
            yield Outcome(Status.UNKNOWN, statement.at, UNCLEAR, evidence)
            continue
        names = ", ".join(
            f'"{a.data}"' if a.is_known else describe(a) for a in actions[:10]
        )
        limited = " A condition limits when it applies." if statement.has_condition else ""
        yield Outcome(
            Status.FAIL, statement.at, "The policy grants every action of a service.",
            f'A statement allows Action {names} on Resource "*".{limited}'
            f"{defaults_note(statement.effect, *actions, *resources)}",
        )


def check_service_wildcard(resource: Resource) -> list[Outcome]:
    if any(o.status is Status.FAIL for o in check_admin_policy(resource)):
        return []  # reported once, as full access
    policies = resource.fields["policies"]
    outcomes = [outcome for policy in policies for outcome in _service_policy(policy)]
    return merge([PASSED, *outcomes]) if policies else []


# --- trust policies -------------------------------------------------------

# Conditions on who is calling. Others may limit too, but are not judged.
CALLER_IDS = {
    "aws:principalorgid", "aws:principalaccount", "aws:sourceaccount", "aws:sourceorgid",
}
CALLER_ARNS = {"aws:principalarn", "aws:sourcearn"}
MUST_MATCH = {"stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike"}


def _tests(condition: Tree | None) -> Iterable[tuple[str, str, Tree]]:
    """Operator, key and values, from either way of writing a condition."""
    for item in flatten(condition):
        if not isinstance(item, Block):
            continue
        if "test" in item:  # aws_iam_policy_document
            names = [item.get(k) for k in ("test", "variable")]
            if all(isinstance(n, Value) and n.is_known for n in names):
                yield str(names[0].data), str(names[1].data), item.get("values", [])
            continue
        for operator, keys in item.items():
            for key, wanted in keys.items() if isinstance(keys, Block) else ():
                yield operator, key, wanted


def names_source(arn: Value) -> bool:
    """Is this ARN one resource, or resources of one account?

    A bucket's ARN has no account number, but bucket names are unique in the world.
    """
    if not arn.is_known:
        return arn.is_reference
    parts = str(arn.data).split(":", 5)
    if len(parts) < 6:
        return False
    service, account, name = parts[2], parts[4], parts[5]
    if account.isdigit():
        return True
    if service == "s3" and account in ("", "*"):
        name = name.split("/")[0]
    elif account or re.search(r"[*?]", service):
        return False
    return bool(name) and not re.search(r"[*?]", name)


def _names_someone(key: str, wanted: Value) -> bool:
    """Does this value stand for particular callers, not for anyone?"""
    if wanted.is_reference:
        return True
    if not wanted.is_known:
        return False
    text = str(wanted.data)
    if key in CALLER_ARNS:
        parts = text.split(":")
        return len(parts) > 5 and parts[4].isdigit()  # one account
    return bool(text) and not re.search(r"[*?]", text)


def limits_callers(condition: Tree | None, resource_policy: bool = False) -> bool:
    """Does a condition allow only particular callers?

    The policy of a topic or queue has two more ways to do so: the owner of the
    source, and the ARN of a source without an account number.
    """
    keys = CALLER_IDS | CALLER_ARNS | ({"aws:sourceowner"} if resource_policy else set())
    for operator, key, wanted in _tests(condition):
        key = key.lower()
        found = list(leaves(wanted))
        if operator.lower() not in MUST_MATCH or key not in keys or not found:
            continue
        if resource_policy and key == "aws:sourcearn":
            limited = all(names_source(v) for v in found)
        else:
            limited = all(_names_someone(key, v) for v in found)
        if limited:
            return True
    return False


def _lets_assume(statement: Statement) -> bool | None:
    if not statement.actions:
        return True  # everything except what NotAction lists
    known = [str(a.data).lower().strip() for a in statement.actions if a.is_known]
    if any(a.startswith("sts:assumerole") or fnmatchcase("sts:assumerole", a) for a in known):
        return True
    return None if len(known) < len(statement.actions) else False


def _trust(policy: PolicyDocument) -> Iterable[Outcome]:
    unclear = "Who may assume the role could not be fully determined."
    for unknown in policy.unknowns:
        evidence = f"The trust policy depends on {describe(unknown)}."
        yield Outcome(Status.UNKNOWN, unknown.at, unclear, evidence)
    for statement in policy.statements:
        if statement.effect.is_known and statement.effect.data != "Allow":
            continue
        anyone, deciding = any_star(statement.principals)
        if statement.has_not_principal:
            anyone = True  # everyone except those listed
        assume = _lets_assume(statement)
        if anyone is False or assume is False or limits_callers(statement.condition):
            continue
        unknown = [v for v in (statement.effect, *deciding) if v.unknown]
        if assume is None:
            unknown += [a for a in statement.actions if a.unknown]
        if unknown:
            reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
            evidence = f"The principal, effect or action depends on {reasons}."
            yield Outcome(Status.UNKNOWN, statement.at, unclear, evidence)
        elif statement.has_condition:
            evidence = "The trust policy allows everyone, limited by a condition that is not evaluated."
            yield Outcome(Status.UNKNOWN, statement.at, unclear, evidence)
        else:
            evidence = f"The trust policy allows everyone.{defaults_note(*deciding)}"
            yield Outcome(
                Status.FAIL, statement.at, "Anyone with an AWS account can assume the role.",
                evidence,
            )


def check_trust(resource: Resource) -> list[Outcome]:
    policies = resource.fields["trust"]
    outcomes = [outcome for policy in policies for outcome in _trust(policy)]
    return merge([PASSED, *outcomes]) if policies else []


IAM_SERVICE = Rule(
    "GR-13", "IAM policy with a whole-service wildcard", Severity.HIGH,
    "One stolen credential can read, change and delete everything in that service.",
    "List only the actions that are needed, and name the resources they apply to.",
    having("iam_policy", "policies"), check_service_wildcard,
)
IAM_TRUST = Rule(
    "GR-14", "Role that anyone can assume", Severity.CRITICAL,
    "Any AWS account in the world can take on the role and use its permissions.",
    "Name the accounts, roles or services that may assume the role, or limit it to your "
    "organization with aws:PrincipalOrgID.",
    having("iam_policy", "trust"), check_trust,
)
