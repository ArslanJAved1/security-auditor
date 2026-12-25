"""Lambda, SNS, SQS, load balancer and CloudFront rules."""

from collections.abc import Iterable
from fnmatch import fnmatchcase

from app.core.resources import ParseResult, PolicyDocument, Resource
from app.core.values import Value
from app.rules.base import (
    PASSED, Outcome, Rule, Severity, Status, any_star, could_be_star, defaults_note, describe,
    having, merge,
)
from app.rules.iam import limits_callers, names_source


def check_permission(resource: Resource) -> list[Outcome]:
    f = resource.fields
    principal, action, arn = f["principal"], f["action"], f["source_arn"]
    anyone = could_be_star(principal)
    invokes = action.unknown is not None or any(
        fnmatchcase(name, str(action.data).lower())
        for name in ("lambda:invokefunction", "lambda:invokefunctionurl")
    )
    if anyone is False or not invokes:
        return [PASSED]
    if names_source(arn) or any(v.is_known or v.is_reference for v in f["source_ids"]):
        return [PASSED]
    unknown = [v for v in (principal, action, arn, *f["source_ids"]) if v.unknown]
    reasons = [describe(v) for v in unknown]
    if arn.is_known:
        reasons.append("a source ARN that does not name one source")
    if reasons:
        return [
            Outcome(
                Status.UNKNOWN, (unknown or [arn])[0].at,
                "Who can invoke the function could not be determined.",
                f"The permission depends on {', '.join(dict.fromkeys(reasons))}.",
            )
        ]
    return [
        Outcome(
            Status.FAIL, principal.at, "Anyone can invoke the function.",
            f"The permission allows everyone, with no source or organization set."
            f"{defaults_note(principal, action)}",
        )
    ]


def check_url(resource: Resource) -> list[Outcome]:
    kind = resource.fields["authentication"]
    if kind.is_known and str(kind.data).upper() != "NONE":
        return [PASSED]
    if kind.is_known:
        evidence = f"The authentication type is NONE.{defaults_note(kind)}"
        message = "Anyone who knows the function's address can call it."
        return [Outcome(Status.FAIL, kind.at, message, evidence)]
    reason = "a required setting that is missing" if kind.is_absent else describe(kind)
    return [
        Outcome(
            Status.UNKNOWN, kind.at,
            "Whether the function's address needs authentication could not be determined.",
            f"The authentication type depends on {reason}.",
        )
    ]


def _policy(policy: PolicyDocument) -> Iterable[Outcome]:
    unclear = "Who may use the topic or queue could not be fully determined."
    for unknown in policy.unknowns:
        evidence = f"The policy depends on {describe(unknown)}."
        yield Outcome(Status.UNKNOWN, unknown.at, unclear, evidence)
    for statement in policy.statements:
        if statement.effect.is_known and statement.effect.data != "Allow":
            continue
        anyone, deciding = any_star(statement.principals)
        if statement.has_not_principal:
            anyone = True  # everyone except those listed
        if anyone is False or limits_callers(statement.condition, resource_policy=True):
            continue
        unknown = [v for v in (statement.effect, *deciding) if v.unknown]
        if unknown:
            reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
            evidence = f"The principal or effect depends on {reasons}."
            yield Outcome(Status.UNKNOWN, statement.at, unclear, evidence)
        elif statement.has_condition:
            evidence = "The policy allows everyone, limited by a condition that is not evaluated."
            yield Outcome(Status.UNKNOWN, statement.at, unclear, evidence)
        else:
            evidence = f"The policy allows everyone.{defaults_note(*deciding)}"
            message = "Anyone with an AWS account can use the topic or queue."
            yield Outcome(Status.FAIL, statement.at, message, evidence)


def check_messaging(resource: Resource) -> list[Outcome]:
    policies = resource.fields["policies"]
    outcomes = [outcome for policy in policies for outcome in _policy(policy)]
    return merge([PASSED, *outcomes]) if policies else []


def _classic(protocol: Value) -> Outcome:
    """One listener of a classic load balancer, which has no redirects."""
    if not protocol.is_known:
        reason = "a required setting that is missing" if protocol.is_absent else describe(protocol)
        return Outcome(
            Status.UNKNOWN, protocol.at,
            "Whether the load balancer uses plain HTTP could not be determined.",
            f"The protocol of a listener depends on {reason}.",
        )
    if str(protocol.data).upper() != "HTTP":
        return PASSED
    return Outcome(
        Status.FAIL, protocol.at, "The load balancer accepts plain HTTP.",
        "A listener uses HTTP, and a classic load balancer cannot redirect to HTTPS."
        f"{defaults_note(protocol)}",
    )


def check_listener(resource: Resource) -> list[Outcome]:
    if resource.kind == "classic_balancer":
        return merge([_classic(protocol) for protocol in resource.fields["protocols"]])
    protocol, redirects = resource.fields["protocol"], resource.fields["redirects"]
    if protocol.is_known and str(protocol.data).upper() != "HTTP":
        return [PASSED]
    if any(str(r.data).upper() == "HTTPS" for r in redirects if r.is_known):
        return [PASSED]
    unknown = [v for v in (protocol, *redirects) if v.unknown]
    if unknown:
        reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
        return [
            Outcome(
                Status.UNKNOWN, unknown[0].at,
                "Whether the listener uses plain HTTP could not be determined.",
                f"The listener depends on {reasons}.",
            )
        ]
    return [
        Outcome(
            Status.FAIL, protocol.at, "The listener accepts plain HTTP.",
            "The protocol is HTTP, and the default action does not redirect to HTTPS."
            f"{defaults_note(protocol, *redirects)}",
        )
    ]


def check_cloudfront(resource: Resource) -> list[Outcome]:
    outcomes = [PASSED]
    for index, policy in enumerate(resource.fields["behaviors"]):
        which = "default cache behavior" if index == 0 else f"cache behavior number {index}"
        if not policy.is_known:
            reason = "a required setting that is missing" if policy.is_absent else describe(policy)
            outcomes.append(
                Outcome(
                    Status.UNKNOWN, policy.at,
                    "Whether plain HTTP is allowed could not be determined.",
                    f"The {which} depends on {reason}.",
                )
            )
        elif str(policy.data).lower() == "allow-all":
            outcomes.append(
                Outcome(
                    Status.FAIL, policy.at, "Visitors can use plain HTTP.",
                    f"The {which} allows HTTP.{defaults_note(policy)}",
                )
            )
    return merge(outcomes)


def _listeners(result: ParseResult) -> list[Resource]:
    return having("listener", "protocol")(result) + having("classic_balancer", "protocols")(result)


LAMBDA_PUBLIC = Rule(
    "GR-26", "Lambda function that anyone can invoke", Severity.HIGH,
    "Strangers can run the function, use what it can access, and run up the bill.",
    "Name the account or service that may invoke it, or add source_arn (SourceArn), "
    "source_account (SourceAccount) or principal_org_id (PrincipalOrgID).",
    having("lambda_permission", "principal"), check_permission,
)
LAMBDA_URL = Rule(
    "GR-27", "Lambda URL without authentication", Severity.HIGH,
    "The function can be called by anyone on the internet who finds the address.",
    "Set authorization_type (AuthType) to AWS_IAM.",
    having("lambda_url", "authentication"), check_url,
)
MESSAGING_PUBLIC = Rule(
    "GR-28", "SNS topic or SQS queue open to everyone", Severity.HIGH,
    "Anyone with an AWS account may be able to read, send or delete messages.",
    "Name the accounts or services that need access, or add a condition such as "
    "aws:SourceArn or aws:PrincipalOrgID.",
    having("messaging", "policies"), check_messaging,
)
LISTENER_HTTP = Rule(
    "GR-29", "Load balancer uses plain HTTP", Severity.MEDIUM,
    "Anyone who can see the network traffic can read or change it, passwords included.",
    "Use an HTTPS listener, and make the HTTP listener redirect to HTTPS. A classic "
    "load balancer cannot redirect, so remove its HTTP listener.",
    _listeners, check_listener,
)
CLOUDFRONT_HTTP = Rule(
    "GR-30", "CloudFront allows plain HTTP", Severity.MEDIUM,
    "Anyone who can see the network traffic can read or change the pages visitors get.",
    "Set viewer_protocol_policy (ViewerProtocolPolicy) to redirect-to-https or https-only "
    "in every cache behavior.",
    having("cloudfront", "behaviors"), check_cloudfront,
)
