"""Instance metadata rule."""

from app.core.resources import Resource
from app.rules.base import (
    PASSED, Outcome, Rule, Severity, Status, defaults_note, describe, having,
)


def check_metadata(resource: Resource) -> list[Outcome]:
    tokens = resource.fields["metadata"]["tokens"]
    endpoint = resource.fields["metadata"]["endpoint"]
    if str(endpoint.data).lower() == "disabled" or str(tokens.data).lower() == "required":
        return [PASSED]
    unknown = [v for v in (tokens, endpoint) if v.unknown]
    if unknown:
        reasons = ", ".join(dict.fromkeys(describe(v) for v in unknown))
        return [
            Outcome(
                Status.UNKNOWN, unknown[0].at,
                "Whether IMDSv2 is required could not be determined.",
                f"The metadata options depend on {reasons}.",
            )
        ]
    state = "is not set" if tokens.is_absent else "does not require a token"
    return [
        Outcome(
            Status.FAIL, tokens.at, "IMDSv2 is not required.",
            f"The setting for metadata tokens {state}.{defaults_note(tokens, endpoint)}",
        )
    ]


IMDS_V2 = Rule(
    "GR-15", "IMDSv2 not required", Severity.MEDIUM,
    "A flaw in a web application can be used to steal the instance's credentials.",
    'Set http_tokens (HttpTokens) to "required" in the metadata options.',
    having("ebs_volume", "metadata"), check_metadata,
)
