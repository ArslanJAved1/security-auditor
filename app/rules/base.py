"""What a rule is, and the wording every rule shares."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from app.core.resources import ParseResult, RawResource, Resource
from app.core.values import Location, Value, to_text


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Status(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Outcome:
    status: Status
    at: Location | None = None
    message: str = ""
    evidence: str = ""
    address: str | None = None  # when it differs from the resource checked
    # In memory only: recognises one secret seen in two places.
    marks: frozenset = field(default=frozenset(), repr=False)


PASSED = Outcome(Status.PASS)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    rationale: str
    remediation: str
    targets: Callable[[ParseResult], Iterable[Resource | RawResource]]
    # No outcome at all means the rule does not apply.
    check: Callable[[Resource | RawResource], Iterable[Outcome]]


def having(kind: str, field_name: str) -> Callable[[ParseResult], list[Resource]]:
    def targets(result: ParseResult) -> list[Resource]:
        return [r for r in result.resources if r.kind == kind and field_name in r.fields]

    return targets


def defaults_note(*values: Value) -> str:
    """Says so when a result relies on defaults, which a deployment can override."""
    origins = list(dict.fromkeys(o for v in values for o in v.origins))
    return f" Relies on the default of {', '.join(origins)}." if origins else ""


def describe(value: Value) -> str:
    """For values that are never secret, such as ports and address ranges."""
    if value.is_absent:
        return "not set"
    return value.unknown.reason if value.unknown else to_text(value.data)


def merge(outcomes: list[Outcome]) -> list[Outcome]:
    """One outcome per resource: a failure outranks unknowns, which outrank a pass."""
    for status in (Status.FAIL, Status.UNKNOWN):
        chosen = [o for o in outcomes if o.status is status]
        if not chosen:
            continue
        evidence = list(dict.fromkeys(o.evidence for o in chosen))
        if status is Status.FAIL:
            unknown = [o.evidence for o in outcomes if o.status is Status.UNKNOWN]
            evidence += [f"Also not known: {e}" for e in dict.fromkeys(unknown)]
        return [Outcome(status, chosen[0].at, chosen[0].message, " ".join(evidence))]
    return [PASSED] if outcomes else []


def must_be(value: Value, wanted: bool, setting: str, message: str) -> Outcome:
    """Checks one on/off setting. An absent setting is off."""
    if value.unknown:
        evidence = f"{setting} depends on {describe(value)}."
        return Outcome(Status.UNKNOWN, value.at, f"{setting} could not be determined.", evidence)
    if bool(value.data) is wanted:
        return PASSED
    state = "is not set" if value.is_absent else f"is {'on' if value.data else 'off'}"
    return Outcome(Status.FAIL, value.at, message, f"{setting} {state}.{defaults_note(value)}")


def switch(field_name: str, setting: str, message: str, wanted: bool = True):
    """A check of one on/off field."""

    def check(resource: Resource) -> list[Outcome]:
        return [must_be(resource.fields[field_name], wanted, setting, message)]

    return check


def could_be_star(value: Value) -> bool | None:
    """Is this "*"? None when it cannot be known.

    Text mixing literals and references is judged by its literal parts:
    "${bucket.arn}/*" can never equal "*".
    """
    if value.is_known:
        return str(value.data).strip() in ("*", "*:*", "**")
    if value.is_absent or value.is_reference:
        return False
    template = value.unknown.template
    if template:
        if any(isinstance(p, str) and p.strip("*: ") for p in template):
            return False
        if any(isinstance(p, Value) and p.is_reference for p in template):
            return False  # a reference is never empty, and never "*"
    return None


def any_star(values: list[Value]) -> tuple[bool | None, list[Value]]:
    """Whether any value is "*", and the values that decide it."""
    for wanted in (True, None):
        found = [v for v in values if could_be_star(v) is wanted]
        if found:
            return wanted, found
    return False, []
