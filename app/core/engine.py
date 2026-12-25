"""Files in, findings and a score out."""

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from app.core.logs import log_safely
from app.core.resources import Issue, ParseResult
from app.core.scoring import RiskScore, score
from app.parsers import parse_files
from app.rules import RULES
from app.rules.base import Outcome, Rule, Status

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str  # "fail" or "unknown"
    file: str
    line: int | None
    resource: str
    message: str
    evidence: str
    remediation: str


@dataclass(frozen=True)
class AuditResult:
    parsed: ParseResult
    findings: list[Finding]
    passed: int  # checks that were made and found nothing
    risk: RiskScore


def _check(rule: Rule, target) -> list[Outcome]:
    try:
        return list(rule.check(target))
    except Exception as exc:
        # One surprising resource must not lose the rest, or look like a pass.
        log_safely(logger, f"Rule {rule.id} failed", exc)
        return [
            Outcome(
                Status.UNKNOWN, target.at, "This check could not be completed.",
                "The auditor had an internal error on this resource.",
            )
        ]


def audit(
    files: dict[str, bytes], warnings: Sequence[Issue] = (), errors: Sequence[Issue] = ()
) -> AuditResult:
    """Warnings and errors from reading the upload count as gaps in the score."""
    parsed = parse_files(files)
    parsed.warnings[:0] = warnings
    parsed.errors[:0] = errors
    findings: list[Finding] = []
    failed = []
    passed = 0
    for rule in RULES:
        seen: dict[str, set] = {}
        for target in rule.targets(parsed):
            outcomes = _check(rule, target)
            problems = [o for o in outcomes if o.status is not Status.PASS]
            passed += bool(outcomes) and not problems
            marks = seen.setdefault(target.scope, set())
            kind, _, name = target.address.partition(".")
            own = {f"variable {name}", f"parameter {name}"}
            is_config = kind in ("variable", "locals", "Parameters", "Mappings")
            for outcome in problems:
                if is_config and marks & (outcome.marks | own):
                    continue  # already reported where it is used
                marks |= outcome.marks
                if outcome.status is Status.FAIL:
                    failed.append(rule.severity)
                at = outcome.at or target.at
                findings.append(
                    Finding(
                        rule.id, rule.title, rule.severity.value, outcome.status.value,
                        at.file, at.line, target.address, outcome.message,
                        outcome.evidence, rule.remediation,
                    )
                )
    # The same upload always gives the same order: by rule, failures first.
    findings.sort(
        key=lambda f: (f.rule_id, f.status != "fail", f.file, f.line or 0, f.resource)
    )
    risk = score(
        failed,
        unknown=len(findings) - len(failed),
        not_followed=len(parsed.warnings),
        unread=len(parsed.errors),
        resources=len(parsed.resources),
    )
    return AuditResult(parsed, findings, passed, risk)
