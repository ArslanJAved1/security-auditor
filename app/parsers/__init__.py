"""Entry point: uploaded files in, one normalized result out."""

from app.core import modules
from app.core.normalize import normalize
from app.core.resources import Issue, ParseResult
from app.core.values import Budget, EvaluationLimit
from app.parsers.cloudformation import parse_cloudformation
from app.parsers.terraform import parse_terraform

TERRAFORM_SUFFIXES = (".tf",)
CLOUDFORMATION_SUFFIXES = (".yaml", ".yml", ".json")


def parse_files(files: dict[str, bytes]) -> ParseResult:
    """Parse every file it can. A file it cannot read becomes an error, by name."""
    result = ParseResult()
    terraform: dict[str, str] = {}
    cloudformation: dict[str, str] = {}
    for name, content in files.items():
        lowered = name.lower()
        if lowered.endswith(TERRAFORM_SUFFIXES):
            target = terraform
        elif lowered.endswith(CLOUDFORMATION_SUFFIXES):
            target = cloudformation
        else:
            message = "Only .tf, .yaml, .yml and .json files are supported."
            result.errors.append(Issue("unsupported_format", name, None, message))
            continue
        try:
            target[name] = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            line = content.count(b"\n", 0, exc.start) + 1
            message = "The file is not UTF-8 text."
            result.errors.append(Issue("not_text", name, line, message))

    for parse, group in (
        (parse_terraform, terraform), (parse_cloudformation, cloudformation),
    ):
        # Generous for real files, finite for ones built to expand forever.
        budget = Budget(200_000 + 10 * sum(map(len, group.values())))
        resources, config, warnings, errors, read = parse(group, budget)
        result.files_read += read
        result.config += config
        result.warnings += warnings
        result.errors += errors
        try:
            left = Budget(budget.left + 200_000)
            made = [
                resource for call in config if modules.supported(call.type)
                for resource in modules.convert(call, left)
            ]
            result.resources += normalize(resources, left, made)
        except (EvaluationLimit, RecursionError):
            for name in group:
                message = "Too complex to evaluate; its resources were not checked."
                result.errors.append(Issue("too_complex", name, None, message))
    return result
