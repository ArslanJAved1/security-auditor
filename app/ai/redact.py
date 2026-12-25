"""Builds the data for an AI review: parsed settings, with anything private removed.

This runs in the scan process, so the server never holds an unredacted copy. Text
is sent only when it looks like a setting (one short word, such as "aws:kms" or
"10.0.0.0/8"). Everything else is replaced by "[removed]" or left out.
"""

import json
import math
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, fields, is_dataclass

from app.ai import MAX_CHARACTERS, MAX_FINDINGS
from app.core.engine import AuditResult, Finding
from app.core.resources import ParseResult, Resource
from app.core.values import (
    Block, Budget, Tree, Value, decode_json, leaves, mark_unknowns, to_text,
)
from app.rules.secrets import (
    CODE_KEYS, LONG_NAMES, NAME_KEYS, NOT_SECRET, PAIR_VALUES, PROSE_KEYS, SHORT_NAMES,
    STRONG, WORD, is_secret_text, secret_texts,
)

REMOVED = "[removed]"
UNREADABLE = "something that is not in the files"

# --- which settings are left out by name ----------------------------------

# Written for people, run as code, or filled with whatever the author likes.
FREE_TEXT = CODE_KEYS | PROSE_KEYS | {
    "tag", "tags", "tagsall", "environment", "environmentvariables", "variables", "metadata",
    "body", "content", "contentbase", "inline", "entrypoint", "template", "templatebody",
    "message", "documentation", "customdata", "parameters", "definition", "query", "payload",
    "data", "input", "provisioner", "connection", "notes", "label", "labels",
}
FREE_TEXT_ENDS = (
    "description", "comment", "comments", "script", "scripts", "command", "commands", "body",
    "message", "text", "note", "notes", "title", "subject", "reason", "summary", "instructions",
)
# These hold anything at all, so only plain switches are kept.
ANY_VALUE = PAIR_VALUES | {"default", "values"}
SWITCHES = {
    "true", "false", "on", "off", "0", "1", "yes", "no", "enabled", "disabled", "required",
    "optional",
}


def _compact(name: str) -> str:
    return re.sub(r"[^a-z]", "", name.lower())


def is_private_name(name: str) -> bool:
    """Wider than GR-07: a secret word anywhere in the name is enough."""
    compact = _compact(name)
    if compact in NOT_SECRET:
        return False
    words = {w.lower() for w in WORD.findall(name)}
    return bool(words & SHORT_NAMES) or any(
        n in compact for n in (*LONG_NAMES, "externalid")
    )


def _is_free_text(name: str) -> bool:
    compact = _compact(name)
    return (
        compact in FREE_TEXT or compact.startswith("userdata")
        or compact.endswith(FREE_TEXT_ENDS)
    )


# --- which text is left out by its look -----------------------------------

SETTING = re.compile(r"[A-Za-z0-9_.:/*?-]{0,200}", re.ASCII)
KEY = re.compile(r"[A-Za-z][\w.:/-]{0,100}", re.ASCII)
NAME = re.compile(r"[A-Za-z][\w.:/\[\]\"-]{0,200}", re.ASCII)
AWS_POLICY = re.compile(r"arn:aws[a-z-]*:iam::aws:policy/[\w/+.-]{1,128}", re.ASCII)
DIGIT_BESIDE_LETTER = re.compile(r"(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])")


def _looks_random(text: str) -> bool:
    """Keys and hashes. A false alarm only means that a setting is not sent."""
    for run in re.findall(r"[A-Za-z0-9]{16,}", text):
        has_digit = any(c.isdigit() for c in run)
        mixed = has_digit and any(c.islower() for c in run) and any(c.isupper() for c in run)
        if mixed or has_digit and len(run) >= 20 and not run.isdigit():
            return True
    return _is_jumbled(text)


def _is_jumbled(text: str) -> bool:
    mixed = any(c.islower() for c in text) and any(c.isupper() for c in text)
    return mixed and len(DIGIT_BESIDE_LETTER.findall(text)) >= 4


# Reasons are fixed phrases with a name in them. Any other wording came from the
# file, for example !Ref "some sentence".
PHRASES = set(
    "a an and the of or to from in at by is it its be not no on for with without where which "
    "whose that this than has have was were are as so because could one only yet between "
    "variable parameter local module function conditional default defaults declared decides "
    "decide decided depends dynamic block text includes value values reference references "
    "choice empty string set known read ssm secure secrets manager output outputs each count "
    "expanded path terraform setting settings expression evaluated template directive "
    "unreadable interpolation computed name names key structure structured inside expected "
    "true false whole number json policy object statements invalid statement rule snapshot "
    "source database encryption engine mode copied restored outside files missing group "
    "global datastore primary valkey aws network machine image account provider version kind "
    "determined protocol bucket fully refers itself resource resources data attribute "
    "follow followed inputs unknown for_each".split()
)


def _reason(text: str, hidden: "_Hidden") -> str:
    words = re.findall(r"[^\s,;:()]+(?:::?[^\s,;:()]+)*", text)
    names = [w for w in words if w.lower() not in PHRASES]
    if len(text) > 150 or len(names) > 2 or not all(hidden.allows_name(n) for n in names):
        return UNREADABLE
    return text


# --- secrets seen anywhere in the upload ----------------------------------


@dataclass
class _Hidden:
    """Texts and variables that must not be sent, wherever they turn up."""

    texts: set[str] = field(default_factory=set, repr=False)
    origins: set[str] = field(default_factory=set)
    _pieces: re.Pattern | None = field(default=None, repr=False)

    def close(self) -> None:
        long = sorted((t for t in self.texts if len(t) >= 4), key=len, reverse=True)
        self._pieces = re.compile("|".join(map(re.escape, long))) if long else None

    def _is_hidden(self, text: str) -> bool:
        return (
            text in self.texts or bool(STRONG.search(text))
            or bool(self._pieces and self._pieces.search(text))
        )

    def allows(self, text: str) -> bool:
        if self._is_hidden(text) or not SETTING.fullmatch(text):
            return False
        return bool(AWS_POLICY.fullmatch(text)) or not _looks_random(text)

    def allows_key(self, text: str) -> bool:
        return self.allows(text) and bool(KEY.fullmatch(text))

    def allows_name(self, text: str) -> bool:
        # Long names with a digit are normal, such as "WebServerSecurityGroup2".
        return bool(NAME.fullmatch(text)) and not self._is_hidden(text) and not _is_jumbled(text)


def _named_private(tree: Tree, private: bool = False) -> Iterator[str]:
    """Every literal under a private name."""
    if isinstance(tree, Value):
        yield from tree.literals() if private else ()
    elif isinstance(tree, dict):
        for name, child in tree.items():
            yield from _named_private(child, private or is_private_name(name))
    else:
        for child in tree:
            yield from _named_private(child, private)


def _find_hidden(parsed: ParseResult) -> _Hidden:
    hidden = _Hidden(secret_texts(parsed))
    found: list[str] = []
    for item in (*parsed.resources, *parsed.config):
        found += _named_private(item.attributes)
    for entry in parsed.config:
        kind = {"variable": "variable", "Parameters": "parameter"}.get(entry.type)
        if not kind:
            continue
        entries = (
            {entry.address.split(".", 1)[-1]: entry.attributes} if kind == "variable"
            else entry.attributes
        )
        for name, block in entries.items():
            if not isinstance(block, dict):
                continue
            flags = {_compact(k): v for k, v in block.items()}
            marked = any(
                isinstance(v, Value) and to_text(v.data).lower() == "true"
                for v in (flags.get("sensitive"), flags.get("noecho"))
            )
            if marked or is_private_name(name):
                hidden.origins.add(f"{kind} {name}")
                found += [t for v in leaves(flags.get("default", [])) for t in v.literals()]
    hidden.texts.update(t for t in found if is_secret_text(t))
    hidden.close()
    return hidden


# --- one resource ---------------------------------------------------------


class _Writer:
    def __init__(self, hidden: _Hidden) -> None:
        self.hidden = hidden
        # A resource this large would not fit in the request anyway.
        self.budget = Budget(20_000)

    def tree(self, tree: Tree, key: str = "", switch_only: bool = False):
        self.budget.spend()
        if isinstance(tree, list):
            return [self.tree(item, key, switch_only) for item in tree]
        if isinstance(tree, dict):
            return self._block(tree)
        return self._value(tree, key, switch_only)

    def _block(self, block: dict) -> dict:
        lowered = {name.lower() for name in block}
        is_pair = bool(lowered & set(NAME_KEYS)) and bool(lowered & PAIR_VALUES)
        private_pair = is_pair and any(
            is_private_name(text)
            for name, child in block.items() if name.lower() in NAME_KEYS
            for leaf in leaves(child) for text in leaf.literals()
        )
        result = {}
        for name, child in block.items():
            if not self.hidden.allows_key(name):
                continue
            if isinstance(child, Value) and child.is_absent:
                continue
            is_any = name.lower() in ANY_VALUE
            if is_private_name(name) or _is_free_text(name) or is_any and private_pair:
                result[name] = REMOVED
            else:
                result[name] = self.tree(child, name, switch_only=is_any)
        return result

    def _value(self, value: Value, key: str, switch_only: bool):
        if value.is_absent:
            return None
        if self.hidden.origins & set(value.origins):
            return REMOVED
        marked = mark_unknowns(value)
        if marked and marked[0].lstrip()[:1] in ("{", "["):
            decoded = decode_json(value, self.budget)
            return REMOVED if isinstance(decoded, Value) else self.tree(decoded, key, switch_only)
        if value.is_known:
            return self._literal(value.data, switch_only)
        result = {"unknown": _reason(value.unknown.reason, self.hidden)}
        texts = [self._literal(text, switch_only) for text in value.literals()]
        if texts:
            result["text_in_expression"] = list(dict.fromkeys(texts))
        return result

    def _literal(self, data, switch_only: bool):
        text = to_text(data)
        if isinstance(data, float) and not math.isfinite(data):
            return REMOVED
        if switch_only and text.lower() not in SWITCHES:
            return REMOVED
        return data if isinstance(data, bool) or self.hidden.allows(text) else REMOVED


# --- is the value of an unknown finding in the files? ---------------------


def _values(node) -> Iterator[Value]:
    """Every value in a resource's fields, and the pieces it is made of."""
    if isinstance(node, Value):
        yield node
        for piece in node.unknown.template if node.unknown else ():
            yield from _values(piece)
    elif isinstance(node, dict):
        for child in node.values():
            yield from _values(child)
    elif isinstance(node, (list, tuple)):
        for child in node:
            yield from _values(child)
    elif is_dataclass(node):
        for item in fields(node):
            yield from _values(getattr(node, item.name))


def _depends_on(finding: Finding, resource: Resource | None) -> tuple[list[str], bool]:
    """The reasons a finding names, and whether all of them are settled by the files.

    When in doubt the answer is no, which makes the review say "cannot tell".
    """
    if resource is None:
        return [], False
    found: dict[str, bool] = {}
    for value in _values([resource.attributes, resource.fields]):
        if value.unknown and value.unknown.reason in finding.evidence:
            reason = value.unknown.reason
            found[reason] = found.get(reason, True) and value.unknown.in_files
    if "NotAction does not list" in finding.evidence or "NotResource does not list" in finding.evidence:
        found["a policy statement"] = True  # all of it could be read
    if "condition that is not evaluated" in finding.evidence:
        conditions = [
            getattr(statement, "condition", None)
            for document in _documents(resource) for statement in document.statements
        ]
        settled = all(
            not v.unknown or v.unknown.in_files for v in _values([c for c in conditions if c])
        )
        found["a policy condition"] = bool(conditions) and settled
    return list(found), bool(found) and all(found.values())


def _documents(resource: Resource) -> list:
    single = resource.fields.get("trust")
    several = resource.fields.get("policies") or []
    return [d for d in (*several, single) if hasattr(d, "statements")]


# --- the request ----------------------------------------------------------


def _is_aws(resource: Resource) -> bool:
    return resource.type.startswith(("aws_", "AWS::")) or resource.address.startswith("module.")


def _find_resource(finding: Finding, resources: list[Resource]) -> int | None:
    """Findings carry a name, which can repeat in another folder or template."""
    named = [i for i, r in enumerate(resources) if r.address == finding.resource]
    folder = posixpath.dirname(finding.file)
    for same in (
        [i for i in named if resources[i].at.file == finding.file],
        [i for i in named if posixpath.dirname(resources[i].at.file) == folder],
        named,
    ):
        if len(same) == 1:
            return same[0]
    return None


def prepare(result: AuditResult) -> dict:
    """The data to send, and what the server needs to check the answer.

    ``findings`` and ``resources`` map the short ids in the data to what they
    stand for. Only ids in there can appear in a review.
    """
    parsed = result.parsed
    hidden = _find_hidden(parsed)
    resources = [r for r in parsed.resources if _is_aws(r)]
    modules = {(c.scope, c.address): c.attributes for c in parsed.config}
    unknown = [(i, f) for i, f in enumerate(result.findings) if f.status == "unknown"]
    chosen = [(i, f, _find_resource(f, resources)) for i, f in unknown[:MAX_FINDINGS]]

    # What the unknown findings are about goes first.
    first = list(dict.fromkeys(at for _, _, at in chosen if at is not None))
    order = first + [i for i in range(len(resources)) if i not in set(first)]
    room = MAX_CHARACTERS - 700 * len(chosen) - 100  # the findings are sent as well
    sent: list[dict] = []
    ids: dict[int, str] = {}
    unsafe = misses = 0
    for at in order:
        resource = resources[at]
        if not all(map(hidden.allows_name, (resource.address, resource.type))):
            unsafe += 1
            continue
        if misses >= 20:
            continue  # full
        settings = resource.attributes or modules.get((resource.scope, resource.address), Block(resource.at))
        entry = {"id": f"R{len(sent) + 1}", "name": resource.address, "type": resource.type}
        try:
            entry["settings"] = _Writer(hidden).tree(settings)
        except Exception:  # too large or too deep to be sent
            misses += 1
            continue
        size = len(_dump(entry)) + 1
        if size > room:
            misses += 1
            continue
        room -= size
        ids[at] = entry["id"]
        sent.append(entry)

    findings = []
    for number, (_, finding, at) in enumerate(chosen, 1):
        reasons, in_files = _depends_on(finding, None if at is None else resources[at])
        findings.append({
            "id": f"U{number}", "rule": finding.rule_id, "title": finding.title,
            "message": finding.message, "resource": ids.get(at),
            "depends_on": list(dict.fromkeys(_reason(r, hidden) for r in reasons))[:2],
            "value_in_files": in_files and at in ids,
        })
    return {
        "data": _dump({"resources": sent, "unknown_findings": findings}),
        "is_empty": not sent and not findings,
        "findings": {
            f["id"]: {"index": index, "in_files": f["value_in_files"]}
            for f, (index, _, _) in zip(findings, chosen)
        },
        "resources": {name: resources[at].address for at, name in ids.items()},
        "left_out": {
            "findings": len(unknown) - len(chosen),
            "resources": len(resources) - len(sent) - unsafe,
            "unsafe_resources": unsafe,
        },
    }


def _dump(data) -> str:
    return json.dumps(data, separators=(",", ":"))
