"""Hardcoded secrets.

No outcome ever contains a value, its length or any piece of it: only the name
of the setting that holds it.
"""

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from app.core.resources import ParseResult, RawResource, Resource
from app.core.values import (
    Block, Budget, Location, Tree, Value, decode_json, mark_unknowns, to_text, unmark,
)
from app.rules.base import PASSED, Outcome, Rule, Severity, Status, defaults_note

# --- which names hold secrets ---------------------------------------------

WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
# These end a name without changing what it holds: db_password_wo, SecretString.
FILLER = {"string", "value", "text", "plaintext", "plain", "wo", "literal", "base", "base64"}
SHORT_NAMES = {
    "pass", "pwd", "pw", "psk", "secret", "secrets", "token", "tokens",
    "credential", "credentials", "passwords",
}
LONG_NAMES = (
    "password", "passwd", "passphrase", "apikey", "secretkey", "accesskey", "privatekey",
    "authtoken", "accesstoken", "clientsecret", "encryptionkey", "signingkey", "accountkey",
    "authkey",
)
COUNTABLE = {"secrets", "tokens", "credentials"}
NOT_SECRET = {"httptokens"}  # instance metadata setting: "required" or "optional"


def is_sensitive(name: str) -> bool:
    words = [w.lower() for w in WORD.findall(name)]
    while len(words) > 1 and (words[-1].isdigit() or words[-1] in FILLER):
        words.pop()
    compact = "".join(words)
    if not words or compact in NOT_SECRET:
        return False
    return words[-1] in SHORT_NAMES or compact.endswith(LONG_NAMES)


# --- which text is a secret -----------------------------------------------

UNITS = {
    f"{unit}{s}" for unit in ("millisecond", "second", "minute", "hour", "day", "week",
                              "month", "year") for s in ("", "s")
}
HARMLESS = UNITS | {"", "true", "false", "null", "none", "yes", "no", "todo", "tbd"}
PLACEHOLDER = re.compile(
    r"""<[^<>]*>                                  # <API_TOKEN>
      | \[[^\[\]]*\]                              # [REDACTED]
      | \{\{.*\}\} | %\w | %\(\w+\)s
      | [$\#]\{.*\} | \$\(.*\) | `.*`             # filled in by a shell or Ruby
      | [*x.\-_•]{3,}                             # ****
      | replace[-_ ]?(me|this|with[-_ \w]*)
      | (your|my|insert|enter)[-_ ][-_ \w]*(here|password|token|key|secret)
      | [\w-]*placeholder[\w-]*
    """,
    re.VERBOSE | re.IGNORECASE | re.DOTALL,
)
STORE_PATH = re.compile(r"(/[\w.@+=-]+)+/?")
RANDOM_LOOKING = re.compile(r"(?=[^/]*[a-z])(?=[^/]*[A-Z])(?=[^/]*\d)[^/]{16,}")
STRONG = re.compile(
    r"""-----BEGIN[ ][A-Z ]*PRIVATE[ ]KEY
      | \b(?:AKIA|ASIA)[0-9A-Z]{16}\b
      | \bgh[pousr]_[A-Za-z0-9]{36}
      | \bgithub_pat_[A-Za-z0-9_]{22,}
      | \bxox[abeoprs]-[A-Za-z0-9-]{10,}
      | \bsk_live_[A-Za-z0-9]{16,}
      | \bAIza[0-9A-Za-z_-]{35}
    """,
    re.VERBOSE,
)


def _is_known_token(text: str) -> bool:
    # AWS documentation keys end in EXAMPLE.
    return any(not m[0].endswith("EXAMPLE") for m in STRONG.finditer(text))


def _is_path(text: str) -> bool:
    """A name in a secret store, such as /argocd/github/api_key."""
    return bool(STORE_PATH.fullmatch(text)) and not any(
        RANDOM_LOOKING.search(part) for part in text.split("/")
    )


# Where a substitution starts. Quotes inside it can hide where it ends.
SUBSTITUTION = ("$(", "${", "#{", "`")
CONSTANT = re.compile(r"[A-Z]+(_[A-Z]+)+")
POINTER = re.compile(r"[\w.@+=-]+(/[\w.@+=-]+)+")


def _names_a_secret(text: str) -> bool:
    """A name that points to a secret, not the secret itself."""
    if text.startswith("$"):
        name = text[1:]  # $DB_PASSWORD, $slack-token; but not $ecret1
        return bool(
            re.fullmatch(r"[A-Z_][A-Z0-9_]*", name)
            or re.fullmatch(r"[\w-]*[A-Za-z]", name) and is_sensitive(name)
        )
    if CONSTANT.fullmatch(text):
        return is_sensitive(text)  # NO_TOKEN
    if POINTER.fullmatch(text):  # prod/db/credentials
        parts = text.split("/")
        return is_sensitive(parts[-1]) and not any(map(RANDOM_LOOKING.search, parts))
    return False


def is_secret_text(text: str) -> bool:
    """Is this literal, found where a secret belongs, really a secret?"""
    text = text.strip()
    if len(text) > 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    if _names_a_secret(text):
        return False
    if text.lower() in HARMLESS or PLACEHOLDER.fullmatch(text):
        return False
    if text.startswith("arn:") or _is_path(text):
        return False
    if re.match(r"https?://", text):
        return False  # an endpoint; credentials inside it are found separately
    return True


# References that supply the secret themselves, so text around them is not one.
SECRET_SOURCES = re.compile(r"random_|secret|vault|ssm|password", re.IGNORECASE)


def judge(parts: list[str | Value]) -> Status:
    """Judge a value sitting where a secret belongs."""
    literal = "".join(p for p in parts if isinstance(p, str))
    unknown = [p for p in parts if isinstance(p, Value)]
    if not unknown:
        return Status.FAIL if is_secret_text(literal) else Status.PASS
    shape = "".join(p if isinstance(p, str) else "x" for p in parts)
    if literal and not is_secret_text(shape):
        return Status.PASS  # a path or ARN built from variables
    unknown = [p for p in unknown if not p.unknown.or_empty]
    if any(p.is_unresolved for p in unknown):
        return Status.UNKNOWN
    if any(SECRET_SOURCES.search(p.unknown.reason) for p in unknown):
        return Status.PASS
    enough = sum(c.isalnum() for c in literal) >= 4
    return Status.FAIL if enough and is_secret_text(literal) else Status.PASS


# --- secrets inside longer text -------------------------------------------

URL_LOGIN = re.compile(r"://[^\s/:@]{0,200}:([^\s/@]{1,500})@")
FLAG = re.compile(r"(?<!\S)--?([A-Za-z][\w-]{0,80})[ \t]{1,10}([^\s-]\S{0,500})")
ASSIGNMENT = re.compile(r"(?<![\w.])([A-Za-z_][\w.-]{0,80})\\?[\"']?[ \t]{0,10}(:?=|:)[ \t]{0,10}")
QUOTED = re.compile(r"\\?([\"'`])((?:(?!\\?\1)[^\n]){0,1000})\\?\1")
CODE_KEYS = {"zipfile", "code", "inlinecode", "sourcecode", "functioncode"}
PROSE_KEYS = {"description", "comment", "alarmdescription", "groupdescription"}
CODE_EXPRESSION = re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*|\(|\[).*", re.DOTALL)
# What can stand before NAME=value in a shell command.
SHELL_PREFIX = re.compile(
    r"(?:^|[;&|])[ \t]*(?:(?:export|set|declare|local|readonly|env|setx|ENV|ARG)[ \t]+)?$"
    r"|(?:^|\s)(?:-e|--env|--build-arg)[ \t=]+$|(?:^|\s)--?$"
)


def _is_code(value: str, shell: bool) -> bool:
    """An expression such as event.resultToken, not a password with dots."""
    if not CODE_EXPRESSION.fullmatch(value):
        return False
    if "(" in value or "[" in value or is_sensitive(value.rsplit(".", 1)[-1]):
        return True
    return not shell and not any(c.isdigit() for c in value)


def _embedded(text: str, is_code: bool) -> Iterator[tuple[str, str]]:
    """(what it is, value) for each secret-looking piece inside longer text."""
    for match in URL_LOGIN.finditer(text):
        yield "a password in a URL", match[1]
    if not is_code:
        for match in FLAG.finditer(text):
            # A shell fills in $NAME, except inside single quotes.
            filled_in = match[2].startswith(("$", '"$')) or match[2].lstrip(
                "\"'"
            ).startswith(SUBSTITUTION)
            if is_sensitive(match[1]) and not filled_in:
                quoted = QUOTED.match(match[2])
                yield "a secret in a command line", quoted[2] if quoted else match[2]
    one_line = "\n" not in text.strip()
    for match in ASSIGNMENT.finditer(text):
        if not is_sensitive(match[1]):
            continue
        rest = text[match.end() : match.end() + 1000]
        if rest[:1] in ("=", ">", "/") and rest[:2] in ("==", "=>", "//") or rest[:1] == "=":
            continue
        if rest.lstrip("\\\"'").startswith(SUBSTITUTION):
            continue
        quoted = QUOTED.match(rest)
        if quoted:
            yield "a secret assigned inside text", quoted[2]
            continue
        if is_code:
            continue  # unquoted, so an expression: event.resultToken
        line = rest.split("\n", 1)[0]
        shell = False
        if match[2] == ":":
            # YAML style: alone on its line, and a single word.
            before = text[: match.start()].rsplit("\n", 1)[-1]
            if one_line or before.strip(" \t-") or len(line.split()) != 1:
                continue
            value = line.strip()
        elif one_line and ";" in text:
            yield "a password in a connection string", line.split(";", 1)[0].rstrip("\"'")
            continue
        else:
            value = re.split(r"[\s;&,\"']", line, maxsplit=1)[0]
            line_start = text.rfind("\n", 0, match.start()) + 1
            before = text[max(line_start, match.start() - 60) : match.start()]
            # A shell allows no space around "=".
            shell = match[0].endswith("=") and bool(SHELL_PREFIX.search(before))
        if value.startswith("$") or _is_code(value, shell):
            continue
        yield "a secret assigned inside text", value


# --- walking a resource ---------------------------------------------------

NAME_KEYS = ("name", "key", "parameterkey", "optionname", "variable")
PAIR_VALUES = {"value", "insecure_value", "value_wo", "parametervalue", "stringvalue"}
SAFE_NAME = re.compile(r"[\w./-]{1,100}")


def _name_text(value: Value) -> str:
    marked = mark_unknowns(value)
    return re.sub("\ue000\\d+\ue001", "x", marked[0]) if marked else ""


def _shares_text(key: str, secret: str) -> bool:
    """Does the setting's name repeat part of the secret?"""
    key, secret = key.lower(), secret.lower()
    for word in (*LONG_NAMES, *SHORT_NAMES):
        key = key.replace(word, " ")
    return any(
        key[i : i + 4] in secret for i in range(len(key) - 3) if " " not in key[i : i + 4]
    )


class _Search:
    def __init__(self, pointers: dict[str, str]) -> None:
        self.pointers = pointers
        self.budget = Budget(2_000_000)
        self.outcomes: list[Outcome] = []
        self.texts: set[str] = set()  # the secrets themselves; never shown or stored

    def walk(self, tree: Tree, key: str, forced: bool = False) -> None:
        self.budget.spend()
        if isinstance(tree, list):
            for item in tree:
                self.walk(item, key, forced)
        elif isinstance(tree, dict):
            self._block(tree, key)
        else:
            self._value(tree, key, forced)

    def _block(self, block: Block, key: str) -> None:
        lowered = {name.lower(): child for name, child in block.items()}
        pair = next(
            (
                _name_text(lowered[n]) for n in NAME_KEYS
                if isinstance(lowered.get(n), Value) and not lowered[n].is_absent
            ),
            "",
        )
        kind = lowered.get("type")
        secure = isinstance(kind, Value) and kind.data == "SecureString"
        for name, child in block.items():
            if name == "AWS::CloudFormation::Interface":
                continue  # labels shown in the console
            is_value = name.lower() in PAIR_VALUES
            if is_value and pair:
                self.walk(child, pair, forced=secure)
            elif is_value or name.lower() == "default":
                self.walk(child, key, forced=secure)
            else:
                self.walk(child, name)

    def _value(self, value: Value, key: str, forced: bool) -> None:
        if value.is_absent or isinstance(value.data, bool):
            return
        marked = mark_unknowns(value)
        if marked and marked[0].lstrip()[:1] in ("{", "["):
            decoded = decode_json(value, self.budget)
            if not isinstance(decoded, Value):
                self.walk(decoded, key)
                return

        sensitive = forced or is_sensitive(key)
        if value.is_known and any(
            self.pointers.get(origin) == to_text(value.data) for origin in value.origins
        ):
            sensitive = False  # the default is the name of a secret
        if any(_is_known_token(text) for text in value.literals()):
            self._report(Status.FAIL, value, key if sensitive else "", "a private key or token",
                         " ".join(value.literals()))
            return
        parts = unmark(*marked) if marked else [value]
        words = [w.lower() for w in WORD.findall(key)]
        if words and words[-1] in COUNTABLE and value.is_known:
            if to_text(value.data).strip().isdecimal() and len(to_text(value.data)) < 6:
                sensitive = False  # a quota: secrets = "20"
        if value.is_known and not isinstance(value.data, str):
            text = to_text(value.data)
            if sensitive:
                # A short number under "token" is a lifetime or a limit.
                is_password = "pass" in key.lower() or "pwd" in key.lower()
                fails = is_password or len(text) >= 6
                self._report(Status.FAIL if fails else Status.PASS, value, key, "", text)
            return

        name = re.sub(r"[^a-z]", "", key.lower())
        found: list[tuple[Status, str, str]] = []
        if marked and name not in PROSE_KEYS:
            for what, piece in _embedded(marked[0], name in CODE_KEYS):
                found.append((judge(unmark(piece, marked[1])), what, piece))
        if not marked:
            # Not readable as a whole, but these literals are written in the file.
            for literal in value.literals() if name not in PROSE_KEYS else ():
                for what, piece in _embedded(literal, name in CODE_KEYS):
                    if judge([piece]) is Status.FAIL:
                        found.append((Status.FAIL, what, piece))
        if sensitive and not found:
            text = marked[0] if marked else ""
            found.append((judge(parts), "", text))
        for status in (Status.FAIL, Status.UNKNOWN, Status.PASS):
            chosen = [f for f in found if f[0] is status]
            if chosen:
                self._report(status, value, key if sensitive else "", chosen[0][1], chosen[0][2])
                return

    def _report(self, status: Status, value: Value, key: str, what: str, secret: str) -> None:
        if status is Status.PASS:
            self.outcomes.append(PASSED)
            return
        self.texts.update((secret, *value.literals()))
        text = " ".join((secret, *value.literals()))
        hidden = not SAFE_NAME.fullmatch(key) or _is_known_token(key)
        where = "" if hidden or _shares_text(key, text) else key
        if what:
            subject = what[0].upper() + what[1:] + (f" in {where}" if where else "")
        else:
            subject = where or "A secret setting"
        if status is Status.FAIL:
            message = "A secret is written in the file."
            evidence = f"{subject} = [redacted].{defaults_note(value)}"
        else:
            message = "Whether a secret is hardcoded could not be determined."
            evidence = f"{subject} depends on {value.unknown.reason}."
        marks = frozenset({hash(secret), *value.origins})
        self.outcomes.append(Outcome(status, value.at, message, evidence, marks=marks))


def _entries(config: RawResource) -> Iterable[RawResource]:
    """CloudFormation sections, one entry at a time, so each is named."""
    if config.type not in ("Parameters", "Outputs", "Mappings"):
        return [config]
    entries = []
    for name, child in config.attributes.items():
        if not isinstance(child, Block):
            continue
        kind = child.get("Type")
        if isinstance(kind, Value) and str(kind.data).startswith("AWS::SSM::"):
            continue  # its default is the name of a stored parameter
        at: Location = config.attributes.key_at.get(name, config.at)
        entries.append(
            RawResource(config.format, config.scope, f"{config.type}.{name}", config.type,
                        at, child)
        )
    return entries


# "Name of the secret", "Key in the Kubernetes secret"; not "Secret key for the API".
DESCRIBES_A_NAME = re.compile(
    r"\b(?:name|path|arn|(?<!access )(?<!api )(?<!secret )(?<!private )(?<!encryption )key)s?"
    r" (?:of|for|in|within|inside|to) (?:(?!and\b|or\b|user)[\w']+ ){0,4}?secrets?\b"
    r"|\bsecret'?s? (?:name|path|arn)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _Target:
    scope: str
    address: str
    at: Location
    attributes: Block
    # Variables and parameters whose default only names a secret, with that name.
    pointers: dict[str, str] = field(repr=False)


def _pointer(entry: RawResource) -> tuple[str, str] | None:
    kind = {"variable": "variable", "Parameters": "parameter"}.get(entry.type)
    settings = {name.lower(): child for name, child in entry.attributes.items()}
    description, default = settings.get("description"), settings.get("default")
    if (
        kind
        and isinstance(description, Value) and isinstance(description.data, str)
        and isinstance(default, Value) and isinstance(default.data, str)
        and DESCRIBES_A_NAME.search(" ".join(description.data.split()))
    ):
        return f"{kind} {entry.address.split('.', 1)[-1]}", default.data
    return None


def _targets(result: ParseResult) -> list[_Target]:
    entries = [entry for config in result.config for entry in _entries(config)]
    pointers: dict[str, dict[str, str]] = {}
    for entry in entries:
        found = _pointer(entry)
        if found:
            pointers.setdefault(entry.scope, {})[found[0]] = found[1]
    # Resources and modules first: a default already reported where it is used is
    # not repeated.
    entries.sort(key=lambda entry: not entry.address.startswith("module."))
    return [
        _Target(t.scope, t.address, t.at, t.attributes, pointers.get(t.scope, {}))
        for t in (*result.resources, *entries)
    ]


def _search(target: _Target) -> _Search:
    name = target.address.rsplit(".", 1)[-1]
    if target.pointers.keys() & {f"variable {name}", f"parameter {name}"}:
        if target.address in (f"variable.{name}", f"Parameters.{name}"):
            name = ""  # its default is the name of a secret
    search = _Search(target.pointers)
    # A variable or parameter's own name says what its default holds.
    search.walk(target.attributes, name)
    return search


def check_secrets(target: _Target) -> list[Outcome]:
    return _search(target).outcomes


def secret_texts(result: ParseResult) -> set[str]:
    """Every secret found, so the AI review can keep them out of its request."""
    return {text for target in _targets(result) for text in _search(target).texts if text}


HARDCODED_SECRET = Rule(
    "GR-07", "Hardcoded secret", Severity.CRITICAL,
    "Anyone who can read the file, its history or its copies has the secret.",
    "Replace the secret now, since it must be treated as leaked. Store the new one in "
    "Secrets Manager or SSM Parameter Store and refer to it from here.",
    _targets, check_secrets,
)
