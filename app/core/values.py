"""Values as an auditor sees them: known, or unknown for a stated reason.

An evaluated configuration is a tree of Block (a mapping), list and Value.
Reasons and origins are built from names only, never from source text, so they
are safe to show even when the source holds a secret.
"""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import NamedTuple, Union


class Location(NamedTuple):
    file: str
    line: int | None


class UnknownKind(StrEnum):
    # A plain reference to another resource. The cloud supplies the value, so a
    # rule looking for "*" or a hardcoded secret may treat it as safe.
    REFERENCE = "reference"
    # Could be anything, including "*" or a literal secret. Never safe.
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class Unknown:
    kind: UnknownKind
    reason: str
    # Name of the variable or parameter, when the value is exactly that.
    symbol: str | None = None
    # Text that is only partly known: literal pieces mixed with unknown Values.
    template: tuple[Union[str, "Value"], ...] = ()
    # Literals this could turn out to be, such as the branches of a conditional.
    candidates: tuple[str, ...] = ()
    # A choice between plain references and nothing, where one is "". That is
    # no secret, but it is not a plain reference either.
    or_empty: bool = False
    # Everything the value could be is written in the files: "var.x ? true : false",
    # but not "var.x". Used only by the AI review, never by a rule.
    in_files: bool = False


@dataclass(frozen=True)
class Value:
    """A scalar. ``data`` is None when the setting is absent."""

    data: str | int | float | bool | None | Unknown
    at: Location
    # Where defaults were used, such as "variable cidr" or "parameter Cidr".
    origins: tuple[str, ...] = ()
    # Address of the resource this value was read from by a plain reference.
    refs: tuple[str, ...] = ()

    @property
    def unknown(self) -> Unknown | None:
        return self.data if isinstance(self.data, Unknown) else None

    @property
    def is_known(self) -> bool:
        return self.data is not None and self.unknown is None

    @property
    def is_absent(self) -> bool:
        return self.data is None

    @property
    def is_reference(self) -> bool:
        return self.unknown is not None and self.unknown.kind is UnknownKind.REFERENCE

    @property
    def is_unresolved(self) -> bool:
        return self.unknown is not None and self.unknown.kind is UnknownKind.UNRESOLVED

    def literals(self) -> tuple[str, ...]:
        """Every piece of literal text known to be, or possibly, in the value."""
        if self.is_absent:
            return ()
        if self.is_known:
            return (to_text(self.data),)
        found = list(self.unknown.candidates)
        for part in self.unknown.template:
            found.extend([part] if isinstance(part, str) else part.literals())
        return tuple(dict.fromkeys(found))


class Block(dict):
    """A mapping that remembers where it and its keys were written."""

    def __init__(self, at: Location):
        super().__init__()
        self.at = at
        self.key_at: dict[str, Location] = {}


Tree = Union[Value, Block, list]

MAX_CANDIDATES = 200


class EvaluationLimit(Exception):
    """Evaluating this input would take unreasonable work."""


class Budget:
    """Stops inputs that expand exponentially through nested references."""

    def __init__(self, steps: int):
        self.left = steps

    def spend(self, steps: int = 1) -> None:
        self.left -= steps
        if self.left < 0:
            raise EvaluationLimit


def reference(reason: str, at: Location, refs: tuple[str, ...] = ()) -> Value:
    return Value(Unknown(UnknownKind.REFERENCE, reason), at, refs=refs)


def unresolved(
    reason: str,
    at: Location,
    *,
    symbol: str | None = None,
    candidates: tuple[str, ...] = (),
    origins: tuple[str, ...] = (),
    in_files: bool = False,
) -> Value:
    unknown = Unknown(
        UnknownKind.UNRESOLVED,
        reason,
        symbol=symbol,
        candidates=tuple(dict.fromkeys(candidates))[:MAX_CANDIDATES],
        in_files=in_files,
    )
    return Value(unknown, at, origins=origins)


def is_reference_or_empty(value: Value) -> bool:
    return (
        value.is_absent or value.is_reference or value.data == ""
        or bool(value.unknown and value.unknown.or_empty)
    )


def reference_or_empty(at: Location) -> Value:
    reason = "a choice between references and an empty string"
    return Value(Unknown(UnknownKind.UNRESOLVED, reason, or_empty=True), at)


def choice(reason: str, branches: list, at: Location) -> Value:
    """A conditional. It is not decided: that happens when it is deployed."""
    if all(isinstance(b, Value) for b in branches):
        if all(b.is_absent for b in branches):
            return Value(None, at)
        if all(b.is_absent or b.is_reference for b in branches):
            return reference("a choice between references", at)
        if all(is_reference_or_empty(b) for b in branches):
            return reference_or_empty(at)
    return unresolved(
        reason, at, candidates=literals_in(*branches), origins=origins_in(*branches),
        in_files=all_in_files(*branches),
    )


def to_text(data) -> str:
    if isinstance(data, bool):
        return "true" if data else "false"
    return str(data)


def clean(text: str) -> str:
    """Replace lone surrogates, which cannot be stored or sent as UTF-8."""
    return text.encode("utf-8", "replace").decode("utf-8")


def leaves(tree: Tree) -> Iterator[Value]:
    if isinstance(tree, Value):
        yield tree
    else:
        for child in tree.values() if isinstance(tree, dict) else tree:
            yield from leaves(child)


def literals_in(*trees: Tree) -> tuple[str, ...]:
    return tuple(text for tree in trees for v in leaves(tree) for text in v.literals())


def origins_in(*trees: Tree) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(o for tree in trees for v in leaves(tree) for o in v.origins)
    )


def all_in_files(*trees: Tree) -> bool:
    """Can every value be read from the files, without knowing which one is used?"""
    return all(
        not v.unknown or v.unknown.in_files for tree in trees for v in leaves(tree)
    )


def rebase(
    tree: Tree,
    at: Location,
    budget: Budget,
    *,
    origin: str | None = None,
    ref: str | None = None,
) -> Tree:
    """Copy a tree to where it is used, noting the default or resource it is from."""
    budget.spend()
    if isinstance(tree, Value):
        origins = tree.origins
        if origin and origin not in origins:
            origins += (origin,)
        return replace(
            tree, at=at, origins=origins, refs=tree.refs or ((ref,) if ref else ())
        )
    if isinstance(tree, list):
        return [rebase(t, at, budget, origin=origin, ref=ref) for t in tree]
    copy = Block(at)
    for key, child in tree.items():
        copy[key] = rebase(child, at, budget, origin=origin, ref=ref)
        copy.key_at[key] = at
    return copy


def join_text(parts: list[str | Tree], at: Location, budget: Budget) -> Value:
    """Concatenate parts. One lone unknown stays itself, so "${ref}" is a reference.

    Mixing literal text with a reference is not a plain reference: the literal
    part may itself be a secret.
    """
    pieces: list[str | Value] = []
    origins: list[str] = []

    def add(piece: str | Value) -> None:
        if isinstance(piece, str) and pieces and isinstance(pieces[-1], str):
            pieces[-1] += piece
        elif piece != "":
            pieces.append(piece)

    for part in parts:
        if isinstance(part, str):
            add(part)
        elif isinstance(part, Value):
            origins.extend(part.origins)
            if part.is_known:
                add(to_text(part.data))
            elif part.unknown and part.unknown.template:
                for piece in part.unknown.template:
                    add(piece)
            elif part.unknown:
                add(part)
        else:
            origins.extend(origins_in(part))
            add(
                unresolved(
                    "a structured value inside text", at, candidates=literals_in(part)
                )
            )

    unique = tuple(dict.fromkeys(origins))
    budget.spend(1 + len(pieces) + sum(len(p) for p in pieces if isinstance(p, str)) // 50)
    if not pieces:
        return Value("", at, unique)
    if len(pieces) == 1:
        if isinstance(pieces[0], str):
            return Value(pieces[0], at, unique)
        return replace(pieces[0], at=at, origins=unique)
    first = next(p for p in pieces if isinstance(p, Value))
    unknown = Unknown(
        UnknownKind.UNRESOLVED,
        f"text that includes {first.unknown.reason}",
        template=tuple(pieces),
        in_files=all_in_files([p for p in pieces if isinstance(p, Value)]),
    )
    return Value(unknown, at, unique)


# Private-use characters mark the unknown pieces while text is being parsed.
_OPEN, _CLOSE = "\ue000", "\ue001"
# A JSON string, or a marker outside one, as in {"port": ${var.port}}.
_STRING_OR_MARKER = re.compile(r'"(?:[^"\\]|\\.)*"|\ue000\d+\ue001', re.DOTALL)


def mark_unknowns(value: Value) -> tuple[str, list[Value]] | None:
    """Text with numbered markers for its unknown pieces, or None if not text."""
    if isinstance(value.data, str):
        parts: tuple = (value.data,)
    elif value.unknown and value.unknown.template:
        parts = value.unknown.template
    else:
        return None
    if any(isinstance(p, str) and (_OPEN in p or _CLOSE in p) for p in parts):
        return None
    text, unknowns = "", []
    for part in parts:
        if isinstance(part, str):
            text += part
        else:
            text += f"{_OPEN}{len(unknowns)}{_CLOSE}"
            unknowns.append(part)
    return text, unknowns


def unmark(text: str, unknowns: list[Value]) -> list[str | Value]:
    parts: list[str | Value] = []
    for index, chunk in enumerate(text.split(_OPEN)):
        if index:
            number, chunk = chunk.split(_CLOSE, 1)
            parts.append(unknowns[int(number)])
        parts.append(chunk)
    return parts


def unique_pairs(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def decode_json(tree: Tree, budget: Budget) -> Tree:
    """Read JSON text, keeping unknown pieces unknown. Structures pass through."""
    if not isinstance(tree, Value) or tree.is_absent:
        return tree
    marked = mark_unknowns(tree)
    if marked is None:
        return tree
    text, unknowns = marked
    text = _STRING_OR_MARKER.sub(
        lambda m: m[0] if m[0].startswith('"') else f'"{m[0]}"', text
    )

    def build(node) -> Tree:
        budget.spend()
        if isinstance(node, dict):
            block = Block(tree.at)
            for key, child in node.items():
                block[clean(key)] = build(child)
            return block
        if isinstance(node, list):
            return [build(child) for child in node]
        if isinstance(node, str):
            value = join_text(unmark(clean(node), unknowns), tree.at, budget)
            return replace(value, origins=tree.origins)
        return Value(node, tree.at, tree.origins)

    try:
        return build(json.loads(text, object_pairs_hook=unique_pairs))
    except (ValueError, IndexError):
        return unresolved(
            "text that could not be read as JSON",
            tree.at,
            candidates=tree.literals(),
            origins=tree.origins,
        )
