"""Reads single settings from an evaluated configuration."""

from dataclasses import replace

from app.core.policies import flatten
from app.core.values import Location, Tree, Value, unresolved


def pick(tree: Tree, *path: str, at: Location) -> Tree:
    """Follow a path, entering the first of repeated blocks. Absent if missing."""
    for key in path:
        if isinstance(tree, list) and tree:
            tree = tree[0]
        if isinstance(tree, Value) and tree.unknown:
            return tree
        if not isinstance(tree, dict) or key not in tree:
            return Value(None, at)
        tree = tree[key]
    return tree


def scalar(tree: Tree, at: Location) -> Value:
    if isinstance(tree, Value):
        return tree
    return unresolved("a structure where one value was expected", at) if tree else Value(None, at)


def boolean(value: Value) -> Value:
    if not value.is_known or isinstance(value.data, bool):
        return value
    known = {"true": True, "false": False}.get(str(value.data).lower())
    if known is None:
        return unresolved("a value that is not true or false", value.at, in_files=True)
    return replace(value, data=known)


def number(value: Value) -> Value:
    if not value.is_known:
        return value
    try:
        return replace(value, data=int(str(value.data)))
    except ValueError:
        return unresolved("a value that is not a whole number", value.at, in_files=True)


def values(tree: Tree, at: Location) -> list[Value]:
    return [scalar(item, at) for item in flatten(tree)]


def is_set(tree: Tree | None) -> bool:
    if isinstance(tree, Value):
        return not tree.is_absent and tree.data != ""
    return bool(tree)
