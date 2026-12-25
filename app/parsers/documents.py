"""YAML and JSON text to trees with line numbers. Data only: nothing is built."""

import json
import re
from bisect import bisect_right

import yaml

from app.core.values import Block, Location, Tree, Value, clean, unique_pairs


class DocumentError(Exception):
    def __init__(self, message: str, line: int | None = None):
        super().__init__(message)
        self.message = message
        self.line = line


class _Loader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        # CloudFormation does not support aliases, and they enable "billion
        # laughs" expansion.
        if self.check_event(yaml.AliasEvent):
            line = self.peek_event().start_mark.line + 1
            raise DocumentError("YAML aliases are not supported.", line)
        return super().compose_node(parent, index)


_TAG = "tag:yaml.org,2002:"


def load_yaml(text: str, file: str) -> Tree:
    try:
        loader = _Loader(text)
        try:
            node = loader.get_single_node()
            if node is None:
                raise DocumentError("The file is empty.")
            return _from_yaml(node, loader, file)
        finally:
            loader.dispose()
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark or exc.context_mark
        raise DocumentError("Invalid YAML syntax.", mark.line + 1 if mark else None) from None
    except yaml.reader.ReaderError as exc:
        line = text.count("\n", 0, exc.position) + 1
        raise DocumentError("The file contains characters YAML does not allow.", line) from None


def _from_yaml(node: yaml.Node, loader: _Loader, file: str) -> Tree:
    at = Location(file, node.start_mark.line + 1)
    tag = node.tag or ""
    if tag.startswith("!") and len(tag) > 1:
        # Short form: !Sub x is the same as {"Fn::Sub": x}.
        name = tag[1:] if tag in ("!Ref", "!Condition") else f"Fn::{tag[1:]}"
        block = Block(at)
        block[clean(name)] = _content(node, loader, file, at, typed=False)
        return block
    kind = tag.removeprefix(_TAG)
    if kind not in ("map", "seq", "str", "int", "float", "bool", "null", "timestamp",
                    "merge", "value", "!"):
        raise DocumentError("Unsupported YAML tag.", at.line)
    return _content(node, loader, file, at, typed=True)


def _content(node, loader, file, at, typed: bool) -> Tree:
    if isinstance(node, yaml.MappingNode):
        block = Block(at)
        for key_node, value_node in node.value:
            line = key_node.start_mark.line + 1
            if not isinstance(key_node, yaml.ScalarNode):
                raise DocumentError("Mapping keys must be plain text.", line)
            key = clean(key_node.value)
            if key in block:
                raise DocumentError("The same key appears twice in one mapping.", line)
            block[key] = _from_yaml(value_node, loader, file)
            block.key_at[key] = Location(file, line)
        return block
    if isinstance(node, yaml.SequenceNode):
        return [_from_yaml(child, loader, file) for child in node.value]
    data = clean(node.value)
    # Dates stay text, so a policy Version of 2012-10-17 is unchanged.
    if typed and node.tag.removeprefix(_TAG) in ("int", "float", "bool", "null"):
        try:
            data = loader.construct_object(node)
        except (ValueError, OverflowError):
            pass
    return Value(data, at)


_NUMBER_OR_WORD = re.compile(r"[-+.\w]+")
_SPACE = re.compile(r"[ \t\r\n]*")


def _reject_constant(_name: str):
    raise ValueError("not valid JSON")


def load_json(text: str, file: str) -> Tree:
    try:
        json.loads(text, object_pairs_hook=unique_pairs, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise DocumentError("Invalid JSON syntax.", exc.lineno) from None
    except ValueError:
        raise DocumentError(
            "Invalid JSON: a key appears twice in one object, or a number is not valid."
        ) from None

    # The text is now known to be valid; read it again to learn line numbers.
    newlines = [i for i, char in enumerate(text) if char == "\n"]

    def skip(i: int) -> int:
        return _SPACE.match(text, i).end()

    def read(i: int) -> tuple[Tree, int]:
        at = Location(file, bisect_right(newlines, i) + 1)
        if text[i] == "{":
            block = Block(at)
            i = skip(i + 1)
            while text[i] != "}":
                key_at = Location(file, bisect_right(newlines, i) + 1)
                key, i = json.decoder.scanstring(text, i + 1)
                key = clean(key)
                block[key], i = read(skip(skip(i) + 1))
                block.key_at[key] = key_at
                i = skip(i)
                if text[i] == ",":
                    i = skip(i + 1)
            return block, i + 1
        if text[i] == "[":
            items = []
            i = skip(i + 1)
            while text[i] != "]":
                item, i = read(i)
                items.append(item)
                i = skip(i)
                if text[i] == ",":
                    i = skip(i + 1)
            return items, i + 1
        if text[i] == '"':
            string, i = json.decoder.scanstring(text, i + 1)
            return Value(clean(string), at), i
        end = _NUMBER_OR_WORD.match(text, i).end()
        return Value(json.loads(text[i:end]), at), end

    return read(skip(0))[0]
