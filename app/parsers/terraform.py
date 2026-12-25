"""Terraform (.tf) files to raw resources.

Walks python-hcl2's syntax tree instead of its dict output, because the dict
turns every expression into text and a reference can no longer be told apart
from a function or a conditional. Nothing is executed.
"""

import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace

from lark import Token, Tree as Node
from lark.exceptions import LarkError, UnexpectedInput

from app.core.modules import supported
from app.core.resources import Issue, RawResource
from app.core.values import (
    Block, Budget, EvaluationLimit, Location, Tree, Value, all_in_files, clean, decode_json,
    choice, is_reference_or_empty, join_text, leaves, literals_in, origins_in, rebase,
    reference, reference_or_empty, unresolved,
)
from app.parsers.hcl import parse_hcl

FORMAT = "terraform"
SPLAT = object()
# Types that return whatever someone else chose to put there.
OPAQUE_TYPES = {
    "terraform_remote_state", "tfe_outputs", "external", "http",
    "aws_cloudformation_stack", "aws_cloudformation_export", "aws_lambda_invocation",
}
NON_RESOURCE_ROOTS = {
    "each": "each (for_each is not expanded)",
    "count": "count",
    "self": "self",
    "path": "a path",
    "terraform": "a terraform setting",
}
# These return one of their arguments unchanged.
PASS_THROUGH = {"one", "try", "coalesce", "element"}
# These answer from somewhere other than the uploaded text.
READS_OUTSIDE = {
    "file", "filebase64", "templatefile", "fileexists", "fileset", "filemd5", "filesha1",
    "filesha256", "filesha512", "filebase64sha256", "filebase64sha512", "timestamp",
    "plantimestamp", "uuid", "bcrypt", "abspath", "pathexpand",
}
ADMIN_POLICY = "AdministratorAccess"
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}


@dataclass
class Context:
    file: str
    bindings: dict[str, Tree] = field(default_factory=dict)
    each: Tree | None = None  # what the resource's for_each holds


@dataclass
class Declaration:
    kind: str
    labels: list[str]
    body: Node
    at: Location


def _subtrees(node: Node) -> list[Node]:
    return [
        c for c in node.children
        if isinstance(c, Node) and c.data != "new_line_or_comment"
    ]


def _name(node: Node) -> str:
    """Text of an identifier, keyword or quoted label."""
    if node.data == "string":
        return "".join(_name(part) for part in _subtrees(node))
    return clean("".join(str(c) for c in node.children))


def _unescape(text: str) -> str:
    def swap(match: re.Match) -> str:
        code = match[1]
        if code[0] in "uU":
            try:
                return chr(int(code[1:], 16))
            except (ValueError, OverflowError):
                return match[0]
        return ESCAPES.get(code, match[0])

    return clean(re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)", swap, text))


def _split_interpolation(text: str) -> list[tuple[bool, str]]:
    """Split heredoc text into (is_expression, text) pieces."""
    pieces, start, i = [], 0, 0
    while i < len(text):
        if text.startswith("$${", i):
            pieces += [(False, text[start:i] + "${")]
            i = start = i + 3
        elif text.startswith("${", i):
            pieces += [(False, text[start:i])]
            depth, quoted, j = 1, False, i + 2
            while j < len(text) and depth:
                if text[j] == "\\" and quoted:
                    j += 1
                elif text[j] == '"':
                    quoted = not quoted
                elif not quoted:
                    depth += {"{": 1, "}": -1}.get(text[j], 0)
                j += 1
            pieces += [(True, text[i + 2 : j - 1])]
            i = start = j
        else:
            i += 1
    return pieces + [(False, text[start:])]


class Module:
    """All .tf files of one directory: Terraform evaluates them together."""

    def __init__(self, scope: str, budget: Budget):
        self.scope = scope
        self.budget = budget
        self.declarations: list[Declaration] = []
        self.variables: dict[str, Declaration] = {}
        self.locals: dict[str, tuple[Node, str]] = {}
        self.resources: dict[str, Declaration] = {}
        # Calls of supported Registry modules: their label, and the module's name.
        self.registry: dict[str, str] = {}
        self.active: set[str] = set()

    def add_file(self, file: str, root: Node) -> None:
        for body in _subtrees(root):
            for node in _subtrees(body):
                if node.data != "block":
                    continue
                kind, labels, inner = self._block_parts(node)
                declaration = Declaration(
                    kind, labels, inner, Location(file, node.meta.line)
                )
                self.declarations.append(declaration)
                if kind == "variable" and labels:
                    self.variables.setdefault(labels[0], declaration)
                elif kind == "resource" and len(labels) == 2:
                    self.resources.setdefault(".".join(labels), declaration)
                elif kind == "data" and len(labels) == 2:
                    self.resources.setdefault("data." + ".".join(labels), declaration)
                elif kind == "module" and labels:
                    source = dict(self._attributes(inner)).get("source")
                    name = supported(self._plain_text(source))
                    if name:
                        self.registry.setdefault(labels[0], name)
                elif kind == "locals":
                    for name, value in self._attributes(inner):
                        self.locals.setdefault(name, (value, file))

    @staticmethod
    def _block_parts(node: Node) -> tuple[str, list[str], Node]:
        names = _subtrees(node)
        body = names.pop()
        return _name(names[0]), [_name(n) for n in names[1:]], body

    @staticmethod
    def _attributes(body: Node):
        for node in _subtrees(body):
            if node.data == "attribute":
                name, value = _subtrees(node)
                yield _name(name), value

    @staticmethod
    def _plain_text(node: Node | None) -> str | None:
        """A quoted string with nothing to evaluate, as a module source must be."""
        if node is not None and node.data == "expr_term":
            node = _subtrees(node)[0]
        if node is None or node.data != "string":
            return None
        pieces = [part.children[0] for part in _subtrees(node)]
        if not all(isinstance(p, Token) and p.type == "STRING_CHARS" for p in pieces):
            return None
        return "".join(map(str, pieces))

    def _has_block(self, body: Node, name: str) -> bool:
        parts = [self._block_parts(n) for n in _subtrees(body) if n.data == "block"]
        return any(kind == name or labels[:1] == [name] for kind, labels, _ in parts)

    # --- bodies -----------------------------------------------------------

    def body(self, node: Node, ctx: Context, at: Location) -> Block:
        block = Block(at)
        for child in _subtrees(node):
            line = Location(ctx.file, child.meta.line)
            if child.data == "attribute":
                name_node, value = _subtrees(child)
                name = _name(name_node)
                block[name] = self.evaluate(value, ctx)
                block.key_at[name] = line
                continue
            name, labels, inner = self._block_parts(child)
            if name == "dynamic" and labels:
                name = labels[0]
                items = self._dynamic(labels[0], inner, ctx, line)
            else:
                items = [self.body(inner, ctx, line)]
            existing = block.get(name)
            block[name] = (existing if isinstance(existing, list) else []) + items
            block.key_at.setdefault(name, line)
        return block

    def _dynamic(self, name: str, body: Node, ctx: Context, at: Location) -> list:
        """Expand a dynamic block; with an unknown for_each, audit its content once."""
        settings = dict(self._attributes(body))
        contents = [
            inner
            for child in _subtrees(body) if child.data == "block"
            for kind, _labels, inner in [self._block_parts(child)] if kind == "content"
        ]
        iterator = name
        if "iterator" in settings:
            iterator = "".join(map(str, settings["iterator"].scan_values(lambda _: True)))
        items = (
            self.evaluate(settings["for_each"], ctx)
            if "for_each" in settings
            else unresolved("a dynamic block without for_each", at)
        )
        if isinstance(items, dict):
            pairs = [(Value(key, at), item) for key, item in items.items()]
        elif isinstance(items, list):
            pairs = [(item, item) for item in items]
        else:
            pairs = [(items, items)]
        blocks = []
        for key, item in pairs:
            self.budget.spend()
            binding = Block(at)
            binding["key"], binding["value"] = key, item
            inner_ctx = replace(ctx, bindings={**ctx.bindings, iterator: binding})
            blocks += [self.body(content, inner_ctx, at) for content in contents]
        return blocks

    # --- expressions ------------------------------------------------------

    def evaluate(self, node: Node, ctx: Context) -> Tree:
        self.budget.spend()
        at = Location(ctx.file, getattr(node.meta, "line", None))
        handler = getattr(self, f"_eval_{node.data}", None)
        if handler:
            return handler(node, ctx, at)
        # for expressions, operators, template directives and the like.
        return self._opaque("an expression that is not evaluated", node, ctx, at)

    def _opaque(self, reason: str, node: Node, ctx: Context, at: Location) -> Value:
        text_nodes = ("string", "heredoc_template", "heredoc_template_trim")
        strings = [
            self.evaluate(n, ctx) for n in node.find_pred(lambda n: n.data in text_nodes)
        ]
        return unresolved(reason, at, candidates=literals_in(*strings))

    def _eval_expr_term(self, node, ctx, at):
        return self.evaluate(_subtrees(node)[0], ctx)

    def _eval_literal_value(self, node, _ctx, at):
        return Value({"true": True, "false": False, "null": None}[_name(node)], at)

    def _eval_int_lit(self, node, _ctx, at):
        try:
            return Value(int(_name(node)), at)
        except ValueError:  # Python refuses to convert absurdly long numbers.
            return Value(_name(node), at)

    def _eval_float_lit(self, node, _ctx, at):
        return Value(float(_name(node)), at)

    def _eval_unary_op(self, node, ctx, at):
        value = self.evaluate(_subtrees(node)[0], ctx)
        if isinstance(value, Value) and value.is_known:
            negative = str(node.children[0]) == "-"
            is_bool = isinstance(value.data, bool)
            if negative and not is_bool and isinstance(value.data, (int, float)):
                return replace(value, data=-value.data)
            if not negative and is_bool:
                return replace(value, data=not value.data)
        return unresolved("an expression that is not evaluated", at)

    def _eval_string(self, node, ctx, at):
        parts: list = []
        for part in _subtrees(node):
            content = part.children[0]
            if isinstance(content, Token):
                text = str(content)
                if content.type in ("ESCAPED_INTERPOLATION", "ESCAPED_DIRECTIVE"):
                    text = text[1:]
                parts.append(_unescape(text))
            elif content.data == "interpolation":
                parts.append(self.evaluate(_subtrees(content)[0], ctx))
            else:
                literals = tuple(p for p in parts if isinstance(p, str))
                rest = tuple(
                    _unescape(str(t)) for t in node.scan_values(
                        lambda t: getattr(t, "type", "") == "STRING_CHARS"
                    )
                )
                return unresolved(
                    "a template directive", at, candidates=literals + rest
                )
        return join_text(parts, at, self.budget)

    def _eval_heredoc_template(self, node, ctx, at):
        lines = str(node.children[0]).splitlines()
        # Drop the opening marker, and the closing one.
        body = lines[1:-1]
        if lines[0].startswith("<<-"):
            indents = [len(l) - len(l.lstrip()) for l in body if l.strip()]
            body = [l[min(indents, default=0) :] for l in body]
        text = clean("\n".join(body) + "\n") if body else ""
        if re.search(r"(?<!%)%\{", text):
            return unresolved("a template directive", at, candidates=(text,))
        parts: list = []
        for is_expression, piece in _split_interpolation(text):
            if not is_expression:
                parts.append(piece)
                continue
            try:
                root = parse_hcl(f"x = {piece.strip()}")
                expression = next(self._attributes(_subtrees(root)[0]))[1]
            except (LarkError, StopIteration):
                parts.append(unresolved("an unreadable interpolation", at))
                continue
            value = self.evaluate(expression, ctx)
            parts.append(rebase(value, at, self.budget))
        return join_text(parts, at, self.budget)

    _eval_heredoc_template_trim = _eval_heredoc_template

    def _eval_tuple(self, node, ctx, at):
        return [self.evaluate(child, ctx) for child in _subtrees(node)]

    def _eval_object(self, node, ctx, at):
        block = Block(at)
        for element in _subtrees(node):
            key_node, value = _subtrees(element)
            inner = _subtrees(key_node)[0]
            bare = inner
            if inner.data == "expr_term" and not isinstance(inner.children[0], Token):
                bare = _subtrees(inner)[0]
            if bare.data in ("identifier", "keyword", "literal_value"):
                key = _name(bare)
            else:
                evaluated = self.evaluate(inner, ctx)
                if isinstance(evaluated, Value) and evaluated.is_known:
                    key = join_text([evaluated], at, self.budget).data
                else:
                    key = f"(unknown key {len(block) + 1})"
            block[key] = self.evaluate(value, ctx)
            block.key_at[key] = Location(ctx.file, element.meta.line)
        return block

    def _eval_conditional(self, node, ctx, at):
        """Not decided, even when the condition looks known: it is a deploy-time choice."""
        _condition, *branches = _subtrees(node)
        values = [self.evaluate(branch, ctx) for branch in branches]
        return choice("a conditional", values, at)

    def _eval_function_call(self, node, ctx, at):
        children = _subtrees(node)
        name = "::".join(_name(c) for c in children if c.data == "identifier")
        arguments = next((c for c in children if c.data == "arguments"), None)
        args = [self.evaluate(a, ctx) for a in _subtrees(arguments)] if arguments else []
        spread = arguments is not None and any(
            isinstance(c, Token) and c.type == "ELLIPSIS" for c in arguments.children
        )
        if len(args) == 1 and not spread:
            # These keep the value, so a structure can stay a structure.
            if name in (
                "jsonencode", "base64encode", "base64gzip", "sensitive", "nonsensitive",
                "tolist", "toset",
            ):
                return args[0]
            if name == "tostring" and isinstance(args[0], Value):
                return args[0]
            if name == "jsondecode":
                return decode_json(args[0], self.budget)
        if args and not spread:
            if name == "concat":
                return [i for a in args for i in (a if isinstance(a, list) else [a])]
            if name == "merge" and any(isinstance(a, dict) for a in args):
                merged = Block(at)
                for index, arg in enumerate(args):
                    merged.update(arg if isinstance(arg, dict) else {f"(unknown {index})": arg})
                return merged
        if name in PASS_THROUGH:
            passed = args[:1] if name == "element" else args  # not the index
            if not any(isinstance(a, dict) for a in passed):
                values = [value for a in passed for value in leaves(a)]
                if all(is_reference_or_empty(v) for v in values):
                    if any(v.is_reference for v in values):
                        return reference("a choice between references", at)
                    return reference_or_empty(at)
        return unresolved(
            f"the function {name}()", at,
            candidates=literals_in(*args), origins=origins_in(*args),
            in_files=(
                bool(args) and name not in READS_OUTSIDE and "::" not in name
                and all_in_files(*args)
            ),
        )

    # --- references -------------------------------------------------------

    def _eval_identifier(self, node, ctx, at):
        return self._resolve(_name(node), [], ctx, at)

    def _eval_get_attr_expr_term(self, node, ctx, at):
        base, steps = node, []
        while True:
            if base.data == "expr_term":
                base = _subtrees(base)[0]
            elif base.data in ("get_attr_expr_term", "index_expr_term"):
                base, step = _subtrees(base)
                steps.append(self._step(step, ctx))
            elif base.data in ("attr_splat_expr_term", "full_splat_expr_term"):
                base, splat = _subtrees(base)
                tail = [self._step(s, ctx) for s in _subtrees(splat)]
                steps += [*reversed(tail), SPLAT]
            else:
                break
        steps.reverse()
        if base.data == "identifier":
            return self._resolve(_name(base), steps, ctx, at)
        return self._walk(self.evaluate(base, ctx), steps, at)

    _eval_index_expr_term = _eval_get_attr_expr_term
    _eval_attr_splat_expr_term = _eval_get_attr_expr_term
    _eval_full_splat_expr_term = _eval_get_attr_expr_term

    def _step(self, node: Node, ctx: Context):
        if node.data == "get_attr":
            return _name(_subtrees(node)[0])
        if node.data == "short_index":
            return int(node.children[-1])
        index = self.evaluate(_subtrees(node)[0], ctx)
        return index.data if isinstance(index, Value) and index.is_known else None

    def _walk(self, tree: Tree, steps: list, at: Location) -> Tree:
        for position, step in enumerate(steps):
            if isinstance(tree, Value):
                if tree.unknown:
                    # Part of an unknown is as unknown as the whole.
                    return replace(
                        tree, data=replace(tree.unknown, symbol=None), at=at
                    )
                return unresolved("an attribute of a plain value", at)
            if step is SPLAT:
                items = tree if isinstance(tree, list) else [tree]
                return [self._walk(i, steps[position + 1 :], at) for i in items]
            if isinstance(tree, dict) and isinstance(step, str) and step in tree:
                tree = tree[step]
            elif (
                isinstance(tree, list)
                and isinstance(step, int)
                and -1 < step < len(tree)
            ):
                tree = tree[step]
            else:
                return unresolved(
                    "an element that could not be found", at,
                    candidates=literals_in(tree), origins=origins_in(tree),
                )
        return tree

    def _resolve(self, root: str, steps: list, ctx: Context, at: Location) -> Tree:
        if root in ctx.bindings:
            return rebase(self._walk(ctx.bindings[root], steps, at), at, self.budget)
        if root == "each" and ctx.each is not None:
            return unresolved(
                NON_RESOURCE_ROOTS[root], at,
                candidates=literals_in(ctx.each), origins=origins_in(ctx.each),
            )
        if root in NON_RESOURCE_ROOTS:
            return unresolved(NON_RESOURCE_ROOTS[root], at)
        head = steps[0] if steps and isinstance(steps[0], str) else None
        if head is None:
            return unresolved("a name that could not be resolved", at)
        if root == "var":
            return self._walk(self._variable(head, at), steps[1:], at)
        if root == "local":
            return self._walk(self._local(head, at), steps[1:], at)
        if root == "module":
            output = unresolved(f"an output of module {head}", at)
            if head in self.registry:
                # Lets a resource made beside the module be joined to it.
                output = replace(output, refs=(f"module.{head}",))
            return output
        if root == "data":
            name = steps[1] if len(steps) > 1 else None
            if head in OPAQUE_TYPES or not isinstance(name, str):
                return unresolved(f"data source {head}", at)
            return self._attribute(f"data.{head}.{name}", steps[2:], at)
        address = f"{root}.{head}"
        if root in OPAQUE_TYPES and steps[1:] and steps[-1] not in ("id", "arn"):
            return unresolved(f"an output of {address}", at)
        if "_" not in root and address not in self.resources:
            return unresolved("a name that could not be resolved", at)
        return self._attribute(address, steps[1:], at)

    def _guarded(self, key: str, at: Location, evaluate) -> Tree:
        if key in self.active:
            return unresolved(f"{key}, which refers to itself", at)
        self.active.add(key)
        try:
            return evaluate()
        finally:
            self.active.discard(key)

    def _variable(self, name: str, at: Location) -> Tree:
        symbol = f"variable {name}"
        declaration = self.variables.get(name)
        if declaration is None:
            return unresolved(f"{symbol}, which is not declared", at, symbol=symbol)
        default = dict(self._attributes(declaration.body)).get("default")
        if default is None:
            return unresolved(f"{symbol}, which has no default", at, symbol=symbol)
        value = self._guarded(
            symbol, at, lambda: self.evaluate(default, Context(declaration.at.file))
        )
        return rebase(value, at, self.budget, origin=symbol)

    def _local(self, name: str, at: Location) -> Tree:
        if name not in self.locals:
            return unresolved(f"local {name}, which is not declared", at)
        node, file = self.locals[name]
        value = self._guarded(
            f"local {name}", at, lambda: self.evaluate(node, Context(file))
        )
        return rebase(value, at, self.budget)

    def _attribute(self, address: str, steps: list, at: Location) -> Tree:
        """A resource attribute: its configured value if written, else a reference."""
        while steps and not isinstance(steps[0], str):
            steps = steps[1:]  # [0], [each.key] and [*] pick an instance
        plain = reference(address + (f".{steps[0]}" if steps else ""), at, (address,))
        declaration = self.resources.get(address)
        if declaration is None or not steps:
            return plain
        name, rest = steps[0], steps[1:]
        ctx = Context(declaration.at.file)
        if address.startswith("data.aws_iam_policy_document.") and name in (
            "json", "minified_json",
        ):
            value = self._guarded(
                address, at, lambda: self._policy_document(declaration, ctx)
            )
            return rebase(value, at, self.budget, ref=address)
        if address.startswith("data.aws_iam_policy.") and name == "arn":
            # Looked up by name: the ARN is not written, but this one is known.
            named = dict(self._attributes(declaration.body)).get("name")
            found = self.evaluate(named, ctx) if named is not None else None
            if isinstance(found, Value) and found.data == ADMIN_POLICY:
                arn = replace(found, data=f"arn:aws:iam::aws:policy/{ADMIN_POLICY}")
                return rebase(arn, at, self.budget, ref=address)
        if address.startswith("terraform_data.") and name == "output":
            name = "input"
        node = dict(self._attributes(declaration.body)).get(name)
        if node is not None:
            evaluate = lambda: self.evaluate(node, ctx)
        elif self._has_block(declaration.body, name):
            evaluate = lambda: self.body(declaration.body, ctx, declaration.at)[name]
        else:
            return plain
        value = self._guarded(f"{address}.{name}", at, evaluate)
        return rebase(self._walk(value, rest, at), at, self.budget, ref=address)

    def _policy_document(self, declaration: Declaration, ctx: Context) -> Block:
        """An aws_iam_policy_document data source in ordinary policy form."""
        source = self.body(declaration.body, ctx, declaration.at)
        document = Block(declaration.at)
        statements: list = []
        document["Statement"] = statements
        for name in ("source_policy_documents", "override_policy_documents"):
            included = source.get(name, [])
            for item in included if isinstance(included, list) else [included]:
                decoded = decode_json(item, self.budget)
                if isinstance(decoded, dict) and "Statement" in decoded:
                    statements.append(decoded["Statement"])
                elif isinstance(decoded, Value) and not decoded.is_absent:
                    statements.append(decoded)
        names = {
            "effect": "Effect", "actions": "Action", "not_actions": "NotAction",
            "resources": "Resource", "not_resources": "NotResource",
            "condition": "Condition",
        }
        written = source.get("statement", [])
        for item in written if isinstance(written, list) else [written]:
            if not isinstance(item, dict):
                statements.append(item)
                continue
            statement = Block(item.at)
            statement["Effect"] = Value("Allow", item.at)
            for name, policy_name in names.items():
                if name in item:
                    statement[policy_name] = item[name]
            principals = item.get("principals")
            if principals is not None:
                statement["Principal"] = [
                    p.get("identifiers", []) if isinstance(p, dict) else p
                    for p in (principals if isinstance(principals, list) else [principals])
                ]
            statements.append(statement)
        return document


def parse_terraform(
    files: dict[str, str], budget: Budget
) -> tuple[list[RawResource], list[RawResource], list[Issue], list[Issue], int]:
    """Returns resources, other configuration, warnings, errors and files read."""
    modules: dict[str, Module] = {}
    warnings: list[Issue] = []
    errors: list[Issue] = []
    read = 0
    for file, text in files.items():
        try:
            root = parse_hcl(text)
            scope = posixpath.dirname(file)
            modules.setdefault(scope, Module(scope, budget)).add_file(file, root)
            read += 1
        except LarkError as exc:
            # The parser's own message quotes the source, so it is not repeated.
            line = getattr(exc, "line", None) if isinstance(exc, UnexpectedInput) else None
            if not isinstance(line, int) or line < 1:
                line = text.count("\n") + 1
            errors.append(Issue("syntax_error", file, line, "Invalid Terraform syntax."))
        except RecursionError:
            errors.append(Issue("too_complex", file, None, "Nested too deeply to read."))

    found: dict[bool, list[RawResource]] = defaultdict(list)
    for module in modules.values():
        for item in module.declarations:
            label = item.labels[0] if item.labels else "(unnamed)"
            source = module.registry.get(label) if item.kind == "module" else None
            if item.kind == "module" and not source:
                warnings.append(
                    Issue(
                        "module_not_followed", item.at.file, item.at.line,
                        f'Module "{label}" was not followed. Its resources are not '
                        "checked and not in the score.",
                    )
                )
            is_resource = item.kind == "resource" and len(item.labels) == 2
            address = ".".join(item.labels if is_resource else [item.kind, *item.labels])
            try:
                ctx = Context(item.at.file)
                for_each = dict(module._attributes(item.body)).get("for_each")
                if for_each is not None:
                    ctx.each = module.evaluate(for_each, ctx)
                attributes = module.body(item.body, ctx, item.at)
            except (EvaluationLimit, RecursionError):
                errors.append(
                    Issue(
                        "too_complex", item.at.file, item.at.line,
                        f"{address} is too complex to evaluate and was not checked.",
                    )
                )
                continue
            found[is_resource].append(
                RawResource(
                    FORMAT, module.scope, address,
                    item.labels[0] if is_resource else source or item.kind,
                    item.at, attributes,
                )
            )
    return found[True], found[False], warnings, errors, read
