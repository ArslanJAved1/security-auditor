"""CloudFormation templates (YAML or JSON) to raw resources."""

import re
from dataclasses import replace

from app.core.resources import Issue, RawResource
from app.core.values import (
    Block, Budget, EvaluationLimit, Location, Tree, Value, all_in_files, choice, join_text,
    literals_in, mark_unknowns, origins_in, rebase, reference, unmark, unresolved,
)
from app.parsers.documents import DocumentError, load_json, load_yaml

FORMAT = "cloudformation"
SUB_VARIABLE = re.compile(r"\$\{([^}]*)\}")
DYNAMIC = re.compile(r"(\{\{resolve:[^{}]*\}\})")
# Resources whose attributes are whatever their author returns.
OPAQUE_TYPES = ("Custom::", "AWS::CloudFormation::")
# These answer from somewhere other than the template.
READS_OUTSIDE = {"ImportValue", "GetAZs", "Transform"}


class Template:
    def __init__(self, file: str, root: Block, budget: Budget):
        self.file = file
        self.budget = budget
        self.root = root
        self.parameters = self._section("Parameters")
        self.mappings = self._section("Mappings")
        self.resources = self._section("Resources")
        self.active: set[str] = set()

    def _section(self, name: str) -> Block:
        section = self.root.get(name)
        return section if isinstance(section, Block) else Block(self.root.at)

    def evaluate(self, tree: Tree) -> Tree:
        """Resolve intrinsics. A list or map entry set to AWS::NoValue is dropped."""
        self.budget.spend()
        if isinstance(tree, Value):
            return self._text([tree], tree.at) if isinstance(tree.data, str) else tree
        if isinstance(tree, list):
            items = [self.evaluate(item) for item in tree]
            return [i for i in items if not (isinstance(i, Value) and i.is_absent)]
        if len(tree) == 1:
            name, argument = next(iter(tree.items()))
            if name == "Ref":
                target = argument.data if isinstance(argument, Value) else None
                return self._name(str(target), tree.at)
            if name.startswith("Fn::"):
                return self._function(name[4:], argument, tree.at)
        block = Block(tree.at)
        for key, child in tree.items():
            block[key] = self.evaluate(child)
            block.key_at[key] = tree.key_at.get(key, tree.at)
        return block

    def _text(self, parts: list, at: Location) -> Value:
        """Join text, recognising {{resolve:...}} dynamic references."""
        value = join_text(parts, at, self.budget)
        marked = mark_unknowns(value)
        if marked is None or "{{resolve:" not in marked[0]:
            return value
        text, unknowns = marked
        pieces: list = []
        for piece in DYNAMIC.split(text):
            if not DYNAMIC.fullmatch(piece):
                pieces += unmark(piece, unknowns)
            elif piece.startswith(("{{resolve:secretsmanager:", "{{resolve:ssm-secure:")):
                pieces.append(reference("a Secrets Manager or secure SSM reference", at))
            else:
                pieces.append(unresolved("a dynamic reference", at))
        return replace(join_text(pieces, at, self.budget), origins=value.origins)

    def _name(self, name: str, at: Location) -> Tree:
        """What Ref returns for a parameter, pseudo parameter or resource."""
        if name == "AWS::NoValue":
            return Value(None, at)
        if name.startswith("AWS::"):
            # Fixed by AWS (account, region...), so never "*" or a secret.
            return reference(name, at)
        if name in self.parameters:
            return self._parameter(name, at)
        if name in self.resources:
            return reference(name, at, (name,))
        return unresolved(f"{name}, which is not declared", at)

    def _parameter(self, name: str, at: Location) -> Tree:
        symbol = f"parameter {name}"
        declaration = self.parameters[name]
        settings = declaration if isinstance(declaration, dict) else {}
        kind = settings.get("Type")
        kind = str(kind.data) if isinstance(kind, Value) else ""
        if kind.startswith("AWS::SSM::"):
            # The default is the name of an SSM parameter, not its value.
            return unresolved(f"{symbol}, which is read from SSM", at, symbol=symbol)
        default = settings.get("Default")
        if not isinstance(default, Value):
            return unresolved(f"{symbol}, which has no default", at, symbol=symbol)
        if kind == "CommaDelimitedList" or kind.startswith("List<"):
            items = str(default.data).split(",") if default.data != "" else []
            return [Value(item.strip(), at, (symbol,)) for item in items]
        return rebase(self._text([default], at), at, self.budget, origin=symbol)

    def _attribute(self, name: str, attribute: str, at: Location) -> Tree:
        """GetAtt: the configured property if there is one, else a reference."""
        resource = self.resources.get(name)
        if not isinstance(resource, dict):
            return unresolved(f"{name}.{attribute}, which is not declared", at)
        kind = resource.get("Type")
        kind = str(kind.data) if isinstance(kind, Value) else ""
        if kind.startswith(OPAQUE_TYPES):
            return unresolved(f"{name}.{attribute}, an output of {kind}", at)
        properties = resource.get("Properties")
        key = f"{name}.{attribute}"
        if not isinstance(properties, dict) or attribute not in properties:
            return reference(key, at, (name,))
        if key in self.active:
            return unresolved(f"{key}, which refers to itself", at)
        self.active.add(key)
        try:
            value = self.evaluate(properties[attribute])
        finally:
            self.active.discard(key)
        return rebase(value, at, self.budget, ref=name)

    def _dotted(self, name: str, at: Location) -> Tree:
        head, dot, attribute = name.partition(".")
        return self._attribute(head, attribute, at) if dot else self._name(name, at)

    def _function(self, name: str, argument: Tree, at: Location) -> Tree:
        if name == "GetAtt":
            parts = argument if isinstance(argument, list) else [argument]
            if parts and all(isinstance(p, Value) and p.is_known for p in parts):
                target = ".".join(str(p.data) for p in parts)
                if "." in target:
                    return self._dotted(target, at)
            return unresolved("Fn::GetAtt with a computed name", at)
        if name == "Sub":
            return self._sub(argument, at)

        if name == "If" and isinstance(argument, list) and len(argument) == 3:
            # One at a time: evaluating the list would drop AWS::NoValue.
            branches = [self.evaluate(branch) for branch in argument[1:]]
            return choice("the function Fn::If", branches, at)

        value = self.evaluate(argument)
        items = value if isinstance(value, list) else []
        if name == "Join" and len(items) == 2 and isinstance(items[0], Value):
            separator, pieces = items
            if separator.is_known and isinstance(pieces, list):
                parts: list = []
                for piece in pieces:
                    parts += [separator, piece] if parts else [piece]
                return self._text(parts, at)
        elif name == "FindInMap" and len(items) >= 3:
            keys = items[:3]
            found: Tree | None = self.mappings
            for key in keys:
                known = isinstance(key, Value) and key.is_known
                found = found.get(str(key.data)) if known and isinstance(found, dict) else None
            if found is not None:
                result = rebase(self.evaluate(found), at, self.budget)
                for origin in origins_in(*keys):
                    result = rebase(result, at, self.budget, origin=origin)
                return result
            table = keys[0].data if isinstance(keys[0], Value) and keys[0].is_known else None
            return unresolved(
                "Fn::FindInMap with a key that is not known", at,
                candidates=literals_in(self.mappings.get(str(table), [])),
                in_files=str(table) in self.mappings,
            )
        elif name == "Select" and len(items) == 2 and isinstance(items[0], Value):
            index, choices = items
            if isinstance(choices, list) and str(index.data).isdecimal():
                if len(str(index.data)) < 6 and int(index.data) < len(choices):
                    return choices[int(index.data)]
        elif name in ("ToJsonString", "Base64"):
            return value  # keeps the content readable
        return unresolved(
            f"the function Fn::{name}", at,
            candidates=literals_in(value), origins=origins_in(value),
            in_files=name not in READS_OUTSIDE and all_in_files(value),
        )

    def _sub(self, argument: Tree, at: Location) -> Tree:
        variables: dict = {}
        if isinstance(argument, list) and len(argument) == 2:
            argument, given = argument
            variables = given if isinstance(given, dict) else {}
        if not (isinstance(argument, Value) and isinstance(argument.data, str)):
            return unresolved("Fn::Sub without text", at)
        parts: list = []
        for index, piece in enumerate(SUB_VARIABLE.split(argument.data)):
            if index % 2 == 0:
                parts.append(piece)
            elif piece.startswith("!"):
                parts.append("${" + piece[1:] + "}")
            elif piece.strip() in variables:
                parts.append(self.evaluate(variables[piece.strip()]))
            else:
                parts.append(self._dotted(piece.strip(), at))
        return self._text(parts, at)


def parse_cloudformation(
    files: dict[str, str], budget: Budget
) -> tuple[list[RawResource], list[RawResource], list[Issue], list[Issue], int]:
    """Returns resources, other configuration, warnings, errors and files read."""
    resources: list[RawResource] = []
    config: list[RawResource] = []
    warnings: list[Issue] = []
    errors: list[Issue] = []
    read = 0
    for file, text in files.items():
        if file.lower().endswith(".tf.json"):
            message = "Terraform JSON syntax (.tf.json) is not supported."
            errors.append(Issue("unsupported_format", file, None, message))
            continue
        try:
            load = load_json if file.lower().endswith(".json") else load_yaml
            root = load(text, file)
        except DocumentError as exc:
            errors.append(Issue("syntax_error", file, exc.line, exc.message))
            continue
        except RecursionError:
            errors.append(Issue("too_complex", file, None, "Nested too deeply to read."))
            continue
        if not isinstance(root, Block) or not isinstance(root.get("Resources"), Block):
            message = "Not a CloudFormation template: it has no Resources section."
            errors.append(Issue("not_cloudformation", file, None, message))
            continue
        read += 1
        _read_template(Template(file, root, budget), resources, config, warnings, errors)
    return resources, config, warnings, errors, read


def _read_template(template: Template, resources, config, warnings, errors) -> None:
    file, root = template.file, template.root

    def collect(target: list, address: str, kind: str, at: Location, tree: Tree):
        try:
            value = template.evaluate(tree)
        except (EvaluationLimit, RecursionError):
            message = f"{address} is too complex to evaluate and was not checked."
            errors.append(Issue("too_complex", file, at.line, message))
            return
        if not isinstance(value, Block):
            block = Block(at)
            if not (isinstance(value, Value) and value.is_absent):
                block["value"] = value
            value = block
        target.append(RawResource(FORMAT, file, address, kind, at, value))

    if "Transform" in root:
        warnings.append(
            Issue(
                "transform_not_applied", file, root.key_at["Transform"].line,
                "Transforms and macros are not applied. Resources they create are not "
                "checked and not in the score.",
            )
        )
    for section in ("Parameters", "Mappings", "Metadata", "Outputs"):
        if section in root:
            collect(config, section, section, root.key_at[section], root[section])

    for name, body in template.resources.items():
        at = template.resources.key_at[name]
        kind = body.get("Type") if isinstance(body, dict) else None
        if name.startswith("Fn::ForEach"):
            message = "Fn::ForEach is not expanded. Its resources are not checked."
            warnings.append(Issue("loop_not_expanded", file, at.line, message))
            continue
        if not isinstance(kind, Value) or not isinstance(kind.data, str):
            message = f"Resource {name} has no Type and was not checked."
            errors.append(Issue("invalid_resource", file, at.line, message))
            continue
        if kind.data == "AWS::CloudFormation::Stack":
            warnings.append(
                Issue(
                    "nested_stack_not_followed", file, at.line,
                    f"Nested stack {name} was not followed. Its resources are not "
                    "checked and not in the score.",
                )
            )
        collect(resources, name, kind.data, at, body.get("Properties", Block(at)))
        if "Metadata" in body:
            collect(config, f"{name}.Metadata", "Metadata", at, body["Metadata"])
