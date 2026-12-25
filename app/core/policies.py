"""Turns an IAM or bucket policy, however it was written, into statements."""

from app.core.resources import PolicyDocument, Statement
from app.core.values import Block, Budget, Tree, Value, decode_json, leaves, unresolved


def flatten(tree: Tree | None) -> list[Value | Block]:
    """One-or-many settings as a flat list, without absent entries."""
    if tree is None:
        return []
    if isinstance(tree, list):
        return [item for child in tree for item in flatten(child)]
    if isinstance(tree, Value) and tree.is_absent:
        return []
    return [tree]


def _scalars(tree: Tree | None) -> list[Value]:
    return [value for item in flatten(tree) for value in leaves(item)]


def parse_policy(tree: Tree, address: str, budget: Budget) -> PolicyDocument | None:
    """None when no policy is set."""
    document = decode_json(tree, budget)
    if isinstance(document, Value):
        if document.is_absent:
            return None
        if document.is_known:
            document = unresolved("a policy that is not a JSON object", document.at)
        return PolicyDocument(document.at, address, unknowns=[document])
    if isinstance(document, list) or "Statement" not in document:
        at = next((v.at for v in leaves(tree)), getattr(document, "at", None))
        if at is None:
            return None
        unknown = unresolved("a policy without statements", at)
        return PolicyDocument(at, address, unknowns=[unknown])

    result = PolicyDocument(document.at, address)
    for item in flatten(document["Statement"]):
        if isinstance(item, Value):
            result.unknowns.append(
                item if item.unknown else unresolved("an invalid statement", item.at)
            )
            continue
        effect = item.get("Effect")
        result.statements.append(
            Statement(
                at=item.at,
                effect=effect if isinstance(effect, Value) else Value(None, item.at),
                actions=_scalars(item.get("Action")),
                not_actions=_scalars(item.get("NotAction")),
                resources=_scalars(item.get("Resource")),
                not_resources=_scalars(item.get("NotResource")),
                principals=_scalars(item.get("Principal")),
                has_condition="Condition" in item,
                has_not_principal="NotPrincipal" in item,
                condition=item.get("Condition"),
            )
        )
    return result
