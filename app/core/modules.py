"""Settings passed into four popular Terraform Registry modules.

The modules' own code is never fetched or read. What is known about them is
written here: the names of their settings, their named ports, and which of
their defaults have changed between versions. A setting that is missing and
whose default depends on the version is unknown.
"""

from dataclasses import replace

from app.core.normalize import (
    ACCESS_BLOCK, boolean, grantees, missing_root, number, pick, root_fields, scalar,
)
from app.core.policies import flatten, parse_policy
from app.core.resources import NetworkRule, RawResource, Resource
from app.core.values import (
    Block, Budget, Location, Tree, Value, join_text, mark_unknowns, unmark, unresolved,
)

HOST = "registry.terraform.io/"
S3, RDS, SECURITY_GROUP, EC2 = (
    f"terraform-aws-modules/{name}/aws"
    for name in ("s3-bucket", "rds", "security-group", "ec2-instance")
)
# The setting that switches each module off.
SWITCHES = {
    S3: "create_bucket", RDS: "create_db_instance", SECURITY_GROUP: "create", EC2: "create",
}
BY_VERSION = "the module version, which decides its default"
BY_MODULE = "the module's own default, because the setting is missing"

# The security group module's named rules: from port, to port, protocol. A name
# that is not here is unknown.
NAMED_RULES = {
    "all-all": (-1, -1, "-1"),
    "all-tcp": (0, 65535, "tcp"),
    "all-udp": (0, 65535, "udp"),
    "all-icmp": (-1, -1, "icmp"),
    "all-ipv6-icmp": (-1, -1, "58"),
    "ssh-tcp": (22, 22, "tcp"),
    "rdp-tcp": (3389, 3389, "tcp"),
    "rdp-udp": (3389, 3389, "udp"),
    "http-80-tcp": (80, 80, "tcp"),
    "http-8080-tcp": (8080, 8080, "tcp"),
    "https-443-tcp": (443, 443, "tcp"),
    "https-8443-tcp": (8443, 8443, "tcp"),
    "dns-tcp": (53, 53, "tcp"),
    "dns-udp": (53, 53, "udp"),
    "mysql-tcp": (3306, 3306, "tcp"),
    "postgresql-tcp": (5432, 5432, "tcp"),
    "mssql-tcp": (1433, 1433, "tcp"),
    "redis-tcp": (6379, 6379, "tcp"),
    "mongodb-27017-tcp": (27017, 27017, "tcp"),
    "nfs-tcp": (2049, 2049, "tcp"),
}


def supported(source: str | None) -> str | None:
    """The module's plain name, or None for a module that is not followed."""
    name = (source or "").removeprefix(HOST)
    return name if name in SWITCHES else None


def convert(call: RawResource, budget: Budget) -> list[Resource]:
    """What one module call creates, in the shared model."""
    a, at = call.attributes, call.at
    if _switch(a, SWITCHES[call.type], at).data is False:
        return []

    def resource(kind: str, fields: dict) -> Resource:
        # No attributes: the call itself is what is searched for secrets, once.
        return Resource(
            call.format, call.scope, call.address, call.type, kind, at, Block(at), fields
        )

    if call.type == S3:
        return [resource("s3_bucket", _s3(call, budget))]
    if call.type == RDS:
        return [resource("rds_instance", {
            "publicly_accessible": _switch(a, "publicly_accessible", at),
            "storage_encrypted": _or_unknown(_switch(a, "storage_encrypted", at), BY_VERSION),
            "backup_days": _or_unknown(
                number(scalar(pick(a, "backup_retention_period", at=at), at)), BY_MODULE
            ),
            "deletion_protection": _or_unknown(
                _switch(a, "deletion_protection", at), BY_MODULE
            ),
        })]
    if call.type == SECURITY_GROUP:
        return [resource("security_group", {"rules": _group_rules(call, budget)})]
    found = [resource("ebs_volume", {
        "encrypted": [_encrypted(d) for d in _disks(a)], "metadata": _metadata(a, at),
        **root_fields(
            missing_root(a.get("ebs_block_device"), at, a.get("root_block_device")),
            a.get("launch_template", Value(None, at)), at,
        ),
    })]
    key = "security_group_ingress_rules"
    if key in a and _switch(a, "create_security_group", at).data is not False:
        found.append(resource("security_group", {"rules": _mapped_rules(call, a[key])}))
    return found


# --- reading settings -----------------------------------------------------


def _get(tree: Value | Block, key: str, at: Location) -> Tree:
    """One key of an object. Unknown if a part that cannot be read may set it."""
    if isinstance(tree, Block):
        names = list(tree)
        later = names[names.index(key) + 1 :] if key in tree else names
        if any(name.startswith("(unknown") for name in later):
            return unresolved("an object that could not be fully read", at)
    return pick(tree, key, at=at)


def _switch(block: Block, key: str, at: Location) -> Value:
    return boolean(scalar(pick(block, key, at=at), at))


def _or_unknown(value: Value, reason: str) -> Value:
    return unresolved(reason, value.at) if value.is_absent else value


def _entries(tree: Tree | None) -> list[Value | Block]:
    """The objects in a list of objects, or in a map of them."""
    return flatten(list(tree.values()) if isinstance(tree, dict) else tree)


# --- S3 -------------------------------------------------------------------


def _s3(call: RawResource, budget: Budget) -> dict:
    a, at = call.attributes, call.at
    return {
        "name": scalar(pick(a, "bucket", at=at), at),
        "acl": scalar(pick(a, "acl", at=at), at),
        "grants": grantees(a.get("grant", []), at),
        "policies": _s3_policies(call, budget),
        "public_access_block": _s3_access_block(a, at),
        "versioning": _s3_versioning(a, at),
    }


def _s3_policies(call: RawResource, budget: Budget) -> list:
    attached = _switch(call.attributes, "attach_policy", call.at)
    if attached.is_absent or attached.data is False:
        return []
    document = parse_policy(call.attributes.get("policy", []), call.address, budget)
    if document is None or not document.statements and not document.unknowns:
        return []
    if attached.unknown:
        # What it allows, it allows only perhaps.
        for statement in document.statements:
            if statement.effect.data == "Allow":
                statement.effect = attached
    return [document]


def _s3_access_block(a: Block, at: Location) -> dict[str, Value] | None:
    created = _switch(a, "attach_public_policy", at)
    if created.data is False:
        return None
    if created.unknown:
        return dict.fromkeys(ACCESS_BLOCK, created)
    # Off before v3.9.0, on since.
    return {name: _or_unknown(_switch(a, name, at), BY_VERSION) for name in ACCESS_BLOCK}


def _s3_versioning(a: Block, at: Location) -> Value:
    """``enabled``, or ``status`` as "Enabled" or true."""
    settings = a.get("versioning")
    if not isinstance(settings, Block):
        return scalar(settings, at) if isinstance(settings, Value) else Value(None, at)
    enabled = boolean(scalar(_get(settings, "enabled", settings.at), settings.at))
    if not enabled.is_absent:
        return enabled
    status = scalar(_get(settings, "status", settings.at), settings.at)
    if status.is_known:
        return replace(status, data=str(status.data).lower() in ("enabled", "true"))
    return status


# --- EC2 disks ------------------------------------------------------------


def _disks(a: Block) -> list[Value | Block]:
    return [
        *flatten(a.get("root_block_device")),
        *flatten(a.get("ebs_block_device")),
        *_entries(a.get("ebs_volumes")),
    ]


def _metadata(a: Block, at: Location) -> dict[str, Value]:
    options = a.get("metadata_options", Value(None, at))
    if isinstance(options, list):  # accepted, like the block of a normal instance
        options = options[0] if options else Value(None, at)
    tokens, endpoint = (
        scalar(_get(options, name, at), at) for name in ("http_tokens", "http_endpoint")
    )
    return {"tokens": _or_unknown(tokens, BY_MODULE), "endpoint": endpoint}


def _encrypted(disk: Value | Block) -> Value:
    value = boolean(scalar(_get(disk, "encrypted", disk.at), disk.at))
    return _or_unknown(value, "the module and account defaults, because it is not set")


# --- security group rules -------------------------------------------------


def _rule(
    call: RawResource, at: Location, protocol: Value, start: Value, end: Value,
    cidrs: list[Value],
) -> NetworkRule:
    if protocol.is_known:
        protocol = replace(protocol, data=str(protocol.data).lower())
    direction = Value("ingress", at)
    return NetworkRule(
        at, call.address, direction, protocol, number(start), number(end), cidrs
    )


def _unreadable(call: RawResource, value: Value, cidrs: list[Value] | None = None) -> NetworkRule:
    unknown = value if value.unknown else unresolved("an invalid rule", value.at)
    return _rule(call, value.at, unknown, unknown, unknown, cidrs or [unknown])


def _mapped_rules(call: RawResource, tree: Tree) -> list[NetworkRule]:
    """A map of rules: security group from v6, EC2 instance from v6."""
    rules = []
    for item in _entries(tree):
        if isinstance(item, Value):
            rules.append(_unreadable(call, item))
            continue
        read = {
            key: scalar(_get(item, key, item.at), item.at)
            for key in ("ip_protocol", "from_port", "to_port", "cidr_ipv4", "cidr_ipv6")
        }
        protocol, start, end, *cidrs = read.values()
        if protocol.is_absent:
            protocol = Value("tcp", item.at)
        # One port may be given alone.
        start, end = (end if start.is_absent else start), (start if end.is_absent else end)
        rules.append(_rule(call, item.at, protocol, start, end, cidrs))
    return rules


def _split(tree: Tree, at: Location, budget: Budget) -> list[Value]:
    """Addresses, where one text can hold several separated by commas."""
    found = []
    for item in flatten(tree):
        value = scalar(item, at)
        marked = mark_unknowns(value)
        if marked is None:
            found.append(value)
            continue
        text, unknowns = marked
        for piece in filter(None, map(str.strip, text.split(","))):
            part = join_text(unmark(piece, unknowns), value.at, budget)
            origins = tuple(dict.fromkeys((*value.origins, *part.origins)))
            found.append(replace(part, origins=origins))
    return found


def _named(call: RawResource, name: Value) -> tuple[Value, Value, Value]:
    """From port, to port and protocol of a named rule."""
    entry = None
    if name.is_known:
        # The caller may replace the module's table with their own.
        custom = call.attributes.get("rules")
        if custom is None:
            entry = NAMED_RULES.get(str(name.data))
        elif isinstance(custom, Block) and isinstance(custom.get(str(name.data)), list):
            entry = [scalar(item, name.at) for item in custom[str(name.data)]]
    if entry is None or len(entry) < 3:
        unknown = name if name.unknown else unresolved("a rule name that is not known", name.at)
        return unknown, unknown, unknown
    return tuple(
        item if isinstance(item, Value) else Value(item, name.at, name.origins)
        for item in entry[:3]
    )


def _group_rules(call: RawResource, budget: Budget) -> list[NetworkRule]:
    a, at = call.attributes, call.at
    shared = {
        key: _split(a.get(f"ingress_{key}", []), at, budget)
        for key in ("cidr_blocks", "ipv6_cidr_blocks")
    }
    named_cidrs = [value for cidrs in shared.values() for value in cidrs]

    rules = []
    listed = a.get("ingress_rules")
    if isinstance(listed, Block):
        rules += _mapped_rules(call, listed)
    else:
        for name in flatten(listed):
            if isinstance(name, Block):
                rules += _mapped_rules(call, [name])
            elif name.unknown and isinstance(listed, Value):
                # Names or a map: the map form would bring its own addresses.
                rules.append(_unreadable(call, name, named_cidrs))
            else:
                start, end, protocol = _named(call, name)
                rules.append(_rule(call, name.at, protocol, start, end, named_cidrs))

    for key, default in shared.items():
        for item in _entries(a.get(f"ingress_with_{key}")):
            if isinstance(item, Value):
                rules.append(_unreadable(call, item))
                continue
            name = scalar(_get(item, "rule", item.at), item.at)
            named = _named(call, name)
            written = [
                scalar(_get(item, setting, item.at), item.at)
                for setting in ("from_port", "to_port", "protocol")
            ]
            start, end, protocol = (
                fallback if value.is_absent else value
                for value, fallback in zip(written, named)
            )
            cidrs = default
            if key in item or any(n.startswith("(unknown") for n in item):
                cidrs = _split(_get(item, key, item.at), item.at, budget)
            rules.append(_rule(call, item.at, protocol, start, end, cidrs))
    return rules
