"""Security group rules: SSH, RDP and all ports open to the world.

A security group is judged as a whole, because several rules can add up to an
exposure that none has alone: 0.0.0.0/1 plus 128.0.0.0/1 is the whole internet.
Each question is asked twice: once using only what is known, and once assuming
the worst about what is not. A "yes" to the first is a failure; a "yes" to only
the second is an unknown.
"""

import re
from dataclasses import dataclass
from ipaddress import collapse_addresses, ip_network

from app.core.resources import NetworkRule, Resource
from app.core.values import Value
from app.rules.base import (
    PASSED, Outcome, Rule, Severity, Status, defaults_note, describe, having,
)

MAX_PORT = 65535
PROTOCOLS = {"tcp": {"tcp"}, "6": {"tcp"}, "udp": {"udp"}, "17": {"udp"}}
EVERY_PROTOCOL = {"-1", "all"}
WORLD = (ip_network("0.0.0.0/0"), ip_network("::/0"))
PUBLIC_IPV6 = ip_network("2000::/3")  # every public IPv6 address
MAX_GROUP_RULES = 300


@dataclass
class Opening:
    rule: NetworkRule
    protocols: set[str]
    start: int
    end: int
    ports: str  # "known", "range" (unknown bounds) or "single" (one unknown port)
    networks: set

    def covers(self, protocol: str, port: int) -> bool:
        return protocol in self.protocols and self.start <= port <= self.end


def networks_of(cidr: Value, assume_worst: bool) -> set:
    if cidr.is_known:
        try:
            return {ip_network(str(cidr.data).strip(), strict=False)}
        except ValueError:
            return set(WORLD) if assume_worst else set()
    if cidr.is_absent or cidr.is_reference or not assume_worst:
        # The address of a real resource is never the whole internet.
        return set()
    # "${var.ip}/32" is narrow whatever the variable holds.
    last = cidr.unknown.template[-1] if cidr.unknown.template else ""
    size = re.search(r"/(\d+)\s*$", last) if isinstance(last, str) else None
    return set() if size and int(size[1]) >= 8 else set(WORLD)


def _opening(rule: NetworkRule, assume_worst: bool) -> Opening | None:
    unclear = [v for v in (rule.direction, rule.protocol) if not v.is_known]
    if unclear and not assume_worst:
        return None
    networks = set().union(*(networks_of(c, assume_worst) for c in rule.cidrs))
    if not networks:
        return None
    if rule.protocol.is_known:
        if rule.protocol.data in EVERY_PROTOCOL:
            return Opening(rule, {"tcp", "udp"}, 0, MAX_PORT, "known", networks)
        protocols = PROTOCOLS.get(rule.protocol.data, set())
        if not protocols:
            return None
    else:
        protocols = {"tcp", "udp"}
    first, last = rule.from_port, rule.to_port
    if first.is_known and last.is_known:
        if first.data == -1 or last.data == -1:
            return Opening(rule, protocols, 0, MAX_PORT, "known", networks)
        return Opening(rule, protocols, first.data, last.data, "known", networks)
    if not assume_worst:
        return None
    start = first.data if first.is_known else 0
    end = last.data if last.is_known else MAX_PORT
    same = first.unknown and last.unknown and first.unknown.symbol
    single = bool(same) and first.unknown.symbol == last.unknown.symbol
    return Opening(rule, protocols, start, end, "single" if single else "range", networks)


def _is_world(openings: list[Opening]) -> bool:
    return is_world(set().union(*(o.networks for o in openings)))


def is_world(networks: set) -> bool:
    """Do these together make up the whole internet?"""
    if not networks.isdisjoint(WORLD):
        return True
    v4 = list(collapse_addresses(n for n in networks if n.version == 4))
    if WORLD[0] in v4:
        return True
    v6 = collapse_addresses(n for n in networks if n.version == 6)
    return any(n.supernet_of(PUBLIC_IPV6) for n in v6)


def _open_at(openings: list[Opening], protocol: str, port: int) -> list[Opening]:
    """The rules that together open this port to the world, or none."""
    used = [o for o in openings if o.covers(protocol, port)]
    if not used or not _is_world(used):
        return []
    alone = [o for o in used if _is_world([o])]
    return alone or used


def _all_open(openings: list[Opening], protocol: str) -> list[Opening]:
    """The rules that together open every port, or none."""
    ranges = [o for o in openings if protocol in o.protocols and o.ports != "single"]
    for opening in ranges:
        if opening.start <= 1 and opening.end >= MAX_PORT and _is_world([opening]):
            return [opening]
    if len(ranges) > MAX_GROUP_RULES:
        return []
    # What is open can only change where a range starts or ends.
    starts = {1} | {p for o in ranges for p in (o.start, o.end + 1) if 1 <= p <= MAX_PORT}
    used: list[Opening] = []
    for port in sorted(starts):
        found = _open_at(ranges, protocol, port)
        if not found:
            return []
        used += [o for o in found if o not in used]
    return used


def _evidence(openings: list[Opening]) -> str:
    parts, values = [], []
    for opening in openings[:10]:
        rule = opening.rule
        if rule.protocol.is_known and rule.protocol.data in EVERY_PROTOCOL:
            traffic = "All traffic"
        else:
            ports = [describe(rule.from_port), describe(rule.to_port)]
            span = ports[0] if ports[0] == ports[1] else " to ".join(ports)
            traffic = f"{describe(rule.protocol)} port {span}"
            values += [rule.protocol, rule.from_port, rule.to_port]
        relevant = [c for c in rule.cidrs if networks_of(c, assume_worst=True)]
        sources = ", ".join(
            describe(c) if c.unknown or networks_of(c, False) else "an invalid address range"
            for c in relevant[:10]
        )
        values += relevant
        parts.append(f"{traffic} from {sources} ({rule.address}).")
    return " ".join(parts) + defaults_note(*values)


def _views(resource: Resource) -> tuple[list[Opening], list[Opening]]:
    rules = resource.fields["rules"]
    return tuple(
        [o for o in (_opening(rule, worst) for rule in rules) if o] for worst in (False, True)
    )


def _find_all(openings: list[Opening]) -> list[Opening]:
    return _all_open(openings, "tcp") or _all_open(openings, "udp")


def _outcome(known: list[Opening], possible: list[Opening], what: str) -> Outcome:
    if known:
        evidence = _evidence(known)
        used = [o.rule for o in known]
        unclear = [
            o for o in possible
            if o.rule not in used
            and any(v.unknown for v in (o.rule.protocol, o.rule.from_port, *o.rule.cidrs))
        ]
        if unclear:
            evidence += f" Also not known: {_evidence(unclear)}"
        return Outcome(
            Status.FAIL, known[0].rule.at, f"{what} open to the internet.", evidence
        )
    if possible:
        return Outcome(
            Status.UNKNOWN, possible[0].rule.at,
            f"Whether {what.replace('All', 'all', 1)} open to the internet could not be determined.",
            _evidence(possible),
        )
    return PASSED


def check_all_ports(resource: Resource) -> list[Outcome]:
    known, possible = _views(resource)
    return [_outcome(_find_all(known), _find_all(possible), "All ports are")]


def _port_check(port: int, protocols: tuple[str, ...], what: str):
    def find(openings: list[Opening]) -> list[Opening]:
        return next(filter(None, (_open_at(openings, p, port) for p in protocols)), [])

    def check(resource: Resource) -> list[Outcome]:
        known, possible = _views(resource)
        if _find_all(known):
            return []  # reported once, by the rule for all ports
        outcome = _outcome(find(known), find(possible), what)
        if outcome.status is Status.UNKNOWN:
            # Same for "all ports, from an unknown address".
            if _find_all([o for o in possible if o.ports == "known"]):
                return []
        return [outcome]

    return check


def _services_check(services: dict[int, str]):
    """Several TCP ports as one check, naming those that are open."""

    def check(resource: Resource) -> list[Outcome]:
        known, possible = _views(resource)
        if _find_all(known):
            return []  # reported once, by the rule for all ports

        def find(openings: list[Opening]) -> dict[int, list[Opening]]:
            found = {port: _open_at(openings, "tcp", port) for port in services}
            return {port: used for port, used in found.items() if used}

        def used(found: dict[int, list[Opening]]) -> list[Opening]:
            unique: list[Opening] = []
            for openings in found.values():
                unique += [o for o in openings if o not in unique]
            return unique

        is_open, may_be_open = find(known), find(possible)
        if not is_open and _find_all([o for o in possible if o.ports == "known"]):
            return []  # the same, for "all ports, from an unknown address"
        names = [f"{services[port]} (port {port})" for port in is_open or may_be_open]
        what = " and ".join(filter(None, (", ".join(names[:-1]), *names[-1:])))
        verb = "is" if len(names) == 1 else "are"
        return [_outcome(used(is_open), used(may_be_open), f"{what} {verb}")]

    return check


_CLOSE = "Allow only known address ranges, or use a VPN or Session Manager instead."
SSH_OPEN = Rule(
    "GR-02", "SSH open to the world", Severity.CRITICAL,
    "Port 22 is scanned constantly, and one weak or leaked key gives a shell.",
    _CLOSE, having("security_group", "rules"),
    _port_check(22, ("tcp",), "SSH (port 22) is"),
)
RDP_OPEN = Rule(
    "GR-03", "RDP open to the world", Severity.CRITICAL,
    "Port 3389 is a common way in for ransomware.",
    _CLOSE, having("security_group", "rules"),
    _port_check(3389, ("tcp", "udp"), "RDP (port 3389) is"),
)
ALL_PORTS_OPEN = Rule(
    "GR-04", "All ports open to the world", Severity.CRITICAL,
    "Every service on the machine, including SSH and RDP, is exposed to the internet.",
    "Open only the ports the service needs, to the address ranges that need them.",
    having("security_group", "rules"), check_all_ports,
)
DATABASE_OPEN = Rule(
    "GR-11", "Database port open to the world", Severity.HIGH,
    "Anyone on the internet can try passwords and known flaws against the database.",
    "Allow only the servers that use the database, by security group or private address.",
    having("security_group", "rules"),
    _services_check({
        3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis",
    }),
)
OLD_SERVICE_OPEN = Rule(
    "GR-12", "Telnet, FTP or SMB open to the world", Severity.HIGH,
    "Telnet and FTP send passwords in the clear, and SMB is a common way in for worms.",
    "Close these ports. Use SSH or SFTP instead, and reach file shares through a VPN.",
    having("security_group", "rules"),
    _services_check({21: "FTP", 23: "Telnet", 445: "SMB"}),
)
