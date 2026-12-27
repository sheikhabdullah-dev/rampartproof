"""Symbolic evaluation of a ruleset: which packets reach which verdict, as logic formulas."""

import hashlib
import json
from collections import Counter
from dataclasses import dataclass

import z3

from rampartproof import RampartError, render
from rampartproof import packet as p
from rampartproof.packet import Packet, constant
from rampartproof.ruleset import Chain, Rule, Ruleset

PATHS = {
    "input": ("prerouting", "input"),
    "forward": ("prerouting", "forward", "postrouting"),
    "output": ("output", "postrouting"),
}
CONNTRACK_PRIORITY = -200
NO_EFFECT = {"counter", "log", "comment", "last", "secmark"}
CHANGES_NOTHING_MODELLED = {"flow", "ct helper", "ct timeout", "ct expectation"}
PAYLOAD_PROTOCOLS = {
    "tcp": 6, "udp": 17, "udplite": 136, "sctp": 132, "dccp": 33,
    "igmp": 2, "gre": 47, "esp": 50, "ah": 51, "comp": 108,
}  # fmt: skip
# Reading any other meta key, an option or a connection detail can fail, and then the rule does not match.
ALWAYS_READABLE = {
    "length", "protocol", "priority", "mark", "nfproto", "l4proto", "iif", "oif", "iifname", "oifname",
    "pkttype", "cpu", "random", "time", "day", "hour",
}  # fmt: skip
MAY_BE_ABSENT = {"exthdr", "ip option", "tcp option", "sctp chunk", "rt", "socket", "osf", "ipsec", "tunnel"}
INVALID, UNTRACKED = (z3.BitVecVal(p.CT_STATES[name], 8) for name in ("invalid", "untracked"))
TRUE, FALSE = z3.BoolVal(True), z3.BoolVal(False)


@dataclass
class Outcome:
    verdict: str  # accept, drop or reject
    condition: z3.BoolRef
    rule: Rule | None  # None when a chain policy decided
    chain: Chain | None  # None when no chain looked at the packet

    def where(self) -> str:
        if not self.chain:
            return "no filter chain"
        if self.rule:
            return self.rule.where()
        return f"{self.chain.family} {self.chain.table} {self.chain.name} policy"


@dataclass
class Hit:
    rule: Rule
    reached: z3.BoolRef
    matches: z3.BoolRef
    leaves: z3.BoolRef  # a packet that gets to this rule goes no further down the chain
    entry: int  # which visit to the chain this is
    entered: z3.BoolRef


def interface_patterns(*rulesets: Ruleset) -> set[str]:
    """Collect every interface name or pattern the rules mention."""
    found = set()

    def names(right, positions: list[bool]):
        """Take names from a value, a set or a map; `positions` says which parts are interfaces."""
        if isinstance(right, dict) and "set" in right:
            right = right["set"]
        for element in right if isinstance(right, list) else [right]:
            element = _plain(element)
            parts = element["concat"] if isinstance(element, dict) and "concat" in element else [element]
            found.update(
                part
                for part, wanted in zip(parts, positions, strict=False)
                if wanted and isinstance(part, str) and part != "*" and not part.startswith("@")
            )

    def keys(entries) -> list:
        return [entry[0] for entry in entries]

    for ruleset in rulesets:
        for chain in ruleset.chains.values():
            for rule in chain.rules:
                for item in rule.expr:
                    if "match" in item:
                        names(item["match"]["right"], _interface_positions(item["match"]["left"]))
                    if "vmap" in item and isinstance(item["vmap"]["data"], dict):
                        names(keys(item["vmap"]["data"]["set"]), _interface_positions(item["vmap"]["key"]))
        for body in ruleset.sets.values():
            kinds = body["type"] if isinstance(body["type"], list) else [body["type"]]
            elements = body.get("elem", [])
            names(
                keys(elements) if "map" in body else elements, [k in ("ifname", "iface_index") for k in kinds]
            )
    return found


def _interface_positions(left) -> list[bool]:
    """Which parts of the left side of a match are interfaces."""
    parts = left["concat"] if isinstance(left, dict) and "concat" in left else [left]
    keys = [part.get("meta", {}).get("key") if isinstance(part, dict) else None for part in parts]
    return [key in ("iif", "oif", "iifname", "oifname") for key in keys]


class Evaluation:
    """Runs one symbolic packet through every filter chain on a path."""

    def __init__(self, ruleset: Ruleset, packet: Packet, path: str, label: str = "ruleset"):
        self.ruleset, self.packet, self.label = ruleset, packet, label
        self._changed: dict[str, z3.BitVecRef] = {}  # unmodelled values set by a rule
        self._tainted: set[str] = set()  # texts whose value a rule may have changed
        self._uses: Counter = Counter()
        self.warnings = set(ruleset.warnings)
        self.now = dict(packet.fields)  # header fields as changed by the rules so far
        self.blocked: list[Outcome] = []
        self.passed: list[Outcome] = []
        self.hits: list[Hit] = []
        self._entries = 0
        self.definitions: list[z3.BoolRef] = []  # must be added to any solver that uses the results
        alive = TRUE
        self._untracked = FALSE
        untracked_early = None  # what notrack did before connection tracking
        for hook in PATHS[path]:
            self._set_interfaces(hook)
            for chain in ruleset.base_chains(hook):
                self._tracked = not (
                    hook in ("prerouting", "output") and chain.priority <= CONNTRACK_PRIORITY
                )
                if self._tracked and untracked_early is None:
                    untracked_early = self._untracked
                self._set_state()
                self._stopped = FALSE
                self._base = chain
                fell_through = self._chain(chain, z3.And(alive, self._family(chain.family)), 0)
                if chain.policy == "drop":
                    self.blocked.append(Outcome("drop", fell_through, None, chain))
                    self._stopped = z3.Or(self._stopped, fell_through)
                else:
                    self.passed.append(Outcome("accept", fell_through, None, chain))
                alive = z3.And(alive, z3.Not(self._stopped))
        self.accepted = alive
        early = self._untracked if untracked_early is None else untracked_early
        # The state that connection tracking leaves on the packet
        self.state = z3.If(early, UNTRACKED, packet.fields["state"])

    def _set_state(self) -> None:
        known = self.packet.fields["state"] if self._tracked else INVALID
        self.now["state"] = z3.If(self._untracked, UNTRACKED, known)

    def _set_interfaces(self, hook: str) -> None:
        absent = z3.BitVecVal(0, 16)
        fields = self.packet.fields
        self.now["iif"] = absent if hook == "output" else fields["iif"]
        self.now["oif"] = absent if hook in ("prerouting", "input") else fields["oif"]
        self._hook = hook

    def _family(self, family: str):
        f = self.now["family"]
        return {"ip": f == p.IPV4, "ip6": f == p.IPV6}.get(family, TRUE)

    # Rules and verdicts

    def _chain(self, chain: Chain, active, depth: int):
        """Evaluate a chain and return the condition under which it ends without a verdict."""
        if depth > 16:
            raise RampartError(f"chains jump too deep at {chain.name}")
        returned, entered = FALSE, active
        self._entries += 1
        entry = self._entries
        for rule in chain.rules:
            condition = active
            matches = TRUE
            left_chain, resumed = FALSE, FALSE
            for item in rule.expr:
                name, body = next(iter(item.items()))
                if name == "match":
                    matches = z3.And(matches, self._match(rule, body))
                elif name in NO_EFFECT:
                    continue
                elif name in ("accept", "drop", "reject", "jump", "goto", "return", "continue"):
                    if name == "reject":
                        matches = z3.And(matches, self._reject_needs(body))
                    hit = z3.And(condition, matches)
                    gone, back, ret = self._verdict(rule, {name: body}, hit, depth)
                    left_chain = z3.Or(left_chain, gone)
                    resumed, returned = z3.Or(resumed, back), z3.Or(returned, ret)
                elif name == "vmap":
                    found, gone, back, ret = self._vmap(rule, body, condition, matches, depth)
                    matches = z3.And(matches, found)
                    left_chain = z3.Or(left_chain, gone)
                    resumed, returned = z3.Or(resumed, back), z3.Or(returned, ret)
                else:
                    matches = z3.And(matches, self._other(rule, item, z3.And(condition, matches)))
            direct = {"accept", "drop", "reject", "goto", "return"} & {next(iter(i)) for i in rule.expr}
            leaves = matches if direct else z3.And(left_chain, z3.Not(resumed))
            self.hits.append(Hit(rule, active, matches, leaves, entry, entered))
            active = z3.And(active, z3.Not(left_chain))
            if resumed is not FALSE:
                active = z3.Or(active, resumed)
            active = self._define(active)
        return z3.Or(active, returned)

    def _define(self, condition):
        """Give a condition a name, so that later formulas stay small."""
        name = z3.Bool(f"{self.label} step {len(self.definitions)}")
        self.definitions.append(name == condition)
        return name

    def _verdict(self, rule: Rule, item: dict, hit, depth: int):
        """Apply a verdict. Returns (left this chain, came back to the next rule, returned)."""
        name, body = next(iter(item.items()))
        if name in ("accept", "drop", "reject"):
            outcome = Outcome(name, hit, rule, self._base)
            if name == "accept":
                self.passed.append(outcome)
            else:
                self.blocked.append(outcome)
                self._stopped = z3.Or(self._stopped, hit)
            return hit, FALSE, FALSE
        if name == "return":
            return hit, FALSE, hit
        if name == "continue":
            return FALSE, FALSE, FALSE
        if name in ("jump", "goto"):
            target = self.ruleset.chains.get((rule.family, rule.table, body["target"]))
            if target is None:
                raise RampartError(f"{rule.where()} jumps to a missing chain {body['target']}")
            back = self._chain(target, hit, depth + 1)
            return (hit, back, FALSE) if name == "jump" else (hit, FALSE, back)
        raise RampartError(f"{rule.where()}: verdict {name!r} is not supported")

    def _vmap(self, rule: Rule, body: dict, condition, matches, depth: int):
        entries, changing = self._elements(rule, body["data"])
        if changing:
            raise RampartError(f"{rule.where()}: verdict maps that change at run time are not supported")
        needs = self._needs(body["key"])
        gone, back, returned, found = FALSE, FALSE, FALSE, FALSE
        for key, verdict in sorted(entries, key=lambda e: _plain(e[0]) == "*"):
            if _plain(key) == "*":
                here = z3.And(needs, z3.Not(found))
            else:
                here = z3.And(needs, self._equal(rule, body["key"], [key]))
            found = z3.Or(found, here)
            left, resumed, ret = self._verdict(rule, verdict, z3.And(condition, matches, here), depth)
            gone, back, returned = z3.Or(gone, left), z3.Or(back, resumed), z3.Or(returned, ret)
        return found, gone, back, returned

    def _other(self, rule: Rule, item: dict, hit):
        """Statements that are not a match or a verdict. Returns when the rule goes on."""
        name, body = next(iter(item.items()))
        if name == "mangle":
            return self._mangle(rule, body, hit)
        if name == "notrack":
            # The kernel ignores notrack on a packet that already belongs to a connection.
            self._untracked = z3.Or(self._untracked, z3.And(hit, self.now["state"] == INVALID))
            self._set_state()
            return TRUE
        if name in CHANGES_NOTHING_MODELLED:
            return TRUE
        if name == "queue":
            raise RampartError(f"{rule.where()}: queue hands the packet to a program, which cannot be proved")
        if name in ("limit", "quota", "ct count", "set", "map", "xt", "meter"):
            # Each of these keeps its own state, so two equal ones can still disagree.
            needs = self._needs(body.get("elem")) if name in ("set", "map") else TRUE
            goes_on = self._unknown_bool(self._numbered(_text(item)))
            if name in ("set", "map"):
                self._tainted.add(body["set"] if name == "set" else body["map"])
            return z3.And(needs, goes_on)
        raise RampartError(f"{rule.where()}: statement {name!r} is not supported")

    def _mangle(self, rule: Rule, body: dict, hit):
        key = body["key"]
        needs = z3.And(self._needs(key), self._needs(body["value"]))
        hit = z3.And(hit, needs)
        if self._base.kind == "route":
            self.warnings.add(
                "a route chain changes packets, so the kernel may pick another output interface"
            )
        field, kind = self._field(key)
        old = self.now[field] if field else self._unknown_value(_text(key))
        new = self._computed(kind, body["value"], old.size())
        if new is None:
            text = self._numbered(f"value set by {rule.where()} of {self.label}")
            new = self.packet.opaque.setdefault(text, z3.BitVec(f"?{text}", old.size()))
        if field:
            self.now[field] = z3.If(hit, new, old)
            self._tainted.add("mark" if field == "mark" else "")
        else:
            self._changed[_text(key)] = z3.If(hit, new, old)
            self._tainted.add(_text(key))
        return needs

    def _computed(self, kind: str, value, width: int):
        """The bits of a value being assigned, or None when it is not modelled."""
        if isinstance(value, dict):
            for sign, apply in (("|", "__or__"), ("&", "__and__"), ("^", "__xor__")):
                if sign in value:
                    first, *rest = (self._computed(kind, part, width) for part in value[sign])
                    for part in rest:
                        if first is None or part is None:
                            return None
                        first = getattr(first, apply)(part)
                    return first
            if any(k in value for k in ("meta", "ct", "payload")):
                bits, _ = self._value(value)
                return bits if bits.size() == width else None
            return None
        try:
            return z3.BitVecVal(self._number(kind, value), width)
        except RampartError:
            return None

    # Facts about the packet that are not modelled stay unknown but consistent

    def _numbered(self, text: str) -> str:
        self._uses[text] += 1
        return text if self._uses[text] == 1 else f"{text} (use {self._uses[text]})"

    def _name(self, text: str) -> str:
        if any(changed in text for changed in self._tainted):
            return f"{text} (after a change by the {self.label})"
        if any(word in text for word in ("numgen", "random")):
            return self._numbered(text)
        return text

    def _unknown_bool(self, text: str):
        return self.packet.opaque_bool(self._name(text))

    def _unknown_value(self, text: str):
        if text in self._changed:
            return self._changed[text]
        return self.packet.opaque_value(self._name(text))

    def _reject_needs(self, body):
        """nft leaves the protocol test out of the listing when the reject type implies it."""
        kind = (body or {}).get("type")
        return {
            "tcp reset": self.now["proto"] == p.TCP,
            "icmp": self.now["family"] == p.IPV4,
            "icmpv6": self.now["family"] == p.IPV6,
        }.get(kind, TRUE)

    # Matches

    def _match(self, rule: Rule, body: dict):
        left, right, op = body["left"], body["right"], body["op"]
        # `exists` and `missing` tests never fail to read.
        needs = TRUE if isinstance(right, bool) else self._needs(left)
        if op in ("==", "in", "!=", "!"):
            equal = self._equal(rule, left, right, bits=op in ("in", "!"))
            return z3.And(needs, z3.Not(equal) if op in ("!=", "!") else equal)
        value, kind = self._value(left)
        if kind == "opaque" and not isinstance(right, int):
            return z3.And(needs, self._unknown_bool(_text(body)))
        compare = {"<": z3.ULT, ">": z3.UGT, "<=": z3.ULE, ">=": z3.UGE}.get(op)
        if compare is None:
            raise RampartError(f"{rule.where()}: operator {op!r} is not supported")
        limit = z3.BitVecVal(self._number(kind, right), value.size())
        return z3.And(needs, self._readable(left, compare(value, limit), _text(body)))

    def _needs(self, expression):
        """The protocol tests nft adds by itself before it reads a header field."""
        if not isinstance(expression, dict):
            return TRUE
        if "payload" in expression:
            f, protocol = self.now, expression["payload"].get("protocol")
            if protocol == "th":  # other protocols may be too short to read
                return z3.Or(*[f["proto"] == n for n in p.PORT_PROTOCOLS], self._present(expression))
            if protocol in PAYLOAD_PROTOCOLS:
                return f["proto"] == PAYLOAD_PROTOCOLS[protocol]
            needs = {
                "ip": f["family"] == p.IPV4,
                "ip6": f["family"] == p.IPV6,
                "icmp": z3.And(f["family"] == p.IPV4, f["proto"] == p.ICMP),
                "icmpv6": z3.And(f["family"] == p.IPV6, f["proto"] == p.ICMPV6),
            }.get(protocol)
            return self._present(expression) if needs is None else needs
        if "ct" in expression and expression["ct"].get("key") != "state":
            tracked = z3.And([self.now["state"] != p.CT_STATES[s] for s in ("invalid", "untracked")])
            return z3.And(tracked, self._present(expression))
        if "meta" in expression and expression["meta"]["key"] not in ALWAYS_READABLE:
            return self._present(expression)
        if MAY_BE_ABSENT & set(expression):
            return self._present(expression)
        parts = []
        for inner in expression.values():
            for part in inner if isinstance(inner, list) else [inner]:
                parts.append(self._needs(part))
        return z3.And(parts) if parts else TRUE

    def _present(self, expression):
        return self._unknown_bool(f"{_text(expression)} is present")

    def _readable(self, left, condition, text: str):
        """`th` ports exist only for protocols that have ports; otherwise the bytes are unknown."""
        if '"protocol": "th"' in json.dumps(left):
            ports = z3.Or([self.now["proto"] == n for n in p.PORT_PROTOCOLS])
            return z3.If(ports, condition, self._unknown_bool(text))
        return condition

    def _field(self, left: dict) -> tuple[str | None, str]:
        """Name of the modelled packet field that an expression reads, and its kind."""
        match left:
            case {"payload": {"protocol": "ip", "field": "saddr" | "daddr" as name}}:
                return name + "4", "ip4"
            case {"payload": {"protocol": "ip6", "field": "saddr" | "daddr" as name}}:
                return name + "6", "ip6"
            case {"payload": {"protocol": "ip", "field": "protocol"}}:
                return "proto", "proto"
            case {"payload": {"protocol": "ip6", "field": "nexthdr"}}:
                return "nexthdr", "nexthdr"
            case {"payload": {"protocol": protocol, "field": "sport" | "dport" as name}} if (
                protocol == "th" or protocol in PAYLOAD_PROTOCOLS
            ):
                return name, "port"
            case {"payload": {"protocol": "tcp", "field": "flags"}}:
                return "flags", "flags"
            case {"payload": {"protocol": "icmp" | "icmpv6" as protocol, "field": "type" | "code" as name}}:
                return name, f"{protocol}_{name}"
            case {"meta": {"key": "l4proto"}}:
                return "proto", "proto"
            case {"meta": {"key": "nfproto"}}:
                return "family", "family"
            case {"meta": {"key": "protocol"}}:
                return "family", "ethertype"
            case {"meta": {"key": "iif" | "iifname"}}:
                return "iif", "interface"
            case {"meta": {"key": "oif" | "oifname"}}:
                return "oif", "interface"
            case {"meta": {"key": "mark"}}:
                return "mark", "mark"
            case {"ct": {"key": "state"}}:
                return "state", "state"
        return None, "opaque"

    def _value(self, left):
        """The bits an expression reads, and the kind of constants it is compared with."""
        if isinstance(left, dict) and "&" in left:
            value, kind = self._value(left["&"][0])
            mask = left["&"][1]
            if kind in ("interface", "ethertype") or (kind == "opaque" and not isinstance(mask, int)):
                return self._unknown_value(_text(left)), "opaque"
            return value & z3.BitVecVal(self._number(kind, mask), value.size()), kind
        field, kind = self._field(left) if isinstance(left, dict) else (None, "opaque")
        if field is None:
            return self._unknown_value(_text(left)), "opaque"
        return self.now[field], kind

    def _number(self, kind: str, right) -> int:
        if isinstance(right, dict) and "|" in right:
            right = right["|"]
        if isinstance(right, list):  # flags joined with a comma or |
            total = 0
            for part in right:
                total |= self._number(kind, part)
            return total
        if kind == "opaque":
            if isinstance(right, int):
                return right
            return (1 << 63) | int.from_bytes(_digest(_text(right)), "big")
        number = constant(kind, right)
        if kind == "ethertype":
            number = {p.ETHER_TYPES["ip"]: p.IPV4, p.ETHER_TYPES["ip6"]: p.IPV6}.get(number, 0)
        return number

    def _elements(self, rule: Rule, right) -> tuple[list, bool]:
        """Elements of a named or inline set, and whether the set changes at run time."""
        if isinstance(right, str):
            body = self.ruleset.sets.get((rule.family, rule.table, right[1:]))
            if body is None:
                raise RampartError(f"{rule.where()} uses a missing set {right}")
            flags = body.get("flags", [])
            flags = flags if isinstance(flags, list) else [flags]
            return body.get("elem", []), bool({"dynamic", "timeout"} & set(flags))
        elements = right["set"]
        return (elements if isinstance(elements, list) else [elements]), False

    def _equal(self, rule: Rule, left, right, bits: bool = False):
        text = f"{_text(left)} = {_text(right)}"
        if isinstance(right, str) and right.startswith("@"):
            elements, changing = self._elements(rule, right)
            if changing:
                return self._unknown_bool(f"{_text(left)} in {right} of table {rule.table}")
        elif isinstance(right, dict) and "set" in right:
            elements, _ = self._elements(rule, right)
        elif bits:
            value, kind = self._value(left)
            if kind == "opaque" and not isinstance(right, int):
                return self._unknown_bool(f"{_text(left)} has any of {_text(right)}")
            mask = z3.BitVecVal(self._number(kind, right), value.size())
            return self._readable(left, value & mask != 0, text)
        elif isinstance(right, list) and right and isinstance(right[0], (str, int, dict)):
            is_key = len(right) == 1
            elements = right if is_key else [{"|": right}]
        else:
            elements = [right]
        plain = [_plain(e) for e in elements]
        if "*" in plain:
            return TRUE
        if isinstance(left, dict) and "concat" in left:
            parts = left["concat"]
            tests = []
            for element in plain:
                values = element["concat"]
                tests.append(z3.And([self._equal(rule, a, [b]) for a, b in zip(parts, values, strict=True)]))
            return z3.Or(tests) if tests else FALSE
        value, kind = self._value(left)
        if kind == "interface":
            numbers = {i for e in plain for i in self.packet.interfaces.matching(str(e))}
            return z3.Or([value == i for i in sorted(numbers)]) if numbers else FALSE
        if kind == "opaque" and any(isinstance(e, (dict, list)) and not _numeric(e) for e in plain):
            return self._unknown_bool(text)
        width = value.size()
        ranges = _merge([self._range(kind, e, width) for e in plain])
        tests = [
            value == low if low == high
            else z3.And(z3.UGE(value, z3.BitVecVal(low, width)), z3.ULE(value, z3.BitVecVal(high, width)))
            for low, high in ranges
        ]  # fmt: skip
        return self._readable(left, z3.Or(tests) if tests else FALSE, text)

    def _range(self, kind: str, element, width: int) -> tuple[int, int]:
        match element:
            case {"range": [low, high]}:
                return self._number(kind, low), self._number(kind, high)
            case {"prefix": {"addr": address, "len": length}}:
                low = self._number(kind, address)
                return low, low | ((1 << (width - length)) - 1)
        number = self._number(kind, element)
        return number, number


def _plain(element):
    """Strip the counter, timeout or comment that nft can attach to a set element."""
    return element["elem"]["val"] if isinstance(element, dict) and "elem" in element else element


def _numeric(element) -> bool:
    return "range" in element and all(isinstance(end, int) for end in element["range"])


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return merged


def _text(item) -> str:
    try:
        return render.statement(item) if isinstance(item, dict) else render.value(item)
    except (KeyError, TypeError, ValueError):
        return json.dumps(item, sort_keys=True)


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode()).digest()[:7]
