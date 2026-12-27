"""Questions about rulesets: what a set of packets meets, what changed, which rules are dead."""

import ipaddress
import logging
from dataclasses import dataclass, field

import z3

from rampartproof import RampartError, render
from rampartproof import packet as p
from rampartproof.engine import PATHS, Evaluation, Hit, Outcome, interface_patterns
from rampartproof.packet import Interfaces, Packet, constant
from rampartproof.ruleset import Rule, Ruleset

log = logging.getLogger(__name__)
ACCEPTING = z3.BitVecVal(p.TCP_FLAGS["syn"] | p.TCP_FLAGS["ack"], 8)
MOST_WISHES = 50  # unknown facts to settle in an example
MOST_NAMED = 5  # rules listed by number in one reason
FILTERS = ("family", "saddr", "daddr", "proto", "sport", "dport", "icmp_type", "state", "iif", "oif", "mark")


class Undecided(RampartError):
    """The solver ran out of time, so there is neither a proof nor an example."""


@dataclass
class Example:
    packet: str
    values: dict
    verdict: str
    decided_by: str
    rule: str = ""
    depends_on: list[str] = field(default_factory=list)  # empty means certain
    confirmed: str = ""


@dataclass
class Answer:
    path: str
    allowed: Example | None  # None means proved impossible
    blocked: Example | None
    warnings: list[str]


@dataclass
class Change:
    kind: str  # "now allowed" or "now blocked"
    before: Example
    after: Example


@dataclass
class Dead:
    rule: Rule
    text: str
    reason: str


class Question:
    """A symbolic packet, limits on it, and a solver."""

    def __init__(self, rulesets: list[Ruleset], path: str, filters: dict, timeout: int = 60):
        if path not in PATHS:
            raise RampartError(f"unknown path {path!r}; use one of {', '.join(PATHS)}")
        patterns = interface_patterns(*rulesets)
        for name in ("iif", "oif"):
            parts = str(filters.get(name) or "").lstrip("!").split(",")
            patterns |= {part.strip() for part in parts if part.strip()}
        self.path = path
        self._passes: dict = {}
        self.packet = Packet(Interfaces(patterns))
        self.solver = z3.Solver()
        self.solver.set("timeout", timeout * 1000)
        self.solver.add(self.packet.wellformed(path))
        for name, text in filters.items():
            if text not in (None, ""):
                self.solver.add(self._limit(name, str(text)))

    def evaluate(self, ruleset: Ruleset, label: str = "ruleset") -> Evaluation:
        evaluation = Evaluation(ruleset, self.packet, self.path, label)
        self.solver.add(*evaluation.definitions)
        return evaluation

    def _limit(self, name: str, text: str):
        """Turn a filter such as `!10.0.0.0/8, 192.168.1.1` into a formula."""
        f = self.packet.fields
        if name not in FILTERS:
            raise RampartError(f"unknown filter {name!r}; use one of {', '.join(FILTERS)}")
        negate, text = text.startswith("!"), text.lstrip("!")
        parts = [part.strip() for part in text.split(",") if part.strip()]
        if not parts:
            raise RampartError(f"filter {name} is empty")
        if name in ("saddr", "daddr"):
            condition = z3.Or([self._address(name, part) for part in parts])
        elif name in ("iif", "oif"):
            condition = z3.Or([f[name] == i for part in parts for i in self.packet.interfaces.matching(part)])
        else:
            condition = z3.Or([self._number(name, part) for part in parts])
        ports = p.PORT_PROTOCOLS
        needs = {"sport": ports, "dport": ports, "icmp_type": (p.ICMP, p.ICMPV6)}.get(name)
        condition = z3.Not(condition) if negate else condition
        return z3.And(condition, z3.Or([f["proto"] == n for n in needs])) if needs else condition

    def _address(self, name: str, part: str):
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError as error:
            raise RampartError(f"not an address or network: {part!r}") from error
        v6 = network.version == 6
        value = self.packet.fields[name + ("6" if v6 else "4")]
        low, high = int(network.network_address), int(network.broadcast_address)
        inside = z3.And(z3.UGE(value, low), z3.ULE(value, high))
        return z3.And(self.packet.fields["family"] == (p.IPV6 if v6 else p.IPV4), inside)

    def _number(self, name: str, part: str):
        f = self.packet.fields
        if name == "family":
            wanted = {"4": p.IPV4, "ipv4": p.IPV4, "6": p.IPV6, "ipv6": p.IPV6}.get(part.lower())
            if wanted is None:
                raise RampartError(f"family must be 4 or 6, not {part!r}")
            return f["family"] == wanted
        if name == "icmp_type":
            tests = []
            for kind, proto in (("icmp_type", p.ICMP), ("icmpv6_type", p.ICMPV6)):
                if part in p.NAMES[kind] or part.isdigit():
                    tests.append(z3.And(f["proto"] == proto, f["type"] == constant(kind, part)))
            if not tests:
                raise RampartError(f"unknown ICMP type {part!r}")
            return z3.Or(tests)
        kind = {"sport": "port", "dport": "port"}.get(name, name)
        low, dash, high = part.partition("-")
        width = f[name].size()
        if dash and low.isdigit() and high.isdigit():
            ends = [int(low), int(high)]
        else:
            ends = [constant(kind, part)] * 2
        if not 0 <= ends[0] <= ends[1] < 1 << width:
            raise RampartError(f"{name} value {part!r} is out of range")
        if name == "state" and part not in p.CT_STATES:
            raise RampartError(f"state must be one of {', '.join(p.CT_STATES)}")
        return z3.And(z3.UGE(f[name], ends[0]), z3.ULE(f[name], ends[1]))

    # Solving

    def possible(self, *conditions) -> bool:
        result = self.solver.check(*conditions)
        if result == z3.unknown:
            raise Undecided("the solver ran out of time; raise --timeout or narrow the question")
        return result == z3.sat

    def model(self, *conditions):
        """A model that satisfies the conditions, as close to an ordinary packet as possible."""
        self.solver.push()
        try:
            self.solver.add(*conditions)
            if not self.possible():
                return None
            for wish in self._wishes():
                if self.possible(wish):
                    self.solver.add(wish)
            self.possible()
            return self.solver.model()
        finally:
            self.solver.pop()

    def _wishes(self) -> list:
        f = self.packet.fields
        return [
            f["family"] == p.IPV4,
            f["nexthdr"] == f["proto"],
            f["state"] == p.CT_STATES["new"],
            z3.Or(f["proto"] == p.TCP, f["proto"] == p.UDP),
            f["proto"] == p.TCP,
            f["flags"] == z3.If(f["state"] == p.CT_STATES["established"], ACCEPTING, p.TCP_FLAGS["syn"]),
            f["saddr4"] == int(ipaddress.ip_address("198.51.100.7")),
            f["daddr4"] == int(ipaddress.ip_address("203.0.113.5")),
            f["saddr6"] == int(ipaddress.ip_address("2001:db8::7")),
            f["daddr6"] == int(ipaddress.ip_address("2001:db8:1::5")),
            _unicast(f["saddr4"]),
            _unicast(f["daddr4"]),
            f["sport"] == 40000,
            f["dport"] == 443,
            f["dport"] == 8080,
            z3.UGE(f["dport"], 1),
            f["type"] == 8,
            f["code"] == 0,
            f["mark"] == 0,
            *[z3.Not(v) if z3.is_bool(v) else v == 0 for v in self.packet.opaque.values()][:MOST_WISHES],
        ]

    def values(self, model) -> dict:
        return {n: model.eval(v, model_completion=True).as_long() for n, v in self.packet.fields.items()}

    def deciders(self, hit: Hit, visit: list[Hit]) -> set[int]:
        """Numbers of the earlier rules that take every packet a dead rule matches."""
        passes = {}
        for earlier in visit:
            if earlier.rule.number < hit.rule.number:
                name = f"passes {earlier.entry} {earlier.rule.number}"
                if name not in self._passes:
                    self._passes[name] = z3.Bool(name)
                    self.solver.add(z3.Implies(self._passes[name], z3.Not(earlier.leaves)))
                passes[name] = self._passes[name]
        base = [hit.entered, hit.matches]
        if self.possible(*base, *passes.values()):
            raise RampartError(f"{hit.rule.where()} is not dead after all; please report this")
        core = {c.decl().name() for c in self.solver.unsat_core()}
        needed = [name for name in passes if name in core]
        for name in list(needed):
            fewer = [other for other in needed if other != name]
            if not self.possible(*base, *(passes[other] for other in fewer)):
                needed = fewer
        return {int(name.rsplit(" ", 1)[1]) for name in needed}

    def dependencies(self, model, condition) -> list[str]:
        """Unmodelled facts the result rests on. Empty when the packet alone decides it."""
        fixed = [v == model.eval(v, model_completion=True) for v in self.packet.fields.values()]
        if not self.possible(*fixed, z3.Not(condition)):
            return []
        names = {}
        for text, variable in self.packet.opaque.items():
            literal = z3.Bool(f"assume {text}")
            names[literal.decl().name()] = text
            fixed.append(z3.Implies(literal, variable == model.eval(variable, model_completion=True)))
        self.solver.push()
        self.solver.add(*fixed, z3.Not(condition))
        result = self.solver.check(*[z3.Bool(n) for n in names])
        core = [names[c.decl().name()] for c in self.solver.unsat_core()] if result == z3.unsat else []
        self.solver.pop()
        return sorted(core) or ["facts that are not modelled"]

    def example(self, evaluation: Evaluation, model, condition) -> Example:
        values = self.values(model)
        values["state"] = model.eval(evaluation.state, model_completion=True).as_long()
        verdict, outcome = decide(evaluation, model)
        return Example(
            packet=render.packet(values, self.packet.interfaces),
            values=self.readable(values),
            verdict=verdict,
            decided_by=outcome.where(),
            rule=render.rule(outcome.rule) if outcome.rule else "",
            depends_on=self.dependencies(model, condition),
        )

    def readable(self, values: dict) -> dict:
        v6 = values["family"] == p.IPV6
        address = ipaddress.IPv6Address if v6 else ipaddress.IPv4Address
        end = "6" if v6 else "4"
        states = {bit: name for name, bit in p.CT_STATES.items()}
        return {
            "family": 6 if v6 else 4,
            "saddr": str(address(values["saddr" + end])),
            "daddr": str(address(values["daddr" + end])),
            **{n: values[n] for n in ("proto", "sport", "dport", "type", "code", "flags", "mark", "nexthdr")},
            "iif": self.packet.interfaces.names[values["iif"]],
            "oif": self.packet.interfaces.names[values["oif"]],
            "state": states[values["state"]],
        }


def decide(evaluation: Evaluation, model) -> tuple[str, Outcome]:
    """The verdict for one concrete packet and the rule or policy that gave it."""
    for outcome in evaluation.blocked:
        if z3.is_true(model.eval(outcome.condition, model_completion=True)):
            return outcome.verdict, outcome
    passed = [o for o in evaluation.passed if z3.is_true(model.eval(o.condition, model_completion=True))]
    rules = [o for o in passed if o.rule]  # a rule says more than the policy of a later chain
    for found in (rules, passed):
        if found:
            return "accept", found[-1]
    return "accept", Outcome("accept", z3.BoolVal(True), None, None)


def _unicast(address):
    return z3.And(z3.UGE(address, 1 << 24), z3.ULT(address, 224 << 24), z3.LShR(address, 24) != 127)


def ask(ruleset: Ruleset, path: str, filters: dict, timeout: int = 60) -> Answer:
    question = Question([ruleset], path, filters, timeout)
    evaluation = question.evaluate(ruleset)
    if not question.possible():
        raise RampartError("no packet fits these filters")
    found = {}
    for name, condition in (("allowed", evaluation.accepted), ("blocked", z3.Not(evaluation.accepted))):
        model = question.model(condition)
        found[name] = question.example(evaluation, model, condition) if model else None
        log.info("%s: %s", name, "example found" if model else "proved impossible")
    return Answer(path, found["allowed"], found["blocked"], sorted(evaluation.warnings))


def diff(old: Ruleset, new: Ruleset, path: str, filters: dict, limit: int = 20, timeout: int = 60):
    """Every pair of deciding rules between which some packet changes from allowed to blocked or back."""
    question = Question([old, new], path, filters, timeout)
    before = question.evaluate(old, "old ruleset")
    after = question.evaluate(new, "new ruleset")
    if not question.possible():
        raise RampartError("no packet fits these filters")
    changes, complete = [], True
    for kind, condition in (
        ("now allowed", z3.And(after.accepted, z3.Not(before.accepted))),
        ("now blocked", z3.And(before.accepted, z3.Not(after.accepted))),
    ):
        seen = []
        while (model := question.model(condition, *seen)) is not None:
            if len(changes) >= limit:
                complete = False
                break
            _, was = decide(before, model)
            examples = [question.example(e, model, condition) for e in (before, after)]
            changes.append(Change(kind, *examples))
            _, now = decide(after, model)
            seen.append(z3.Not(z3.And(was.condition, now.condition)))
    return changes, complete, sorted(before.warnings | after.warnings)


def dead(ruleset: Ruleset, timeout: int = 60) -> tuple[list[Dead], list[str]]:
    """Rules that no packet can reach and match, on any path."""
    live, hits, warnings = set(), {}, set(ruleset.warnings)
    for path in PATHS:
        question = Question([ruleset], path, {}, timeout)
        evaluation = question.evaluate(ruleset)
        warnings |= evaluation.warnings
        for hit in evaluation.hits:
            key = id(hit.rule)
            hits.setdefault(key, []).append((question, evaluation, hit))
            if key not in live and question.possible(hit.reached, hit.matches):
                live.add(key)
    result = []
    for chain in ruleset.chains.values():
        if chain.kind == "nat" or chain.hook in ("ingress", "egress"):
            continue
        for rule in chain.rules:
            if id(rule) not in live and (id(rule) in hits or not chain.hook):
                result.append(Dead(rule, render.rule(rule), _reason(rule, hits.get(id(rule), []))))
    return result, sorted(warnings)


def _reason(rule: Rule, uses: list) -> str:
    if not uses:
        return "its chain is never used by a filter chain"
    if not any(question.possible(hit.matches) for question, _, hit in uses):
        return "its own conditions contradict each other or the hook"
    if not any(question.possible(hit.reached) for question, _, hit in uses):
        return "no packet gets this far"
    deciders = set()
    for question, evaluation, hit in uses:
        deciders |= question.deciders(hit, [h for h in evaluation.hits if h.entry == hit.entry])
    if len(deciders) > MOST_NAMED:
        return f"{len(deciders)} earlier rules together already decide every packet it matches"
    *first, last = map(str, sorted(deciders))
    if not first:
        return f"rule {last} already decides every packet it matches"
    return f"rules {', '.join(first)} and {last} together already decide every packet it matches"
