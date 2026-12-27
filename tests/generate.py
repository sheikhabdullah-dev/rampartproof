"""Random rulesets and packets, drawn from small pools so that they often meet."""

import random

INTERFACES = ("eth0", "eth1", "wan0", "tun3")
V4 = ("198.51.100.7", "198.51.100.200", "203.0.113.5", "10.1.2.3", "10.9.0.1", "192.168.1.6")
V6 = ("2001:db8::7", "2001:db8::ff", "2001:db8:1::5", "fd00::1", "fd00:1::9")
V4_SETS = (*V4, "10.0.0.0/8", "198.51.100.0/25", "192.168.1.5-192.168.1.9", "0.0.0.0/1")
V6_SETS = (*V6, "2001:db8::/64", "fd00::/8", "2001:db8::-2001:db8::80")
PORTS = (22, 53, 80, 443, 1023, 1024, 8080, 40000)
PORT_SETS = (*PORTS, "1-1023", "1024-65535", "80-443")
STATES = ("new", "established", "related", "invalid", "untracked")
FLAGS = ("syn", "ack", "fin", "rst", "psh")
HOOKS = {"input": ("prerouting", "input"), "forward": ("prerouting", "forward", "postrouting"),
         "output": ("output", "postrouting")}  # fmt: skip


class Generator:
    def __init__(self, seed: int):
        self.r = random.Random(seed)

    def some(self, pool, most: int = 3) -> str:
        """One value or a set of values, sometimes negated."""
        sign = self.r.choice(("", "", "!= "))
        if self.r.random() < 0.5:
            return sign + str(self.r.choice(pool))
        chosen = self.r.sample(pool, self.r.randint(1, most))
        return f"{sign}{{ {', '.join(map(str, chosen))} }}"

    def match(self, hook: str) -> str:
        r = self.r
        side, port = r.choice(("saddr", "daddr")), r.choice(("sport", "dport"))
        plain4, plain6 = [a for a in V4_SETS if "-" not in a], [a for a in V6_SETS if "-" not in a]
        choices = [
            lambda: f"ip {side} {self.some(plain4 if r.random() < 0.5 else V4_SETS, 1)}",
            lambda: f"ip {side} {{ {', '.join(r.sample(V4, 3))} }}",
            lambda: f"ip6 {side} {self.some(plain6 if r.random() < 0.5 else V6_SETS, 1)}",
            lambda: f"ip {side} & 255.0.0.255 == 10.0.0.{r.choice((1, 3))}",
            lambda: f"{r.choice(('tcp', 'udp', 'th'))} {port} {self.some(PORTS)}",
            lambda: f"{r.choice(('tcp', 'udp'))} {port} {self.some(PORT_SETS, 1)}",
            lambda: f"{r.choice(('tcp', 'udp'))} {port} {r.choice(('<', '>', '<=', '>='))} {r.choice(PORTS)}",
            lambda: f"meta l4proto {self.some(('tcp', 'udp', 'icmp', 'ipv6-icmp', 'gre'))}",
            lambda: f"ip protocol {self.some(('tcp', 'udp', 'icmp', 'gre'))}",
            lambda: f"meta nfproto {r.choice(('ipv4', 'ipv6'))}",
            lambda: f"icmp type {self.some(('echo-request', 'echo-reply', 'time-exceeded'), 2)}",
            lambda: f"icmpv6 type {self.some(('echo-request', 'echo-reply', 'nd-neighbor-solicit'), 2)}",
            lambda: f"ct state {self.some(STATES)}",
            lambda: f"ct state {r.choice(('', '!= '))}{','.join(r.sample(STATES[:4], 2))}",
            lambda: f"tcp flags {r.choice(('', '!= '))}{','.join(r.sample(FLAGS, r.randint(1, 2)))}",
            lambda: f"tcp flags & ({'|'.join(FLAGS[:4])}) {r.choice(('==', '!='))} {r.choice(FLAGS[:4])}",
            *[lambda: f"meta mark {self.some((0, 1, 5, 16))}"] * 3,
            lambda: f"meta mark & 0x{r.choice((1, 4, 10))} {r.choice(('==', '!='))} 0",
            lambda: f"ip {side} . tcp {port} {{ {r.choice(V4)} . 22, 10.0.0.0/8 . 80-443 }}",
            lambda: f"ip {side} . meta l4proto . th {port} {{ {r.choice(V4)} . tcp . {r.choice(PORTS)} }}",
            lambda: r.choice(("@admins", "!= @admins")).join((f"ip {side} ", "")),
            lambda: f"{r.choice(('tcp', 'udp'))} {port} @ports",
        ]
        sides = {"prerouting": ["iif"], "input": ["iif"], "forward": ["iif", "oif"]}.get(hook, ["oif"])
        way = r.choice(sides)
        choices += [
            lambda: f"{way}name {self.some(('eth0', 'wan0', 'eth*', 'tun*'), 1)}",
            lambda: f"{way}name {self.some(INTERFACES, 2)}",
            lambda: f"{way} lo",
        ]
        return r.choice(choices)()

    def ending(self, jumps: list[str]) -> str:
        r = self.r
        verdicts = ["accept", "accept", "accept", "drop", "drop", "return", "counter", "continue"]
        verdicts += [f"meta mark set {r.choice((1, 5, 16))}", "meta mark set meta mark | 0x4"]
        verdicts += [f"{r.choice(('jump', 'goto'))} {c}" for c in jumps for _ in range(2)]
        end = r.choice(verdicts)
        if r.random() < 0.15:
            target = f"jump {jumps[0]}" if jumps else "return"
            port, verdict = r.choice(PORTS[:4]), r.choice(("accept", "drop"))
            return f"tcp dport vmap {{ {port} : {verdict}, 1024-65535 : {target} }}"
        return end

    def rules(self, hook: str, jumps: list[str], count: int) -> list[str]:
        lines = []
        for _ in range(count):
            matches = [self.match(hook) for _ in range(self.r.choice((0, 1, 1, 2, 2, 3)))]
            if not matches and self.r.random() < 0.7:
                matches = [self.match(hook)]
            lines.append(" ".join([*matches, self.ending(jumps)]))
        return lines

    def ruleset(self, path: str) -> str:
        r, lines = self.r, ["table inet t {"]
        lines += [
            "set admins { type ipv4_addr; flags interval",
            "elements = { 10.0.0.0/8, 198.51.100.7 }",
            "}",
        ]
        lines += ["set ports { type inet_service; flags interval", "elements = { 22, 80-443 }", "}"]
        used = [h for h in HOOKS[path] if h in ("input", "forward", "output") or r.random() < 0.6]
        common = path if path != "input" else "input"
        for number in (2, 1):  # c2 first: c1 may jump to it
            lines += [f"chain c{number} {{", *self.rules(common, ["c2"] if number == 1 else [], 3), "}"]
        for index, hook in enumerate(used):
            priority = (
                r.choice((-300, -150, 0, 10)) if hook in ("prerouting", "output") else r.choice((0, 10))
            )
            jumps = ["c1", "c2"] if hook == path else []
            rules = self.rules(hook, jumps, r.randint(2, 7))
            if r.random() < (0.7 if priority == -300 else 0.15):
                rules.insert(r.randint(0, 2), f"{self.match(hook)} notrack")
            policy = r.choice(("accept", "drop")) if hook == path else "accept"
            lines += [f"chain b{index} {{", f"type filter hook {hook} priority {priority}; policy {policy};"]
            lines += [*rules, "}"]
        return "\n".join([*lines, "}"]) + "\n"

    def packet(self, path: str, family: int) -> dict:
        r = self.r
        pool = V6 if family == 6 else V4
        source, target = r.sample(pool, 2)
        icmp = 58 if family == 6 else 1
        proto = r.choice((6, 6, 6, 17, 17, icmp, 47))
        kinds = (128, 129, 135) if family == 6 else (8, 0, 11)
        state = r.choice(("new", "new", "established"))
        flags = sum(r.sample((1, 2, 4, 8, 16), r.randint(1, 3))) if r.random() < 0.5 else 2
        return {
            "family": family, "saddr": source, "daddr": target, "proto": proto, "nexthdr": proto,
            "sport": r.choice(PORTS), "dport": r.choice(PORTS), "type": r.choice(kinds), "code": 0,
            "flags": 18 if state == "established" and r.random() < 0.7 else flags,
            "mark": 0, "state": state,
            "iif": r.choice(INTERFACES) if path != "output" else "",
            "oif": r.choice(INTERFACES) if path != "input" else "",
        }  # fmt: skip
