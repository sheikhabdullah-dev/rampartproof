"""The symbolic packet, and conversion of nftables constants to numbers."""

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import ClassVar

import z3

from rampartproof import RampartError

IPV4, IPV6 = 2, 10  # NFPROTO_* values
TCP, UDP, ICMP, ICMPV6 = 6, 17, 1, 58
PORT_PROTOCOLS = (6, 17, 33, 132, 136)  # tcp, udp, dccp, sctp, udplite

PROTOCOLS = {
    "icmp": 1, "igmp": 2, "ipencap": 4, "tcp": 6, "udp": 17, "dccp": 33, "ipv6": 41, "gre": 47,
    "esp": 50, "ah": 51, "ipv6-icmp": 58, "icmpv6": 58, "ospf": 89, "ospfigp": 89, "ipip": 94,
    "pim": 103, "comp": 108, "ipcomp": 108, "vrrp": 112, "l2tp": 115, "sctp": 132, "udplite": 136,
}  # fmt: skip
ICMP_TYPES = {
    "echo-reply": 0, "destination-unreachable": 3, "source-quench": 4, "redirect": 5,
    "echo-request": 8, "router-advertisement": 9, "router-solicitation": 10, "time-exceeded": 11,
    "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14, "info-request": 15,
    "info-reply": 16, "address-mask-request": 17, "address-mask-reply": 18,
}  # fmt: skip
ICMPV6_TYPES = {
    "destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4,
    "echo-request": 128, "echo-reply": 129, "mld-listener-query": 130, "mld-listener-report": 131,
    "mld-listener-done": 132, "mld-listener-reduction": 132, "nd-router-solicit": 133,
    "nd-router-advert": 134, "nd-neighbor-solicit": 135, "nd-neighbor-advert": 136,
    "nd-redirect": 137, "router-renumbering": 138, "ind-neighbor-solicit": 141,
    "ind-neighbor-advert": 142, "mld2-listener-report": 143,
}  # fmt: skip
ICMP_CODES = {
    "net-unreachable": 0, "host-unreachable": 1, "prot-unreachable": 2, "port-unreachable": 3,
    "frag-needed": 4, "net-prohibited": 9, "host-prohibited": 10, "admin-prohibited": 13,
}  # fmt: skip
ICMPV6_CODES = {
    "no-route": 0, "admin-prohibited": 1, "addr-unreachable": 3, "port-unreachable": 4,
    "policy-fail": 5, "reject-route": 6,
}  # fmt: skip
TCP_FLAGS = {
    "fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32, "ecn": 64, "cwr": 128,
}  # fmt: skip
CT_STATES = {"invalid": 1, "established": 2, "related": 4, "new": 8, "untracked": 64}
ETHER_TYPES = {"ip": 0x0800, "ip6": 0x86DD}
FAMILIES = {"ipv4": IPV4, "ipv6": IPV6}
# Headers that may stand between the IPv6 header and the upper-layer protocol.
IPV6_EXTENSIONS = (0, 43, 44, 51, 60)

NAMES = {
    "proto": PROTOCOLS,
    "nexthdr": PROTOCOLS,
    "icmp_type": ICMP_TYPES,
    "icmpv6_type": ICMPV6_TYPES,
    "icmp_code": ICMP_CODES,
    "icmpv6_code": ICMPV6_CODES,
    "flags": TCP_FLAGS,
    "state": CT_STATES,
    "ethertype": ETHER_TYPES,
    "family": FAMILIES,
}


def constant(kind: str, value) -> int:
    """Turn a constant from a ruleset or a query into a number."""
    if isinstance(value, bool):
        raise RampartError(f"unexpected value {value!r} for {kind}")
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise RampartError(f"unexpected value {value!r} for {kind}")
    if kind == "ip4":
        return int(_address(value, 4))
    if kind == "ip6":
        return int(_address(value, 6))
    table = NAMES.get(kind, {})
    if value in table:
        return table[value]
    try:
        return int(value, 0)
    except ValueError:
        pass
    try:
        if kind in ("proto", "nexthdr"):
            return socket.getprotobyname(value)
        if kind == "port":
            return socket.getservbyname(value)
    except OSError:
        pass
    raise RampartError(f"unknown {kind} value {value!r}")


def _address(value: str, version: int):
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise RampartError(f"not an IP address: {value!r}") from error
    if address.version != version:
        raise RampartError(f"{value} is not an IPv{version} address")
    return address


class Interfaces:
    """Every interface name a ruleset can tell apart, as a finite list.

    A real name either equals a name in the rules or falls under the longest matching "prefix*"
    pattern, or matches nothing. One representative of each class is therefore enough for a proof.
    """

    ABSENT = 0

    def __init__(self, patterns: set[str]):
        exact = sorted(p for p in patterns if not p.endswith("*"))
        prefixes = sorted(p[:-1] for p in patterns if p.endswith("*"))
        self.names = ["", *exact]
        for prefix in [*prefixes, "other"]:
            others = [p for p in prefixes if len(p) > len(prefix) and p.startswith(prefix)]
            for suffix in ("0", "1", "x", "y7", "z9", "q", "k3", *map(str, range(2, 1000))):
                name = (prefix + suffix)[:15]
                if name in self.names or any(name.startswith(o) for o in others):
                    continue
                if prefix == "other" and any(name.startswith(p) for p in prefixes):
                    continue
                self.names.append(name)
                break

    def matching(self, pattern: str) -> list[int]:
        if pattern.endswith("*"):
            return [i for i, n in enumerate(self.names) if i and n.startswith(pattern[:-1])]
        return [i for i, n in enumerate(self.names) if i and n == pattern]


@dataclass
class Packet:
    """Symbolic header fields plus the facts the kernel attaches to a packet."""

    interfaces: Interfaces
    fields: dict = field(default_factory=dict)
    opaque: dict = field(default_factory=dict)  # text of an unmodelled expression -> variable

    WIDTHS: ClassVar[dict[str, int]] = {
        "family": 8, "saddr4": 32, "daddr4": 32, "saddr6": 128, "daddr6": 128, "proto": 8,
        "nexthdr": 8, "sport": 16, "dport": 16, "type": 8, "code": 8, "flags": 8, "state": 8,
        "iif": 16, "oif": 16, "mark": 32,
    }  # fmt: skip

    def __post_init__(self):
        self.fields = {name: z3.BitVec(name, width) for name, width in self.WIDTHS.items()}

    def wellformed(self, path: str) -> list:
        f = self.fields
        rules = [
            z3.Or(f["family"] == IPV4, f["family"] == IPV6),
            z3.Or([f["state"] == bit for bit in CT_STATES.values()]),
            z3.Or(f["nexthdr"] == f["proto"], *[f["nexthdr"] == e for e in IPV6_EXTENSIONS]),
        ]
        for name, used in (("iif", path != "output"), ("oif", path != "input")):
            if used:
                rules.append(z3.And(f[name] >= 1, f[name] < len(self.interfaces.names)))
            else:
                rules.append(f[name] == Interfaces.ABSENT)
        return rules

    def opaque_bool(self, text: str):
        return self.opaque.setdefault(text, z3.Bool(f"?{text}"))

    def opaque_value(self, text: str):
        return self.opaque.setdefault(text, z3.BitVec(f"?{text}", 64))
