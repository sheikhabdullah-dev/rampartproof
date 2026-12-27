"""Readable text for rules and packets."""

import ipaddress

from rampartproof import packet as p


def value(item) -> str:
    match item:
        case {"prefix": {"addr": addr, "len": length}}:
            return f"{addr}/{length}"
        case {"range": [low, high]}:
            return f"{value(low)}-{value(high)}"
        case {"set": list(items)}:
            return "{ " + ", ".join(map(value, items)) + " }"
        case {"set": single}:
            return "{ " + value(single) + " }"
        case {"concat": items}:
            return " . ".join(map(value, items))
        case {"elem": {"val": inner}}:
            return value(inner)
        case {"payload": {"protocol": protocol, "field": name}}:
            return f"{protocol} {name}"
        case {"payload": {"base": base, "offset": offset, "len": length}}:
            return f"@{base},{offset},{length}"
        case {"meta": {"key": key}}:
            return f"meta {key}" if key not in ("iif", "oif", "iifname", "oifname") else key
        case {"ct": {"key": key}}:
            return f"ct {key}"
        case {"fib": {"result": result, "flags": flags}}:
            flags = flags if isinstance(flags, list) else [flags]
            return f"fib {' . '.join(flags)} {result}"
        case {"|": list(items)}:
            return ",".join(map(value, items))
        case {"&": [left, right]}:
            return f"{value(left)} & {_mask(right)}"
        case list():
            if item and isinstance(item[0], list):
                return ", ".join(f"{value(k)} : {statement(v)}" for k, v in item)
            return ",".join(map(value, item))
        case dict() if len(item) == 1:
            key, inner = next(iter(item.items()))
            return f"{key} {value(inner)}" if inner is not None else key
        case dict():
            return " ".join(f"{k} {value(v)}" for k, v in item.items())
        case _:
            return str(item)


def _mask(item) -> str:
    return f"({'|'.join(map(value, item))})" if isinstance(item, list) else value(item)


def statement(item: dict) -> str:
    match item:
        case {"match": {"op": op, "left": left, "right": right}}:
            sign = "" if op in ("==", "in") and "&" not in left else f"{op} "
            return f"{value(left)} {sign}{value(right)}"
        case {"vmap": {"key": key, "data": data}}:
            shown = data if isinstance(data, str) else "{ " + value(data["set"]) + " }"
            return f"{value(key)} vmap {shown}"
        case {"jump": {"target": target}}:
            return f"jump {target}"
        case {"goto": {"target": target}}:
            return f"goto {target}"
        case {"mangle": {"key": key, "value": new}}:
            return f"{value(key)} set {value(new)}"
        case {"set": {"op": op, "elem": elem, "set": name}}:
            return f"{op} {name} {{ {value(elem)} }}"
        case {"limit": {"rate": rate, "per": per}}:
            over = "over " if item["limit"].get("inv") else ""
            return f"limit rate {over}{rate}/{per}"
        case {"reject": dict(how)}:
            return f"reject with {how.get('type', '')} {how.get('expr', '')}".rstrip()
        case {"log": _}:
            return "log"
        case {"counter": _}:
            return "counter"
        case _:
            return value(item)


def rule(r) -> str:
    text = " ".join(statement(s) for s in r.expr)
    return f"{text} [{r.comment}]" if r.comment else text


def _name(table: dict, number: int) -> str:
    return next((n for n, v in table.items() if v == number), str(number))


def packet(values: dict, interfaces) -> str:
    v6 = values["family"] == p.IPV6
    proto = values["proto"]
    address = ipaddress.IPv6Address if v6 else ipaddress.IPv4Address
    source = str(address(values["saddr6" if v6 else "saddr4"]))
    target = str(address(values["daddr6" if v6 else "daddr4"]))
    parts = ["IPv6" if v6 else "IPv4", _name(p.PROTOCOLS, proto)]
    if proto in p.PORT_PROTOCOLS:
        if v6:
            source, target = f"[{source}]", f"[{target}]"
        parts.append(f"{source}:{values['sport']} -> {target}:{values['dport']}")
    else:
        parts.append(f"{source} -> {target}")
    if proto == p.TCP:
        flags = [n for n, bit in p.TCP_FLAGS.items() if values["flags"] & bit]
        parts.append(f"flags {','.join(flags) or 'none'}")
    if proto in (p.ICMP, p.ICMPV6):
        types = p.ICMP_TYPES if proto == p.ICMP else p.ICMPV6_TYPES
        parts.append(f"type {_name(types, values['type'])} code {values['code']}")
    if v6 and values["nexthdr"] != proto:
        parts.append(f"first header {values['nexthdr']}")
    for name in ("iif", "oif"):
        if values[name]:
            parts.append(f"{name} {interfaces.names[values[name]]}")
    parts.append(f"state {_name(p.CT_STATES, values['state'])}")
    if values["mark"]:
        parts.append(f"mark {values['mark']:#x}")
    return " ".join(parts)
