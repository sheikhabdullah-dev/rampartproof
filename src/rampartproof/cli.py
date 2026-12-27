"""Command line: ask, diff, dead and check."""

import argparse
import dataclasses
import json
import logging
import sys
import tomllib
from pathlib import Path

import z3

from rampartproof import RampartError, __version__, kernel
from rampartproof.engine import PATHS
from rampartproof.query import FILTERS, Example, ask, dead, diff
from rampartproof.ruleset import load

HOLDS, VIOLATED, FAILED = 0, 1, 2
FILTER_HELP = {
    "family": "4 or 6",
    "saddr": "source address or network",
    "daddr": "destination address or network",
    "proto": "tcp, udp, icmp, icmpv6 or a number",
    "sport": "source port or range such as 1024-65535",
    "dport": "destination port or range",
    "icmp_type": "ICMP type, by name or number",
    "state": "new, established, related, invalid or untracked",
    "iif": "input interface, or a pattern such as eth*",
    "oif": "output interface, or a pattern",
    "mark": "packet mark",
}


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="rampartproof", description="Prove what an nftables firewall allows.")
    top.add_argument("--version", action="version", version=f"rampartproof {__version__}")
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--json", action="store_true", help="print the result as JSON")
    shared.add_argument(
        "--timeout", type=_positive, default=60, metavar="SEC", help="limit for one proof step"
    )
    shared.add_argument("--verbose", action="store_true", help="log progress to standard error")
    confirm = argparse.ArgumentParser(add_help=False)
    confirm.add_argument("--confirm", action="store_true", help="send the examples through the real kernel")
    traffic = argparse.ArgumentParser(add_help=False)
    traffic.add_argument("--path", choices=list(PATHS), default="input", help="default: input")
    group = traffic.add_argument_group("limits on the traffic", "comma separated values; a leading ! negates")
    for name in FILTERS:
        group.add_argument(f"--{name.replace('_', '-')}", dest=name, metavar="X", help=FILTER_HELP[name])
    commands = top.add_subparsers(dest="command", required=True)

    one = commands.add_parser("ask", parents=[traffic, confirm, shared], help="can this traffic pass?")
    one.add_argument("ruleset")
    one.add_argument(
        "--expect", choices=("allow", "block"), help="exit 1 unless all of it is allowed or blocked"
    )
    two = commands.add_parser(
        "diff", parents=[traffic, confirm, shared], help="what does a change open or close?"
    )
    two.add_argument("old")
    two.add_argument("new")
    two.add_argument("--limit", type=_positive, default=20, help="most changes to list (default: 20)")
    three = commands.add_parser("dead", parents=[shared], help="which rules can never match?")
    three.add_argument("ruleset")
    four = commands.add_parser(
        "check", parents=[confirm, shared], help="does a ruleset keep a written policy?"
    )
    four.add_argument("ruleset")
    four.add_argument("policy", help="TOML file with [[expect]] entries")
    return top


def _positive(text: str) -> int:
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not a positive number")
    return int(text)


def main(arguments: list[str] | None = None) -> int:
    options = parser().parse_args(arguments)
    level = logging.INFO if options.verbose else logging.WARNING
    logging.basicConfig(level=level, stream=sys.stderr, format="rampartproof: %(message)s")
    try:
        return {"ask": run_ask, "diff": run_diff, "dead": run_dead, "check": run_check}[options.command](
            options
        )
    except RampartError as error:
        print(f"rampartproof: {error}", file=sys.stderr)
    except z3.Z3Exception as error:
        print(f"rampartproof: the solver failed: {error}", file=sys.stderr)
    except RecursionError:
        print("rampartproof: the ruleset is nested too deeply", file=sys.stderr)
    except KeyboardInterrupt:
        print("rampartproof: stopped", file=sys.stderr)
    except BrokenPipeError:
        sys.stderr.close()
    return FAILED


def run_ask(options) -> int:
    ruleset = load(options.ruleset)
    answer = ask(ruleset, options.path, _filters(options), options.timeout)
    examples = [e for e in (answer.allowed, answer.blocked) if e]
    agreed = not options.confirm or kernel.confirm(ruleset, options.path, examples)
    if options.json:
        print(json.dumps({"proved": _proved(answer), **dataclasses.asdict(answer)}, indent=2))
    else:
        print(_headline(answer))
        for title, example in (("Allowed", answer.allowed), ("Blocked", answer.blocked)):
            if example:
                print(f"\n{title}, for example:\n{_describe(example)}")
        _warn(answer.warnings)
    if not agreed:
        return FAILED
    return HOLDS if options.expect in (None, _proved(answer)) else VIOLATED


def run_diff(options) -> int:
    old, new = load(options.old), load(options.new)
    changes, complete, warnings = diff(
        old, new, options.path, _filters(options), options.limit, options.timeout
    )
    agreed = True
    if options.confirm:
        before = kernel.confirm(old, options.path, [c.before for c in changes])
        agreed = kernel.confirm(new, options.path, [c.after for c in changes]) and before
    if options.json:
        body = {
            "changes": [dataclasses.asdict(c) for c in changes],
            "complete": complete,
            "warnings": warnings,
        }
        print(json.dumps(body, indent=2))
    else:
        if not changes:
            print(f"PROVED: both rulesets treat every such packet on the {options.path} path the same.")
        for number, change in enumerate(changes, 1):
            print(f"{number}. {change.kind.upper()}\n{_describe_change(change)}\n")
        if changes and complete:
            print("PROVED: no other pair of rules changes the result for any packet.")
        elif not complete:
            print(f"Stopped after {len(changes)} changes; raise --limit to see more.")
        _warn(warnings)
    if not agreed:
        return FAILED
    return VIOLATED if changes else HOLDS


def run_dead(options) -> int:
    ruleset = load(options.ruleset)
    found, warnings = dead(ruleset, options.timeout)
    if options.json:
        rules = [{"rule": d.rule.where(), "text": d.text, "reason": d.reason} for d in found]
        print(json.dumps({"dead": rules, "warnings": warnings}, indent=2))
    else:
        total = sum(len(chain.rules) for chain in ruleset.chains.values())
        if not found:
            print(f"No dead rules: each of the {total} rules can match some packet.")
        else:
            print(f"PROVED: {len(found)} of {total} rules can never match a packet.\n")
        for item in found:
            print(f"  {item.rule.where()}: {item.text}\n      {item.reason}")
        _warn(warnings)
    return VIOLATED if found else HOLDS


def run_check(options) -> int:
    ruleset = load(options.ruleset)
    results, warnings, agreed = [], set(), True
    for name, path, verdict, filters in read_policy(options.policy):
        answer = ask(ruleset, path, filters, options.timeout)
        warnings.update(answer.warnings)
        counterexample = answer.blocked if verdict == "allow" else answer.allowed
        if counterexample and options.confirm:
            agreed &= kernel.confirm(ruleset, path, [counterexample])
        results.append({"name": name, "holds": counterexample is None, "counterexample": counterexample})
    failed = sum(not r["holds"] for r in results)
    if options.json:
        for result in results:
            if result["counterexample"]:
                result["counterexample"] = dataclasses.asdict(result["counterexample"])
        print(json.dumps({"results": results, "warnings": sorted(warnings)}, indent=2))
    else:
        for result in results:
            print(f"{'PROVED' if result['holds'] else 'BROKEN'}  {result['name']}")
            if result["counterexample"]:
                print(_describe(result["counterexample"]))
        print(f"\n{len(results) - failed} of {len(results)} expectations hold.")
        _warn(sorted(warnings))
    if not agreed:
        return FAILED
    return VIOLATED if failed else HOLDS


def read_policy(path: str) -> list[tuple[str, str, str, dict]]:
    try:
        entries = tomllib.loads(Path(path).read_text(encoding="utf-8")).get("expect")
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise RampartError(f"cannot read {path}: {error}") from error
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries) or not entries:
        raise RampartError(f"{path} has no [[expect]] entries")
    policy = []
    for number, entry in enumerate(entries, 1):
        entry = dict(entry)
        name = str(entry.pop("name", f"expectation {number}"))
        route, verdict = entry.pop("path", "input"), entry.pop("verdict", None)
        if verdict not in ("allow", "block"):
            raise RampartError(f'{path}: {name!r} needs verdict = "allow" or "block"')
        filters = {k: ",".join(map(str, v)) if isinstance(v, list) else v for k, v in entry.items()}
        policy.append((name, route, verdict, filters))
    return policy


def _filters(options) -> dict:
    return {name: getattr(options, name) for name in FILTERS if getattr(options, name) is not None}


def _proved(answer) -> str | None:
    if not answer.blocked:
        return "allow"
    return None if answer.allowed else "block"


def _headline(answer) -> str:
    return {
        "allow": f"PROVED: every such packet on the {answer.path} path is allowed.",
        "block": f"PROVED: every such packet on the {answer.path} path is blocked.",
        None: f"MIXED: some of this traffic on the {answer.path} path is allowed and some is blocked.",
    }[_proved(answer)]


def _describe(example: Example) -> str:
    return "\n".join(["  packet   " + example.packet, *_details("decided", example), *_conditions(example)])


def _describe_change(change) -> str:
    lines = ["  packet   " + change.after.packet]
    lines += _details("before", change.before) + _details("after", change.after) + _conditions(change.after)
    return "\n".join(lines)


def _details(label: str, example: Example) -> list[str]:
    rule = f": {example.rule}" if example.rule else ""
    lines = [f"  {label:<8} {example.verdict} by {example.decided_by}{rule}"]
    if example.confirmed:
        lines.append(f"  kernel   {example.confirmed}")
    return lines


def _conditions(example: Example) -> list[str]:
    return [f"  only if  {'; '.join(example.depends_on)}"] if example.depends_on else []


def _warn(warnings: list[str]) -> None:
    for warning in warnings:
        print(f"\nNote: {warning}.")
