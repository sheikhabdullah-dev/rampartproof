"""Loading a ruleset from `nft -j list ruleset` output or from an nft script."""

import json
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from rampartproof import RampartError

log = logging.getLogger(__name__)
MAX_BYTES = 64 * 1024 * 1024
MODELLED_FAMILIES = ("ip", "ip6", "inet")
HOOKS = ("prerouting", "input", "forward", "output", "postrouting")


@dataclass
class Rule:
    family: str
    table: str
    chain: str
    number: int  # position in the chain, from 1
    expr: list
    comment: str = ""

    def where(self) -> str:
        return f"{self.family} {self.table} {self.chain} rule {self.number}"


@dataclass
class Chain:
    family: str
    table: str
    name: str
    hook: str | None = None
    kind: str | None = None
    priority: int = 0
    policy: str = "accept"
    rules: list[Rule] = field(default_factory=list)


@dataclass
class Ruleset:
    chains: dict = field(default_factory=dict)  # (family, table, name) -> Chain
    sets: dict = field(default_factory=dict)  # (family, table, name) -> set or map object
    warnings: list[str] = field(default_factory=list)
    source: list = field(default_factory=list)  # the objects as nft listed them

    def base_chains(self, hook: str) -> list[Chain]:
        found = [c for c in self.chains.values() if c.hook == hook and c.kind != "nat"]
        return sorted(found, key=lambda c: c.priority)


def load(path: str) -> Ruleset:
    """Read a ruleset file. A script that is not JSON is first loaded by nft in an empty,
    separate network namespace, so the running firewall is never touched."""
    file = Path(path)
    try:
        if file.stat().st_size > MAX_BYTES:
            raise RampartError(f"{path} is larger than {MAX_BYTES >> 20} MiB")
        text = file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise RampartError(f"cannot read {path}: {error}") from error
    if not text.lstrip().startswith("{"):
        text = _list_script(file)
    try:
        objects = json.loads(text)["nftables"]
        return parse(objects)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise RampartError(f"{path} is not a ruleset listing; save one with: nft -j list ruleset") from error


def separate_network() -> list[str]:
    """The command prefix that runs a program in a network namespace of its own.

    Root goes without a user namespace, because inside one it cannot read other users' files."""
    if os.geteuid() == 0 and subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0:
        return ["unshare", "-n"]
    return ["unshare", "-rn"]


def _list_script(file: Path) -> str:
    for tool in ("nft", "unshare"):
        if not shutil.which(tool):
            raise RampartError(
                f"{file} is an nft script and {tool} is not installed here; "
                "give a listing instead: nft -j list ruleset > rules.json"
            )
    log.info("loading %s with nft in a separate network namespace", file)
    command = 'nft -f "$1" && nft -j -s list ruleset'
    arguments = [*separate_network(), "sh", "-c", command, "sh", str(file.resolve())]
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired as error:
        raise RampartError(f"nft did not load {file} in 120 seconds") from error
    if result.returncode:
        message = f"nft could not load {file}:\n{result.stderr.strip()}"
        if "unshare" in result.stderr:
            message += "\nThis system may allow network namespaces only to root; try sudo."
        if "nterface does not exist" in message:
            message += "\nUse iifname and oifname, or give a listing from the firewall: nft -j list ruleset"
        raise RampartError(message)
    return result.stdout


def parse(objects: list) -> Ruleset:
    ruleset = Ruleset(source=objects)
    skipped = set()
    for item in objects:
        kind, body = next(iter(item.items()))
        if kind == "metainfo":
            continue
        family = body.get("family")
        if family is not None and family not in MODELLED_FAMILIES:
            skipped.add(f"{family} tables are not modelled")
            continue
        if kind == "chain":
            chain = Chain(
                family, body["table"], body["name"], body.get("hook"), body.get("type"),
                body.get("prio", 0), body.get("policy", "accept"),
            )  # fmt: skip
            ruleset.chains[family, chain.table, chain.name] = chain
            if chain.kind == "nat":
                skipped.add(
                    "address translation (nat chains) is not modelled: "
                    "results describe packets that are not translated"
                )
            elif chain.hook and chain.hook not in HOOKS:
                skipped.add(f"{chain.hook} chains are not modelled")
        elif kind in ("set", "map"):
            ruleset.sets[family, body["table"], body["name"]] = body
        elif kind == "rule":
            chain = ruleset.chains[family, body["table"], body["chain"]]
            number = len(chain.rules) + 1
            chain.rules.append(
                Rule(family, chain.table, chain.name, number, body["expr"], body.get("comment", ""))
            )
        elif kind == "flowtable":
            skipped.add("flowtables are not modelled: offloaded connections skip the forward chain")
    ruleset.warnings = sorted(skipped)
    return ruleset
