"""The proof engine against the real Linux kernel, on random rulesets."""

import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import z3
from generate import INTERFACES, Generator

from rampartproof import RampartError, kernel
from rampartproof.engine import Evaluation, interface_patterns
from rampartproof.packet import CT_STATES, PORT_PROTOCOLS, Interfaces, Packet
from rampartproof.query import ask
from rampartproof.ruleset import load, separate_network

ROUNDS = int(os.environ.get("RAMPARTPROOF_ROUNDS", "12"))
START = int(os.environ.get("RAMPARTPROOF_START", "0"))
PACKETS = 40


def _possible() -> bool:
    if not all(map(shutil.which, ("nft", "ip", "unshare"))):
        return False
    command = [*separate_network(), "nft", "add", "table", "inet", "x"]
    return subprocess.run(command, capture_output=True).returncode == 0


REQUIRED = os.environ.get("RAMPARTPROOF_REQUIRE_KERNEL") == "1"  # fail instead of skipping
pytestmark = pytest.mark.skipif(
    not REQUIRED and not _possible(), reason="needs nft, ip and network namespaces"
)
FAMILIES = (4, 6) if Path("/proc/sys/net/ipv6").exists() else (4,)


def write_ruleset(generator: Generator, path: str, script: Path):
    """A random ruleset without the rules that nft refuses, such as `tcp dport 1 udp dport 1`."""
    lines = generator.ruleset(path).splitlines()
    while True:
        script.write_text("\n".join(lines) + "\n")
        try:
            return load(str(script))
        except RampartError as error:
            refused = {int(n) for n in re.findall(rf"{re.escape(str(script))}:(\d+):", str(error))}
            assert refused, error
            lines = [line for number, line in enumerate(lines, 1) if number not in refused]


class Prediction:
    """The engine's verdict for concrete packets."""

    def __init__(self, ruleset, path: str):
        self.packet = Packet(Interfaces(interface_patterns(ruleset) | set(INTERFACES)))
        evaluation = Evaluation(ruleset, self.packet, path)
        self.accepted = evaluation.accepted
        self.solver = z3.Solver()
        self.solver.add(*evaluation.definitions)

    def verdict(self, packet: dict, state: str) -> str | None:
        names = self.packet.interfaces.names
        end = "6" if packet["family"] == 6 else "4"
        numbers = {
            **{n: packet[n] for n in ("proto", "nexthdr", "sport", "dport", "type", "code", "flags", "mark")},
            "family": 10 if end == "6" else 2, "state": CT_STATES[state],
            "iif": names.index(packet["iif"]), "oif": names.index(packet["oif"]),
            "saddr" + end: int(ipaddress.ip_address(packet["saddr"])),
            "daddr" + end: int(ipaddress.ip_address(packet["daddr"])),
        }  # fmt: skip
        pins = [v == numbers.get(n, 0) for n, v in self.packet.fields.items()]
        allowed = self.solver.check(*pins, self.accepted) == z3.sat
        blocked = self.solver.check(*pins, z3.Not(self.accepted)) == z3.sat
        assert allowed or blocked
        if allowed and blocked:
            # `th` ports of a protocol without ports are the only thing left open here
            assert packet["proto"] not in PORT_PROTOCOLS
            return None
        return "accept" if allowed else "blocked"


@pytest.mark.parametrize("path", ["input", "forward", "output"])
@pytest.mark.parametrize("seed", range(START, START + ROUNDS))
def test_random_packets_meet_the_predicted_verdict(tmp_path, path, seed):
    generator = Generator(seed * 3 + len(path))
    ruleset = write_ruleset(generator, path, tmp_path / "rules.nft")
    packets = [generator.packet(path, generator.r.choice(FAMILIES)) for _ in range(PACKETS)]
    try:
        seen = kernel.observe(kernel.modelled(ruleset.source), list(INTERFACES), path, packets)
    except kernel.RefusedByNft as error:
        pytest.skip(f"nft cannot load its own listing back: {error}")
    prediction, compared = Prediction(ruleset, path), dict.fromkeys(FAMILIES, 0)
    for packet, result in zip(packets, seen, strict=True):
        if result["verdict"] is None:
            continue
        # Without a state the packet was dropped before connection tracking, where no rule can read it.
        predicted = prediction.verdict(packet, result["state"] or "new")
        if predicted:
            compared[packet["family"]] += 1
            assert predicted == result["verdict"], (packet, result)
    print(f"compared packets by family: {compared}")
    assert sum(compared.values()) > PACKETS // 2 and all(compared.values()), seen


@pytest.mark.parametrize("path", ["input", "forward", "output"])
@pytest.mark.parametrize("seed", range(START, START + ROUNDS))
def test_solver_examples_hold_in_the_kernel(tmp_path, path, seed):
    ruleset = write_ruleset(Generator(seed + 1000), path, tmp_path / "rules.nft")
    answer = ask(ruleset, path, {})
    examples = [e for e in (answer.allowed, answer.blocked) if e]
    assert kernel.confirm(ruleset, path, examples), examples
