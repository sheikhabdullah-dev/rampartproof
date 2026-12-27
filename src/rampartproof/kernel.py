"""Send real packets through a ruleset in a throwaway network namespace and watch what happens.

`observe` starts this module again under `unshare`. That child has its own network stack, so the
machine's interfaces, addresses and firewall are never touched. It needs nft, ip and unshare.
"""

import ipaddress
import json
import logging
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from rampartproof import RampartError
from rampartproof.engine import interface_patterns
from rampartproof.packet import CT_STATES, ICMP, ICMPV6, TCP, UDP
from rampartproof.ruleset import HOOKS, MODELLED_FAMILIES, Ruleset, separate_network

log = logging.getLogger(__name__)
TABLE = "rampartproof_probe"
MAC = "02:00:00:00:00:01"
FIRST, LAST, AFTER_CONNTRACK = -2147483648, 2147483647, -199
MAX_INTERFACES = 200
REFUSED = 3  # exit code
ENDS = {
    "input": ("prerouting", "input"),
    "forward": ("prerouting", "postrouting"),
    "output": ("output", "postrouting"),
}


class RefusedByNft(RampartError):
    """nft cannot load its own listing back. This happens with some rules that contradict themselves."""


def observe(objects: list, interfaces: list[str], path: str, packets: list[dict]) -> list[dict]:
    """What the kernel does with each packet: {"verdict": accept, blocked or None, "state", "reason"}."""
    for tool in ("nft", "ip", "unshare"):
        if not shutil.which(tool):
            raise RampartError(f"--confirm needs {tool}, which is not installed")
    with_rules = _child(objects, interfaces, path, packets)
    without = _child([], interfaces, path, packets)
    for seen, empty in zip(with_rules, without, strict=True):
        if seen["verdict"] == "blocked" and empty["verdict"] != "accept":
            seen.update(verdict=None, reason="the kernel refuses this packet even without rules")
    return with_rules


def _child(objects: list, interfaces: list[str], path: str, packets: list[dict]) -> list[dict]:
    job = json.dumps({"objects": objects, "interfaces": interfaces, "path": path, "packets": packets})
    source = str(Path(__file__).resolve().parent.parent)
    start = "import sys; sys.path.insert(0, sys.argv[1]); from rampartproof.kernel import run; run()"
    command = [*separate_network(), sys.executable, "-c", start, source]
    limit = 60 + len(packets)
    try:
        result = subprocess.run(command, input=job, capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired as error:
        raise RampartError(f"the kernel check did not finish in {limit} seconds") from error
    message = result.stderr.strip()[-600:]
    if result.returncode == REFUSED:
        raise RefusedByNft(message)
    if result.returncode:
        if "unshare" in message:
            message += "\nThis system may allow network namespaces only to root; try sudo."
        raise RampartError(f"the kernel check failed: {message}")
    return json.loads(result.stdout)


def confirm(ruleset: Ruleset, path: str, examples: list) -> bool:
    """Note on each example what the kernel said. False when the kernel disagrees with one."""
    certain = [e for e in examples if not e.depends_on]
    for example in examples:
        if example.depends_on:
            example.confirmed = "not checked: the packet alone does not decide this"
    if not certain:
        return True
    names = {e.values[side]: None for e in certain for side in ("iif", "oif")}  # these come first
    names |= dict.fromkeys(sorted(n for n in interface_patterns(ruleset) if not n.endswith("*")))
    objects = modelled(ruleset.source)
    for item in objects:
        devices = item.get("flowtable", {}).get("dev", [])
        names |= dict.fromkeys(devices if isinstance(devices, list) else [devices])
    agreed = True
    try:
        seen = observe(objects, list(names), path, [e.values for e in certain])
    except RefusedByNft as error:
        for example in certain:
            example.confirmed = f"not checked: nft cannot load its own listing back: {error}"
        return True
    for example, kernel in zip(certain, seen, strict=True):
        wanted = "accept" if example.verdict == "accept" else "blocked"
        if kernel["verdict"] is None:
            example.confirmed = f"not checked: {kernel['reason']}"
        elif kernel["state"] not in (None, example.values["state"]):  # None: dropped before conntrack
            example.confirmed = f"not checked: the kernel gave this packet state {kernel['state']}"
        elif kernel["verdict"] == wanted:
            example.confirmed = "agrees"
        else:
            example.confirmed = f"DISAGREES, the packet was {kernel['verdict']}; please report this"
            agreed = False
    return agreed


def modelled(objects: list) -> list:
    """The part of a listing that the proof covers: no address translation, no other families."""
    kept, dropped = [], set()
    for item in objects:
        kind, body = next(iter(item.items()))
        if kind == "metainfo" or body.get("family") not in MODELLED_FAMILIES:
            continue
        key = (body["family"], body.get("table"), body.get("name") if kind == "chain" else body.get("chain"))
        if kind == "chain" and (body.get("type") == "nat" or body.get("hook", HOOKS[0]) not in HOOKS):
            dropped.add(key)
        if kind not in ("chain", "rule") or key not in dropped:
            kept.append(item)
    order = {"table": 0, "chain": 1, "rule": 3}  # nft lists verdict maps before the chains they name
    return sorted(kept, key=lambda item: order.get(next(iter(item)), 2))


def run() -> None:
    try:
        json.dump(_work(json.load(sys.stdin)), sys.stdout)
    except (RampartError, OSError) as error:
        sys.exit(str(error))


def _work(job: dict) -> list[dict]:
    lab = Lab(job["interfaces"], job["path"])
    for packet in job["packets"]:
        lab.prime(packet)
    if job["path"] == "input":
        lab.deliver_everything_here()
    if job["objects"]:
        try:
            _command(["nft", "-j", "-f", "-"], json.dumps({"nftables": job["objects"]}))
        except RampartError as error:
            print(error, file=sys.stderr)
            sys.exit(REFUSED)
    return [lab.send(packet) for packet in job["packets"]]


def _command(arguments: list[str], text: str = "") -> str:
    result = subprocess.run(arguments, input=text, capture_output=True, text=True)
    if result.returncode:
        raise RampartError(f"{' '.join(arguments)}: {result.stderr.strip()}")
    return result.stdout


class Lab:
    """Interfaces and routes that let any address arrive, leave or pass through."""

    def __init__(self, interfaces: list[str], path: str):
        self.path, self.peers = path, {"lo": "lo"}
        self.ipv6 = Path("/proc/sys/net/ipv6").exists()
        names = [n for n in interfaces if n and n != "lo"][:MAX_INTERFACES]
        settings = {
            "ipv4/ip_forward": 1, "ipv6/conf/all/forwarding": 1, "ipv4/conf/all/rp_filter": 0,
            "ipv4/conf/default/rp_filter": 0, "ipv4/conf/all/accept_local": 1,
            "ipv4/conf/default/accept_local": 1, "ipv6/conf/default/accept_dad": 0,
            "ipv6/conf/default/addr_gen_mode": 1, "ipv4/conf/all/route_localnet": 1,
        }  # fmt: skip
        for name, value in settings.items():
            if name.startswith("ipv6") and not self.ipv6:
                continue
            Path("/proc/sys/net", name).write_text(str(value))
        _command(["ip", "link", "set", "lo", "up"])
        for number, name in enumerate(names):
            peer = f"rpp{number}"
            _command(["ip", "link", "add", name, "address", MAC, "type", "veth", "peer", "name", peer])
            for end in (peer, name):
                _command(["ip", "link", "set", end, "arp", "off", "up"])
            self.peers[name] = peer
        _command(
            ["nft", "-f", "-"],
            f"table inet {TABLE}_ct {{\nchain c {{\n"
            "type filter hook output priority 0;\nct state new\n}\n}\n",
        )  # turns conntrack on

    def _versions(self) -> tuple:
        return ("-4", "-6") if self.ipv6 else ("-4",)

    def _route(self, interface: str) -> None:
        for version in self._versions():
            _command(["ip", version, "route", "replace", "default", "dev", interface])

    def prime(self, packet: dict) -> None:
        """Send the packet's opposite first, so that the packet itself belongs to a known connection."""
        if packet["state"] != "established" or (packet["family"] == 6 and not self.ipv6):
            return
        opposite = dict(packet, saddr=packet["daddr"], daddr=packet["saddr"], sport=packet["dport"],
                        dport=packet["sport"], flags=2, iif=packet["oif"], oif=packet["iif"])  # fmt: skip
        if packet["proto"] in (ICMP, ICMPV6):
            opposite["type"] = {0: 8, 129: 128}.get(packet["type"], packet["type"])
        try:
            data = craft(opposite)
        except ValueError:
            return
        self._route(packet["iif"] or packet["oif"])
        self._transmit(opposite, data)
        time.sleep(0.005)

    def deliver_everything_here(self) -> None:
        for version, everything in zip(self._versions(), ("0.0.0.0/0", "::/0"), strict=False):
            _command(["ip", version, "route", "add", "local", everything, "dev", "lo"])

    def send(self, packet: dict) -> dict:
        try:
            data = craft(packet)
        except ValueError as error:
            return {"verdict": None, "state": None, "reason": str(error)}
        if packet["family"] == 6 and not self.ipv6:
            return {"verdict": None, "state": None, "reason": "IPv6 is switched off on this machine"}
        if self.path != "input":
            self._route(packet["oif"])
        _command(["nft", "-f", "-"], self._probe(packet))
        self._transmit(packet, data)
        counts = self._counts()
        for _ in range(50):
            if counts["first"]:
                break
            time.sleep(0.002)
            counts = self._counts()
        if not counts["first"]:
            return {"verdict": None, "state": None, "reason": "the packet could not be sent"}
        for _ in range(5):  # let a slow machine finish before calling the packet blocked
            time.sleep(0.002)
            counts = self._counts()
            if counts["last"]:
                break
        state = next((s for s in CT_STATES if counts[s]), None)
        return {"verdict": "accept" if counts["last"] else "blocked", "state": state, "reason": ""}

    def _probe(self, packet: dict) -> str:
        """A table that counts our packet before and after the user's chains."""
        first, last = ENDS[self.path]
        version = "ip6" if packet["family"] == 6 else "ip"
        ours = f"{version} saddr {packet['saddr']} {version} daddr {packet['daddr']} "
        ours += f"meta l4proto {packet['proto']}"
        lines = [f"table inet {TABLE} {{"]
        lines += [f"counter {name} {{ }}" for name in ("first", "last", *CT_STATES)]
        lines += [
            "chain first {", f"type filter hook {first} priority {FIRST};",
            f"{ours} meta mark set {packet['mark']} counter name first", "}",
            "chain state {", f"type filter hook {first} priority {AFTER_CONNTRACK};",
            *[f"{ours} ct state {state} counter name {state}" for state in CT_STATES], "}",
            "chain last {", f"type filter hook {last} priority {LAST};", f"{ours} counter name last", "}",
            "}",
        ]  # fmt: skip
        return f"table inet {TABLE}\ndelete table inet {TABLE}\n" + "\n".join(lines) + "\n"

    def _counts(self) -> dict:
        listing = json.loads(_command(["nft", "-j", "list", "counters", "table", "inet", TABLE]))
        return {o["counter"]["name"]: o["counter"]["packets"] for o in listing["nftables"] if "counter" in o}

    def _transmit(self, packet: dict, data: bytes) -> None:
        if not packet["iif"]:
            family = socket.AF_INET6 if packet["family"] == 6 else socket.AF_INET
            with socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_RAW) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, packet["oif"].encode())
                try:
                    sock.sendto(data, (packet["daddr"], 0))
                except PermissionError:
                    pass  # this is how a drop in the output hook is reported
                except OSError as error:
                    log.debug("send failed: %s", error)
            return
        kind = 0x86DD if packet["family"] == 6 else 0x0800
        target = bytes(6) if packet["iif"] == "lo" else bytes.fromhex(MAC.replace(":", ""))
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
            sock.bind((self.peers[packet["iif"]], kind))
            sock.send(target + bytes.fromhex("020000000002") + struct.pack("!H", kind) + data)


def craft(packet: dict) -> bytes:
    """Build the packet as bytes, with correct lengths and checksums."""
    source, target = ipaddress.ip_address(packet["saddr"]), ipaddress.ip_address(packet["daddr"])
    proto, v6 = packet["proto"], packet["family"] == 6
    if proto == TCP:
        flags = packet["flags"]
        acknowledged = 2 if flags & 16 else 0
        ports = struct.pack("!HH", packet["sport"], packet["dport"])
        body = ports + struct.pack("!IIBBHHH", 1, acknowledged, 5 << 4, flags, 1024, 0, 0)
        position = 16
    elif proto in (UDP, 136):
        body = struct.pack("!HHHH", packet["sport"], packet["dport"], 8, 0)
        position = 6
    elif proto in (ICMP, ICMPV6):
        body = struct.pack("!BBHHH", packet["type"], packet["code"], 0, 7, 1) + bytes(24)
        position = 2
    elif proto in (33, 132) or proto in (0, 43, 44, 51, 60):
        raise ValueError(f"packets of protocol {proto} are not built by this tool")
    else:
        body, position = bytes(16), None
    if position is not None:
        pseudo = b""
        if proto != ICMP:
            pseudo = source.packed + target.packed + struct.pack("!IHBB", len(body), 0, 0, proto)
        checksum = _checksum(pseudo + body) or 0xFFFF
        body = body[:position] + struct.pack("!H", checksum) + body[position + 2 :]
    if not v6:
        header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0)
        header += source.packed + target.packed
        return header[:10] + struct.pack("!H", _checksum(header)) + header[12:] + body
    first = packet["nexthdr"]
    if first != proto:
        if first not in (0, 60):
            raise ValueError(f"IPv6 extension header {first} is not built by this tool")
        body = bytes([proto, 0, 1, 4, 0, 0, 0, 0]) + body
    return struct.pack("!IHBB", 6 << 28, len(body), first, 64) + source.packed + target.packed + body


def _checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF
