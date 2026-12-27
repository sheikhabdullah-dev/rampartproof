# Rampartproof

Prove what an nftables firewall allows, find what a change really opens, and check the answer against the Linux kernel.

A firewall with fifty rules cannot be checked by reading it, and testing it with a few packets says nothing about the rest. Rampartproof turns the ruleset into logic and asks a solver ([Z3](https://github.com/Z3Prover/z3)) about every possible packet at once. The answer is either a proof or a packet that shows the problem. With `--confirm`, that packet is then sent through the real kernel in a throwaway network namespace.

```console
$ rampartproof diff examples/before.nft examples/after.nft --confirm
1. NOW ALLOWED
  packet   IPv4 tcp 10.20.1.0:40000 -> 203.0.113.5:8080 flags syn iif other0 state new
  before   drop by inet filter input policy
  kernel   agrees
  after    accept by inet filter input rule 4: ip saddr 10.20.0.0/16 meta l4proto tcp accept [monitoring]
  kernel   agrees

PROVED: no other pair of rules changes the result for any packet.
```

The solver picks the example, so yours may show another address.

## Install

Python 3.11 or newer. The only Python dependency is `z3-solver`.

```bash
git clone https://github.com/sheikhabdullah-dev/rampartproof
cd rampartproof
python -m venv .venv
.venv/bin/pip install .
.venv/bin/rampartproof --version
```

JSON listings work on any system. Reading `.nft` scripts and using `--confirm` need Linux with `nft`, `ip` and `unshare`.

## Use

Save the rules of a running firewall, then ask questions offline:

```bash
sudo nft -j list ruleset > rules.json
```

| Command | Question | Exit code 1 means |
|---|---|---|
| `rampartproof ask rules.json --proto tcp --dport 22 --saddr '!10.20.0.0/24'` | Can this traffic pass? | `--expect allow` or `--expect block` does not hold |
| `rampartproof diff old.json new.json` | What does a change open or close? | something changes |
| `rampartproof dead rules.json` | Which rules can never match, and why? | there are dead rules |
| `rampartproof check rules.json policy.toml` | Does the ruleset keep a written policy? | an expectation is broken |

Exit code 0 means the opposite, and 2 means there is no answer: an error, a timeout, or a kernel that disagrees.

Traffic is described with `--path` (`input`, `forward` or `output`) and the filters `--family`, `--saddr`, `--daddr`, `--proto`, `--sport`, `--dport`, `--icmp-type`, `--state`, `--iif`, `--oif` and `--mark`. Values can be lists and ranges, and a leading `!` negates. Anything you leave out can be any value. `--json` prints results for scripts.

### Keep a policy in CI

```toml
[[expect]]
name = "only the admin network can open ssh"
verdict = "block"
proto = "tcp"
dport = 22
saddr = "!10.20.0.0/24"
state = "new"
iif = "!lo"
```

```console
$ rampartproof check examples/after.nft examples/policy.toml --confirm
PROVED  the web server is reachable
BROKEN  only the admin network can open ssh
  packet   IPv4 tcp 10.20.2.0:40000 -> 203.0.113.5:22 flags syn iif other0 state new
  decided  accept by inet filter input rule 4: ip saddr 10.20.0.0/16 meta l4proto tcp accept [monitoring]
  kernel   agrees
PROVED  nothing is routed through this server

2 of 3 expectations hold.
```

### A mistake that is easy to miss

This rule looks as if it lets replies through:

```
chain input {
	type filter hook input priority filter; policy accept;
	ct state != established,related drop
}
```

```console
$ rampartproof ask replies.nft --state established --confirm
PROVED: every such packet on the input path is blocked.

Blocked, for example:
  packet   IPv4 tcp 198.51.100.7:40000 -> 203.0.113.5:443 flags syn,ack iif other0 state established
  decided  drop by inet filter input rule 1: ct state != established,related drop
  kernel   agrees
```

Without braces, nft compares the state with both bits at once. No packet has both, so the rule drops everything. The correct form is `ct state != { established, related }`.

## How it works

1. **Read.** The input is the listing that `nft -j` prints. A script is first loaded by nft itself in an empty network namespace, so the running firewall is not touched and nft does the parsing.
2. **Evaluate.** One symbolic packet runs through every filter chain on the path, in hook and priority order. Each rule adds a formula for "a packet gets here and matches".
3. **Solve.** Z3 looks for a packet that is allowed, blocked, or treated differently by two rulesets. If there is none, that is the proof.
4. **Confirm.** `--confirm` builds the example packet, loads the rules in a separate namespace, sends the packet through real interfaces, and counts whether it came out. For an established connection it first sends a packet the other way.

Covered: `ip`, `ip6` and `inet` tables, jumps, gotos and returns, sets, intervals, concatenations, verdict maps, packet marks, connection state (including `notrack` and chains that run before connection tracking), TCP flags, ICMP types and interface patterns.

Facts that a ruleset cannot settle, such as `limit`, `fib`, socket owners or sets that change at run time, are treated as unknown: they can go either way. A proof holds whatever they are, and an example that needs one says so in an `only if` line. `diff` assumes that the same unknown fact is the same in both rulesets.

## What it does not cover

- **NAT.** `nat` chains are left out, with a note. Results describe packets that are not translated.
- **`bridge`, `arp` and `netdev` tables, ingress hooks and flowtables.** They are left out, with a note.
- **`queue` and verdict maps that change at run time.** These stop with an error, because no proof is possible.
- **Fragments and routing.** Packets are whole. You choose the path; Rampartproof does not decide whether the kernel would route a packet that way.
- **The proof is about the model.** The model is tested against the kernel, as described below, but it is not itself formally verified.

## Tests

```bash
.venv/bin/pip install -e ".[test]"
sudo .venv/bin/python -m pytest
```

The unit tests need nothing special. The kernel tests write random rulesets, send random packets through the kernel, and compare every verdict with the prediction. They are skipped where namespaces are not available. `RAMPARTPROOF_ROUNDS=80` runs more of them.

Last full run, on Linux 6.18 with nft 1.0.9: 720 random rulesets. All 14,334 random packets that could be compared met the predicted verdict, and no example from the solver was contradicted. That run was IPv4 only, because IPv6 was switched off on that machine; CI runs both on Ubuntu 24.04. An earlier round found a real mistake in how `notrack` was modelled, which is fixed and has its own test.

## Speed

Measured on a 2.3 GHz cloud machine, with random rules on addresses, ports and protocols:

| Rules | `ask` | `diff` | `dead` |
|---|---|---|---|
| 100 | 0.2 s | 0.3 s | 0.2 s |
| 1,000 | 3 s | 7 s | 4 s |

At 5,000 rules `ask` did not finish within a minute.

## Related tools

- [firewall-lint](https://github.com/chasebuilds/firewall-lint) finds shadowed rules and semantic differences for iptables, nftables, Windows and AWS rules without a solver. Its nftables support is a subset without maps or concatenations.
- [BlastProof](https://github.com/sakhi383/blastproof) uses Z3 for cloud, Kubernetes, iptables and nftables policies, with a dashboard.
- [ruleglass](https://github.com/0xM44k/ruleglass) and [fwparse](https://github.com/davidpluharik-wq/fwparse) trace single packets through a saved ruleset.
- [verified-nftables](https://github.com/BasisResearch/verified-nftables) proves properties of rulesets by hand in the Rocq proof assistant.

Rampartproof covers one firewall in depth: more of the nftables language, and answers that are checked on the kernel that runs the rules.

## License

MIT
