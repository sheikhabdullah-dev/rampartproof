"""Known answers on small rulesets. These need no root and no nft: the listings are written as JSON."""

import json

import pytest

from rampartproof import RampartError
from rampartproof.cli import main
from rampartproof.engine import interface_patterns
from rampartproof.query import ask, dead, diff
from rampartproof.ruleset import load, parse


def payload(protocol, field):
    return {"payload": {"protocol": protocol, "field": field}}


def meta(key):
    return {"meta": {"key": key}}


def ct(key):
    return {"ct": {"key": key}}


def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


DPORT, SADDR = payload("tcp", "dport"), payload("ip", "saddr")
ACCEPT, DROP = {"accept": None}, {"drop": None}


def listing(*rules, policy="drop", extra=(), chains=None, hook="input", prio=0):
    """A ruleset with one base chain, plus optional named chains."""
    base = {"family": "inet", "table": "t"}
    objects = [{"table": {"family": "inet", "name": "t"}}, *extra]
    objects += [{"chain": {**base, "name": name}} for name in chains or {}]
    head = {"name": "main", "type": "filter", "hook": hook, "prio": prio, "policy": policy}
    objects.append({"chain": {**base, **head}})
    for name, body in {**(chains or {}), "main": rules}.items():
        objects += [{"rule": {**base, "chain": name, "expr": list(expr)}} for expr in body]
    return objects


def verdict(objects, path="input", **filters):
    answer = ask(parse(objects), path, filters)
    if not answer.blocked:
        return "allow"
    return "mixed" if answer.allowed else "block"


def test_policy_decides_what_no_rule_matches():
    rules = listing((match(DPORT, 22), ACCEPT))
    assert verdict(rules, proto="tcp", dport="22") == "allow"
    assert verdict(rules, proto="tcp", dport="23") == "block"
    assert verdict(rules, proto="udp", dport="22") == "block"
    assert verdict(rules, proto="tcp", dport="20-22") == "mixed"


def test_negated_match_still_needs_the_protocol():
    rules = listing((match(DPORT, 22, "!="), ACCEPT))
    assert verdict(rules, proto="tcp", dport="!22") == "allow"
    assert verdict(rules, proto="udp") == "block"


def test_sets_prefixes_and_ranges():
    elements = {
        "set": [{"prefix": {"addr": "10.0.0.0", "len": 8}}, {"range": ["192.168.1.5", "192.168.1.9"]}]
    }
    rules = listing((match(SADDR, elements), ACCEPT))
    assert verdict(rules, saddr="10.0.0.0/8") == "allow"
    assert verdict(rules, saddr="192.168.1.8/31") == "allow"
    assert verdict(rules, saddr="192.168.1.10") == "block"
    assert verdict(rules, saddr="11.0.0.0/8") == "block"


def test_a_range_inside_another_does_not_shorten_it():
    elements = {"set": [{"range": [1, 100]}, {"range": [10, 20]}]}
    assert verdict(listing((match(DPORT, elements), ACCEPT)), proto="tcp", dport="50") == "allow"


def test_named_set_and_concatenation():
    named = {"set": {"family": "inet", "table": "t", "name": "s", "type": ["ipv4_addr", "inet_service"],
                     "elem": [{"concat": ["10.0.0.1", 80]}, {"concat": ["10.0.0.2", 443]}]}}  # fmt: skip
    rules = listing((match({"concat": [SADDR, DPORT]}, "@s"), ACCEPT), extra=[named])
    assert verdict(rules, saddr="10.0.0.1", proto="tcp", dport="80") == "allow"
    assert verdict(rules, saddr="10.0.0.1", proto="tcp", dport="443") == "block"


def test_a_set_that_changes_at_run_time_is_unknown():
    named = {
        "set": {"family": "inet", "table": "t", "name": "bad", "type": "ipv4_addr", "flags": ["dynamic"]}
    }
    answer = ask(parse(listing((match(SADDR, "@bad"), DROP), policy="accept", extra=[named])), "input", {})
    assert answer.blocked.depends_on == ["ip saddr in @bad of table t"]


def test_jump_returns_and_goto_does_not():
    sub = {"sub": [(match(DPORT, 22), ACCEPT)]}
    after = (match(DPORT, 80), ACCEPT)
    assert (
        verdict(listing(({"jump": {"target": "sub"}},), after, chains=sub), proto="tcp", dport="80")
        == "allow"
    )
    assert (
        verdict(listing(({"goto": {"target": "sub"}},), after, chains=sub), proto="tcp", dport="80")
        == "block"
    )


def test_verdict_map():
    data = {"set": [[22, ACCEPT], [80, {"jump": {"target": "sub"}}], ["*", DROP]]}
    rules = listing(({"vmap": {"key": DPORT, "data": data}},), policy="accept", chains={"sub": [(DROP,)]})
    assert verdict(rules, proto="tcp", dport="22") == "allow"
    assert verdict(rules, proto="tcp", dport="80") == "block"
    assert verdict(rules, proto="tcp", dport="81") == "block"
    assert verdict(rules, proto="udp") == "allow"


def test_mark_set_by_an_earlier_rule():
    mark = {"mangle": {"key": meta("mark"), "value": 5}}
    rules = listing((match(DPORT, 22), mark), (match(meta("mark"), 5), ACCEPT))
    assert verdict(rules, proto="tcp", dport="22") == "allow"
    assert verdict(rules, proto="tcp", dport="23", mark="0") == "block"


def test_not_equal_to_two_states_is_always_true():
    """`ct state != established,related` compares with both bits at once, which no packet has."""
    both = {"|": ["established", "related"]}
    rules = listing((match(ct("state"), both, "!="), DROP), policy="accept")
    assert verdict(rules, state="established") == "block"
    fixed = {"set": ["established", "related"]}
    rules = listing((match(ct("state"), fixed, "!="), DROP), policy="accept")
    assert verdict(rules, state="established") == "allow"


def test_state_is_not_known_before_conntrack():
    rules = listing((match(ct("state"), "new"), ACCEPT), hook="output", prio=-300)
    assert verdict(rules, path="output", state="new") == "block"


def test_notrack_leaves_no_state():
    raw = listing((match(DPORT, 53), {"notrack": None}), policy="accept", hook="prerouting", prio=-300)
    rules = json.loads(json.dumps(raw).replace('"t"', '"raw"')) + listing((match(ct("state"), "new"), ACCEPT))
    assert verdict(rules, state="new", proto="tcp", dport="53") == "block"
    assert verdict(rules, state="new", proto="tcp", dport="54") == "allow"


def test_notrack_counts_at_once_and_only_for_packets_without_a_connection():
    drop = (match(ct("state"), "untracked"), DROP)
    early = listing(({"notrack": None},), drop, policy="accept", hook="prerouting", prio=-300)
    assert verdict(early, state="new") == "block"
    late = listing(({"notrack": None},), drop, policy="accept")
    assert verdict(late, state="new") == "allow"
    assert verdict(late, state="invalid") == "block"


def test_return_from_the_base_chain_meets_the_policy():
    rules = listing((match(DPORT, 22), {"return": None}), (ACCEPT,), policy="drop")
    assert verdict(rules, proto="tcp", dport="22") == "block"
    rules = listing((match(DPORT, 22), {"return": None}), (DROP,), policy="accept")
    assert verdict(rules, proto="tcp", dport="22") == "allow"
    assert verdict(rules, proto="tcp", dport="23") == "block"


def test_a_lower_priority_number_runs_first():
    mark = listing(
        (match(DPORT, 22), {"mangle": {"key": meta("mark"), "value": 5}}), policy="accept", prio=-10
    )
    use = listing((match(meta("mark"), 5), DROP), policy="accept", prio=0)
    rules = json.loads(json.dumps(use).replace('"t"', '"u"')) + mark
    assert verdict(rules, proto="tcp", dport="22") == "block"


def test_interface_patterns():
    rules = listing((match(meta("iifname"), "eth*"), ACCEPT))
    assert verdict(rules, iif="eth7") == "allow"
    assert verdict(rules, iif="!eth*") == "block"


def test_only_the_interface_part_of_a_concatenation_is_an_interface():
    left = {"concat": [SADDR, meta("iifname")]}
    rules = listing((match(left, {"set": [{"concat": ["10.0.0.1", "eth0"]}]}), ACCEPT))
    assert interface_patterns(parse(rules)) == {"eth0"}
    assert verdict(rules, saddr="10.0.0.1", iif="eth0") == "allow"
    assert verdict(rules, saddr="10.0.0.1", iif="eth1") == "block"


def test_a_missing_connection_fails_both_ways():
    """`ct mark 5` and `ct mark != 5` both fail to match a packet without a connection."""
    rules = listing((match(ct("mark"), 5), ACCEPT), (match(ct("mark"), 5, "!="), ACCEPT))
    assert verdict(rules, state="invalid") == "block"


def test_limit_makes_a_result_uncertain():
    rules = listing(({"limit": {"rate": 5, "per": "second"}}, ACCEPT))
    answer = ask(parse(rules), "input", {})
    assert answer.allowed.depends_on and answer.blocked.depends_on


def test_accept_in_one_table_does_not_stop_the_next():
    first = listing((ACCEPT,))
    second = json.loads(
        json.dumps(listing((match(DPORT, 22), DROP), policy="accept", prio=10)).replace('"t"', '"u"')
    )
    assert verdict(first + second, proto="tcp", dport="22") == "block"


def test_diff_finds_the_only_change_and_ignores_reordering():
    ssh, web = (match(DPORT, 22), ACCEPT), (match(DPORT, 80), ACCEPT)
    changes, complete, _ = diff(parse(listing(ssh, web)), parse(listing(web, ssh)), "input", {})
    assert (changes, complete) == ([], True)
    wide = (match(DPORT, {"range": [80, 81]}), ACCEPT)
    changes, complete, _ = diff(parse(listing(ssh, web)), parse(listing(ssh, wide)), "input", {})
    assert complete
    assert [c.kind for c in changes] == ["now allowed"]
    assert changes[0].after.values["dport"] == 81
    assert (changes[0].before.verdict, changes[0].after.verdict) == ("drop", "accept")


def test_dead_rules_and_their_reasons():
    wide = {"range": [1, 1000]}
    found, _ = dead(parse(listing(
        (match(DPORT, wide), ACCEPT),
        (match(DPORT, 22), DROP),
        (match(meta("l4proto"), "udp"), match(DPORT, 5000), ACCEPT),
        (match(DPORT, 2000), ACCEPT),
        (DROP,),
        (match(DPORT, 3000), ACCEPT),
    )))  # fmt: skip
    assert [(d.rule.number, d.reason) for d in found] == [
        (2, "rule 1 already decides every packet it matches"),
        (3, "its own conditions contradict each other or the hook"),
        (6, "no packet gets this far"),
    ]


def test_dead_rule_covered_by_several_rules():
    found, _ = dead(parse(listing(
        (match(DPORT, 22), {"counter": None}),
        (match(DPORT, {"range": [1, 50]}), DROP),
        (match(DPORT, 80), DROP),
        (match(DPORT, {"range": [51, 100]}), {"jump": {"target": "sub"}}),
        (match(DPORT, 22), ACCEPT),
        (match(DPORT, {"range": [20, 79]}), ACCEPT),
        chains={"sub": [(DROP,)]},
    )))  # fmt: skip
    assert [(d.rule.number, d.reason) for d in found] == [
        (5, "rule 2 already decides every packet it matches"),
        (6, "rules 2 and 4 together already decide every packet it matches"),
    ]


@pytest.mark.parametrize(
    "filters",
    [{"dport": "70000"}, {"saddr": "10.0.0.300"}, {"proto": "nope"}, {"state": "open"}, {"dport": " , "},
     {"family": "5"}, {"icmp_type": "x"}, {"proto": "icmp", "dport": "5"}, {"colour": "red"}],
)  # fmt: skip
def test_bad_filters_are_refused(filters):
    with pytest.raises(RampartError):
        ask(parse(listing((ACCEPT,))), "input", filters)


def test_queue_is_refused():
    with pytest.raises(RampartError, match="queue"):
        ask(parse(listing(({"queue": None},))), "input", {})


# The command line


@pytest.fixture
def files(tmp_path):
    def write(name, *rules, **options):
        path = tmp_path / name
        path.write_text(json.dumps({"nftables": listing(*rules, **options)}))
        return str(path)

    return write


def test_ask_exit_codes(files, capsys):
    rules = files("a.json", (match(DPORT, 22), ACCEPT))
    ssh = ["--proto", "tcp", "--dport", "22"]
    assert main(["ask", rules, *ssh, "--expect", "allow"]) == 0
    assert main(["ask", rules, *ssh, "--expect", "block"]) == 1
    assert main(["ask", rules, "--expect", "allow"]) == 1
    capsys.readouterr()
    assert main(["ask", rules, *ssh, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["proved"] == "allow"


def test_diff_and_dead_exit_codes(files, capsys):
    one = files("a.json", (match(DPORT, 22), ACCEPT))
    two = files("b.json", (match(DPORT, 22), ACCEPT), (match(DPORT, 22), DROP))
    assert main(["diff", one, two]) == 0
    assert main(["dead", one]) == 0
    assert main(["dead", two, "--json"]) == 1
    assert '"rule": "inet t main rule 2"' in capsys.readouterr().out


def test_check_reads_a_policy(files, tmp_path, capsys):
    rules = files("a.json", (match(DPORT, 22), match(SADDR, "10.0.0.1"), ACCEPT))
    policy = tmp_path / "policy.toml"
    policy.write_text(
        '[[expect]]\nname = "no telnet"\nverdict = "block"\nproto = "tcp"\ndport = 23\n'
        '[[expect]]\nname = "ssh is closed"\nverdict = "block"\nproto = ["tcp"]\ndport = [22, 2222]\n'
    )
    assert main(["check", rules, str(policy)]) == 1
    shown = capsys.readouterr().out
    assert "PROVED  no telnet" in shown
    assert "BROKEN  ssh is closed" in shown
    assert "10.0.0.1" in shown


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[[expect]]\n",
        '[[expect]]\nverdict = "maybe"',
        "expect = 1",
        "[[expect",
        '[[expect]]\nverdict = "block"\npath = "up"',
    ],
)
def test_bad_policies_are_refused(files, tmp_path, text):
    policy = tmp_path / "policy.toml"
    policy.write_text(text)
    assert main(["check", files("a.json", (ACCEPT,)), str(policy)]) == 2


@pytest.mark.parametrize("text", ["{", "{}", '{"nftables": 5}', '{"nftables": [{"rule": {}}]}'])
def test_bad_listings_are_refused(tmp_path, text):
    path = tmp_path / "bad.json"
    path.write_text(text)
    with pytest.raises(RampartError):
        load(str(path))


def test_missing_file_is_an_error(capsys):
    assert main(["dead", "/no/such/file"]) == 2
    assert "cannot read" in capsys.readouterr().err
