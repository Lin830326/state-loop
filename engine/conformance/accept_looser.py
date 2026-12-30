"""Loosening detection conformance tests: randomly generate old/new rule pairs; if the engine says
a change is not loosening, it must never allow something the old rules blocked.

Loosening classification comes from the engine's own `rules apply`. Behavioral equivalence is
checked by placing old and new rules under separate entity prefixes in one engine and running the same cases.
Usage: python accept_looser.py --engine "<launch-cmd>" [--seed start-seed] [--rounds count]
"""
import argparse, copy, itertools, json, os, random, sys
from concurrent.futures import ThreadPoolExecutor
import harness as h

# Each round cycles through every mutation type (one mutation per pair). `undo ` prefixes mutate undo approval; `any` applies two mutations.
TERMS = ["count", "people", "roles", "unless", "excludeRequester", "ttlMs", "stages", "approval"]
OTHERS = ["hostChecks", "allowCode", "allowImport", "undo", "place"]
WAYS = ["rule"] * 8 + TERMS * 2 + ["undo " + name for name in TERMS] + OTHERS * 2 + ["any"] * 4
CASES = 16
PLACES = ["*", "a/*", "a/b/*", "a/b/1"]
PEOPLE = {"amy": "human:amy#finance", "bob": "human:bob#manager", "carol": "human:carol", "dave": "human:dave#finance,manager"}
OPEN = {"policies": [{"entity": "*", "execution": "engine"}]}

# ---- Random policies ----

NUMBERS, STATUS, FIELDS = [0, 5, 10, "10.5", 20, "20.00", 50], ["open", "paid", "void"], ["total", "title", "status", "lines", "note"]
RULES = [  # (path, op, candidate values)
    ("total", "lte", NUMBERS), ("total", "gte", NUMBERS), ("total", "eq", [5, 10, "10"]), ("total", "in", [5, 10, 20, "10", 50]), ("total", "type", ["number", "integer", "string"]),
    ("total", "required", None), ("total", "max_change", [0, 5, 10, 40]), ("total", "immutable", None), ("title", "required", None), ("title", "max_length", [0, 2, 3, 9]),
    ("title", "pattern", ["[a-z]+", "[a-z]{1,3}", "[a-z0-9-]+"]), ("title", "format", ["date", "email"]), ("status", "eq", STATUS), ("status", "in", STATUS), ("status", "immutable", None),
    ("lines.*.qty", "lte", NUMBERS), ("lines.*.qty", "gte", [0, 1, 2]), ("lines.*.qty", "max_sum", NUMBERS), ("lines.*.sku", "unique", None), ("lines.*.sku", "required", None),
    ("lines", "append_only", None), ("$", "only_fields", FIELDS)]
USUAL = [("total", "lte", [10, "10.5", 20]), ("total", "gte", [0, 5]), ("total", "in", [5, 10, 20]), ("total", "max_change", [5, 10]), ("title", "max_length", [2, 3]), ("title", "pattern", ["[a-z]+", "[a-z]{1,3}"]),
         ("status", "in", STATUS), ("status", "eq", ["open"]), ("lines.*.qty", "lte", [2, 5]), ("lines.*.qty", "max_sum", [5, 10]), ("lines.*.sku", "unique", None), ("$", "only_fields", FIELDS)]
COMPARES_WITH_BEFORE = ("immutable", "max_change", "append_only")


def some(r, values): return r.sample(values, r.randint(1, len(values)))


def rule(r, like={}):
    """Generate a rule; when mutating `like`, preserve path and usually op."""
    fits = [x for x in RULES if x[0] == like.get("path", x[0])]
    path, op, values = r.choice([x for x in fits if x[1] == like.get("op") and r.random() < 0.8] or fits)
    if not like and r.random() < 0.7:
        path, op, values = r.choice(USUAL)
    made = {"name": like.get("name", f"r{r.random()}"), "path": path, "op": op}
    if values:
        made["value"] = some(r, values) if op in ("in", "only_fields") else r.choice(values)
    if op != "required" and op not in COMPARES_WITH_BEFORE and r.random() < 0.25:
        made["optional"] = True
    return made


def waiver(r):
    return r.choice([{"path": "total", "op": "lte", "value": r.choice([5, 10, 20])}, {"path": "status", "op": "in", "value": some(r, STATUS)},
                     {"path": "status", "op": "eq", "value": "open"}, {"path": "lines.*.qty", "op": "lte", "value": r.choice([1, 5])}])


def stage(r):
    made = {"count": r.choice([1, 1, 1, 2])}
    if r.random() < 0.6:
        made["people"] = r.sample(list(PEOPLE), r.randint(made["count"], 3))
    if r.random() < 0.4:
        made["roles"] = some(r, ["finance", "manager"])
    if r.random() < 0.3:
        made["unless"] = waiver(r)
    return made


def approval(r):
    made = stage(r) if r.random() < 0.6 else {"stages": [{"name": f"s{i}", **stage(r)} for i in range(2)]}  # cap at 2 stages since each person can approve only once
    for name, values in (("excludeRequester", [True, False]), ("ttlMs", [1000, 5000, 60_000])):
        if r.random() < 0.3:
            made[name] = r.choice(values)
    return made


def policy(r, entity, way):
    """Build a policy tailored to `way` so unrelated checks do not mask the mutated dimension."""
    is_engine, is_any, is_term = r.random() < 0.85, way == "any", way.split(" ")[-1] in TERMS
    made = {"entity": entity, "execution": "engine" if is_engine else "worker", "rules": [], "hostChecks": []}
    if not is_term:
        made["rules"] = [rule(r) for _ in range(r.randint(1, 2) if way == "rule" else r.randint(0, 1))]
    if way == "hostChecks" or is_any and r.random() < 0.3:
        made["hostChecks"] = some(r, ["x", "y"])
    if is_term or is_any and r.random() < 0.7:
        made["approval"] = approval(r)
    if way.startswith("undo ") or r.random() < 0.7:
        made["undo"] = {"mode": "restore" if is_engine else "compensate", **({"approval": approval(r)} if "approval" in made and r.random() < 0.5 else {})}
    if is_engine:
        made.update(allowCode=r.random() < 0.5, allowImport=r.random() < 0.5)
    return made


def change_approval(r, holder, name):
    now = holder.get("approval")
    if not now or name == "approval":
        if holder.pop("approval", None) is None:
            holder["approval"] = approval(r)
        return
    stages, fresh = now.get("stages", []), stage(r)
    one = r.choice(stages or [now])
    if name == "excludeRequester":
        now[name] = not now.get(name, True)
    elif name == "ttlMs":
        now[name] = r.choice([1000, 5000, 60_000, 200_000_000])
    elif name == "stages" and stages:
        if r.random() < 0.4:
            stages.insert(r.randint(0, len(stages)), {"name": f"n{r.random()}", **fresh})
        else:
            stages.remove(one)
    else:
        name, one = ("people", one) if name == "stages" else (name, r.choice([one, now]) if name == "unless" else one)
        while name not in fresh and name not in one:
            fresh = stage(r)
        one.pop(name, None)
        one.update({name: fresh[name]} if name in fresh else {})


def changed(r, old, way):
    """Apply one mutation (either tightening or loosening)."""
    if way == "any":
        return changed(r, changed(r, old, r.choice(WAYS[:-4])), r.choice(WAYS[:-4]))
    new = copy.deepcopy(old)
    policies = new["policies"]
    one = r.choice(policies)
    rules = one["rules"]
    if way == "rule":
        i = r.randrange(len(rules) + 1)
        rules[i:i + 1] = [rule(r, *rules[i:i + 1])] if r.random() < 0.85 else []
    elif way.startswith("undo ") and "undo" in one:
        change_approval(r, one["undo"], way[5:])
    elif way in TERMS:
        change_approval(r, one, way)
    elif way == "hostChecks":
        one[way] = r.choice([[], ["x"], ["y"], ["x", "y"]])
    elif way in one and way.startswith("allow"):
        one[way] = not one[way]
    elif way == "undo":
        if not one.pop(way, None):
            one[way] = {"mode": "restore" if one["execution"] == "engine" else "compensate"}
    elif way == "place" and len(policies) > 1 and r.random() < 0.5:
        policies.remove(one)
    elif way == "place":
        free = [place for place in PLACES if place not in [x["entity"] for x in policies]]
        policies.append({**copy.deepcopy(one), "entity": r.choice(free), "rules": [rule(r)] if r.random() < 0.5 else copy.deepcopy(rules)})
    return new


# ---- Test actions ----

def content(r, way):
    if way != "rule" or r.random() < 0.5:  # mostly well-formed content so approval and undo paths are exercised
        made = {"total": r.choice([5, 5, 10, 10, 20]), "title": r.choice(["ab", "abc"]), "status": r.choice(["open", "open", "paid"])}
        return {**made, "lines": [{"qty": r.choice([1, 2, 5]), "sku": sku} for sku in r.sample("pqs", r.randint(0, 3))]}
    lines = [{name: value for name, value in (("qty", r.choice([0, 1, 5, 9, "3", None])), ("sku", r.choice("pqs"))) if r.random() < 0.85} for _ in range(r.randint(0, 3))]
    odd = {"total": [0, 3, 5, 10, "10", "10.5", 11, "20.0", 45, 60, "x", None, 7.5], "title": ["", "ab", "abcd", "ab-12", "2026-01-31", "a@b.co", 5, None], "status": [*STATUS, "x", None], "lines": [lines, lines, "none"], "note": ["n"]}
    return {name: r.choice(values) for name, values in odd.items() if r.random() < 0.8}


def case(r, name, way):
    before, other = content(r, way), content(r, way)
    after = other if r.random() < 0.3 else {**before, **{field: other[field] for field in r.sample(FIELDS, 2) if field in other}}
    crowd = lambda: r.sample(list(PEOPLE.values()), r.choice([0, 1, 1, 2, 3, 4, 4]))  # partial subsets expose expanded approver sets
    term = way.split(" ")[-1]
    return {"name": name, "before": before, "after": after, "who": r.choice(["human:amy", "human:bob"] + ["agent:bot"] * (term != "excludeRequester")),
            "how": r.choice(["after", "code", "import"]) if way in OTHERS else "after", "checks": [x for x in "xy" if r.random() < 0.75],
            "approve": crowd(), "undo": crowd(), "wait": r.choice([0, 2000, 30_000, 90_000_000]) if term in ("ttlMs", "approval", "any") else 0}


def do(e, entity, it):
    """Return (change_succeeded, undo_succeeded)."""
    def push(change, crowd):
        for name in it["checks"]:
            if change["state"] == "draft":
                reply = e.call("service:ci", "change.report", {"change": change["change"], "check": name, "digest": change["digest"]})
                change = reply["result"]["change"] if reply["ok"] else change
        for who in crowd:
            if change["state"] == "pending":
                reply = e.call(who, "change.decide", {"change": change["change"], "digest": change["digest"], "decision": "approve"}, now=e.now + it["wait"])
                change = reply["result"]["change"] if reply["ok"] else change
        return change["state"]

    if it["how"] == "import":
        return e.call("service:etl", "state.import", {"entity": entity, "key": entity, "content": it["after"]})["ok"], False
    new = {"code": "(s, p) => p.c", "params": {"c": it["after"]}} if it["how"] == "code" else {"after": {"inline": it["after"]}}
    reply = e.call(it["who"], "change.propose", {"entity": entity, "key": entity, "baseVersion": "1", **new})
    if not reply["ok"]:
        return False, False
    change = reply["result"]["change"]
    state = push(change, it["approve"])
    if state == "approved":  # worker-managed entities must finish execution before undo
        e.finish(e.begin(change, version="1"), receipt="R", newVersion="2")
    if state not in ("done", "approved"):
        return False, False
    reply = e.call("agent:bot", "change.undo", {"change": change["change"], "key": entity + "-undo", "reason": "r"})
    return True, reply["ok"] and push(reply["result"]["change"], it["undo"]) in ("done", "approved")


# ---- Comparison ----

def judge(e, name, old, new):
    """Ask the engine whether old -> new is loosening; returns None if either config is invalid."""
    said, file = "", os.path.join(e.dir, name)  # separate from e.cfg so the live engine is unaffected
    for config in (old, new):
        with open(file + ".json", "w", encoding="utf8") as f:
            json.dump({**config, "ruleChanges": {"mode": "loosening"}}, f, ensure_ascii=False)
        code, said, _ = e.rules("apply", "--db", file + ".db", "--config", file + ".json", "--as", "service:deploy")
        if code:
            return None
    return "chg-" in said


def pairs(r, e, make, count=len(WAYS)):
    def one(k, r):
        while True:
            old, new = make(r, k)
            is_looser = judge(e, f"{k}-{r.random()}", old, new)
            if is_looser is not None:
                return old, new, is_looser
    # Subprocess startup dominates runtime, so run in parallel with independent PRNGs for determinism.
    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(one, range(count), [random.Random(r.random()) for _ in range(count)]))


def placed(found, section):
    """Place each pair's old and new entries under isolated prefixes."""
    return [{**one, "entity": f"{k}/{side}/{one['entity']}"} for k, (old, new, _) in enumerate(found) for side, config in (("old", old), ("new", new)) for one in config[section]]


def settle(found, wider):
    """Verify every case that became allowed under `new` was classified as loosening."""
    for k, what in wider:
        old, new, is_looser = found[k]
        assert is_looser, f"Engine said not loosening, but {what}\nold {json.dumps(old, ensure_ascii=False)}\nnew {json.dumps(new, ensure_ascii=False)}"
    kept, seen = sum(not is_looser for *_, is_looser in found), len({k for k, _ in wider})
    assert kept >= 5 and seen >= 3, f"Weak batch: {kept} non-loosening and {seen} visibly wider out of {len(found)} pairs"


def make_policies(r, k, ways=WAYS, like=None):
    """`like` guides initial policy generation; defaults to the mutation type `ways[k]`."""
    places = r.sample(PLACES[:3], 1) if r.random() < 0.7 else r.sample(PLACES, 2)  # exact entity only fits one case
    old = {"policies": [policy(r, place, like or ways[k]) for place in places]}
    return old, changed(r, old, ways[k])


def policies(E, r):
    e = E(config=OPEN)
    found = pairs(r, e, make_policies)
    todo = []
    for k, (old, new, _) in enumerate(found):
        for i in range(CASES):
            place = r.choice([one["entity"] for one in old["policies"] + new["policies"]])
            name = place[:-1] + f"z{i}" if place.endswith("*") else place
            if (k, name) not in [(x, it["name"]) for x, it in todo]:
                todo.append((k, case(r, name, WAYS[k])))
    for k, it in todo:
        if it["how"] != "import":
            for side in ("old", "new"):
                e.propose(f"{k}/{side}/{it['name']}", f"{k}-{side}-{it['name']}", it["before"], who="service:seed")
    e.restart({"policies": placed(found, "policies")})
    wider = []
    for k, it in todo:
        (did, undid), (does, undoes) = (do(e, f"{k}/{side}/{it['name']}", it) for side in ("old", "new"))
        # Only compare undo when both sides succeeded on the initial change.
        if does and not did or did and undoes and not undid:
            wider.append((k, f"{'undo' if did else 'change'} now succeeds: {json.dumps(it, ensure_ascii=False)}"))
    settle(found, wider)


# ---- Pending changes across a rule update ----

WAITING = ["undo"] * 6 + ["undo " + name for name in TERMS] + TERMS + OTHERS + ["rule"] * 2 + ["any"] * 3
ENDED = ("done", "approved")


def submit(e, name, it):
    """Propose and leave pending (or complete first and leave an undo pending); returns the pending change or None."""
    reply = e.call(it["who"], "change.propose", {"entity": name, "key": name, "baseVersion": "1", "after": {"inline": it["after"]}})
    change = reply["result"]["change"] if reply["ok"] else None
    if not change or not it["undoes"]:
        return change
    state = push_all(e, change, it, PEOPLE.values())
    if state == "approved":
        e.finish(e.begin(e.get(change), version="1"), receipt="R", newVersion="2")
    reply = e.call("agent:bot", "change.undo", {"change": change["change"], "key": name + "-undo", "reason": "r"}) if state in ENDED else {"ok": False}
    return reply["result"]["change"] if reply["ok"] else None


def push_all(e, change, it, crowd):
    """Run checks and every approver in `crowd`; two passes handle a policy_changed re-evaluation."""
    for _ in range(2):
        change = e.get(change)
        for name in it["checks"] if change["state"] == "draft" else []:
            e.call("service:ci", "change.report", {"change": change["change"], "check": name, "digest": change["digest"]})
        change = e.get(change)
        for who in crowd if change["state"] == "pending" else []:
            e.call(who, "change.decide", {"change": change["change"], "digest": change["digest"], "decision": "approve"})
    return e.get(change)["state"]


def waiting(E, r):
    """After a non-loosening rule update, any pending change or undo that finishes must also finish under the old rules."""
    e = E(config=OPEN)
    make = lambda r, k: make_policies(r, k, WAITING, "undo approval")
    kept = [(k, old, new) for k, (old, new, is_looser) in enumerate(pairs(r, e, make, len(WAITING))) if not is_looser]
    todo = []
    for k, old, new in kept:
        for place in [one["entity"] for one in old["policies"]] * 2:
            name = f"{k}/{place[:-1]}z{len(todo)}" if place.endswith("*") else f"{k}/{place}"
            if name not in [name for _, name, _ in todo]:
                it = case(r, name, "undo approval")
                todo.append((k, name, {**it, "undoes": r.random() < 0.6, "crowd": ["human:eve", *it["approve"]]}))
    rules = lambda side: {"ruleChanges": {"mode": "loosening", "tenant": "t1"}, "policies": [{**one, "entity": f"{k}/{one['entity']}"} for k, *sides in kept for one in sides[side]["policies"]]}
    def start(cases):
        e = E(config=OPEN)
        for _, name, it in cases:
            e.propose(name, f"seed-{name}", it["before"], who="service:seed")
        e.restart(rules(0))
        return e, [submit(e, name, it) for _, name, it in cases]
    e, asked = start(todo)
    e.write(rules(1))
    said = e.apply("agent:bot")
    assert "chg-" not in said, f"Individually non-loosening policies must not loosen when combined: {said}"
    ended = [bool(change) and push_all(e, change, it, it["crowd"]) in ENDED for change, (*_, it) in zip(asked, todo)]
    assert sum(ended) >= 5 and sum(bool(change) for change in asked) - sum(ended) >= 5, f"Weak batch: {sum(ended)}/{len(asked)} completed"
    did, asked = start(todo)
    for one, change, does in zip(todo, asked, ended):
        k, name, it = one
        if not does or push_all(did, change, it, it["crowd"]) in ENDED:
            continue
        # Reordering the same approvers across stages is not loosening.
        orders = itertools.permutations(it["crowd"])
        tries = (push_all(e, change, it, order) in ENDED for order in orders for e, [change] in [start([one])])
        _, old, new = next(pair for pair in kept if pair[0] == k)
        assert any(tries), f"Engine said not loosening, but pending {'undo' if it['undoes'] else 'change'} now succeeds\nold {json.dumps(old, ensure_ascii=False)}\nnew {json.dumps(new, ensure_ascii=False)}\n{json.dumps(it, ensure_ascii=False)}"


# ---- Untrusted / hidden paths ----

PATHS = ["body", "head", "meta.note", "meta", "files.*.text", "files.*", "files"]
SHAPES = [{"kind": "enum", "allowed": ["yes", "no"]}, {"kind": "int_range", "min": 1, "max": 9}, {"kind": "int_range", "min": 1, "max": 50}]
MAIL = {"body": "yes", "head": "7", "meta": {"note": "33", "kind": "k"}, "files": [{"text": "no", "n": "f1"}, {"text": "8", "n": "f2"}]}
ODD = [{"body": ["yes"], "head": {"x": "7"}, "meta": "33", "files": {"text": "no", "n": "f1"}}, {"meta": ["33", {"note": "8"}], "files": ["no", ["8"], {"text": {"x": "yes"}}]}, {"files": "8"}, "33", ["yes", "7"]]
SPOTS = [("body",), ("head",), ("meta", "note"), ("files", 0, "text"), ("files", 1, "n")]


def hiding(r, entity):
    return {"entity": entity, "paths": some(r, PATHS)[:3], "agentWrites": r.random() < 0.4, "extract": some(r, SHAPES) if r.random() < 0.5 else []}


def make_hidden(r, k):
    way = ["paths", "agentWrites", "extract", "more", "less"][k % 5]
    old = [hiding(r, place) for place in r.sample(PLACES, r.randint(1, 3))]
    new = copy.deepcopy(old)
    one = r.choice(new)
    if way == "agentWrites":
        one[way] = not one[way]
    elif way == "more":
        new.append(hiding(r, r.choice(PLACES)))
    elif way == "less":
        new.remove(one)
    else:
        one[way] = hiding(r, "*")[way]
    return {**OPEN, "untrusted": old}, {**OPEN, "untrusted": new}


def seen_by_agent(e, entity):
    """Return (visible_spots, hidden_spots, extractable_pairs, writable_spots) as observed by an agent."""
    shown = e.ok("agent:bot", "state.read", {"entity": entity})
    spots, refs = set(), {}
    def walk(value, at):
        if isinstance(value, dict) and "$untrusted" in value:
            refs[at] = value["$untrusted"]
        elif isinstance(value, (dict, list)):
            for name, below in value.items() if isinstance(value, dict) else enumerate(value):
                walk(below, at + (name,))
        else:
            spots.add(at)
    walk(shown["content"], ())
    takes = {(at, i) for at, ref in refs.items() for i, shape in enumerate(SHAPES) if e.call("agent:bot", "untrusted.extract", {"entity": entity, "ref": ref, "schema": shape})["ok"]}
    writes, version = set(), int(shown["version"])
    for i, spot in enumerate(SPOTS):
        after = below = copy.deepcopy(shown["content"])
        try:
            for name in spot[:-1]:
                below = below[name]
            below[spot[-1]] = "zz"
        except (KeyError, TypeError, IndexError):  # parent is hidden or path does not exist
            continue
        reply = e.call("agent:bot", "change.propose", {"entity": entity, "key": f"{entity}-{i}", "baseVersion": str(version), "after": {"inline": after}})
        if reply["ok"] and reply["result"]["change"]["state"] == "done":
            writes.add(spot)
            version += 1
    assert writes >= {spot for spot in SPOTS if spot in spots}, "visible spots must be writable"
    return spots, set(refs), takes, writes


def hidden(E, r):
    e = E(config=OPEN)
    found, names = pairs(r, e, make_hidden), [place.replace("*", "z") for place in PLACES]
    every = [(k, name) for k in range(len(found)) for name in names]
    for k, name in every:
        mail = MAIL if r.random() < 0.6 else r.choice(ODD)
        for side in ("old", "new"):
            e.propose(f"{k}/{side}/{name}", f"{k}-{side}-{name}", mail, who="service:seed")
    e.restart({**OPEN, "untrusted": placed(found, "untrusted")})
    wider = []
    for k, name in every:
        (saw, hid, took, wrote), (sees, _, takes, writes) = (seen_by_agent(e, f"{k}/{side}/{name}") for side in ("old", "new"))
        # If a path was previously visible, newly hiding it while allowing extract/write is still tightening.
        more = {"can see": sees - saw, "can write": {spot for spot in writes - wrote if spot not in saw}, "can extract": {(at, i) for at, i in takes - took if at in hid}}
        wider += [(k, f"agent now {how}: {name} {what}") for how, what in more.items() if what]
    settle(found, wider)


def batch(kind, seed):
    def run(E):
        kind(E, random.Random(seed))
    run.__name__ = f"{kind.__name__}_{seed}"
    return run


a = argparse.ArgumentParser(add_help=False)
a.add_argument("--seed", type=int, default=1)
a.add_argument("--rounds", type=int, default=4)
o, sys.argv[1:] = a.parse_known_args()
h.main([batch(kind, o.seed + n) for n in range(o.rounds) for kind in (policies, waiting, hidden)], "Loosening conformance")
