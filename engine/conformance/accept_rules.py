"""Rule changes conformance tests. Usage: python accept_rules.py --engine "<launch-cmd>" [--only name-substring]"""
import concurrent.futures as cf, json, os, re, subprocess, time
import harness as h
from harness import Engine, eq, state
from accept_mcp import Mcp
from accept_watch import Watch

T = []
def test(f): T.append(f); return f
RULES = "state-loop/rules"
BOT, SVC, AMY, ADA = "agent:bot", "service:w1", "human:amy", "human:ada#rule-admin"
ADMINS = {"roles": ["rule-admin"]}


def cap(value, **more): return {"name": "cap", "path": "total", "op": "lte", "value": value, **more}
def cfg(*rules, mode="loosening", approval=ADMINS, tenant="t1", policy={}, **more):
    """Policy for `order/*` with rule changes approved by role `rule-admin` in tenant `t1`."""
    who = {"mode": mode, "approval": approval, **({"tenant": tenant} if tenant else {})}
    return {"policies": [{"entity": "order/*", "execution": "engine", "rules": list(rules) or [cap(100)], **policy}], "ruleChanges": who, **more}


class Ledger(Engine):
    def __init__(self, config=None, **kw):
        super().__init__(config=cfg() if config is None else config, **kw)
        self.ok(BOT, "state.list")  # first request initializes rules v1
    def submit(self, config, *more, who="agent:dev"):
        self.write(config); return self.apply(who, *more)
    def refused(self, config, *more, who="agent:dev"):
        """Submit expecting rejection (exit code 1); return stderr."""
        self.write(config); code, out, err = self.rules("apply", "--db", self.db, "--config", self.cfg, "--as", who, *more); eq((code, out), (1, "")); return err
    def shown(self, *more):
        code, out, err = self.rules("--db", self.db, *more); eq((code, err), (0, "")); return out
    def version(self): return int(re.search(r"Active rules: v(\d+)", self.shown()).group(1))
    def waiting(self, who=ADA): return self.ok(who, "change.list", {"entity": RULES, "state": "pending"})["changes"]
    def one(self): [c] = self.waiting(); return c
    def decide(self, c, how="approve", who=ADA, **more): return self.ok(who, "change.decide", {"change": c["change"], "decision": how, "digest": c["digest"], **more})["change"]
    def order(self, total, key, name="1"): return self.propose(f"order/{name}", key, {"total": total})["state"]
    def said(self): time.sleep(0.2); return b"".join(self.err).decode("utf8")

@test
def each_mode_asks_for_what_it_says(E):
    tighter, words, looser, others = cfg(cap(50)), cfg(cap(100, message="at most 100")), cfg(cap(200)), cfg(approval={"people": ["eve"]})
    for mode, at_once in (("direct", 4), ("loosening", 2), ("all", 0)):
        for i, new in enumerate((tighter, words, looser, others)):
            new = {**new, "ruleChanges": {**new["ruleChanges"], "mode": mode}}; e = E(config=cfg(mode=mode)); said = e.submit(new); now = i < at_once
            eq((e.version(), len(re.findall("chg-", said)), "Approval required" in said), (2, 0, False) if now else (1, 1, True), (mode, i, said))

@test
def without_the_section_loosening_needs_a_person(E):
    e = E(config=cfg(ruleChanges=None)); said = e.submit(cfg(cap(200), ruleChanges=None)); assert "Approval required" in said and "any 1 person" in said and "approve" in said, said
    e.submit(cfg(cap(50), ruleChanges=None)); eq(e.version(), 2)

@test
def old_rules_hold_until_someone_approves(E):
    lines = lambda n: {"name": "lines", "path": "title", "op": "max_length", "value": n}
    e = E(config=cfg(cap(100), lines(5))); other = E(config=cfg(cap(100), lines(5)), db=e.db); put = lambda x, total, title, key: x.propose(f"order/{key}", key, {"total": total, "title": title})["state"]
    said = e.submit(cfg(cap(200), lines(2)), "--note", "peak season"); assert "<= 100 -> <= 200" in said and "rule-admin" in said, said
    eq([put(other, 150, "a", "1"), put(other, 1, "abc", "2"), put(e, 150, "a", "3")], ["draft", "done", "draft"])  # tightened part also waits for approval
    c = other.waiting()[0]; eq((c["entity"], c["policy"], c["requester"], c["summary"], c["baseVersion"], c["approvalsRequired"], c["after"]["inline"]["policies"][0]["rules"][0]["value"]), (RULES, RULES, "agent:dev", "peak season", "1", 1, 200))
    [i] = c["issues"]; eq((i["check"], i["severity"], i["path"], i["message"]), ("looser", "warning", "order/*", "Loosening: rule cap, total <= 100 -> <= 200"))
    eq([x["change"] for x in e.ok(ADA, "change.list", {"waitingForMe": True})["changes"]], [c["change"]]); done = other.decide(c); eq((done["state"], done["newVersion"], done["approvals"][0]["by"]), ("done", "2", "human:ada"))
    for x in (other, e): eq([put(x, 150, "a", f"4{x.tag}"), put(x, 1, "abc", f"5{x.tag}")], ["done", "draft"])  # both pick up v2 without restart
    r = e.ok(ADA, "state.read", {"entity": RULES}); eq((r["version"], r["content"], r["needsRepair"]), ("2", c["after"]["inline"], [])); eq([x["type"] for x in e.ok(ADA, "change.events", {"change": c["change"]})["events"]], ["proposed", "awaiting_approval", "approval", "approved", "written"])

@test
def open_engines_switch_by_themselves(E):
    """Untrusted paths, reuse revalidation, and open changes all hot-switch without restarting."""
    calc = {"entity": "calc/*", "execution": "engine", "allowCode": True, "reuseAfter": 1, "rules": [cap(100)]}; mail = {"entity": "mail/*", "execution": "engine"}; ask = {"entity": "ask/*", "execution": "engine", "rules": [cap(100)], "approval": {"count": 1}}
    make = lambda n, hidden: {"policies": [{**calc, "rules": [cap(n)]}, mail, {**ask, "rules": [cap(n)]}], "untrusted": [{"entity": "mail/*", "paths": ["body"]}] if hidden else [], "ruleChanges": {"approval": ADMINS, "tenant": "t1"}}
    e = E(config=make(100, False)); other = E(config=make(100, False), db=e.db); m = E(Mcp, config=make(100, False), db=e.db)
    e.now = other.now = int(time.time() * 1000); e.propose("mail/1", "k", {"body": "secret", "n": 1}); c = e.propose("ask/1", "k", {"total": 60}, who="agent:dev")  # MCP uses wall clock
    for i in range(3): e.ok(BOT, "change.propose", {"entity": "calc/1", "key": f"k{i}", "baseVersion": str(i), "code": "(s, p) => ({ total: p.n })", "params": {"n": 60 + i}})
    eq([x["active"] for x in other.ok(BOT, "reuse.list")["reuses"]], [True]); assert "secret" in json.dumps(m.good("change_list"), ensure_ascii=False)
    eq(e.submit(make(50, True)).count("chg-"), 0); assert "secret" not in json.dumps([m.good("change_list"), m.good("state_read", entity="mail/1"), other.ok(BOT, "change.list")], ensure_ascii=False)
    eq(other.ok(BOT, "state.read", {"entity": "mail/1"})["content"]["n"], 1); eq([x["active"] for x in other.ok(BOT, "reuse.list")["reuses"]], [False]); eq([x["check"] for x in other.ok(BOT, "state.read", {"entity": "calc/1"})["needsRepair"]], ["rule:cap"])
    other.no("E_STATE", AMY, "change.decide", {"change": c["change"], "decision": "approve", "digest": c["digest"]}); state(other.get(c), "draft")
    e.submit(make(50, False)); assert "secret" not in str(m.good("state_read", entity="mail/1")); e.decide(e.one()); eq(m.good("state_read", entity="mail/1")["content"]["body"], "secret")

@test
def starting_only_looks(E):
    e = E(); e.submit(cfg(cap(50))); e.submit(cfg(cap(70))); c = e.one(); before = e.shown()
    old = E(db=e.db); eq((old.order(60, "a"), old.one()["change"]), ("draft", c["change"])); said = old.said(); assert "active v2" in said and "rules apply" in said and said.count("\n") == 1, said
    mine = E(config=cfg(cap(70)), db=e.db); assert "pending approval" in mine.said(), mine.said(); same = E(config=cfg(cap(50)), db=e.db); eq(same.said(), "")
    broken = E(config={"policies": []}, db=e.db); eq(broken.order(60, "b"), "draft"); assert "policies" in broken.said() and "v2" in broken.said(), broken.said()
    os.remove(broken.cfg); broken.restart(); eq(broken.order(40, "c"), "done"); eq(e.shown(), before)
    p = subprocess.run(h.ENGINE + ["hook", "--db", e.db, "--config", old.cfg, "--tenant", "t1", "--agent", "bot"], input=json.dumps({"tool_response": {"changes": []}}).encode(), capture_output=True, timeout=20); eq((p.returncode, p.stdout, p.stderr), (0, b"", b""))  # hook stderr is fed to the agent

@test
def a_new_ledger_needs_a_good_file(E):
    e = E(); new = e.db + ".new"; bad = e.cfg + ".bad"; open(bad, "w").write('{"policies": [], "x": 1}')
    for args in (["--db", new, "--config", bad], ["--db", new, "--config", e.cfg + ".missing"], ["rules", "apply", "--db", new, "--config", bad, "--as", "agent:dev"], ["rules", "--db", new], ["rules", "recover", "--db", new, "--config", e.cfg, "--as", "human:ada"]):
        p = subprocess.run(h.ENGINE + args, stdin=subprocess.DEVNULL, capture_output=True, timeout=20); eq((p.returncode, p.stdout), (1, b""), args); assert p.stderr and not os.path.exists(new), args
    code, out, err = e.rules("apply", "--db", new, "--config", e.cfg, "--as", "service:deploy"); eq((code, err), (0, "")); assert "v1" in out, out; f = E(db=new); eq((f.version(), f.said()), (1, "")); v = f.ok(ADA, "change.list", {"entity": RULES})["changes"][0]; eq((v["state"], v["requester"], v.get("imported")), ("done", "service:deploy", True))
    first = e.ok(ADA, "change.list", {"entity": RULES})["changes"]; eq([(x["state"], x["requester"], x["newVersion"], x["imported"]) for x in first], [("done", "agent:engine", "1", True)]); eq(e.ok(ADA, "change.events", {"change": first[0]["change"]})["events"][0]["at"], 1000)
    e.write({"policies": []}); code, out, err = e.rules("apply", "--db", e.db, "--config", e.cfg, "--as", "agent:dev"); eq((code, out, e.version()), (1, "", 1)); assert "policies" in err

@test
def answers_are_kept_and_not_asked_again(E):
    e = E(); e.submit(cfg(cap(200))); c = e.one(); state(e.decide(c, "return", reason="too high"), "rejected"); eq(e.waiting(), [])  # rule changes are edited in config, so return becomes reject
    why = e.refused(cfg(cap(200))); assert "human:ada" in why and "too high" in why and "--note" in why, why; e.submit(cfg(cap(200)), "--note", "manager approved"); d = e.one(); eq((d["summary"], d["change"] == c["change"]), ("manager approved", False))
    again = e.submit(cfg(cap(200))); eq((e.one()["change"], d["change"] in again), (d["change"], True)); said = e.submit(cfg(cap(300))); f = e.one(); d = e.get(d, ADA); eq((d["state"], d["supersededBy"]), ("voided", f["change"])); assert d["change"] in said and f["change"] in said, said
    said = e.submit(cfg()); eq(e.waiting(), []); assert f["change"] in said, said; state(e.get(f, ADA), "voided")  # reverting config withdraws pending request
    e.submit(cfg(cap(400))); g = e.one(); assert 6.9 < (g["expiresAt"] / 1000 - time.time()) / 86400 < 7.1; e.now = g["expiresAt"] + 1; e.no("E_EXPIRED", ADA, "change.decide", {"change": g["change"], "decision": "approve", "digest": g["digest"]}); state(e.get(g, ADA), "voided"); e.now = 1000
    e.submit(cfg(cap(400))); k = e.one(); state(e.ok(ADA, "change.cancel", {"change": k["change"], "reason": "not now"})["change"], "voided"); e.submit(cfg(cap(90))); eq(e.version(), 2); why = e.submit(cfg(cap(200))); assert "chg-" in why  # active rules changed, so prior rejection no longer blocks

@test
def the_one_waiting_is_judged_again_when_written(E):
    """If rules advance while a looser change is pending, the pending change is voided."""
    e = E(); e.submit(cfg(cap(200))); c = e.one(); e.submit(cfg(cap(50))); d = e.get(c, ADA); eq((d["state"], e.version()), ("voided", 2)); e.no("E_STATE", ADA, "change.decide", {"change": c["change"], "decision": "approve", "digest": c["digest"]}); eq((e.version(), e.order(60, "a")), (2, "draft"))

@test
def who_approves_rules_always_needs_approval(E):
    stricter = {"people": ["ada"], "count": 1, "excludeRequester": True}
    for new in (cfg(approval=stricter), cfg(mode="all"), cfg(mode="direct"), cfg(tenant="t2"), cfg(tenant=None), cfg(approval={**ADMINS, "ttlMs": 5000})): e = E(); assert "Approval required" in e.submit(new), new; eq((e.one()["issues"][-1]["path"], e.version()), ("ruleChanges", 1))
    e = E(); e.submit(cfg(cap(100), mode="direct")); e.no("E_NOT_FOUND", AMY, "change.decide", {"change": e.one()["change"], "decision": "approve", "digest": e.one()["digest"]}); e.decide(e.one()); e.submit(cfg(cap(900), mode="direct")); eq((e.version(), e.order(800, "a")), (3, "done"))
    e.submit(cfg(cap(900))); eq(e.version(), 4); assert "Approval required" in e.submit(cfg(cap(901)))  # leaving direct mode takes effect immediately

@test
def rules_can_need_several_people(E):
    stages = {"stages": [{"name": "security", "people": ["ada"]}, {"name": "boss", "roles": ["boss"]}], "excludeRequester": True}; e = E(config=cfg(approval=stages)); why = e.refused(cfg(cap(200), approval=stages), who="human:ada"); assert "approvers" in why, why; e.submit(cfg(cap(200), approval=stages), who="human:max")
    c = e.waiting("human:ada")[0]; boss = "human:max#boss"; e.no("E_NOT_APPROVER", "human:eve#boss", "change.decide", {"change": c["change"], "decision": "approve", "digest": c["digest"]}); state(e.decide(c, who="human:ada"), "pending"); e.no("E_SELF_APPROVAL", boss, "change.decide", {"change": c["change"], "decision": "approve", "digest": c["digest"]}); eq(e.version(), 1); state(e.decide(c, who="human:eve#boss"), "done"); eq(e.version(), 2)

@test
def only_rule_approvers_know_about_them(E):
    e = E(); e.submit(cfg(cap(200))); c = e.one(); e.order(1, "a"); no = {"change": "chg-none"}
    for who in (BOT, "agent:dev", "agent:ada#rule-admin", SVC, "service:ada#rule-admin", AMY, "human:dev", "human:ada", "human:ada@t2#rule-admin"):
        seen = e.ok(who, "change.list")["changes"]; assert all(x["entity"] != RULES for x in seen), who; eq(e.ok(who, "change.list", {"entity": RULES})["changes"], []); eq(e.ok(who, "state.read", {"entity": RULES}), {"entity": RULES, "version": "0", "content": None, "needsRepair": []}); eq(e.ok(who, "state.list", {"prefix": "state-loop"})["states"], [])
        for op, more in (("get", {}), ("events", {}), ("cancel", {"reason": "x"}), ("undo", {"key": "u", "reason": "x"}), ("revise", {"baseVersion": "1", "after": {"inline": 1}}), ("decide", {"decision": "approve", "digest": c["digest"]}), ("report", {"check": "looser", "digest": c["digest"]}), ("begin", {"currentVersion": "1", "leaseMs": 1000}), ("close", {}), ("renew", {"fence": 1, "leaseMs": 1000}), ("finish", {"fence": 1, "outcome": "done", "receipt": "R"}), ("reconcile", {"outcome": "done", "evidence": {"source": "s", "receipt": "R"}})):
            real, fake = (e.call(who, "change." + op, {**more, "change": x["change"]}) for x in (c, no)); eq((real["ok"], real["error"]), (False, fake["error"]), (who, op))  # indistinguishable from not found
        r = e.call(who, "change.list", {"cursor": c["change"]}); eq((r["ok"], r.get("error", {}).get("code")), (False, "E_INPUT"), who)
    eq((e.version(), e.one()), (1, c)); e.no("E_UNSUPPORTED", ADA, "change.revise", {"change": c["change"], "baseVersion": "1", "after": {"inline": 1}}); e.decide(c); e.no("E_UNSUPPORTED", ADA, "change.undo", {"change": c["change"], "key": "u", "reason": "x"}); eq(e.version(), 2)

@test
def without_a_tenant_only_the_approval_tool_shows_them(E):
    e = E(config=cfg(tenant=None)); e.submit(cfg(cap(200), tenant=None)); eq((e.waiting(), e.waiting("human:ada@t2#rule-admin")), ([], [])); assert "Pending" in e.shown() and "chg-" in e.shown()
    if os.name == "nt": return  # Windows has no pty; terminal flow is covered by Rust unit tests
    shown = typed(["approve", "--db", e.db, "--config", e.cfg, "--approver", "ada", "--roles", "rule-admin", "--tenant", "whatever"], ("q to quit: ", "1"), ("back to list: ", "a"), ("v2", "q")); assert "Loosening: rule cap, total <= 100 -> <= 200" in shown and "Return for revision" not in shown, shown; eq((e.version(), e.order(150, "a")), (2, "done"))

@test
def the_sender_hears_where_to_look(E):
    """Agents submitting rule changes cannot query them via MCP tools; stdout must tell them to use `rules`."""
    e = E(); first = e.submit(cfg(cap(200))); again = e.apply("agent:dev"); [c] = {re.search(r"chg-[^\s)]+", said)[0] for said in (first, again)}
    for said in (first, again): assert "Agent tools cannot query rule changes" in said and "rules" in said.split("query rule changes")[1], said
    E(Mcp, dir=e.dir, config=cfg(cap(200))).bad("E_NOT_FOUND", "change_get", change=c); assert c in e.shown()
    e.decide(e.one()); assert "cannot query" not in e.apply("agent:dev") + e.submit(cfg(cap(50)))

@test
def their_changes_and_rule_changes_are_one_list(E):
    ask = {"approval": {"count": 1}}; e = E(config=cfg(policy=ask)); e.now = int(time.time() * 1000); e.propose("order/1", "a", {"total": 1}); e.submit(cfg(cap(200), policy=ask)); e.propose("order/2", "b", {"total": 1})
    page = lambda **more: e.ok(ADA, "change.list", {"limit": 2, "state": "pending", **more}); first = page(); rest = page(cursor=first["cursor"]); eq([x["entity"] for x in first["changes"] + rest["changes"]], ["order/1", RULES, "order/2"]); eq(rest["cursor"], None)
    mine = lambda **more: e.ok(ADA, "change.list", {"limit": 2, "waitingForMe": True, **more}); first = mine(); eq([x["entity"] for x in first["changes"] + mine(cursor=first["cursor"])["changes"]], ["order/1", RULES, "order/2"]); eq(len(e.ok(AMY, "change.list")["changes"]), 2)

@test
def rule_approvers_are_told(E):
    e = E(); w, s, o = [E(Watch, who=who, host=e, roles=roles) for who, roles in (("human:ada", "rule-admin"), (SVC, None), (AMY, None))]; e.submit(cfg(cap(200))); c = e.one(); n = w.recv(8); eq((n["change"]["change"], n["event"]["type"]), (c["change"], "awaiting_approval")); assert "agent:dev" in n["text"] and "Rules" in n["text"], n["text"]
    e.now = int(time.time() * 1000); d = e.propose("order/1", "a", {"total": 1}); s.news(d, "done"); time.sleep(1.2); assert w.out.empty() and o.out.empty() and s.out.empty()

@test
def the_name_is_reserved(E):
    e = E(config={**cfg(), "policies": [{"entity": "*", "execution": "engine", "allowImport": True, "undo": {"mode": "restore"}}]})
    for who, op, more in ((BOT, "change.propose", {"key": "k", "baseVersion": "0", "after": {"inline": 1}}), (AMY, "change.restore", {"baseVersion": "1", "toVersion": "1", "key": "k", "reason": "x"}), (SVC, "state.import", {"key": "k", "content": 1}), (BOT, "lesson.record", {"text": "x", "checks": ["rule:a"]})): assert "rules apply" in e.no("E_INPUT", who, op, {"entity": RULES, **more})["message"], op
    state(e.propose(RULES + "/x", "k", 1), "done"); why = e.refused({**cfg(), "policies": [{"entity": RULES, "execution": "engine"}]}); assert RULES in why, why

@test
def bad_sections_are_refused(E):
    e = E()
    for section in ({"mode": "never"}, {"tenant": ""}, {"approval": {"count": 0}}, {"approval": {"count": 1, "inChat": True}}, {"approval": {"count": 1, "unless": {"path": "a", "op": "eq", "value": 1}}}, {"approval": {"stages": [{"unless": {"path": "a", "op": "eq", "value": 1}}]}}, {"approval": {"people": ["a"], "count": 2}}, {"who": 1}, []): assert e.refused({**cfg(), "ruleChanges": section}), section
    deep = 1
    for _ in range(70): deep = [deep]
    assert e.refused(cfg({"name": "x", "path": "a", "op": "in", "value": [deep]})); eq(e.version(), 1)

@test
def rules_of_any_size_fit(E):
    kinds = [{"entity": f"kind-{i}/*", "execution": "engine", "rules": [cap(i, message="description " * 20)]} for i in range(500)]; many = lambda n: {**cfg(), "policies": cfg(cap(n))["policies"] + kinds}
    e = E(config=many(100)); assert len(json.dumps(many(100), ensure_ascii=False).encode()) > 100_000; e.submit(many(200)); e.decide(e.one()); eq((e.version(), e.order(150, "a"), len(e.ok(ADA, "state.read", {"entity": RULES})["content"]["policies"])), (2, "done", 501))
    said = e.submit(cfg()); assert "Withdrew" not in said; eq(e.version(), 3)  # removing policies makes those entities unwritable, not looser
    said = e.submit(many(100)); issues = e.one()["issues"]; eq(len(issues), 101); assert "400" in issues[-1]["message"], issues[-1]

@test
def many_can_write_while_rules_change(E):
    """Six concurrent processes changing rules and writing data: every write obeys the rule active at its commit seq."""
    rule = lambda n: cfg(cap(n), mode="direct"); e = E(config=rule(0)); dirs = [E(config=rule(0), db=e.db) for _ in range(6)]
    def change(k): return [dirs[k].submit(rule((7 * i + 3 * k) % 20 * 10 + k + 1)) for i in range(6)]
    def write(k): return [dirs[k].order(10 * (i % 21), f"{k}-{i}", f"{k}/{i}") for i in range(50)]
    with cf.ThreadPoolExecutor(6) as pool: jobs = [pool.submit(f, k) for f, ks in ((change, (0, 1, 2)), (write, (3, 4, 5))) for k in ks]; states = [x for job in jobs[3:] for x in job.result()]; [job.result() for job in jobs]
    eq((e.version(), set(states)), (19, {"done", "draft"})); caps = []
    for c in e.ok(ADA, "change.list", {"entity": RULES, "limit": 100})["changes"]: caps.append((e.ok(ADA, "change.events", {"change": c["change"]})["events"][-1]["seq"], c["after"]["inline"]["policies"][0]["rules"][0]["value"]))
    rows = [json.loads(x) for x in subprocess.run(h.ENGINE + ["export", "--db", e.db, "--tenant", "t1"], capture_output=True, timeout=30).stdout.splitlines()]; written = [(x["event"]["seq"], x["change"]["after"]["inline"]["total"]) for x in rows if x["event"]["type"] == "written"]; eq(len(written), states.count("done"))
    for seq, total in written: assert total <= [value for at, value in caps if at < seq][-1], (seq, total, caps)

@test
def rules_shows_what_happened(E):
    e = E(); e.submit(cfg(cap(200)), "--note", "peak season"); c = e.one(); shown = e.shown("--config", e.cfg); assert all(x in shown for x in ("Active rules: v1", c["change"], "agent:dev", "peak season", "100 -> 200", "rule-admin", "UTC")), shown
    e.decide(c); shown = e.shown("--config", e.cfg); assert "Active rules: v2" in shown and "human:ada" in shown and "matches active rules" in shown, shown; e.write(cfg(cap(300))); shown = e.shown("--config", e.cfg); assert "200 -> 300" in shown and "not submitted" in shown and "requires approval" in shown, shown; eq(e.version(), 2)
    e.write({"policies": []}); shown = e.shown("--config", e.cfg); assert "policies" in shown and "Active rules: v2" in shown, shown
    for args in (["--db"], ["--db", e.db, "--as", "human:x"], ["apply", "--db", e.db, "--config", e.cfg], ["apply", "--db", e.db, "--config", e.cfg, "--as", "boss:x"], ["apply", "--db", e.db, "--config", e.cfg, "--as", "agent:x", "--note", "a" * 1001], ["recover", "--db", e.db, "--config", e.cfg, "--as", "agent:x"], ["undo"]): code, out, err = e.rules(*args); eq((code, out), (1, ""), args); assert err, args

@test
def recovery_needs_a_person_and_only_changes_who_approves(E):
    e = E(config=cfg(approval={"people": ["gone"]})); e.submit(cfg(cap(200), approval={"people": ["gone"]})); e.write(cfg(cap(300))); args = ["recover", "--db", e.db, "--config", e.cfg, "--as", "human:max"]; code, out, err = e.rules(*args); eq((code, out, e.version()), (1, "", 1)); assert "terminal" in err, err
    if os.name == "nt": return
    typed(["rules", *args], ("Reason", ""), code=1); typed(["rules", *args], ("Reason", "approver left"), ("yes", "y"), code=1); eq(e.version(), 1)
    shown = typed(["rules", *args], ("Reason", "approver left"), ("yes", "yes")); assert "gone" in shown and "rule-admin" in shown and "100 -> 300" in shown and "NOT be applied" in shown, shown; eq((e.version(), e.waiting(), e.order(150, "a")), (2, [], "draft")); assert "approver left" in e.shown() and "human:max" in e.shown()
    [c] = [x for x in e.ok(ADA, "change.list", {"entity": RULES})["changes"] if x["newVersion"] == "2"]; eq((c["state"], c["summary"], c["requester"]), ("done", "approver left", "human:max")); assert "recovered" in [x["type"] for x in e.ok(ADA, "change.events", {"change": c["change"]})["events"]]; e.submit(cfg(cap(300))); e.decide(e.one()); eq(e.version(), 3)

@test
def exports_hide_by_the_approved_rules(E):
    mail = {"policies": [{"entity": "mail/*", "execution": "engine"}]}; e = E(config={**cfg(), **mail}); e.propose("mail/1", "k", {"body": "x"}); e.submit({**cfg(), **mail, "untrusted": [{"entity": "mail/*", "paths": ["body"]}]})
    out = subprocess.run(h.ENGINE + ["export", "--db", e.db, "--tenant", "t1"], capture_output=True, timeout=20); rows = [json.loads(x) for x in out.stdout.splitlines()]; assert rows and all(x["change"]["entity"] == "mail/1" and x["untrustedPaths"] == ["body"] for x in rows), rows[:1]
    p = subprocess.run(h.ENGINE + ["export", "--db", e.db, "--tenant", ""], capture_output=True, timeout=20); eq((p.returncode, p.stdout), (1, b""))


def typed(args, *steps, code=0):
    """Run in a real pty, sending each line once its prompt appears; return full output."""
    import pty
    there, here = pty.openpty(); p = subprocess.Popen(h.ENGINE + args, stdin=here, stdout=here); os.close(here); seen = shown = b""
    def more():
        nonlocal seen, shown
        try: part = os.read(there, 4096)
        except OSError: part = b""  # Linux EIO after child exits
        seen += part; shown += part; return part
    for wait, line in steps:
        while wait.encode() not in seen: assert more(), shown.decode("utf8", "replace")
        seen = b""; os.write(there, (line + "\n").encode())
    while more(): pass
    eq(p.wait(10), code); os.close(there); return shown.decode("utf8", "replace")

if __name__ == "__main__":
    h.main(T, "Rule changes conformance", Ledger)
