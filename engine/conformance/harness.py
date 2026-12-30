"""Shared conformance test harness: spawn the engine, send requests, and run suites using only Python stdlib."""
import argparse, concurrent.futures as cf, hashlib, itertools, json, os, queue, shlex, shutil, subprocess, sys, tempfile, threading, time, traceback

CONFIG = {
    "policies": [
        {"entity": "note/*", "execution": "engine", "undo": {"mode": "restore"}},
        {"entity": "doc/*", "execution": "engine", "rules": [
            {"name": "title", "path": "title", "op": "required"},
            {"name": "title-length", "path": "title", "op": "max_length", "value": 5},
            {"name": "total", "path": "total", "op": "lte", "value": "100000.10", "message": "exceeds limit"},
            {"name": "qty", "path": "lines.*.qty", "op": "gte", "value": 1}],
         "approval": {"count": 1, "excludeRequester": True, "ttlMs": 1000}, "undo": {"mode": "restore"}, "maxRevisions": 2},
        {"entity": "review/*", "execution": "engine", "hostChecks": ["lint", "owner"], "undo": {"mode": "restore"}, "maxRevisions": 1},
        {"entity": "pay/*", "execution": "worker", "hostChecks": ["supplier"],
         "rules": [{"name": "currency", "path": "currency", "op": "in", "value": ["TWD", "USD"]}],
         "approval": {"count": 1, "ttlMs": 100000, "unless": {"path": "amount", "op": "lte", "value": "1000"}},
         "undo": {"mode": "compensate", "approval": {"count": 1, "ttlMs": 100000}}},
        {"entity": "job/*", "execution": "worker"},
        {"entity": "two/*", "execution": "worker", "approval": {"count": 2, "excludeRequester": True}, "undo": {"mode": "compensate"}},
        {"entity": "self/*", "execution": "engine", "approval": {"count": 1, "excludeRequester": False}, "undo": {"mode": "restore"}},
        {"entity": "calc/*", "execution": "engine", "allowCode": True, "reuseAfter": 3, "undo": {"mode": "restore"}},
        {"entity": "gated/*", "execution": "engine", "allowCode": True, "reuseAfter": 1, "approval": {"count": 1}, "undo": {"mode": "restore"}},
        {"entity": "mail/*", "execution": "engine", "allowCode": True, "reuseAfter": 3, "undo": {"mode": "restore"}},
    ],
    "untrusted": [{"entity": "mail/*", "paths": ["body", "attachments.*.text"], "extract": [{"kind": "enum", "allowed": ["yes", "no"]}, {"kind": "int_range", "min": 1, "max": 50}, {"kind": "int_range", "min": 1, "max": 5}, {"kind": "pattern", "prefix": "INV-", "charset": "digits", "maxLength": 16}]}],
}
HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = None


def jcs(v):
    """RFC 8785 canonical JSON; tests only use integers and strings (no floats)."""
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(v, list):
        return "[" + ",".join(map(jcs, v)) + "]"
    return json.dumps(v, ensure_ascii=False)


def digest(tenant, policy, entity, base, after, summary="", undo_of=None):
    d = {"tenant": tenant, "policy": policy, "entity": entity, "baseVersion": base, "after": after, "summary": summary}
    if undo_of:
        d["undoOf"] = undo_of
    return "sha256:" + hashlib.sha256(jcs(d).encode()).hexdigest()


class Engine:
    def __init__(self, config=None, db=None, dir=None, apply=False):
        """`apply`: submit this config first when the ledger already has rules."""
        self.dir = dir or tempfile.mkdtemp(prefix="core-")
        self.db = db or os.path.join(self.dir, "ledger.db")
        self.cfg = os.path.join(self.dir, f"config-{id(self)}.json")
        self.write(CONFIG if config is None else config)
        self.n = itertools.count(1)
        self.tag = f"{os.getpid()}-{id(self)}"
        self.now = 1000
        if apply:
            self.apply()
        self.start()

    def write(self, config):
        """Write config file. Defaults `ruleChanges` to `direct` so data tests can swap configs without approval; pass None to omit it."""
        config = {"ruleChanges": {"mode": "direct"}, **config}
        with open(self.cfg, "w", encoding="utf8") as f:
            json.dump({name: value for name, value in config.items() if value is not None}, f, ensure_ascii=False)

    def rules(self, *args):
        """Run `rules` subcommand; returns (returncode, stdout, stderr)."""
        p = subprocess.run(ENGINE + ["rules", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        return p.returncode, p.stdout.decode("utf8"), p.stderr.decode("utf8")

    def apply(self, who="service:deploy", *more):
        """Apply the config file and return stdout."""
        code, out, err = self.rules("apply", "--db", self.db, "--config", self.cfg, "--as", who, *more)
        assert code == 0 and not err, err or out
        return out

    def command(self):
        return ENGINE + ["--db", self.db, "--config", self.cfg]

    def start(self):
        self.p = subprocess.Popen(self.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.out, self.err = queue.Queue(), []
        def read(p, out):
            for line in p.stdout:
                out.put(line)
            out.put(None)
        def drain(p, err):
            for line in p.stderr:
                err.append(line)
        threading.Thread(target=read, args=(self.p, self.out), daemon=True).start()
        threading.Thread(target=drain, args=(self.p, self.err), daemon=True).start()

    def restart(self, config=None):
        """Stop cleanly and restart, optionally applying a new config."""
        self.p.stdin.close()
        self.p.wait(10)
        if config is not None:
            self.write(config)
            self.apply()
        self.start()

    def raw(self, data, timeout=20):
        self.p.stdin.write(data + b"\n")
        self.p.stdin.flush()
        return self.recv(timeout)

    def recv(self, timeout=20):
        try:
            line = self.out.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError("Engine did not reply before timeout")
        if line is None:
            raise AssertionError("Engine exited: " + b"".join(self.err)[-600:].decode("utf8", "replace"))
        return json.loads(line.decode("utf8"))

    def call(self, who, op, input=None, now=None, id=None):
        """`who` is 'agent:bot', 'agent:bot@t2', or with roles 'human:amy#manager,finance'."""
        who, _, roles = who.partition("#")
        who, _, tenant = who.partition("@")
        kind, _, uid = who.partition(":")
        env = {"actor": {"id": uid, "kind": kind, "tenant": tenant or "t1", **({"roles": roles.split(",")} if roles else {})}, "now": self.now if now is None else now,
               "req": {"v": 1, "id": id or f"r-{self.tag}-{next(self.n)}", "op": op, "input": {} if input is None else input}}
        r = self.raw(json.dumps(env, ensure_ascii=False).encode())
        assert r.get("v") == 1 and r.get("id") == env["req"]["id"] and isinstance(r.get("ok"), bool), f"Invalid reply envelope: {r}"
        return r

    def ok(self, who, op, input=None, **kw):
        r = self.call(who, op, input, **kw)
        assert r["ok"], f"{op} should succeed: {r}"
        return r["result"]

    def no(self, code, who, op, input=None, **kw):
        r = self.call(who, op, input, **kw)
        assert not r["ok"], f"{op} should fail with {code}, got ok: {r}"
        assert r["error"]["code"] == code, f"{op} should fail with {code}, got {r['error']}"
        return r["error"]

    def propose(self, entity, key, after, base="0", who="agent:bot", **kw):
        extra = {k: kw.pop(k) for k in ("summary", "run") if k in kw}
        return self.ok(who, "change.propose", {"entity": entity, "key": key, "baseVersion": base, "after": {"inline": after}, **extra}, **kw)["change"]

    def get(self, c, who="human:amy", **kw):
        return self.ok(who, "change.get", {"change": c if isinstance(c, str) else c["change"]}, **kw)["change"]

    def approve(self, c, who="human:amy", **kw):
        return self.ok(who, "change.decide", {"change": c["change"], "decision": "approve", "digest": c["digest"]}, **kw)["change"]

    def begin(self, c, version="0", who="service:w1", lease=1000, **kw):
        return self.ok(who, "change.begin", {"change": c["change"], "currentVersion": version, "leaseMs": lease}, **kw)["change"]

    def finish(self, c, outcome="done", who="service:w1", fence=None, **kw):
        body = {"change": c["change"], "fence": fence if fence is not None else c["fence"], "outcome": outcome}
        body.update({k: kw.pop(k) for k in ("receipt", "newVersion", "reason") if k in kw})
        return self.ok(who, "change.finish", body, **kw)["change"]

    def close(self):
        try:
            self.p.stdin.close()
            code = self.p.wait(10)
        except Exception:
            self.p.kill()
            code = None
        shutil.rmtree(self.dir, ignore_errors=True)
        return code

    def kill(self):
        self.p.kill()
        self.p.wait()


def eq(a, b, note=""):
    assert a == b, f"{note} expected {b!r}, got {a!r}"


def state(c, s):
    eq(c["state"], s, "state")


def main(tests, name, default=Engine):
    global ENGINE
    a = argparse.ArgumentParser()
    a.add_argument("--engine", required=True, help="Command to launch the engine")
    a.add_argument("--only", default="")
    a.add_argument("--jobs", type=int, default=8)
    a.add_argument("--json")
    o = a.parse_args()
    ENGINE = [x.strip('"') for x in shlex.split(o.engine, posix=False)]
    if os.path.isfile(ENGINE[0]):  # Windows does not accept forward-slash relative executable paths
        ENGINE[0] = os.path.abspath(ENGINE[0])

    def run(t):
        started = time.time()
        engines = []
        def make(kind=default, **kw):
            e = kind(**kw)
            engines.append(e)
            return e
        try:
            t(make)
            return t.__name__, None, time.time() - started
        except AssertionError as e:
            # Bare `assert` has an empty message; fall back to traceback so it is not treated as a pass.
            return t.__name__, str(e)[:900] or traceback.format_exc()[-900:], time.time() - started
        except Exception:
            return t.__name__, traceback.format_exc()[-900:], time.time() - started
        finally:
            for e in engines:
                e.close()

    picked = [t for t in tests if o.only in t.__name__]
    with cf.ThreadPoolExecutor(o.jobs) as pool:
        res = list(pool.map(run, picked))
    bad = [r for r in res if r[1] is not None]
    for n, why, _ in bad:
        print(f"✗ {n}\n    {why}")
    print(f"{name}: {len(res) - len(bad)}/{len(res)} passed")
    if o.json:
        json.dump({n: why for n, why, _ in res}, open(o.json, "w", encoding="utf8"), ensure_ascii=False, indent=1)
    sys.exit(bool(bad))
