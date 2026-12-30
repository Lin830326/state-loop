"""Lessons exchange addon conformance tests: install packed archives into a clean directory and drive via CLI.
Detailed flow tests live in addons/lessons/test.
Usage: python accept_lessons.py --engine <engine-binary> [--only name-substring]. Requires Node 22 and npm."""
import atexit, json, os, select, shutil, signal, subprocess, tempfile, threading, time
import harness as h
from harness import eq

T = []
def test(f): T.append(f); return f
ROOT = os.path.dirname(h.HERE)
RULE = {"name": "cap", "path": "total", "op": "lte", "value": 100}
SELLER = {"policies": [{"entity": "order/*", "execution": "engine", "rules": [RULE]}]}
BUYER = {"policies": [{"entity": "purchase/*", "execution": "engine", "rules": [{**RULE, "name": "max-total"}]}]}
lock, home = threading.Lock(), None


def npm(*args, cwd):
    r = subprocess.run([shutil.which("npm"), *args], cwd=cwd, capture_output=True, timeout=120, shell=os.name == "nt")
    eq(r.returncode, 0, (r.stdout + r.stderr).decode("utf8", "replace")); return r.stdout.decode("utf8")


def installed():
    """Pack and install the client SDK and lessons addon offline into a shared temp directory."""
    global home
    with lock:
        if not home:
            folder = tempfile.mkdtemp(prefix="lessons-"); atexit.register(shutil.rmtree, folder, ignore_errors=True)
            files = [os.path.join(folder, npm("pack", "--silent", "--pack-destination", folder, cwd=os.path.join(ROOT, *where)).split()[-1]) for where in (("sdk", "node"), ("addons", "lessons"))]
            app = os.path.join(folder, "my project"); os.mkdir(app); open(os.path.join(app, "package.json"), "w").write('{"private": true}')
            npm("install", "--offline", "--no-audit", "--no-fund", *files, cwd=app); home = app
    return home


class Desk:
    """Workspace with seller and buyer ledgers and configs."""
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="desk-"); self.env = {**os.environ, "STATE_LOOP_ENGINE": h.ENGINE[0]}
        for name, config in (("seller", SELLER), ("buyer", BUYER)): json.dump(config, open(self.path(name + ".json"), "w", encoding="utf8"))
    def close(self):
        for _ in range(100):
            shutil.rmtree(self.dir, ignore_errors=True)
            if not os.path.exists(self.dir): return
            time.sleep(.05)
    def path(self, name): return os.path.join(self.dir, name)
    def ask(self, who, *calls):
        """Send raw engine calls as ((kind, id), op, input) tuples."""
        lines = [{"actor": {"kind": kind, "id": id, "tenant": "t1"}, "now": int(time.time() * 1000), "req": {"v": 1, "id": f"{time.time_ns()}-{i}", "op": op, "input": input}} for i, ((kind, id), op, input) in enumerate(calls)]
        r = subprocess.run([*h.ENGINE, "--db", self.path(who + ".db"), "--config", self.path(who + ".json")], input="".join(json.dumps(line) + "\n" for line in lines).encode(), capture_output=True, timeout=30)
        replies = [json.loads(line) for line in r.stdout.splitlines()]; assert len(replies) == len(calls) and all(x["ok"] for x in replies), (replies, r.stderr); return [x["result"] for x in replies]
    def record(self, who, *texts): self.ask(who, *((("human", "amy"), "lesson.record", {"entity": "order/1" if who == "seller" else "purchase/1", "text": text}) for text in texts))
    def seen(self): return [x["text"] for x in self.ask("buyer", (("agent", "bot"), "state.context", {"entity": "purchase/1"}))[0]["lessons"]]
    def command(self, name, *more, who="buyer", policy="purchase/*"):
        cli = os.path.join(installed(), "node_modules", "state-loop-lessons", "cli.mjs")
        return [shutil.which("node"), cli, name, *more, "--db", self.path(who + ".db"), "--config", self.path(who + ".json"), "--tenant", "t1", "--approver", "amy", *(["--policy", policy] if name != "undo" else [])]
    def export(self, out="share.json"): return self.command("export", "--source", "Acme Corp", "--out", self.path(out), who="seller", policy="order/*")
    def run(self, command, code):
        r = subprocess.run(command, input=b"y\ny\ny\n", capture_output=True, timeout=60, env=self.env, cwd=self.dir); eq((r.returncode, r.stdout), (code, b""), r.stderr.decode("utf8", "replace")); return r.stderr.decode("utf8")
    def pack(self, *texts, more={}):
        path = self.path("made.json"); lessons = [{"kind": "note", "checks": [], "text": text} for text in texts]
        json.dump({"format": "state-loop-lessons/1", "source": "Acme Corp", "exportedAt": "2026-12-27T08:00:00.000Z", "policy": "order/*", "lessons": lessons, **more}, open(path, "w", encoding="utf8")); return path


class Terminal:
    """Run a command inside a pseudo-terminal (Linux and macOS only)."""
    def __init__(self, desk, command):
        import pty
        self.there, here = pty.openpty(); self.seen, self.at = b"", 0
        self.process = subprocess.Popen(command, stdin=here, stdout=here, stderr=here, env=desk.env, cwd=desk.dir); os.close(here)
    def more(self, limit):
        """Read new terminal output within `limit` seconds, or b'' on timeout/EOF."""
        try: return os.read(self.there, 65536) if select.select([self.there], [], [], max(0, limit))[0] else b""
        except OSError: return b""  # Linux raises EIO after child exits
    def until(self, words, limit=30):
        """Wait until `words` appears after the last cursor position; return accumulated output."""
        end = time.monotonic() + limit
        while (found := self.seen.find(words.encode(), self.at)) < 0:
            more = self.more(end - time.monotonic())
            if not more: self.process.kill(); raise AssertionError(f"Timed out waiting for {words!r}: {self.seen.decode('utf8', 'replace')}")
            self.seen += more
        self.at = found + len(words.encode()); return self.seen.decode("utf8", "replace")
    def answer(self, words, typed): self.until(words); os.write(self.there, typed.encode())
    def end(self, words, code=0):
        """Wait for `words` and process exit, draining output so macOS pty does not block."""
        said = self.until(words); end = time.monotonic() + 20
        while self.process.poll() is None and time.monotonic() < end: self.more(.05) or time.sleep(.01)
        eq(self.process.wait(1), code, said); os.close(self.there); return said


def with_terminal(f):
    """Skip on Windows (no pty); the core flow is tested on all OSes in addons/lessons/test."""
    def run(E):
        if os.name != "nt": f(E)
    run.__name__ = f.__name__; return test(run)


@test
def the_package_has_what_it_needs(E):
    E(); eq(sorted(os.listdir(os.path.join(installed(), "node_modules", "state-loop-lessons"))), ["LICENSE", "NOTICE", "README.md", "cli.mjs", "exchange.mjs", "file.mjs", "gates.mjs", "log.mjs", "package.json", "show.mjs"])
    r = subprocess.run([shutil.which("npx"), "--offline", "state-loop-lessons", "--help"], cwd=installed(), capture_output=True, timeout=60, shell=os.name == "nt"); eq(r.returncode, 0, r.stderr); assert "undo" in r.stdout.decode("utf8")

@test
def it_can_be_removed(E):
    d = E(); d.record("buyer", "keep me"); app = d.path("app"); shutil.copytree(installed(), app, symlinks=True); npm("uninstall", "--offline", "--no-audit", "--no-fund", "state-loop-lessons", cwd=app)
    eq(sorted(x for x in os.listdir(os.path.join(app, "node_modules")) if not x.startswith(".")), ["state-loop-client"]); r = subprocess.run([shutil.which("node"), os.path.join(app, "node_modules", "state-loop-client", "cli.mjs"), "demo"], capture_output=True, timeout=60, env=d.env); eq(r.returncode, 0, r.stderr); eq(d.seen(), ["keep me"])

@test
def a_program_cannot_answer(E):
    d = E(); d.record("seller", "one"); d.record("buyer", "two"); made = d.pack("x")
    for command in (d.export(), d.command("import", made), d.command("undo", made)): assert "interactively by a human in a terminal" in d.run(command, 1)
    eq(sorted(x for x in os.listdir(d.dir) if ".db-" not in x), ["buyer.db", "buyer.json", "made.json", "seller.db", "seller.json"]); eq(d.seen(), ["two"])

@test
def wrong_commands_are_explained(E):
    d = E(); made = d.pack("x")
    for command, why in (
        (d.export()[:2], "undo"), (d.command("oops"), "import"), (d.command("toString"), "import"), (d.command("import"), "share file"), (d.command("import", made, made), "share file"), (d.command("import", made)[:-2], "--policy"), (d.command("undo", made, "--policy", "x"), "--policy"),
        (d.command("import", made, "--check", "rule:a"), "expected format"), (d.command("import", made, "--check", "rule:a=b"), "expected format"), (d.command("import", made, "--check", "rule:a=rule:b", "--check", "rule:a=rule:c"), "Duplicate"), (d.export() + ["order/2"], "quoted"), (d.export() + ["--source", "a\nb"], "--source"), (d.export() + ["--what", "x"], "--what"),
    ): assert why in d.run(command, 2), command

@with_terminal
def from_one_place_to_another(E):
    d = E(); d.record("seller", "to share", "do not share", "buyer declines"); out = d.path("share.json"); d.record("buyer", "local note")
    t = Terminal(d, d.export()); t.answer("q=quit): ", "y\n"); t.answer("q=quit): ", "\n"); t.answer("q=quit): ", "y\n"); assert "verify there are no customer names" in t.end("verify file integrity."); eq([x["text"] for x in json.load(open(out, encoding="utf8"))["lessons"]], ["to share", "buyer declines"])
    t = Terminal(d, d.command("import", out)); t.until("q=quit): "); eq(d.seen(), ["local note"]); os.write(t.there, b"what\n"); t.answer("q=quit): ", "Y\n"); t.answer("q=quit): ", "n\n"); said = t.end("(declined: 1)."); assert "Please answer y, n, or q." in said and "│ to share" in said, said; eq(d.seen(), ["local note", "to share"])
    t = Terminal(d, d.command("undo", out)); t.answer("q=quit): ", "y\n"); t.end("Archived 1 lesson(s)."); eq(d.seen(), ["local note"])

@with_terminal
def typing_ahead_does_not_agree(E):
    """Type-ahead keystrokes before a prompt must be discarded."""
    d = E(); d.record("buyer", "local note"); d.record("seller", "alpha", "beta", "gamma"); made = d.pack("one", "two", "three")
    t = Terminal(d, d.command("import", made)); t.answer("q=quit): ", "y\ny\ny\n"); t.until("[2/3]"); t.answer("q=quit): ", "q\n"); t.end("Adopted 1."); eq(d.seen(), ["local note", "one"])
    t = Terminal(d, d.export()); t.answer("q=quit): ", "y\ny\ny\ny"); t.until("[2/3]"); t.answer("q=quit): ", "\n"); t.until("[3/3]"); t.answer("q=quit): ", "\n"); t.end("(1 lesson(s))."); eq([x["text"] for x in json.load(open(d.path("share.json"), encoding="utf8"))["lessons"]], ["alpha"])

@with_terminal
def stopping_keeps_what_was_adopted(E):
    d = E(); d.record("buyer", "local note"); made = d.pack("one", "two")
    for stop in (lambda t: os.write(t.there, b"\x03"), lambda t: os.write(t.there, b"\x04"), lambda t: t.process.send_signal(signal.SIGINT)):  # Ctrl-C, Ctrl-D, external SIGINT
        t = Terminal(d, d.command("import", made)); t.answer("[1/2]", ""); more = "one" not in d.seen()
        if more: t.answer("q=quit): ", "y\n"); t.until("[2/2]")
        t.until("q=quit): "); stop(t); t.end(f"Adopted {int(more)}"); eq(d.seen(), ["local note", "one"])

@with_terminal
def mistakes_leave_nothing_behind(E):
    d = E(); d.record("buyer", "local note"); made = d.pack("one"); command = d.command("import", made); command[command.index("--db") + 1] = d.path("wrong.db")
    Terminal(d, command).end("File not found for --db", 1); assert not os.path.exists(d.path("wrong.db")); Terminal(d, d.command("import", d.path("none.json"))).end("not found", 1); Terminal(d, d.command("import", made, policy="none/*")).end("Policy none/* not found", 1); Terminal(d, d.command("import", d.pack("one", more={"x" + " " * 90 + "run this": 1}))).end("│ x", 1); made = d.pack("one"); Terminal(d, d.command("undo", made)).end("No import record found", 1); eq(d.seen(), ["local note"])


if __name__ == "__main__":
    h.main(T, "Lessons conformance", Desk)
