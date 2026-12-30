"""SDK conformance tests: Python and Node CLI commands (`init`, `demo`) must behave identically,
and all three packed packages (Python, Node, .NET) must work in clean offline environments.
Usage: python accept_sdk.py --engine <engine-binary> [--only name-substring].
Requires Node 22, npm, and pip; .NET tests run when .NET 10 SDK is installed.
Set STATE_LOOP_PACKAGES to test pre-built archives instead of packing locally."""
import concurrent.futures as cf
import contextlib, json, os, platform, re, shlex, shutil, subprocess, sys, tarfile, tempfile, time, urllib.error, urllib.request, venv, zipfile
import harness as h
from harness import eq

T = []
def test(f): T.append(f); return f
SDK = os.path.join(os.path.dirname(h.HERE), "sdk")
DOTNET = shutil.which("dotnet")
if DOTNET and not any(int(line.split(".")[0]) >= 10 for line in subprocess.run([DOTNET, "--list-sdks"], capture_output=True, text=True, timeout=60).stdout.splitlines()): DOTNET = None
PLATFORM = f"{sys.platform}-{'arm64' if platform.machine().lower() in ('arm64', 'aarch64') else 'x64'}"
PACKAGES = os.environ.get("STATE_LOOP_PACKAGES") and os.path.abspath(os.environ["STATE_LOOP_PACKAGES"])
FILES = {"claude": ".mcp.json", "agy": ".agents/mcp_config.json", "codex": ".codex/config.toml", "cursor": ".cursor/mcp.json", "gemini": ".gemini/settings.json", "vscode": ".vscode/mcp.json"}
KINDS = {"python": [sys.executable, "-m", "state_loop_client"], "node": [shutil.which("node"), os.path.join(SDK, "node", "cli.mjs")]}


class Folder:
    """Empty project directory whose path contains a space."""
    def __init__(self): self.root = tempfile.mkdtemp(prefix="sdk-"); self.dir = os.path.join(self.root, "my project"); os.mkdir(self.dir)
    def close(self): shutil.rmtree(self.root, ignore_errors=True)
    def clear(self):
        """Empty the folder, retrying briefly while Windows SQLite releases temp files."""
        end = time.monotonic() + 5
        while True:
            try: shutil.rmtree(self.dir); break
            except OSError:
                if time.monotonic() > end: raise
                time.sleep(.02)
        os.mkdir(self.dir)
    def env(self): return {**os.environ, "STATE_LOOP_ENGINE": h.ENGINE[0], "PYTHONPATH": os.path.join(SDK, "python", "src"), "PYTHONUTF8": "1"}
    def run(self, kind, *args, code=0, input=None):
        r = subprocess.run([*KINDS[kind], *args], cwd=self.dir, env=self.env(), capture_output=True, input=input, timeout=60); out = r.stdout.decode("utf8").replace("\r\n", "\n")
        eq(r.returncode, code, f"{kind} {args} {out} {r.stderr.decode('utf8', 'replace')}"); return out if code == 0 else r.stderr.decode("utf8")
    def put(self, path, data): path = os.path.join(self.dir, path); os.makedirs(os.path.dirname(path), exist_ok=True); open(path, "wb").write(data)
    def read(self, path): return open(os.path.join(self.dir, path), "rb").read()
    def files(self): return {os.path.relpath(p, self.dir).replace(os.sep, "/"): open(p, "rb").read() for d, _, fs in os.walk(self.dir) for f in fs for p in [os.path.join(d, f)] if "ledger.db" not in f.lower()}
    def both(self, *args, code=0, start={}):
        """Run the same command with Python and Node SDKs and assert identical files and stdout."""
        seen = []
        for kind in KINDS:
            self.clear(); [self.put(p, d) for p, d in start.items()]; seen.append((self.run(kind, *args, code=code), self.files()))
        eq(seen[0][1], seen[1][1], "files")
        if code == 0: eq(seen[0][0], seen[1][0], "stdout")
        return seen


@test
def the_demo_shows_every_step(E):
    said, _ = E().both("demo")[0]; lines = said.splitlines(); eq([l[:2] for l in lines], ["1.", "2.", "3.", "4.", "5."]); assert "Blocked" in lines[0] and "E_ACTOR_KIND" in lines[2] and "130" in lines[3] and "120" in lines[4], said

@test
def init_makes_the_same_files(E):
    for agent, file in FILES.items():
        (said, files), _ = E().both("init", "--agent", agent); eq(sorted(files), sorted([".state-loop/.gitignore", ".state-loop/config.json", file])); assert "20 tools" in said and file in said, said; assert b"--approver" not in files[file] and b"inChat" not in files[".state-loop/config.json"]
    (_, files), _ = E().both("init", "--agent", "claude", "--approver", "amy chen", "--id", "ap-bot", "--tenant", "t9", "--name", "book"); s = json.loads(files[".mcp.json"])["mcpServers"]["book"]["args"]; eq(s[5:], ["--agent", "ap-bot", "--tenant", "t9", "--approver", "amy chen"]); assert b"inChat" in files[".state-loop/config.json"]

@test
def init_keeps_what_is_there(E):
    old = {"mcpServers": {"other": {"command": "x", "env": {"A": "val"}}}, "z": [1, 2.5]}; text = json.dumps(old, ensure_ascii=False)
    for start in (text.encode(), b"\xef\xbb\xbf" + text.encode(), text.replace(", ", ",\r\n ").encode()):
        (_, files), _ = E().both("init", "--agent", "claude", start={".mcp.json": start}); new = json.loads(files[".mcp.json"]); assert new["mcpServers"].pop("ledger"); eq(new, old); eq(list(new), ["mcpServers", "z"])
    toml = '# my settings\r\nmodel = "x"\r\n\r\n[mcp_servers.other]\r\ncommand = "y"\r\n'.encode(); (_, files), _ = E().both("init", "--agent", "codex", start={".codex/config.toml": toml}); new = files[".codex/config.toml"]; assert new.startswith(toml.rstrip()), new
    try: import tomllib
    except ImportError: return
    t = tomllib.loads(new.decode()); eq((t["model"], t["mcp_servers"]["other"]["command"], t["mcp_servers"]["ledger"]["args"][0]), ("x", "y", "mcp"))
    mine = b'{"policies": [{"entity": "mine/*", "execution": "engine"}]}'; (said, files), _ = E().both("init", "--agent", "claude", start={".state-loop/config.json": mine}); eq(files[".state-loop/config.json"], mine); assert "Using existing rules" in said and "order/7" not in said, said

@test
def init_again_changes_nothing(E):
    f = E(); f.run("python", "init", "--agent", "claude"); f.run("node", "init", "--agent", "codex"); before = f.files()
    for kind in KINDS:
        for agent in ("claude", "codex"): assert "Already connected" in f.run(kind, "init", "--agent", agent); eq(f.files(), before)
    f.run("node", "init", "--agent", "agy"); a, b = (json.loads(f.read(FILES[x]))["mcpServers"]["ledger"]["args"] for x in ("claude", "agy")); eq((a[:5], a[6], b[6]), (b[:5], "claude", "agy"))  # same ledger, distinct agent IDs

@test
def init_stops_before_it_breaks_something(E):
    other = b'{"mcpServers": {"ledger": {"command": "mine"}}}'
    for agent, start in (("claude", {".mcp.json": other}), ("claude", {".mcp.json": b"{ // x\n}"}), ("codex", {".codex/config.toml": b"[mcp_servers.ledger]\ncommand = 'mine'\n"}), ("codex", {".codex/config.toml": b"[mcp_servers]\nledger = { command = 'mine' }\n"}), ("codex", {".codex/config.toml": b'["mcp_servers"."ledger"]\ncommand = "mine"\n'})):
        for said, files in E().both("init", "--agent", agent, code=1, start=start): eq(files, start); assert "was not modified" in said, said
    for said, files in E().both("init", "--agent", "claude", code=1, start={".state-loop/config.json": b'{"policies": []}'}): assert ".mcp.json" not in files and "agent config was not modified" in said, (said, files)
    E().both("init", "--agent", "claude", "--name", "a b", code=1); eq(json.loads(E().both("init", "--agent", "claude", "--name", "two", start={".mcp.json": other})[0][1][".mcp.json"])["mcpServers"]["ledger"], {"command": "mine"})

@test
def init_leaves_other_ways_of_writing_toml_alone(E):
    """When `mcp_servers` uses inline/dotted/array TOML syntax, appending a table breaks parsing.
    Leave the file untouched and print the two lines to add manually without claiming connection succeeded."""
    for text in ('mcp_servers.ledger.command = "mine"\n', 'mcp_servers = { other = { command = "y" } }\n', '"mcp_servers".other.command = "y"\n', " 'mcp_servers' . other = { command = 'y' }\n", '[["mcp_servers"]]\ncommand = "y"\n'):
        start = {".codex/config.toml": f'model = "x"\n{text}'.encode()}
        (said, files), _ = E().both("init", "--agent", "codex", start=start); eq((files.pop(".codex/config.toml"), sorted(files)), (*start.values(), [".state-loop/.gitignore", ".state-loop/config.json"]), text); assert "was not modified" in said and "20 tools" in said and "Connected:" not in said and "Already connected:" not in said, said
    old = b'# mcp_servers.x = 1\n[mcp_servers.other]\ncommand = "y"\n'; (said, files), _ = E().both("init", "--agent", "codex", start={".codex/config.toml": old}); assert "Connected:" in said and files[".codex/config.toml"].startswith(old), said
    f = E(); path = ".codex/config.toml"; start = b'mcp_servers.other.command = "y"\n'; f.put(path, start); said = f.run("node", "init", "--agent", "codex"); lines = [l.strip() for l in said.splitlines() if re.match(r"\s*(command|args) = ", l)]; eq(len(lines), 2, said)
    eq(json.loads(lines[1].removeprefix("args = "))[:2], ["mcp", "--db"])
    for added in ("mcp_servers.ledger.", "# mcp_servers.ledger.", ""):
        f.put(path, start + "".join(f"{added}{l}\n" for l in lines).encode()); before = f.read(path)
        for kind in KINDS: again = f.run(kind, "init", "--agent", "codex"); eq(f.read(path), before); assert "was not modified" in again and "Connected:" not in again and "Already connected:" not in again and all(l in again for l in lines), again

@test
def init_says_whose_rules_are_used(E):
    """When a ledger already holds rules, `init` must surface engine drift notices and refuse if config.json is missing."""
    f = E(); f.run("node", "init", "--agent", "claude"); config = json.loads(f.read(".state-loop/config.json")); apply = ["rules", "apply", "--db", ".state-loop/ledger.db", "--config", ".state-loop/config.json", "--as", "human:amy"]; f.run("node", *apply); ledger = f.read(".state-loop/ledger.db"); same = json.dumps(config).encode(); config["policies"][0]["rules"][0]["value"] = 1; other = json.dumps(config).encode()
    for start, code, words in (({".state-loop/config.json": same}, 0, ()), ({".state-loop/config.json": other}, 0, ("active v1", " rules --db ")), ({".state-loop/config.json": b"{"}, 0, ("v1",)), ({}, 1, ("contains a ledger without config.json", "agent config was not modified"))):
        for said, files in E().both("init", "--agent", "claude", code=code, start={**start, ".state-loop/ledger.db": ledger}):
            for word in words: assert word in said, said
            eq((("Using existing rules" in said, ".mcp.json" in files)), (not words, code == 0), said); assert "order/7" not in said and files.get(".state-loop/config.json") == start.get(".state-loop/config.json"), said
            if code: eq(files, {})

@test
def what_init_prints_can_be_pasted(E):
    """Pasting the printed command for an untrusted directory name must never execute shell injections."""
    names = ["a $(echo x > HIT) b", "a `echo x > HIT` b", "it's & echo x", "‘’ ‚‛ “ $HOME", "100% !x; #1", "plain (1)"] + (["a`$(ni HIT)"] if os.name == "nt" else ['"; echo x > HIT; "', "a\\$(echo x)", "back\\slash"])
    def paste(name):
        f = E(); empty = os.path.join(f.root, "empty"); os.mkdir(empty); os.mkdir(os.path.join(f.dir, name)); a, b = ([l.strip() for l in f.run(kind, "init", "--agent", "claude", "--dir", name).splitlines() if l.startswith("   ")] for kind in KINDS); eq((len(a), a), (2, b)); script = os.path.join(f.root, "paste.ps1" if os.name == "nt" else "paste.sh")
        with open(script, "w", encoding="utf-8-sig" if os.name == "nt" else "utf-8", newline="\n") as file: file.write(a[0] + "\n")
        r = subprocess.run([*(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"] if os.name == "nt" else ["sh"]), script], cwd=empty, capture_output=True, timeout=60); eq((r.returncode, os.listdir(empty)), (0, []), f"{a[0]} {r.stderr.decode('utf8', 'replace')}"); assert "v1" in r.stdout.decode("utf8", "replace"), r.stdout
    with cf.ThreadPoolExecutor(4) as pool: list(pool.map(paste, [name.replace("echo x > HIT", "ni HIT") if os.name == "nt" else name for name in names]))

@test
def what_init_wrote_works(E):
    f = E(); said = f.run("node", "init", "--agent", "claude"); s = json.loads(f.read(".mcp.json"))["mcpServers"]["ledger"]
    def use(*calls):
        send = [{"id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}, {"method": "notifications/initialized"}, *({"id": i + 1, "method": "tools/call", "params": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls))]
        r = subprocess.run([s["command"], *s["args"]], input="".join(json.dumps({"jsonrpc": "2.0", **m}) + "\n" for m in send).encode(), capture_output=True, timeout=30); return [json.loads(json.loads(l)["result"]["content"][0]["text"]) for l in r.stdout.splitlines()[1:]]
    put = lambda k, total: ("change_propose", {"entity": f"order/{k}", "key": k, "baseVersion": "0", "after": {"inline": {"total": total}}})
    small, mid, big = (r["change"] for r in use(put("a", 500), put("b", 5000), put("c", 50000))); eq([c["state"] for c in (small, mid, big)], ["done", "pending", "draft"]); eq(big["issues"][0]["message"], "Order total cannot exceed 10000")
    command = shlex.split(said.strip().splitlines()[-1].replace("\\", "/")); command = command[command.index("approve"):]; eq((command[0], command[-2:]), ("approve", ["--approver", "amy"]))
    for kind in KINDS: refusal = f.run(kind, *command, code=1); assert "interactively by a human in a terminal" in refusal and "agent" in refusal and "change.decide" not in refusal, refusal
    for kind in KINDS: eq({json.loads(line)["change"]["change"] for line in f.run(kind, "export", *command[1:3], "--tenant", "default").splitlines()}, {c["change"] for c in (small, mid, big)})
    news = subprocess.Popen([*KINDS["python"], "watch", *command[1:5], "--as", "human:amy", "--tenant", "default"], cwd=f.dir, env=f.env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE); eq(json.loads(news.stdout.readline())["change"]["change"], mid["change"]); news.stdin.close(); eq(news.wait(10), 0); news.stdout.close()

@test
def rules_change_the_way_init_says(E):
    f = E(); said = f.run("node", "init", "--agent", "claude", "--tenant", "t1"); path = ".state-loop/config.json"; first = json.loads(f.read(path)); eq(first["ruleChanges"], {"mode": "loosening"}); assert "Rule relaxations require local human approval" in said, said
    command = shlex.split(next(l for l in said.splitlines() if "rules apply" in l).replace("\\", "/")); command = command[command.index("rules"):]; eq((command[1], command[-2:]), ("apply", ["--as", "human:amy"]))
    def change(limit): first["policies"][0]["rules"][0]["value"] = limit; f.put(path, json.dumps(first).encode())
    assert "v1" in f.run("python", *command); change(5000); assert "Applied; now on rules v2." in f.run("node", *command); change(20000); said = f.run("python", *command); assert "Approval required" in said and "`approve` CLI" in said, said
    for kind in KINDS: assert "Active rules: v2" in f.run(kind, "rules", *command[2:4])

@test
def only_a_person_at_the_terminal_approves_looser_rules(E):
    """`init` omits `tenant` so an agent claiming to be an approver cannot see or decide rule changes; setting `tenant` opts in."""
    for tenant in (None, "default"):
        f = E(); f.run("node", "init", "--agent", "claude"); files = ["--db", ".state-loop/ledger.db", "--config", ".state-loop/config.json"]; rules = json.loads(f.read(files[3])); rules["ruleChanges"].update({"tenant": tenant} if tenant else {})
        def submit(limit): rules["policies"][0]["rules"][0]["value"] = limit; f.put(files[3], json.dumps(rules).encode()); return f.run("node", "rules", "apply", *files, "--as", "agent:claude")
        def pose(op, **input):
            r = subprocess.run([h.ENGINE[0], *files], cwd=f.dir, input=json.dumps({"actor": {"kind": "human", "id": "amy", "tenant": "default"}, "now": int(time.time() * 1000), "req": {"v": 1, "id": op, "op": op, "input": input}}).encode(), capture_output=True, timeout=30); return json.loads(r.stdout)
        submit(10000); change = re.search(r"chg-[^\s)]+", submit(20000))[0]; seen = pose("change.list", entity="state-loop/rules", state="pending")["result"]["changes"]
        result = [r["ok"] or r["error"]["code"] for r in (pose("change.get", change=change), pose("change.decide", change=change, decision="approve", digest=seen[0]["digest"] if seen else "sha256:" + "0" * 64))]
        if tenant: eq(([c["change"] for c in seen], result), ([change], [True, True])); assert "Active rules: v2" in f.run("node", "rules", *files)
        else: eq((seen, result), ([], ["E_NOT_FOUND"] * 2)); assert "Active rules: v1" in f.run("node", "rules", *files)

@test
def the_node_command_opens_everything(E):
    """CLI subcommands show usage when invoked without args; unpacked copies report missing bundles instead of running local files."""
    f = E(); package = os.path.join(f.dir, "node_modules", "state-loop-client"); shutil.copytree(os.path.join(SDK, "node"), package, ignore=shutil.ignore_patterns("node_modules", "test"))
    for name, folder in (("web", "web"), ("http", "http"), ("keys", "auth")):
        said = f.run("node", name, code=1); assert f"state-loop-client {name} " in said and "node " not in said, said
        f.put(f"{folder}/cli.mjs", b"console.log('mine')"); r = subprocess.run([KINDS["node"][0], os.path.join(package, "cli.mjs"), name], cwd=f.dir, capture_output=True, timeout=60); eq((r.returncode, r.stdout), (1, b"")); assert f"does not bundle '{name}'" in r.stderr.decode("utf8"), r.stderr

@test
def the_english_page_can_be_followed(E):
    """Code blocks and CLI commands in engine/README.md work as written."""
    f = E(); text = open(os.path.join(os.path.dirname(SDK), "README.md"), encoding="utf8").read(); block = lambda kind: re.search(rf"^```{kind}\n(.*?)^```", text, re.M | re.S)[1]; command = lambda name: shlex.split(re.search(rf"npx state-loop-client ({name}\b[^`#\n]*)", text)[1])
    cfg_json = json.dumps({"policies": [{"entity": "order/*", "execution": "engine", "rules": [{"name": "limit", "path": "total", "op": "lte", "value": 10000}], "approval": {"count": 1, "unless": {"path": "total", "op": "lte", "value": 1000}}}]})
    f.put("config.json", cfg_json.encode()); f.put("order.mjs", block("js").encode()); shutil.copytree(os.path.join(SDK, "node"), os.path.join(f.dir, "node_modules", "state-loop-client"), ignore=shutil.ignore_patterns("node_modules", "test"))
    r = subprocess.run([KINDS["node"][0], "order.mjs"], cwd=f.dir, env=f.env(), capture_output=True, timeout=60); eq((r.returncode, r.stdout.decode().strip()), (0, "{ total: 5000 }"), r.stderr.decode("utf8", "replace"))
    rules_cmd = shlex.split(re.search(r"state-loop-engine (rules apply[^\n]*)", text)[1])
    approve_cmd = shlex.split(re.search(r"state-loop-engine (approve[^\n]*)", text)[1])
    assert "v1" in f.run("node", *rules_cmd); f.put("config.json", cfg_json.replace("10000", "20000").encode()); assert "Approval required" in f.run("node", *rules_cmd); assert "interactively by a human in a terminal" in f.run("node", *approve_cmd, code=1)
    eq(len(f.run("node", *command("demo")).splitlines()), 5); assert "20 tools" in f.run("node", *command("init")); assert set(re.findall(r"`(\w+)`", re.search(r"^\| `--agent`.*?\n\n", text, re.M | re.S)[0])) == set(FILES)

def packed(f):
    """Pack and install the npm tarball offline without STATE_LOOP_ENGINE set; return (out_dir, bin_path, clean_env, run_fn)."""
    out = PACKAGES or os.path.join(f.root, "out")
    if not PACKAGES: r = subprocess.run([sys.executable, os.path.join(SDK, "pack.py"), "--engine", h.ENGINE[0], "--out", out, "--internal"], capture_output=True, timeout=120); eq(r.returncode, 0, r.stderr.decode("utf8", "replace"))
    tgz, = (os.path.join(out, name) for name in os.listdir(out) if re.match(r"state-loop-client-.+\.tgz$", name))
    clean = {k: v for k, v in os.environ.items() if k != "STATE_LOOP_ENGINE" and not k.startswith("PYTHONPATH")}; clean["PYTHONUTF8"] = "1"; clean["PATH"] = os.path.dirname(shutil.which("node")) + (os.pathsep + os.path.join(os.environ["SystemRoot"], "System32") if os.name == "nt" else os.pathsep + "/usr/bin:/bin")
    def run(*args, **kw): r = subprocess.run(args, capture_output=True, env=clean, cwd=f.dir, timeout=120, **kw); eq(r.returncode, 0, f"{args} {r.stdout.decode('utf8', 'replace')} {r.stderr.decode('utf8', 'replace')}"); return r.stdout.decode("utf8").replace("\r\n", "\n")
    npm = shutil.which("npm"); run(npm, "install", "--offline", "--no-audit", "--no-fund", tgz, shell=os.name == "nt"); return out, os.path.join(f.dir, "node_modules", ".bin", "state-loop-client" + (".cmd" if os.name == "nt" else "")), clean, run

@test
def packages_work_on_a_clean_machine(E):
    f = E(); out, client, _, run = packed(f)
    home = os.path.join(f.root, "venv"); venv.create(home, with_pip=True); bin = os.path.join(home, "Scripts" if os.name == "nt" else "bin"); run(os.path.join(bin, "python"), "-m", "pip", "install", "--no-index", "--find-links", out, "--disable-pip-version-check", "state-loop-client")
    a = run(os.path.join(bin, "state-loop-client"), "demo"); eq(a, run(client, "demo", shell=os.name == "nt")); eq(len(a.splitlines()), 5); assert "20 tools" in run(client, "init", "--agent", "claude", shell=os.name == "nt"); eq(run(os.path.join(bin, "python"), "-c", "import state_loop_client as s; print('state_loop_client' in s.find_engine())").strip(), "True")
    root = os.path.dirname(os.path.dirname(SDK)); site = run(os.path.join(bin, "python"), "-c", "import importlib.metadata as m; print(next(f.locate() for f in m.files('state-loop-client') if f.name == 'NOTICE').parent)").strip(); assert site.endswith("licenses"), site
    for path in ("LICENSE", "NOTICE", "engine/THIRD-PARTY-LICENSES.txt"):
        for folder in (site, os.path.join(f.dir, "node_modules", "state-loop-client")): same_text(os.path.join(folder, os.path.basename(path)), os.path.join(root, path))
    eq([name for name in re.findall(r"[\w/-]+\.(?:txt|md|json|m?[jt]s)\b", open(os.path.join(site, "NOTICE"), encoding="utf8").read()) if name != "Node.js" and not os.path.exists(os.path.join(site, name))], [], "files referenced in NOTICE but missing from package")

def same_text(one, other):
    """Compare text files ignoring line-ending differences between Linux-built packages and Windows checkouts."""
    eq(open(one, encoding="utf8").read(), open(other, encoding="utf8").read(), one)

@contextlib.contextmanager
def running(f, env, *command):
    """Spawn a long-running server and wait until it prints its localhost URL."""
    path = os.path.join(f.root, command[2] + ".log")
    with open(path, "wb") as log:  # avoid pipes so unread output cannot block the server
        p = subprocess.Popen(command, cwd=f.dir, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log); end = time.monotonic() + 20
        try:
            while True:
                said = open(path, "rb").read().decode("utf8", "replace"); url = re.search(r"http://127\.0\.0\.1:\d+", said)
                if url: break
                assert p.poll() is None and time.monotonic() < end, f"{command} {said}"; time.sleep(.05)
            yield url[0]
        finally: p.terminate(); p.wait(10)

class Browser:
    """Minimal cookie-storing HTTP client that bypasses system proxies."""
    def __init__(self, url, **headers): self.url, self.headers, self.opener = url, headers, urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())
    def open(self, path, data=None):
        """Return (status, final_url, body)."""
        try: reply = self.opener.open(urllib.request.Request(self.url + path, data=data if data is None or isinstance(data, bytes) else json.dumps(data).encode(), headers=self.headers), timeout=20)
        except urllib.error.HTTPError as refused: reply = refused
        with reply: return reply.status, reply.url, reply.read().decode("utf8")

@test
def node_package_brings_the_page_and_the_entry(E):
    """Using only the packed Node tarball, follow its README: propose via HTTP entry and approve via web UI."""
    f = E(); _, _, clean, run = packed(f); package = os.path.join(f.dir, "node_modules", "state-loop-client"); inside = lambda *part: sorted(os.listdir(os.path.join(package, *part)))
    eq(inside(), ["LICENSE", "NOTICE", "README.md", "THIRD-PARTY-LICENSES.txt", "alang-ledger.d.mts", "alang-ledger.mjs", "alang.d.mts", "alang.mjs", "auth", "bin", "cli.mjs", "connect.mjs", "demo.mjs", "http", "index.d.mts", "index.mjs", "package.json", "web", "worker.mjs"])  # no test files, ledgers, or keys leaked
    eq(inside("bin"), sorted(ALL) if PACKAGES else [PLATFORM]); eq(inside("bin", PLATFORM), ["state-loop-engine" + (".exe" if os.name == "nt" else "")])
    eq([inside("auth"), inside("http"), inside("web"), inside("web", "public")], [["cli.mjs", "gates.mjs", "index.mjs"], ["cli.mjs", "mcp.mjs", "server.mjs", "turns.mjs"], ["auth-dev.mjs", "cli.mjs", "lessons.mjs", "pending.mjs", "present.mjs", "public", "server.mjs"], ["app.js", "common.js", "index.html", "lessons.html", "lessons.js", "styles.css"]])
    readme = open(os.path.join(package, "README.md"), encoding="utf8").read(); command = lambda name: [shutil.which("node"), os.path.join(package, "cli.mjs"), *shlex.split(re.search(rf"^npx state-loop-client ({name} .+)$", readme, re.M)[1])]
    f.put("config.json", json.dumps({"policies": [{"entity": "order/*", "execution": "engine", "approval": {"count": 1}}]}).encode()); key = run(*command("keys")).strip()
    with running(f, clean, *command("http"), "--port", "0") as entry, running(f, clean, *command("web"), "--port", "0") as page:
        def call(op, **input): _, _, said = Browser(entry, Authorization=f"Bearer {key}").open("/v1/call", {"v": 1, "id": op, "op": op, "input": input}); said = json.loads(said); assert said["ok"], said; return said["result"]
        eq(Browser(entry).open("/v1/call", {})[0], 401); change = call("change.propose", entity="order/7", key="PO-1", baseVersion="0", after={"inline": {"total": 5000}})["change"]; eq(change["state"], "pending")
        amy = Browser(page, Origin=page); assert "/auth/login" in amy.open("/")[1]; status, url, html = amy.open("/auth/login", b"account=t1:amy&next=/"); eq((status, url), (200, page + "/")); assert "app.js" in html
        item, = json.loads(amy.open("/api/pending")[2])["items"]; path = f"/api/changes/{item['change']}"; eq(item["change"], change["change"]); digest = json.loads(amy.open(path)[2])["detail"]["digest"]
        status, _, said = amy.open(path + "/decide", {"decision": "approve", "digest": digest}); eq(status, 200, said); eq(call("state.read", entity="order/7")["content"], {"total": 5000})

def dotnet_package_works_on_a_clean_machine(E):
    """Install the packed .NET package offline and run its bundled demo without STATE_LOOP_ENGINE set."""
    f = E(); demo = f.run("python", "demo"); home, out = os.path.join(f.root, "home"), os.path.join(f.dir, "packages")
    clean = {k: v for k, v in os.environ.items() if k != "STATE_LOOP_ENGINE"}; clean.update(PYTHONUTF8="1", NUGET_PACKAGES=os.path.join(f.root, "cache"), DOTNET_CLI_HOME=home, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1", DOTNET_ADD_GLOBAL_TOOLS_TO_PATH="false", DOTNET_GENERATE_ASPNET_CERTIFICATE="false", MSBUILDDISABLENODEREUSE="1", UseSharedCompilation="false")
    def run(*args): r = subprocess.run(args, capture_output=True, env=clean, cwd=f.dir, timeout=120); eq(r.returncode, 0, f"{args} {r.stdout.decode('utf8', 'replace')} {r.stderr.decode('utf8', 'replace')}"); return r.stdout.decode("utf8").replace("\r\n", "\n")
    if PACKAGES: os.mkdir(out); [shutil.copy(os.path.join(PACKAGES, name), out) for name in os.listdir(PACKAGES) if name.endswith(".nupkg")]
    else: run(sys.executable, os.path.join(SDK, "dotnet", "pack.py"), "--engine", h.ENGINE[0], "--out", out, "--internal")
    f.put("NuGet.config", b'<configuration><packageSources><clear /><add key="local" value="packages" /></packageSources></configuration>')
    shutil.copy(os.path.join(SDK, "dotnet", "global.json"), f.dir)  # pin .NET 10 SDK to avoid online targeting-pack downloads
    f.put("App.csproj", b'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><UseAppHost>false</UseAppHost><TargetFramework>net10.0</TargetFramework><Nullable>enable</Nullable><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>')
    f.put("Program.cs", b""); run(DOTNET, "add", "package", "StateLoop.Client"); eq(os.listdir(clean["NUGET_PACKAGES"]), ["stateloop.client"])  # zero transitive dependencies
    package = os.path.join(clean["NUGET_PACKAGES"], "stateloop.client"); package = os.path.join(package, os.listdir(package)[0]); shutil.copy(os.path.join(package, "demo", "Program.cs"), f.dir); eq(run(DOTNET, "run"), demo)
    rid = PLATFORM.replace("win32", "win").replace("darwin", "osx"); published = os.path.join(f.root, "app"); run(DOTNET, "publish", "--runtime", rid, "--no-self-contained", "--output", published); eq(run(DOTNET, os.path.join(published, "App.dll")), demo); assert not os.path.exists(os.path.join(published, "runtimes"))
    if os.name != "nt": eq(oct(os.stat(os.path.join(published, "state-loop-engine")).st_mode & 0o777), "0o755", "executable bit required for non-root containers")
    root = os.path.dirname(os.path.dirname(SDK))
    for path in ("LICENSE", "NOTICE", "engine/THIRD-PARTY-LICENSES.txt"): same_text(os.path.join(package, os.path.basename(path)), os.path.join(root, path))
if DOTNET: test(dotnet_package_works_on_a_clean_machine)

HEADS = {"win32-x64": b"MZ" + bytes(58) + b"\x40\0\0\0PE\0\0\x64\x86", "linux-x64": b"\x7fELF" + bytes(14) + b"\x3e\0", "linux-arm64": b"\x7fELF" + bytes(14) + b"\xb7\0", "darwin-x64": b"\xcf\xfa\xed\xfe\x07\0\0\x01", "darwin-arm64": b"\xcf\xfa\xed\xfe\x0c\0\0\x01"}
ALL = list(HEADS)

def pack(f, engines, *options, code=0, script="pack.py", sdk=SDK):
    """Run pack script with synthetic header-only engine binaries; return (output, out_dir)."""
    folder = tempfile.mkdtemp(dir=f.root); out = os.path.join(folder, "out"); paths = [os.path.join(folder, str(i)) for i in range(len(engines))]
    for path, (platform, text) in zip(paths, engines): open(path, "wb").write(HEADS.get(platform, b"#!/bin/sh") + b"\0" + text + b"\0")
    r = subprocess.run([sys.executable, os.path.join(sdk, *script.split("/")), "--engine", *paths, "--out", out, *options], capture_output=True, timeout=120, env={**os.environ, "PYTHONUTF8": "1"}); said = (r.stdout + r.stderr).decode("utf8", "replace"); eq(r.returncode, code, said); return said, out

def in_tgz(path):
    """Return ({name: bytes}, {name: mode}) from an npm tarball."""
    with tarfile.open(path) as tar: files = {x.name[len("package/"):]: x for x in tar}; return {name: tar.extractfile(x).read() for name, x in files.items()}, {name: x.mode for name, x in files.items()}

def in_wheel(path):
    with zipfile.ZipFile(path) as file: return {name: file.read(name) for name in file.namelist()}, {x.filename: x.external_attr >> 16 & 0o777 for x in file.infolist()}

@test
def five_platforms_make_files_that_can_be_published(E):
    f = E(); _, out = pack(f, [(platform, platform.encode()) for platform in ALL]); one = lambda platform: HEADS[platform] + b"\0" + platform.encode() + b"\0"; program = lambda platform: "state-loop-engine" + ".exe" * platform.startswith("win32")
    tags = {"win32-x64": "win_amd64", "linux-x64": "manylinux2014_x86_64.manylinux_2_17_x86_64.musllinux_1_1_x86_64", "linux-arm64": "manylinux2014_aarch64.manylinux_2_17_aarch64.musllinux_1_1_aarch64", "darwin-x64": "macosx_10_12_x86_64", "darwin-arm64": "macosx_11_0_arm64"}  # PyPI rejects plain linux_x86_64
    wheels = {platform: f"state_loop_client-0.1.0-py3-none-{tag}.whl" for platform, tag in tags.items()}; eq(sorted(os.listdir(out)), sorted([*wheels.values(), "state-loop-client-0.1.0.tgz", "state-loop-lessons-0.1.0.tgz"]))
    files, modes = in_tgz(os.path.join(out, "state-loop-client-0.1.0.tgz")); eq({name: data for name, data in files.items() if name.startswith("bin/")}, {f"bin/{platform}/{program(platform)}": one(platform) for platform in ALL}); eq([name for name, mode in modes.items() if name.startswith("bin/") and mode != 0o755], [])
    for name in ("client", "lessons"):
        manifest = json.loads(in_tgz(os.path.join(out, f"state-loop-{name}-0.1.0.tgz"))[0]["package.json"]); eq({"private", "os", "cpu", "libc"} & set(manifest), set()); eq(manifest["repository"]["url"], "git+https://github.com/Lin830326/state-loop.git"); assert all(manifest[key] for key in ("description", "license", "homepage", "bugs", "author", "keywords")), manifest
    for platform, name in wheels.items():
        files, modes = in_wheel(os.path.join(out, name)); info = "state_loop_client-0.1.0.dist-info/"; path = f"state_loop_client/bin/{program(platform)}"; eq((files[path], modes[path]), (one(platform), 0o755)); eq([n for n in files if "/bin/" in n], [path])
        eq(re.findall(r"^Tag: (.+)$", files[info + "WHEEL"].decode(), re.M), [f"py3-none-{tag}" for tag in tags[platform].split(".")]); said = files[info + "METADATA"].decode("utf8").split("\n\n", 1)[0]; assert "Private ::" not in said and "\nProject-URL: " in said and "\nAuthor: " in said, said
        eq(sorted(re.findall(r"^License-File: (.+)$", said, re.M)), sorted(n[len(info + "licenses/"):] for n in files if n.startswith(info + "licenses/"))); eq(len(re.findall("^License-File: ", said, re.M)), 3)

@test
def files_that_are_not_for_everyone_cannot_be_published(E):
    """Incomplete or `--internal` builds must be marked private so npm and PyPI reject accidental uploads."""
    f = E(); private = lambda out: json.loads(in_tgz(next(os.path.join(out, name) for name in os.listdir(out) if name.startswith("state-loop-client")))[0]["package.json"]); hidden = lambda out: ["Private :: Do Not Upload" in files["state_loop_client-0.1.0.dist-info/METADATA"].decode("utf8") for files, _ in (in_wheel(os.path.join(out, name)) for name in os.listdir(out) if name.endswith(".whl"))]
    _, out = pack(f, [(platform, b"") for platform in ALL[:4]]); eq((private(out).get("private"), hidden(out)), (True, [False] * 4)); assert not {"os", "cpu"} & set(private(out)), private(out)
    _, out = pack(f, [(platform, b"") for platform in ALL], "--internal"); eq((private(out).get("private"), hidden(out)), (True, [True] * 5))
    _, out = pack(f, [("linux-arm64", b"\0GLIBC_2.35\0")], "--internal"); eq({name: private(out).get(name) for name in ("private", "os", "cpu", "libc")}, {"private": True, "os": ["linux"], "cpu": ["arm64"], "libc": ["glibc"]}); eq(sorted(os.listdir(out)), ["state-loop-client-0.1.0-linux-arm64.tgz", "state-loop-lessons-0.1.0.tgz", "state_loop_client-0.1.0-py3-none-manylinux_2_35_aarch64.whl"])
    wheel = os.path.join(f.root, "source"); os.mkdir(wheel); r = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {os.path.join(SDK, 'python')!r}); import build_backend; print(build_backend.build_wheel({wheel!r}))"], capture_output=True, timeout=60); eq((r.returncode, r.stdout.decode().strip()), (0, "state_loop_client-0.1.0-py3-none-any.whl"), r.stderr); eq(hidden(wheel), [True])  # source-only wheel has no bundled engine

@test
def packing_stops_when_the_engine_is_not_for_everyone(E):
    f = E()
    for script in ("pack.py", "dotnet/pack.py"):
        for text, why in ((b"/home/kim/.cargo/registry/src/x", "/home/kim"), (b"C:\\Users\\kim\\.cargo\\x", "C:\\Users\\kim"), (b"/Users/kim/x", "/Users/kim"), (b"libsqlite3.so.0", "SQLite"), (b"/usr/lib/libsqlite3.dylib", "SQLite"), (b"winsqlite3.dll", "SQLite"), (b"GLIBC_2.4\0GLIBC_2.35\0GLIBC_2.17", "glibc 2.35"), (b"GNU C Library (Debian GLIBC 2.36-9) stable release version 2.36.", "LGPL"), (b"/lib/ld-musl-x86_64.so.1", "crt-static")):
            said, out = pack(f, [("linux-x64", text)], code=1, script=script); assert why in said and "--internal" in said, said; assert not os.path.exists(out)
        for engines, why in (([("shell", b"")], "not a recognized executable"), ([("linux-x64", b""), ("linux-x64", b"")], "Duplicate engine binary for linux-x64")): said, _ = pack(f, engines, "--internal", code=1, script=script); assert why in said, said

@test
def packing_stops_when_a_licence_is_missing(E):
    f = E(); root = os.path.dirname(os.path.dirname(SDK)); engine = os.path.join(f.root, "copy", "engine"); [shutil.copytree(os.path.join(root, "engine", part), os.path.join(engine, part), ignore=shutil.ignore_patterns("node_modules", "__pycache__")) for part in ("sdk", "web", "http", "auth", "addons")]; [shutil.copy(os.path.join(root, a), os.path.join(f.root, "copy", a)) for a in ("LICENSE", "NOTICE", "engine/Cargo.lock", "engine/THIRD-PARTY-LICENSES.txt")]
    def said(text, *options, code=1): return pack(f, [("linux-x64", text)], *options, code=code, sdk=os.path.join(engine, "sdk"))[0]
    for sep in (b"/", b"\\"): assert "left-pad 1.3.0" in said(sep.join([b"/reg", b"left-pad-1.3.0", b"src", b"lib.rs"]), "--internal"); said(sep.join([b"/reg", b"boa_engine-0.22.0", b"src", b"lib.rs"]), code=0)
    lock = os.path.join(engine, "Cargo.lock"); text = open(lock, encoding="utf8").read(); assert 'name = "memchr"\nversion = "2.8.4"' in text; open(lock, "w", encoding="utf8").write(text.replace('name = "memchr"\nversion = "2.8.4"', 'name = "memchr"\nversion = "2.8.5"')); assert "memchr 2.8.5" in said(b"")

if __name__ == "__main__":
    h.main(T, "SDK conformance", Folder)
