"""Build the engine and run all tests on this machine. Run before submitting changes.

    python check.py

Requires Rust, Python 3.9, and Node 22 (with npm); also tests the .NET package when .NET 10 SDK is installed.
Tests only this machine's OS. Exits with 0 if all pass, 1 otherwise.
To add a new test suite, add an entry in `tests()`; GitHub Actions runs this script as well.
"""
import importlib.util, json, os, platform, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD_LIMIT, TEST_LIMIT = 30 * 60, 15 * 60  # seconds
NODE_TESTS = ["node", "--test", "--test-timeout=120000"]  # per-file timeout; Windows runners on GitHub can take nearly a minute per file


def tests(engine):
    """(name, working_dir, command) tuples run in order. Engine path is also in STATE_LOOP_ENGINE."""
    def suite(file, jobs):
        return [sys.executable, os.path.join("conformance", file), "--engine", engine, "--jobs", str(jobs)]

    return [
        ("Unit tests", "", ["cargo", "test", "--release", "--locked"]),
        ("Engine conformance", "", suite("accept.py", 4)),
        ("MCP conformance", "", suite("accept_mcp.py", 4)),
        ("Watch conformance", "", suite("accept_watch.py", 4)),
        ("SDK conformance", "", suite("accept_sdk.py", 2)),
        ("Lessons conformance", "", suite("accept_lessons.py", 2)),
        ("Rule changes conformance", "", suite("accept_rules.py", 4)),
        ("Loosening conformance", "", suite("accept_looser.py", 4)),
        ("Python SDK", "sdk/python", [sys.executable, "-m", "unittest", "discover", "-s", "tests"]),
        ("Node SDK", "sdk/node", NODE_TESTS),
        ("Lessons addon", "addons/lessons", NODE_TESTS),
        ("Approval web UI", "web", NODE_TESTS),
        ("Auth & keys", "auth", NODE_TESTS),
        ("HTTP entry", "http", NODE_TESTS),
        ("MCP conformance (HTTP)", "", [sys.executable, os.path.join("conformance", "accept_mcp.py"), "--engine", "node http/testing/fake-engine.mjs", "--jobs", "4"]),
    ]


def versions():
    """Versions in the four package manifests; must match at release time."""
    found = {}
    for file in ("Cargo.toml", "sdk/python/pyproject.toml", "sdk/node/package.json", "sdk/dotnet/src/StateLoop.Client.csproj"):
        with open(os.path.join(HERE, file), encoding="utf8") as text:
            match = re.search(r'^\s*(?:"?version"?\s*[=:]\s*"|<Version>)(.+?)["<]', text.read(), re.M)
        found[file] = match and match.group(1)
    return found


def missing():
    """Required tools missing on this machine."""
    found = [name for name, tool in (("Rust (cargo)", "cargo"), ("Node 22", "node"), ("npm", "npm")) if not shutil.which(tool)]
    if shutil.which("node"):
        version = output("node", "--version")
        if int(re.match(r"v(\d+)", version).group(1)) < 22:
            found.append(f"Node 22+ (found {version})")
    if not importlib.util.find_spec("ensurepip"):
        found.append("Python venv (python3-venv on Debian/Ubuntu)")
    return found


def has_dotnet():
    """Return True if .NET 10+ SDK is installed."""
    return bool(shutil.which("dotnet")) and any(int(line.split(".")[0]) >= 10 for line in output("dotnet", "--list-sdks").splitlines())


def output(*command):
    return subprocess.run(command, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60).stdout.decode("utf8", "replace").strip()


def run(name, folder, command, limit):
    """Run one suite and return (passed, skipped_count). Prints one line on pass, full output on failure."""
    if sys.stdout.isatty():
        print(f"... {name}", end="\r", flush=True)
    started = time.monotonic()
    with tempfile.TemporaryFile() as log:  # avoid pipes: lingering child processes after timeout keep pipes open
        try:
            code = subprocess.run(command, cwd=os.path.join(HERE, folder), stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=limit).returncode
        except subprocess.TimeoutExpired:
            code = f"timed out after {limit // 60} min"
        log.seek(0)
        text = log.read().decode("utf8", "replace")
    skipped = re.search(r"^(?:ℹ|#) skipped (\d+)|^(?:OK|FAILED) \(.*skipped=(\d+)", text, re.M)
    skipped = int(skipped.group(1) or skipped.group(2)) if skipped else 0
    print(f"{'✗' if code else '✓'} {name} ({time.monotonic() - started:.0f}s{f', {skipped} skipped' if skipped else ''})", flush=True)
    if code:
        print(f"{text.rstrip()}\n[{name} failed: {code}]\n", flush=True)
    return not code, skipped


def main():
    sys.stdout.reconfigure(errors="replace")
    os.environ.update(PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    # Keep .NET telemetry, global tool path changes, dev certs, and background build servers off.
    os.environ.update(DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1", DOTNET_ADD_GLOBAL_TOOLS_TO_PATH="false", DOTNET_GENERATE_ASPNET_CERTIFICATE="false",
                      MSBUILDDISABLENODEREUSE="1", UseSharedCompilation="false")
    lacking = missing()
    if lacking:
        sys.exit("Missing required tools: " + ", ".join(lacking))

    failed, untested = [], []
    found = versions()
    if found["Cargo.toml"] and len(set(found.values())) == 1:
        print(f"✓ Versions match ({found['Cargo.toml']})", flush=True)
    else:
        print("✗ Version mismatch: " + ", ".join(f"{file} is {version or 'empty'}" for file, version in found.items()), flush=True)
        failed.append("Version mismatch")

    if run("Build", "", ["cargo", "build", "--release", "--locked"], BUILD_LIMIT)[0]:
        target = json.loads(output("cargo", "metadata", "--no-deps", "--format-version", "1"))["target_directory"]
        # Release builds set CARGO_BUILD_TARGET, which adds a target-triple directory under target/.
        os.environ["STATE_LOOP_ENGINE"] = engine = os.path.join(target, os.environ.get("CARGO_BUILD_TARGET", ""), "release", "state-loop-engine" + (".exe" if os.name == "nt" else ""))
        todo = tests(engine)
        has_alang = shutil.which("alang") and shutil.which("z3")
        if has_alang:
            todo.insert(0, ("HTTP entry spec proof", "", ["alang", "check", "../specs/http_entry.alang", "--z3", "--strict"]))
            todo.insert(0, ("Approval spec proof", "", ["alang", "check", "../specs/change_contract.alang", "--z3", "--strict"]))
            todo.insert(1, ("Lessons spec proof", "", ["alang", "check", "../specs/lesson_exchange.alang", "--z3", "--strict"]))
        else:
            untested.append("A-Lang")
        dotnet = has_dotnet()
        if dotnet:
            todo.append((".NET SDK", "sdk/dotnet", ["dotnet", "run", "--project", "tests", "--configuration", "Release"]))
        else:
            untested.append(".NET SDK")
        for name, *rest in todo:
            passed, skipped = run(name, *rest, TEST_LIMIT)
            if not passed:
                failed.append(name)
            if name == "Approval web UI" and skipped:
                untested.append("real browser")
        if not has_alang:
            print("- alang or z3 not found; skipped spec proofs and A-Lang tests")
        if not dotnet:
            print("- .NET 10 SDK not found; skipped .NET SDK tests")
        if "real browser" in untested:
            print("- Chrome or Edge not found; skipped browser tests for the approval web UI")
    else:
        failed.append("Build")

    commit = output("git", "rev-parse", "--short", "HEAD") if shutil.which("git") else ""
    if commit and output("git", "status", "--porcelain"):
        commit += " + uncommitted changes"
    result = "FAILED: " + ", ".join(failed) if failed else "ALL PASSED" + (f" (untested: {', '.join(untested)})" if untested else "")
    print(f"\n{platform.system()} {platform.machine()}, {commit or 'unknown commit'}: {result}")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
