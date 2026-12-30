"""Pack the engine and Python/Node SDKs into installable archives for machines without Rust.
Requires Python 3.9+ and npm; works offline.

    python pack.py --engine state-loop-engine.exe state-loop-engine --out dist

- Python: one wheel per platform.
- Node: one tarball containing all platforms, plus the approval web UI and HTTP gateway.
  Also builds a separate tarball for the lessons addon.

A publishable npm package requires all five platform binaries; if any is missing, npm refuses
to publish. Packages built with --internal are also rejected by PyPI.
Bundles LICENSE, NOTICE, and THIRD-PARTY-LICENSES.txt; aborts if any license is missing.
"""
import argparse, gzip, json, os, re, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path

# npm platform name -> wheel platform tag. Static Linux binaries work on both glibc and musl distros.
PLATFORMS = {
    "win32-x64": "win_amd64",
    "linux-x64": "manylinux2014_x86_64.manylinux_2_17_x86_64.musllinux_1_1_x86_64",
    "linux-arm64": "manylinux2014_aarch64.manylinux_2_17_aarch64.musllinux_1_1_aarch64",
    "darwin-arm64": "macosx_11_0_arm64",
    "darwin-x64": "macosx_10_12_x86_64",
}
HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.dirname(HERE)
LEGAL = [os.path.join(ENGINE, "..", "LICENSE"), os.path.join(ENGINE, "..", "NOTICE"), os.path.join(ENGINE, "THIRD-PARTY-LICENSES.txt")]
# Explicit allowlist of web/http/auth files bundled into the Node package so test artifacts and keys never leak.
PARTS = ["web/*.mjs", "web/public/*", "http/*.mjs", "auth/cli.mjs", "auth/gates.mjs", "auth/index.mjs"]


def platform_of(engine):
    """Detect target platform from binary header, or None if unrecognized."""
    def number(at, size):
        return int.from_bytes(engine[at:at + size], "little")

    if engine.startswith(b"MZ"):
        return {0x8664: "win32-x64"}.get(number(number(60, 4) + 4, 2))
    if engine.startswith(b"\x7fELF"):
        return {0x3E: "linux-x64", 0xB7: "linux-arm64"}.get(number(18, 2))
    if engine.startswith(b"\xcf\xfa\xed\xfe"):
        return {0x01000007: "darwin-x64", 0x0100000C: "darwin-arm64"}.get(number(4, 4))


def has_glibc(engine):
    return re.search(rb"GNU C Library [^\0]{0,60}stable release", engine)


def needed_glibc(engine):
    """Minimum system glibc version required, or None if not dynamically linked against glibc."""
    versions = [tuple(map(int, found)) for found in re.findall(rb"GLIBC_(\d+)\.(\d+)", engine)]
    return max(versions) if versions and not has_glibc(engine) else None


def missing_licenses(engine):
    """Return a message if any crate in Cargo.lock or binary panic paths is missing from THIRD-PARTY-LICENSES.txt."""
    with open(LEGAL[2], encoding="utf-8") as file:
        listed = file.read().split("\n====", 1)[0]
    has = lambda name, version: re.search(rf"(?<![\w-]){re.escape(name)} {re.escape(version)}(?![\w.+-])", listed)
    with open(os.path.join(ENGINE, "Cargo.lock"), encoding="utf-8") as file:
        locked = re.findall(r'^name = "(.+)"\nversion = "(.+)"\nsource = ', file.read(), re.M)
    # Panic/error strings in the binary embed crate source paths, revealing which crates were compiled in.
    inside = {tuple(part.decode() for part in found) for found in re.findall(rb"[/\\]([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+[A-Za-z0-9.+-]*)[/\\]src[/\\]", engine)}
    unknown = sorted({f"{name} {version}" for name, version in {*locked, *inside} if not has(name, version)})
    if unknown:
        return f"License inventory is missing {', '.join(unknown)}. Re-run licenses.py with the Rust toolchain used to build this binary"


def only_internal(engine):
    """Return the reason a binary is restricted to internal use, or None if safe for public release."""
    glibc, home = needed_glibc(engine), re.search(rb"(?:[A-Za-z]:\\Users|/Users|/home)[/\\][^/\\\0]{1,40}", engine)
    if has_glibc(engine):
        return "bundles glibc (LGPL), which requires providing glibc source and relinking capability for public release. Build with musl instead"
    if glibc:
        return "requires Linux with glibc %d.%d or newer. Build with musl instead" % glibc
    if b"/ld-musl-" in engine:
        return "is dynamically linked against musl and only runs on Alpine-like systems. Build with RUSTFLAGS=-Ctarget-feature=+crt-static"
    if re.search(rb"libsqlite3\.|winsqlite3\.dll", engine):
        return "links system SQLite, which may be too old on target hosts. Set SQLITE3_SOURCE_DIR to compile it in"
    if home:
        return f"embeds build-machine path ({home[0].decode('utf-8', 'replace')}). Rebuild with CARGO_PROFILE_RELEASE_TRIM_PATHS=all"


def load(paths, internal):
    """Read engine binaries and return {platform: bytes}; exit on any error."""
    engines = {}
    for path in paths:
        with open(path, "rb") as file:
            engine = file.read()
        platform = platform_of(engine)
        if not platform:
            sys.exit(f"{path} is not a recognized executable. Supported platforms: {', '.join(PLATFORMS)}")
        if platform in engines:
            sys.exit(f"Duplicate engine binary for {platform}")
        problem = missing_licenses(engine)
        if problem:
            sys.exit(problem)
        problem = not internal and only_internal(engine)
        if problem:
            sys.exit(f"{path} {problem}.\nSee engine/README.md for release build instructions. Pass --internal for internal-only distribution")
        engines[platform] = engine
    return engines


def put(engine, platform, folder):
    os.makedirs(folder)
    path = os.path.join(folder, "state-loop-engine.exe" if platform.startswith("win32") else "state-loop-engine")
    with open(path, "wb") as file:
        file.write(engine)
    os.chmod(path, 0o755)


def python(engines, folder, out, internal):
    shutil.copytree(os.path.join(HERE, "python"), folder, ignore=shutil.ignore_patterns("__pycache__", "tests", "bin"))
    for path in LEGAL:
        shutil.copy(path, folder)
    sys.path.insert(0, folder)
    import build_backend
    for platform, engine in engines.items():
        glibc = platform.startswith("linux") and needed_glibc(engine)
        # Tag glibc-linked binaries with their minimum manylinux version so pip rejects incompatible hosts at install time.
        tag = "manylinux_%d_%d_%s" % (*glibc, "aarch64" if platform.endswith("arm64") else "x86_64") if glibc else PLATFORMS[platform]
        put(engine, platform, build_backend.BIN)
        yield os.path.join(out, build_backend.build_wheel(out, {"platform": tag, "public": not internal}))
        shutil.rmtree(build_backend.BIN)


def node(engines, folder, out, public):
    shutil.copytree(os.path.join(HERE, "node"), folder, ignore=shutil.ignore_patterns("node_modules", "test", "bin"))
    for path in LEGAL:
        shutil.copy(path, folder)
    for platform, engine in engines.items():
        put(engine, platform, os.path.join(folder, "bin", platform))
    for path in (path for part in PARTS for path in Path(ENGINE).glob(part)):
        target = Path(folder, path.relative_to(ENGINE))
        target.parent.mkdir(parents=True, exist_ok=True)
        # In source layout, web/http/auth import from ../sdk/node/; in the packed tarball, SDK files sit in the parent directory.
        target.write_bytes(path.read_bytes().replace(b"'../sdk/node/", b"'../"))

    only = {}
    if len(engines) == 1:  # Restrict single-platform tarballs so npm refuses mismatched hosts.
        (platform, engine), = engines.items()
        only["os"], only["cpu"] = ([part] for part in platform.split("-"))
        if platform.startswith("linux") and needed_glibc(engine):
            only["libc"] = ["glibc"]
    made = npm_pack(folder, public, only)
    path = os.path.join(out, os.path.basename(made) if public else made[:-len(".tgz")] + "-" + "-".join(engines) + ".tgz")
    # npm pack on Windows does not preserve executable bits on Unix binaries.
    with tarfile.open(os.path.join(folder, made)) as source, gzip.GzipFile(path, "wb", mtime=0) as packed, tarfile.open(fileobj=packed, mode="w") as target:
        for entry in source:
            if entry.name.startswith("package/bin/"):
                entry.mode = 0o755
            target.addfile(entry, source.extractfile(entry))
    return path


def lessons(folder, out, public):
    shutil.copytree(os.path.join(ENGINE, "addons", "lessons"), folder, ignore=shutil.ignore_patterns("node_modules", "test"))
    made = npm_pack(folder, public)
    return shutil.move(os.path.join(folder, made), os.path.join(out, made))


def npm_pack(folder, public, more={}):
    """Pack the folder with npm and return the archive filename. Source package.json sets private: true; only remove it for public builds."""
    path = os.path.join(folder, "package.json")
    with open(path, encoding="utf-8") as file:
        package = json.load(file)
    package.update(more)
    if public:
        del package["private"]
    with open(path, "w", encoding="utf-8") as file:
        json.dump(package, file, ensure_ascii=False, indent=2)
    return subprocess.run([shutil.which("npm"), "pack", "--silent"], cwd=folder, check=True, capture_output=True, text=True, timeout=300).stdout.split()[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--engine", required=True, nargs="+", metavar="BINARY", help="Engine binaries, one per platform (auto-detected from header)")
    parser.add_argument("--out", required=True)
    parser.add_argument("--internal", action="store_true", help="Internal use only; allows host-specific or glibc-linked binaries")
    given = parser.parse_args()
    engines = load(given.engine, given.internal)
    public = not given.internal and engines.keys() == PLATFORMS.keys()
    out = os.path.abspath(given.out)
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        for path in python(engines, os.path.join(folder, "python"), out, given.internal):
            print(path)
        print(node(engines, os.path.join(folder, "node"), out, public))
        print(lessons(os.path.join(folder, "lessons"), out, public))


if __name__ == "__main__":
    main()
