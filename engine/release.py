"""Run a command with release build settings to produce a distributable engine binary.

    python release.py                        # build
    python release.py python check.py        # build and run all tests

Differs from a regular dev build: SQLite is statically compiled in for portability on older systems,
Linux targets musl, and local paths are trimmed from the binary. SQLite is downloaded into target/
and verified against the official SHA3-256 hash. Requires Rust 1.101+ and a C compiler:
musl-gcc (musl-tools) on Linux, MinGW-w64 gcc 14+ on Windows, Xcode Command Line Tools on macOS.
"""
import hashlib, io, os, re, shutil, subprocess, sys, tempfile, time, urllib.request, zipfile

# Update both together from https://sqlite.org/download.html
SQLITE = "https://sqlite.org/2026/sqlite-amalgamation-3550000.zip"
SHA3 = "d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214"
HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "target")


def download(url):
    for left in (2, 1, 0):
        try:
            with urllib.request.urlopen(url, timeout=30) as reply:
                return reply.read()
        except OSError as error:
            if not left:
                sys.exit(f"Failed to download {url}: {error}")
            time.sleep(5)


def sqlite():
    """Return the SQLite amalgamation source directory, downloading it if absent."""
    name = os.path.basename(SQLITE)[:-len(".zip")]
    folder = os.path.join(TARGET, name)
    if not os.path.isdir(folder):
        data = download(SQLITE)
        if hashlib.sha3_256(data).hexdigest() != SHA3:
            sys.exit(f"SHA3-256 mismatch for {SQLITE}; refusing to use")
        os.makedirs(TARGET, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(data)) as archive, tempfile.TemporaryDirectory(dir=TARGET) as temporary:
            archive.extractall(temporary)
            os.rename(os.path.join(temporary, name), folder)  # atomic move avoids leaving a partial extract
    return folder


def rustc(*options):
    return subprocess.run(["rustc", *options], check=True, stdout=subprocess.PIPE, timeout=60).stdout.decode("utf-8").strip()


def settings():
    target = re.search(r"^host: (.+)$", rustc("-vV"), re.M)[1].strip().replace("-linux-gnu", "-linux-musl")
    found = {"CARGO_BUILD_TARGET": target, "CARGO_PROFILE_RELEASE_TRIM_PATHS": "all", "SQLITE3_SOURCE_DIR": sqlite()}
    if target.endswith("-linux-musl"):
        found["CC"] = "musl-gcc"
    elif target.endswith("-windows-gnu"):
        # Link with Rust's bundled MinGW-w64 so the runtime matches THIRD-PARTY-LICENSES.txt.
        found["CC"] = "gcc -mcrtdll=msvcrt-os"
        found[f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER"] = os.path.join(
            rustc("--print", "sysroot"), "lib", "rustlib", target, "bin", "self-contained", "x86_64-w64-mingw32-gcc.exe")
    elif target.endswith("-apple-darwin"):
        found["MACOSX_DEPLOYMENT_TARGET"] = "11.0" if target.startswith("aarch64") else "10.12"
    else:
        sys.exit(f"Unsupported release build target: {target}")
    return found


def main():
    command = sys.argv[1:] or ["cargo", "build", "--release", "--locked", "--manifest-path", os.path.join(HERE, "Cargo.toml")]
    found = settings()
    for name, value in found.items():
        print(f"{name}={value}", flush=True)
    sys.exit(subprocess.run([shutil.which(command[0]) or command[0], *command[1:]], env={**os.environ, **found}).returncode)


if __name__ == "__main__":
    main()
