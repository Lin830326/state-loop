"""Generate THIRD-PARTY-LICENSES.txt listing third-party software and license texts bundled in the engine binary.

    python licenses.py

Re-run whenever Cargo.lock or the Rust toolchain changes. Requires Python 3.9, cargo, and rustc;
runs offline (after `cargo fetch`). Exits on any unrecognized license or missing license text.
"""
import html, json, os, re, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "THIRD-PARTY-LICENSES.txt")
MINGW = os.path.join(HERE, "licenses", "COPYING.MinGW-w64-runtime.txt")
MUSL = os.path.join(HERE, "licenses", "COPYRIGHT.musl-1.2.5.txt")
TARGETS = ["x86_64-pc-windows-gnu", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl", "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl", "aarch64-apple-darwin", "x86_64-apple-darwin"]
# Permissive licenses that only require notice attribution when distributed with the binary; others need manual review.
ALLOWED = {"0BSD", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "ISC", "MIT", "Unicode-3.0", "Unlicense", "Zlib"}
FILES = re.compile(r"(UN)?LICEN[SC]E|COPYING|COPYRIGHT|NOTICE", re.I)


class Texts:
    """Deduplicated store of license texts."""

    def __init__(self):
        self.all = []
        self._seen = {}

    def add(self, text):
        key = " ".join(text.split())
        if key not in self._seen:
            self.all.append("\n".join(line.rstrip() for line in text.expandtabs().strip("\r\n").splitlines()))
            self._seen[key] = len(self.all)
        return self._seen[key]


def tool(name):
    found = shutil.which(name) or shutil.which(name, path=os.path.join(os.path.expanduser("~"), ".cargo", "bin"))
    return found or sys.exit(f"Could not find {name}")


def run(*command):
    done = subprocess.run(command, cwd=HERE, capture_output=True, timeout=120)
    if done.returncode:
        sys.exit(f"{' '.join(command)} failed:\n{done.stderr.decode('utf-8', 'replace')}")
    return done.stdout.decode("utf-8")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as file:
        return file.read()


def allowed(license):
    """Return True if an SPDX expression is satisfied by ALLOWED (`A OR B` needs one, `A AND B` needs both)."""
    words = re.findall(r"\(|\)|\bAND\b|\bOR\b|/|[A-Za-z0-9.-]+(?: WITH [A-Za-z0-9.-]+)?", license or "")
    signs = {"(": "(", ")": ")", "AND": "and", "OR": "or", "/": "or"}
    return bool(words) and eval(" ".join(signs.get(word) or str(word in ALLOWED) for word in words))


def resolved(*options):
    """Resolved crates from cargo metadata: `{(name, version): package}`."""
    data = json.loads(run(tool("cargo"), "metadata", "--format-version", "1", "--locked", "--offline", *options))
    ids = {node["id"] for node in data["resolve"]["nodes"]}
    return {(p["name"], p["version"]): p for p in data["packages"] if p["id"] in ids and p["source"]}


def crates(texts, packages):
    packages = [package for _, package in sorted(packages.items())]
    found = {}
    for package in packages:
        folder = os.path.dirname(package["manifest_path"])
        names = sorted(name for name in os.listdir(folder) if FILES.match(name) and not name.endswith(".rs"))
        found[package["id"]] = {name.upper(): read(os.path.join(folder, name)) for name in names if os.path.isfile(os.path.join(folder, name))}
    # Some crates omit their license file; Unlicense has no author attribution, so reuse the standard text from another crate.
    unlicense = next(files["UNLICENSE"] for files in found.values() if "UNLICENSE" in files)
    for package in packages:
        name, license = package["name"], package["license"]
        if not allowed(license):
            sys.exit(f"{name} {package['version']} has license {license}, which is not in ALLOWED; review before using")
        own = list(found[package["id"]].values()) or ([unlicense] if "Unlicense" in license.split(" OR ") else None)
        if not own:
            sys.exit(f"{name} {package['version']} ({license}) has no license text file")
        yield name, package["version"], license, [texts.add(text) for text in own]


def standard_library(texts, target, sysroot):
    """Crates linked into the Rust standard library. Names come from installed rlibs; versions and texts from Rust's COPYRIGHT docs."""
    documents = os.path.join(sysroot, "share", "doc", "rust")
    entry = re.compile(r"<h3>\W*([\w-]+?)-(\d[^<]*)</h3>(.*?)(?=<h3>|\Z)", re.S)
    plain = lambda text: html.unescape(re.sub(r"<[^>]+>", "", text))
    listed = {}
    for file in ("COPYRIGHT.html", "COPYRIGHT-library.html"):  # COPYRIGHT-library.html is more accurate; COPYRIGHT.html fills gaps
        fresh = {}
        for name, version, body in entry.findall(read(os.path.join(documents, file))):
            fresh.setdefault(name.replace("_", "-"), []).append((name, version, body))
        listed.update(fresh)

    folder = os.path.join(sysroot, "lib", "rustlib", target, "lib")
    names = {re.match(r"lib(.+)-[0-9a-f]+\.rlib", name).group(1).replace("_", "-") for name in os.listdir(folder) if name.endswith(".rlib")}
    ours = {"alloc", "compiler-builtins", "core", "panic-abort", "panic-unwind", "proc-macro", "profiler-builtins", "std", "std-detect", "sysroot", "test", "unwind"}
    names = {name for name in names if name not in ours and not name.startswith("rustc-std-workspace")} | {"libm"}
    for name in sorted(names):
        if name not in listed:
            sys.exit(f"{name} not found in Rust's copyright documentation")
        for name, version, body in listed[name]:
            license = plain(re.search(r"License:</b>(.*?)</p>", body, re.S).group(1)).strip()
            own = [plain(text) for text in re.findall(r"<pre>(.*?)</pre>", body, re.S)]
            if not allowed(license) or not own:
                sys.exit(f"Rust standard library crate {name} {version} ({license}) requires manual review")
            yield name, version, license, [texts.add(text) for text in own]


def table(rows):
    return "\n".join(f"  {name + ' ' + version:<34} {license:<38} {' '.join(f'[{n}]' for n in dict.fromkeys(numbers))}" for name, version, license, numbers in rows)


def main():
    texts = Texts()
    about = dict(line.split(": ", 1) for line in run(tool("rustc"), "-vV").splitlines() if ": " in line)
    sysroot = run(tool("rustc"), "--print", "sysroot").strip()
    licenses = os.path.join(sysroot, "share", "doc", "rust", "licenses")
    packages = {key: package for target in TARGETS for key, package in resolved("--filter-platform", target).items()}
    used = list(crates(texts, packages))
    others = ", ".join(f"{name} {version}" for name, version in sorted(resolved().keys() - packages.keys()))
    library = list(standard_library(texts, about["host"], sysroot))
    rust = [texts.add(read(os.path.join(licenses, f"{name}.txt"))) for name in ("Apache-2.0", "MIT", "LLVM-exception", "Unicode-3.0")]
    mingw, musl, gcc = texts.add(read(MINGW)), texts.add(read(MUSL)), texts.add(read(os.path.join(licenses, "GCC-exception-3.1.txt")))

    parts = [f"""Third-party software in the State-Loop engine

Generated by licenses.py; do not edit by hand. The engine itself is licensed under Apache-2.0; see LICENSE and NOTICE.
Numbers in brackets refer to the licence texts below. "OR" means either licence may be chosen.


1. Rust crates

Some are used only at build time, or on only one of Windows, Linux and macOS.

{table(used)}

  In Cargo.lock but not used on these systems:
  {others}


2. Rust standard library {about['release']}

Copyright The Rust Project Developers (see https://thanks.rust-lang.org)
Apache-2.0 OR MIT; parts are Apache-2.0 WITH LLVM-exception and Unicode-3.0. {' '.join(f'[{n}]' for n in rust)}
Crates inside it, with every version Rust lists:

{table(library)}


3. Only in some builds

  Windows (*-pc-windows-gnu)
    MinGW-w64 runtime 12.0.0: [{mingw}]

  Linux (*-linux-musl)
    musl 1.2.5: MIT [{musl}]
    LLVM libunwind: Apache-2.0 WITH LLVM-exception [{rust[0]}] [{rust[2]}]

  Windows and Linux builds linked by GCC
    GCC runtime libraries (libgcc, crtbegin, etc.): GPL-3.0-or-later WITH GCC-exception-3.1 [{gcc}]
    The GCC Runtime Library Exception allows the executable to keep its own licence.

  Built with SQLITE3_SOURCE_DIR
    SQLite: public domain, https://www.sqlite.org/copyright.html
"""]
    parts += [f"[{n}]\n\n{text}\n" for n, text in enumerate(texts.all, 1)]
    with open(OUT, "w", encoding="utf-8", newline="\n") as file:
        file.write(f"\n{'=' * 78}\n".join(parts))
    print(f"{OUT}\n{len(used)} crates, {len(library)} stdlib crates, {len(texts.all)} license texts")


if __name__ == "__main__":
    main()
