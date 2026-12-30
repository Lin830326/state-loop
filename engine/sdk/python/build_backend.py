"""Zero-dependency PEP 517 wheel builder for offline/air-gapped installs.

Source installs do not bundle the engine binary and are marked private.
Use `../pack.py` to produce platform wheels with the engine binary included.
"""
import base64, hashlib, os, re, stat, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE = os.path.join(HERE, "src", "state_loop_client")
BIN = os.path.join(PACKAGE, "bin")  # Engine binary staged here by pack.py
LEGAL = ["LICENSE", "NOTICE", "THIRD-PARTY-LICENSES.txt"]


def _read(*path):
    with open(os.path.join(HERE, *path), "rb") as file:
        return file.read()


def _text(path):
    return _read(path).decode("utf-8").replace("\r\n", "\n")


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    """`config_settings` supports `platform` (wheel platform tag) and `public` (omit Private classifier)."""
    given = config_settings or {}
    text = _text("pyproject.toml")
    project = dict(re.findall(r'^([\w-]+) = "(.*)"$', text, re.M))
    listed = lambda name: re.findall(r'"(.+?)"', re.search(rf"^{name} = \[(.*?)\]$", text, re.M | re.S)[1])
    platform = given.get("platform", "any")
    legal = [name for name in LEGAL if os.path.exists(os.path.join(HERE, name))]
    name = f"state_loop_client-{project['version']}"
    info = f"{name}.dist-info"
    metadata = [
        ("Metadata-Version", "2.4"), ("Name", project["name"]), ("Version", project["version"]), ("Summary", project["description"]),
        ("Author", listed("authors")[0]), ("License-Expression", project["license"]), *(("License-File", file) for file in legal),
        ("Keywords", ",".join(listed("keywords"))), *(("Classifier", each) for each in listed("classifiers")),
        *([] if given.get("public") else [("Classifier", "Private :: Do Not Upload")]),  # Prevents accidental PyPI upload
        *(("Project-URL", ", ".join(each)) for each in re.findall('^(.+) = "(.+)"$', re.search(r"^\[project\.urls\]\n((?:.+\n)+)", text, re.M)[1], re.M)),
        ("Requires-Python", project["requires-python"]), ("Description-Content-Type", "text/markdown"),
    ]
    tags = "".join(f"Tag: py3-none-{each}\n" for each in platform.split("."))
    files = {
        f"{info}/METADATA": f"{''.join(f'{key}: {value}{chr(10)}' for key, value in metadata)}\n{_text('README.md')}".encode(),
        f"{info}/WHEEL": f"Wheel-Version: 1.0\nGenerator: state-loop-client\nRoot-Is-Purelib: {str(platform == 'any').lower()}\n{tags}".encode(),
        f"{info}/entry_points.txt": f"[console_scripts]\nstate-loop-client = {project['state-loop-client']}\n".encode(),
        **{f"{info}/licenses/{file}": _read(file) for file in legal},
    }
    for folder, folders, names in os.walk(PACKAGE):
        folders[:] = sorted(set(folders) - {"__pycache__"})
        for file in sorted(names):
            path = os.path.join(folder, file)
            files[os.path.relpath(path, os.path.dirname(PACKAGE)).replace(os.sep, "/")] = _read(path)
    record = "".join(f"{path},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()},{len(data)}\n" for path, data in files.items())
    files[f"{info}/RECORD"] = f"{record}{info}/RECORD,,\n".encode()

    wheel = f"{name}-py3-none-{platform}.whl"
    with zipfile.ZipFile(os.path.join(wheel_directory, wheel), "w", zipfile.ZIP_DEFLATED) as archive:
        for path, data in files.items():
            entry = zipfile.ZipInfo(path)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (stat.S_IFREG | (0o755 if "/bin/state-loop-engine" in path else 0o644)) << 16
            archive.writestr(entry, data)
    return wheel
