"""Pack the engine binaries and .NET SDK into a single NuGet package (.nupkg).
Requires .NET 10 SDK and Python 3.9+; works offline.

    python pack.py --engine state-loop-engine.exe state-loop-engine --out dist

All platform binaries are bundled in one package. Bundles license files and aborts if any are missing.
"""
import argparse, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from pack import LEGAL, load, put

# npm OS name -> .NET RID prefix
SYSTEMS = {"win32": "win", "linux": "linux", "darwin": "osx"}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--engine", required=True, nargs="+", metavar="BINARY", help="Engine binaries, one per platform (auto-detected from header)")
    parser.add_argument("--out", required=True)
    parser.add_argument("--internal", action="store_true", help="Internal use only; allows host-specific or glibc-linked binaries")
    given = parser.parse_args()
    engines = load(given.engine, given.internal)
    dotnet = shutil.which("dotnet") or sys.exit("dotnet not found on PATH")

    with tempfile.TemporaryDirectory() as folder:
        for path in LEGAL:
            shutil.copy(path, folder)
        for platform, engine in engines.items():
            system, cpu = platform.split("-")
            put(engine, platform, os.path.join(folder, "runtimes", f"{SYSTEMS[system]}-{cpu}", "native"))
        # Disable shared compilation and MSBuild node reuse so no background compiler daemons linger
        command = [dotnet, "pack", os.path.join(HERE, "src"), "--output", os.path.abspath(given.out), "--nologo", "--verbosity", "quiet",
                   f"-p:PackFolder={folder}", "-p:UseSharedCompilation=false", "-nodeReuse:false"]
        sys.exit(subprocess.run(command, timeout=600).returncode)


if __name__ == "__main__":
    main()
