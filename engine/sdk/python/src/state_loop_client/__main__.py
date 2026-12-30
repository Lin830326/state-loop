"""`python -m state_loop_client`: setup, demo, and engine CLI pass-through."""
import argparse, subprocess, sys

from .client import find_engine
from .connect import AGENTS, connect

ENGINE = ("approve", "watch", "rules", "export", "mcp", "hook")


def main():
    if sys.argv[1:2] and sys.argv[1] in ENGINE:
        sys.exit(subprocess.call([find_engine(), *sys.argv[1:]]))
    sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="state-loop-client", epilog=f"{', '.join(ENGINE)} are forwarded directly to the engine with the same arguments.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="Run an interactive demo with zero setup")
    init = commands.add_parser("init", help="Connect the engine to an AI agent")
    init.add_argument("--agent", required=True, choices=AGENTS)
    init.add_argument("--dir", default=".", help="Project directory (default: current directory)")
    init.add_argument("--id", help="Agent ID recorded on changes (default: same as --agent)")
    init.add_argument("--tenant", default="default", help="Tenant name (tenants are isolated)")
    init.add_argument("--approver", help="Allow the human in the chat to approve inline")
    init.add_argument("--name", default="ledger", help="MCP server name shown to the agent")
    given = vars(parser.parse_args())
    if given.pop("command") == "demo":
        from .demo import main as demo
        return demo()
    try:
        print(connect(**given))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
