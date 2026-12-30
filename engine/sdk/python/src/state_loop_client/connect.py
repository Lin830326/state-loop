"""`init`: connect the engine to an AI agent. Must stay in sync with Node's connect.mjs."""
import json, os, re, subprocess, unicodedata

from .client import find_engine

# Per-agent project config file path and MCP server section key.
AGENTS = {
    "claude": (".mcp.json", "mcpServers"),
    "agy": (".agents/mcp_config.json", "mcpServers"),
    "codex": (".codex/config.toml", "mcp_servers"),
    "cursor": (".cursor/mcp.json", "mcpServers"),
    "gemini": (".gemini/settings.json", "mcpServers"),
    "vscode": (".vscode/mcp.json", "servers"),
}


def _first_config(in_chat):
    return {"policies": [{
        "entity": "order/*",
        "execution": "engine",
        "rules": [{"name": "limit", "path": "total", "op": "lte", "value": 10000, "message": "Order total cannot exceed 10000"}],
        "approval": {"count": 1, "unless": {"path": "total", "op": "lte", "value": 1000}, **({"inChat": True} if in_chat else {})},
        "undo": {"mode": "restore"},
    }], "ruleChanges": {"mode": "loosening"}}  # Omitting tenant restricts rule-loosening approvals to local terminal humans


def _json(value):
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as file:
        file.write(text)


def _read(path):
    with open(path, encoding="utf-8-sig", newline="") as file:
        return file.read()


def _quoted(part):
    """Shell-quote an argument safely against untrusted directory names (PowerShell on Windows, sh elsewhere)."""
    is_windows = os.name == "nt"
    plain = "_./:-" + ("\\" if is_windows else "")  # Backslash is an escape character in sh
    if all(letter.isascii() and letter.isalnum() or letter in plain for letter in part):
        return part
    if all(letter.isalnum() or letter in plain + " ()+,@~" for letter in part):
        return f'"{part}"'
    if is_windows:  # PowerShell also treats curly single quotes as single-quote delimiters
        return "'" + re.sub("['\u2018-\u201b]", r"\g<0>\g<0>", part) + "'"
    return "'" + part.replace("'", "'\\''") + "'"


def connect(agent, dir=".", id=None, tenant="default", approver=None, name="ledger"):
    """Connect an agent and return next-step instructions. Raises ValueError without partial edits on failure."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise ValueError("--name may only contain ASCII letters, digits, _ and -")
    engine, root = find_engine(), os.path.abspath(dir)
    home = os.path.join(root, ".state-loop")
    config, db = os.path.join(home, "config.json"), os.path.join(home, "ledger.db")
    server = {"command": engine, "args": ["mcp", "--db", db, "--config", config, "--agent", id or agent, "--tenant", tenant, *(["--approver", approver] if approver else [])]}
    if any(unicodedata.category(letter) == "Cc" for letter in home):
        raise ValueError("Directory path contains control characters; rename it and retry")
    file, field = AGENTS[agent]
    path = os.path.join(root, *file.split("/"))
    merged, by_hand = (_with_toml if file.endswith(".toml") else _with_json)(path, field, name, server)

    fresh = not os.path.exists(config)
    if fresh and os.path.exists(db):
        raise ValueError(f"{home} contains a ledger without config.json; cannot determine active rules, so agent config was not modified. Restore config.json or move the ledger away and retry")
    if fresh:
        _write(config, _json(_first_config(bool(approver))))
    if not os.path.exists(os.path.join(home, ".gitignore")):
        _write(os.path.join(home, ".gitignore"), "ledger.db*\n")
    tools, notice = _try_out(server)
    if merged:
        _write(path, merged)

    def command(*parts):
        line = " ".join(_quoted(part) for part in (engine, *parts))
        return f"   {'& ' if os.name == 'nt' and line[0] in chr(34) + chr(39) else ''}{line}"

    tried = f"Verified startup: agent will receive {tools} tools."
    return "\n".join([
        *([f"{path} uses a different syntax for {field} and was not modified. Add '{name}' using that format with these two lines (skip if already added):", *by_hand, tried] if by_hand
          else [f"{'Connected' if merged else 'Already connected'}: '{name}' in {file}. {tried}"]),
        *([f"Rules written to {config} with an example order policy."] if fresh else [] if notice else [f"Using existing rules in {config}."]),
        *([f"Note from engine: {notice}", "Inspect differences between active rules and config.json:", command("rules", "--db", db, "--config", config)] if notice else []),
        "After editing rules, apply them with this command (replace the name at the end with yours):",
        command("rules", "apply", "--db", db, "--config", config, "--as", "human:amy"),
        "Rule relaxations require local human approval using the command at the bottom.",
        "",
        f"1. Reopen {agent} in this directory and allow trusting the folder and using '{name}' when prompted.",
        *([f"2. Ask it: Use {name} to create order/7 with total 5000"] if fresh else []),
        f"{'3. Totals over 1000 require approval. ' if fresh else '2. When changes await approval, '}Run in another terminal (replace the approver name at the end):",
        command("approve", "--db", db, "--config", config, "--tenant", tenant, "--approver", "amy"),
    ])


def _try_out(server):
    """Spawn the MCP server once to verify startup and collect tool count plus any stderr notice."""
    messages = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "init", "version": "1"}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list"},
    ]
    send = "".join(json.dumps({"jsonrpc": "2.0", **message}) + "\n" for message in messages)
    done = subprocess.run([server["command"], *server["args"]], input=send.encode(), capture_output=True, timeout=30)
    said = done.stderr.decode("utf-8", "replace").strip()
    for line in done.stdout.splitlines():
        reply = json.loads(line)
        if reply.get("id") == 2:
            return len(reply["result"]["tools"]), re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", said)
    raise ValueError(f"Engine failed to start; agent config was not modified: {said}")


def _with_json(path, field, name, server):
    """Return (merged_json_or_None, manual_lines). None means an identical entry already exists."""
    settings = {}
    if os.path.exists(path):
        try:
            settings = json.loads(_read(path))
        except ValueError as error:
            raise ValueError(f"{path} is not valid JSON and was not modified: {error}") from None
    old = settings.get(field, {}).get(name)
    if old:
        if (old.get("command"), old.get("args")) == (server["command"], server["args"]):
            return None, []
        raise ValueError(f"{path} already has another '{name}' entry and was not modified. Use --name to pick a different name or remove the old entry")
    return _json({**settings, field: {**settings.get(field, {}), name: server}}), []


def _with_toml(path, field, name, server):
    old = _read(path) if os.path.exists(path) else ""
    args = ", ".join(json.dumps(arg, ensure_ascii=False) for arg in server["args"])
    lines = [f"command = {json.dumps(server['command'], ensure_ascii=False)}", f"args = [{args}]"]
    table = "\n".join([f"[{field}.{name}]", *lines, ""])
    if table in old.replace("\r\n", "\n"):
        return None, []
    # Matches [mcp_servers.ledger] or ledger = {...} under [mcp_servers]
    if re.search(rf"^\s*(\[\s*[\"']?{field}[\"']?\s*\.\s*[\"']?{name}[\"']?\s*[\].]|[\"']?{name}[\"']?\s*[=.])", old, re.M):
        raise ValueError(f"{path} already has another '{name}' entry and was not modified. Use --name to pick a different name or remove the old entry")
    # Appending a table after inline/dotted mcp_servers syntax would produce invalid TOML
    if re.search(rf"^\s*(\[\[\s*)?[\"']?{field}[\"']?\s*[=.\]]", old, re.M):
        return None, [f"   {line}" for line in lines]
    return f"{old.rstrip()}\n\n{table}" if old else table, []
