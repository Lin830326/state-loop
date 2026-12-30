# state-loop-client (Python)

Python client for the State-Loop engine. Requires Python 3.9+, with zero third-party dependencies. For installation instructions, see the [Client SDKs](https://github.com/Lin830326/state-loop/tree/main/engine/sdk).

## Proposing and Approving Changes

```python
from state_loop_client import Engine, EngineError

engine = Engine("ledger.db", "config.json")
bot = engine.agent("ap-bot", tenant="t1")
amy = engine.human("amy", tenant="t1", roles=["finance"])

now = bot.call("state.context", entity="order/7")            # Read current content, version, and rules
change = bot.call("change.propose", entity="order/7", key="PO-1001", baseVersion=now["version"],
                  after={"inline": {"total": 5000}}, summary="Restock")["change"]

if change["state"] == "draft":
    print(change["issues"])                                  # Failed rules; empty means waiting for host checks
elif change["state"] == "pending":
    amy.call("change.decide", change=change["change"], decision="approve", digest=change["digest"])
```

- **`call(op, **fields)`** uses the exact operation and field names from [SPEC section 6](https://github.com/Lin830326/state-loop/blob/main/engine/SPEC.md) and returns `result`.
- **Your application controls identity.** Derive `human` IDs and `roles` from the authenticated user; never let agents or frontends supply them. Agent tools should only use `engine.agent(...)`.
- **`key` is your business idempotency key.** Resending the same content with the same `key` will not apply twice, so retrying after a timeout is safe.
- **No exception only means the engine accepted the request.** Check `state` to see whether it completed.
- **`list(op, **fields)`** paginates automatically, e.g. `for change in amy.list("change.list", state="pending"):`.

Rejected requests raise `EngineError` with `code`, `message`, `details`, and `retry`:

| `retry` | What to do |
|---|---|
| `no` | Retrying unchanged will fail again |
| `refresh` | Data changed; re-read and revise |
| `wait` | Try again later |
| `human` | Human intervention required |

`Engine` is thread-safe. If the engine process crashes mid-flight, it restarts automatically and retries without duplicating work. In `asyncio`, call `await asyncio.to_thread(bot.call, ...)`. Call `engine.close()` before exiting, or use `with Engine(...) as engine:`.

## Data in External Systems

Set `"execution": "worker"` in the policy. The engine handles proposals, checks, approvals, and audit records while your worker updates the external system:

```python
from state_loop_client import Engine, NotDone, Refused

def read(entity):                          # Current (version, content), or ("0", None) if absent
    row = erp.get(entity)
    return (row.version, row.data) if row else ("0", None)

def write(change, content):                # Apply change; return (receipt, new_version)
    try:
        done = erp.save(change["entity"], content, expected_version=change["baseVersion"], note=change["change"])
    except erp.ClosedMonth:
        raise Refused("Accounting period is closed")  # Permanent refusal; returned to proposer for revision
    except erp.CannotConnect:
        raise NotDone("Cannot connect to ERP")        # Definitely not applied; retry later
    return done.receipt, done.version      # Any other error (e.g. timeout) is treated as unknown outcome

def find(change, content):                 # Check whether this change was applied; return None if not
    done = erp.find_by_note(change["change"])
    return (done.receipt, done.version) if done else None

def reasonable(change, content):           # Return list of issues, or empty list if valid
    return [] if content["price"] > 0 else ["Price must be greater than 0"]

engine = Engine("ledger.db", "config.json")
worker = engine.worker("erp-bridge", tenant="t1")
worker.check("reasonable", reasonable)     # Matches "hostChecks": ["reasonable"] in policy
worker.system("price/*", read=read, write=write, find=find)
worker.run()                               # Long-running loop; run in its own process
```

The SDK handles watching for notifications, reading before-state for approvers, checking for concurrent version changes, renewing execution leases during slow writes, reconciling unknown outcomes via `find`, and writing back the previous content on undo.

Requirements for your implementation:
- **Persist `change["change"]` during `write`** so `find` can locate it. Without `find`, uncertain writes stay in `uncertain` for human resolution.
- **Guard `write` with `expected_version` or deduplicate by change ID.** Reconciliation runs after `retry` seconds (default 10); if the external system commits later than that, only the external system can prevent a duplicate write.
- **Return the same version after deletion as `read`**, typically `"0"`.
- **`content` in `write` and checks may be `None`** to represent deletion (when proposing `after={"inline": None}` or undoing a creation).
- **Raise `NotDone` on version conflicts (e.g. HTTP 409).** The worker re-reads the version before retrying and transitions to `stale` without writing if it changed.
- **`change["undoOf"]` is set on rollbacks.** Some checks (like "max 10% price jump") should not block rollbacks. An undone change cannot be undone again; submit a new proposal instead.
- **Set `"undo": {"mode": "compensate"}` in policy** (`restore` only works for engine-managed state), **and configure at least one `hostChecks` entry.** Before-state is recorded alongside check results; without it, approvers cannot see the previous value and automatic undo is unavailable.

Checks may return strings or `{"severity": "warning", "message": ..., "path": ...}` dicts; `warning` informs approvers without blocking. `change["before"]` holds `{"version", "content"}` or `None` if unknown. Reasons and check messages are capped at 4000 characters, receipts at 512 characters, and 1000 issues per report; excess items are truncated with `...` or a summary count.

- **For slow writes**, split checking and writing into separate processes (with distinct worker IDs) so agents receive check feedback immediately.
- **For scheduled jobs**, call `worker.tick()` to process all ready work and return.
- If a worker crashes mid-write, recovery waits for its lease to expire (up to ~2 minutes).
- **Logging:** uses Python `logging` under logger `state_loop_client` (`INFO` logs every step).
- One worker handles one tenant.

## Notifications

```python
for news in amy.watch(after=last_processed_seq):
    send_to_chat(news["text"])             # Ready-to-forward summary message
    save(news["event"]["seq"])             # Resume from here next time
```

Streams continuously, yielding items that require amy's approval or report outcomes of her proposals. Raises `EngineError` if the engine stops rather than ending silently. See [SPEC section 13](https://github.com/Lin830326/state-loop/blob/main/engine/SPEC.md) for delivery rules.
