# StateLoop.Client (.NET)

.NET client for the State-Loop engine. Requires .NET 10+, with zero third-party dependencies. Engine binaries for Windows, Linux, and macOS are bundled in a single package.

## Installation

```sh
dotnet add package StateLoop.Client
```

**Not yet published:** the command above will not find the package on NuGet yet. Use the pre-built `StateLoop.Client.0.1.0.nupkg`: place it in a folder in your project (e.g. `packages/`), add a `NuGet.config` next to it, and run the command above:

```xml
<configuration>
  <packageSources>
    <add key="local" value="packages" />
  </packageSources>
</configuration>
```

For air-gapped machines, add `<clear />` as the first line under `<packageSources>` so NuGet only searches the local folder.

## Configuration

The engine reads `config.json` to determine how each entity type is checked and approved. The examples below use this config:

```json
{"policies": [
  {"entity": "order/*", "execution": "engine",
   "rules": [{"name": "limit", "path": "total", "op": "lte", "value": 10000, "message": "Order total cannot exceed 10000"}],
   "approval": {"count": 1},
   "undo": {"mode": "restore"}},
  {"entity": "price/*", "execution": "worker",
   "hostChecks": ["reasonable"],
   "approval": {"count": 1},
   "undo": {"mode": "compensate"}}
]}
```

- **`execution`:** `engine` stores data in the engine; `worker` integrates [data in external systems](#data-in-external-systems).
- **`approval`:** number of required approvals (proposers cannot approve their own changes; omit if no approval is needed). See the [engine docs](https://github.com/Lin830326/state-loop/blob/main/engine/README.md) for people, roles, and staged approvals.
- **`rules`** are built-in engine rules; **`hostChecks`** are custom checks you implement.
- **Edits made after initialization must be submitted with `rules apply`** (relaxations require approval). The bundled engine binary lives in `runtimes/<rid>/native/`.

## Proposing and Approving Changes

```csharp
using StateLoop.Client;

await using var engine = new Engine("ledger.db", "config.json");
var bot = engine.Agent("ap-bot", tenant: "t1");
var amy = engine.Human("amy", tenant: "t1", "finance");       // Additional arguments are roles

var now = await bot.CallAsync("state.context", new { entity = "order/7" });   // Read current content, version ("0" if absent), and rules
var result = await bot.CallAsync("change.propose", new
{
    entity = "order/7", key = "PO-1001", baseVersion = now["version"],
    after = new { inline = new { total = 5000 } }, summary = "Restock",
});
var change = result["change"]!;

if ((string)change["state"]! == "draft")
    Console.WriteLine(change["issues"]);                       // Failed rules; empty means waiting for host checks
else if ((string)change["state"]! == "pending")
    await amy.CallAsync("change.decide", new { change = change["change"], decision = "approve", digest = change["digest"] });
```

Common operations:

| Operation | Fields | Purpose |
|---|---|---|
| `change.propose` | `entity`, `key`, `baseVersion`, `after`, `summary` | Propose a change |
| `change.revise` | `change`, `baseVersion`, `after` | Revise a blocked or returned change |
| `change.get`, `change.list` | `change`; `state`, `entity` | Read one change or list changes |
| `change.decide` | `change`, `decision`, `digest`, `reason` | `approve`, `return`, or `reject` (`reason` required for `return` and `reject`) |
| `change.undo` | `change`, `key`, `reason` | Undo a completed change (creates a new change requiring approval if the original did) |

Change `state` values:

| `state` | Meaning |
|---|---|
| `draft` | Waiting for checks, failed checks, returned, or refused by external system (details in `issues`) |
| `pending` | Waiting for human approval |
| `approved`, `executing` | Approved; queued for external write or currently writing |
| `done`, `undone` | Completed, or completed and later undone |
| `stale` | Modified concurrently; re-read and revise with `change.revise` |
| `uncertain` | External write outcome unknown; awaiting reconciliation |
| `rejected`, `voided`, `failed` | Terminal: rejected, cancelled/expired, or exceeded revision limit |

- **`CallAsync(op, input)`** uses the exact operation and field names from [SPEC section 6](https://github.com/Lin830326/state-loop/blob/main/engine/SPEC.md) and returns `result` as a `JsonObject`. Read values by casting: `(string)change["state"]!`, `(decimal)content["price"]!`.
- **Your application controls identity.** Derive `Human` IDs and roles from the authenticated user; never let agents or frontends supply them. Agent tools should only use `engine.Agent(...)`.
- **`key` is your business idempotency key.** Resending the same content with the same `key` will not apply twice, so retrying after a timeout is safe.
- **No exception only means the engine accepted the request.** Check `state` to see whether it completed.
- **`ListAsync(op, input)`** paginates automatically, e.g. `await foreach (var change in amy.ListAsync("change.list", new { state = "pending" }))`.
- **Use `decimal` for money, not `double`.** Precision is preserved (`1.10` reads back as `1.10`). Very large numbers (e.g. `12345678901234.567`) are rejected by the engine; pass them as strings.

Rejected requests throw `EngineException` with `Code`, `Reason`, `Details`, and `Retry`:

| `Retry` | What to do |
|---|---|
| `no` | Retrying unchanged will fail again |
| `refresh` | Data changed; re-read and revise |
| `wait` | Try again later |
| `human` | Human intervention required |

Share one `Engine` instance across your application; it is thread-safe. If the engine process crashes mid-flight, it restarts automatically and retries without duplicating work. Dispose cleanly with `await using`, `Dispose()`, or `CloseAsync()`. For synchronous legacy callers, use `bot.CallAsync(...).GetAwaiter().GetResult()`.

**Custom classes** can be passed directly in fields, e.g. `inline = order`. Property names follow C# casing; add `[JsonPropertyName("total")]` when rules expect lowercase keys. Do not pre-serialize to JSON strings yourself (that silently replaces lone surrogates instead of rejecting them). Deserialize back with `content.Deserialize<Order>()`.

## Data in External Systems

Set `"execution": "worker"` in the policy. The engine handles proposals, checks, approvals, and audit records while your worker updates the external system:

```csharp
using System.Text.Json.Nodes;
using StateLoop.Client;

await using var engine = new Engine("ledger.db", "config.json");
var worker = engine.Worker("erp-bridge", tenant: "t1");

// Matches "hostChecks": ["reasonable"] in policy; return issues or [] if valid
worker.AddCheck("reasonable", (change, content) =>
    content is null || (decimal)content["price"]! > 0 ? [] : ["Price must be greater than 0"]);

worker.AddSystem("price/*", Read, Write, Find);
await worker.RunAsync();                                       // Long-running loop; run in its own process

// Current version and content, or new Current("0", null) if absent
async Task<Current> Read(string entity)
{
    var row = await erp.GetAsync(entity);
    return row is null ? new("0", null) : new(row.Version, new JsonObject { ["price"] = row.Price });
}

// Apply change; return receipt and new version
async Task<Written> Write(JsonObject change, JsonNode? content)
{
    try
    {
        var done = await erp.SaveAsync((string)change["entity"]!, (decimal?)content?["price"],
            expectedVersion: (string)change["baseVersion"]!, note: (string)change["change"]!);
        return new(done.Receipt, done.Version);
    }
    catch (ClosedMonthException) { throw new RefusedException("Accounting period is closed"); } // Permanent refusal; returned for revision
    catch (HttpRequestException error) when (error.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError)
    {
        throw new NotDoneException("Cannot connect to ERP");   // Definitely not sent; retry later
    }
    // Any other exception (e.g. timeout, disconnect after send) is treated as unknown outcome; do not throw NotDoneException
}

// Check whether this change was applied; return null if not
async Task<Written?> Find(JsonObject change, JsonNode? content)
{
    var done = await erp.FindByNoteAsync((string)change["change"]!);
    return done is null ? null : new(done.Receipt, done.Version);
}
```

The SDK handles watching for notifications, reading before-state for approvers, checking for concurrent version changes, renewing execution leases during slow writes, reconciling unknown outcomes via `Find`, and writing back the previous content on undo.

When proposing changes, set `baseVersion` to the **external system's current version** (the engine does not hold external data, so `state.context` returns `null` for `version` and `content`).

Requirements for your implementation:
- **Persist `change["change"]` during `Write`** so `Find` can locate it. Without `Find`, uncertain writes stay in `uncertain` for human resolution.
- **Guard `Write` with `expectedVersion` or deduplicate by change ID.** Reconciliation runs after `retry` (default 10s); if the external system commits later than that, only the external system can prevent a duplicate write.
- **Set your own timeouts on external calls.** While a write is blocked, the SDK keeps renewing its lease and will not cancel it.
- **Return the same version after deletion as `Read`**, typically `"0"`.
- **`content` in `Write` and checks may be `null`** to represent deletion (when proposing `after = new { inline = (object?)null }` or undoing a creation).
- **Throw `NotDoneException` on version conflicts (e.g. HTTP 409).** The worker re-reads the version before retrying and transitions to `stale` without writing if it changed.
- **`change["undoOf"]` is non-null on rollbacks.** Some checks (like "max 10% price jump") should not block rollbacks. An undone change cannot be undone again; submit a new proposal instead.
- **Set `"undo": {"mode": "compensate"}` in policy** (`restore` only works for engine-managed state), **and configure at least one `hostChecks` entry.** Before-state is recorded alongside check results; without it, approvers cannot see the previous value and automatic undo is unavailable.

Checks may return strings or `new Issue(message, "warning", path)`; `warning` informs approvers without blocking. `change["before"]` holds `{"version", "content"}` or `null` if unknown. Checks can be `async` when querying databases. Reasons and check messages are capped at 4000 characters, receipts at 512 characters, and 1000 issues per report; excess items are truncated with `...` or a summary count.

- **For slow writes**, split checking and writing into separate processes (with distinct worker IDs) so agents receive check feedback immediately.
- **For scheduled jobs**, call `worker.TickAsync()` to process all ready work and return.
- If a worker crashes mid-write, recovery waits for its lease to expire (up to ~2 minutes).
- One worker handles one tenant.
- **Logging:** warnings and errors go to stderr by default. Pass `engine.Worker(..., log: (level, message, error) => ...)` (`level` is `System.Diagnostics.TraceLevel`) to integrate with your own logger.

### Hosting in ASP.NET Core or a Windows Service

```csharp
using System.Diagnostics;
using StateLoop.Client;

builder.Services.AddSingleton(_ => new Engine("ledger.db", "config.json"));
builder.Services.AddHostedService<ErpBridge>();

class ErpBridge(Engine engine, ILogger<ErpBridge> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        var worker = engine.Worker("erp-bridge", tenant: "t1", log: (level, message, error) =>
            logger.Log(level switch { TraceLevel.Error => LogLevel.Error, TraceLevel.Warning => LogLevel.Warning, _ => LogLevel.Information }, error, "{Message}", message));
        worker.AddCheck(...);
        worker.AddSystem(...);
        await worker.RunAsync(stop);
    }
}
```

On shutdown, any in-flight write finishes before exiting. .NET defaults `HostOptions.ShutdownTimeout` to 30 seconds; increase it if writes can take longer.

## Notifications

```csharp
await foreach (var news in amy.WatchAsync(after: lastProcessedSeq))
{
    await SendToChat((string)news["text"]!);                   // Ready-to-forward summary message
    Save((long)news["event"]!["seq"]!);                        // Resume from here next time
}
```

Streams continuously, yielding items that require amy's approval or report outcomes of her proposals. Omit `after` on the first run. Throws `EngineException` if the engine stops rather than ending silently. See [SPEC section 13](https://github.com/Lin830326/state-loop/blob/main/engine/SPEC.md) for delivery rules.

## Demo

[`demo/Program.cs`](demo/Program.cs) runs end-to-end: agent proposes a price change, check blocks it, agent revises, human approves, worker writes to an external system, then rolls back. It doubles as an integration template. From source, set `STATE_LOOP_ENGINE` and run:

```sh
dotnet run --project demo
```

From a `.nupkg` install, create a console project (`dotnet new console`), install the package, and copy `Program.cs` from `~/.nuget/packages/stateloop.client/0.1.0/demo/`.

## Notes

- **Engine binary resolution:** explicit `engine:` parameter, `STATE_LOOP_ENGINE` env var, bundled `runtimes/<rid>/native/`, then `PATH`.
- **Single-file publish (`PublishSingleFile`):** the engine binary stays beside the executable and must be copied alongside it. On Linux, do not set `IncludeNativeLibrariesForSelfExtract` (extracted binaries are not executable).
- **Connecting AI agents:** this package does not include `init`. Use the [Python or Node SDK `init`](https://github.com/Lin830326/state-loop/blob/main/engine/sdk/README.md) or configure MCP manually, sharing the same ledger file with your .NET app.
- **Ctrl-C handling:** the engine does not terminate immediately on Ctrl-C so your app can shut down cleanly.
- **macOS and Linux ARM:** tested on GitHub Actions runners.
- **Untested / unsupported:** Windows ARM64, Native AOT, `PublishTrimmed`, and .NET Framework.

## Packing and Testing

```sh
python pack.py --engine <win-engine> <linux-engine> --out dist
dotnet run --project tests -c Release
```

- Provide one engine binary per platform; validation rules match the [Python/Node packer](https://github.com/Lin830326/state-loop/blob/main/engine/sdk/README.md#building-packages-yourself). Pass `--internal` for internal-only distribution.
- Set `STATE_LOOP_ENGINE` before running tests. Pass `-- <filter>` to run a subset.
