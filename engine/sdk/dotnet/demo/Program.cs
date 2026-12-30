// End-to-end demo: agent proposes a price change, check blocks it, agent revises, human approves, worker writes, then rolls back.
// Also serves as an external-system integration template: replace Shop with your own system.
using System.Text;
using System.Text.Json.Nodes;
using StateLoop.Client;

Console.OutputEncoding = new UTF8Encoding(false);
var folder = Directory.CreateTempSubdirectory("state-loop-demo-").FullName;
var config = Path.Combine(folder, "config.json");
// worker: external system updated by the worker below. hostChecks: must pass the registered check.
// approval: requires one human approval (cannot be the proposer).
File.WriteAllText(config, """
    {"policies": [{
        "entity": "price/*",
        "execution": "worker",
        "hostChecks": ["jump"],
        "approval": {"count": 1},
        "undo": {"mode": "compensate"}
    }]}
    """);
try
{
    await using var engine = new Engine(Path.Combine(folder, "ledger.db"), config);
    await Run(engine, new Shop());
}
finally
{
    // On Windows, SQLite temp files may stay locked for a few milliseconds after the engine exits
    for (var tries = 1; Directory.Exists(folder); tries++)
    {
        try { Directory.Delete(folder, true); }
        catch (IOException) when (tries < 50) { await Task.Delay(20); }
    }
}

static async Task Run(Engine engine, Shop shop)
{
    var bot = engine.Agent("price-bot", "t1");
    var amy = engine.Human("amy", "t1");
    var worker = engine.Worker("shop-bridge", "t1");
    worker.AddCheck("jump", Jump);
    worker.AddSystem("price/*", shop.Read, shop.Write, shop.Find);
    // In production, run worker.RunAsync() in its own process instead of stepping with TickAsync().

    var proposed = await bot.CallAsync("change.propose", new
    {
        entity = "price/7", key = "raise-1", baseVersion = "3", summary = "Raise price",
        after = new { inline = new { price = 500 } },
    });
    var id = (string)proposed["change"]!["change"]!;
    await worker.TickAsync();
    var change = await Get(id);
    Console.WriteLine($"1. Agent changes price/7 from 120 to 500. Blocked: {change["issues"]![0]!["message"]}");

    await bot.CallAsync("change.revise", new { change = id, baseVersion = "3", after = new { inline = new { price = 130 } } });
    await worker.TickAsync();
    change = await Get(id);
    Console.WriteLine($"2. Agent retries with 130 based on the reason. Check passed, {change["approvalsRequired"]} more approval needed");

    try
    {
        await bot.CallAsync("change.decide", new { change = id, decision = "approve", digest = change["digest"] });
    }
    catch (EngineException error)
    {
        Console.WriteLine($"3. Agent tries to approve its own change. Rejected: {error.Code}");
    }

    await amy.CallAsync("change.decide", new { change = id, decision = "approve", digest = change["digest"] });
    await worker.TickAsync();
    change = await Get(id);
    Console.WriteLine($"4. amy approves. Shop is now {shop.Price("price/7")}, receipt {change["receipt"]}");

    var undo = (await bot.CallAsync("change.undo", new { change = id, key = "undo-1", reason = "Wrong price" }))["change"]!;
    await worker.TickAsync();
    await amy.CallAsync("change.decide", new { change = undo["change"], decision = "approve", digest = undo["digest"] });
    await worker.TickAsync();
    Console.WriteLine($"5. Agent requests rollback, amy approves. Shop is back to {shop.Price("price/7")}");

    async Task<JsonNode> Get(string id) => (await bot.CallAsync("change.get", new { change = id }))["change"]!;
}

static IEnumerable<Issue> Jump(JsonObject change, JsonNode? content)
{
    var old = (int)change["before"]!["content"]!["price"]!;
    return change["undoOf"] is null && Math.Abs((int)content!["price"]! - old) > old * 0.1 ? [$"max 10% change per step, currently {old}"] : [];
}

/// <summary>In-memory mock store; in production this would be a database or API.</summary>
class Shop
{
    readonly Dictionary<string, Current> _prices = new() { ["price/7"] = new("3", new JsonObject { ["price"] = 120 }) };
    readonly Dictionary<string, Written> _done = [];

    public int Price(string entity) => (int)_prices[entity].Content!["price"]!;

    public Task<Current> Read(string entity) => Task.FromResult(_prices.GetValueOrDefault(entity) ?? new Current("0", null));

    public async Task<Written> Write(JsonObject change, JsonNode? content)
    {
        var entity = (string)change["entity"]!;
        var version = $"{int.Parse((await Read(entity)).Version) + 1}";
        _prices[entity] = new(version, content);
        return _done[(string)change["change"]!] = new($"SHOP-{version}", version); // Persist change ID so Find() can reconcile
    }

    public Task<Written?> Find(JsonObject change, JsonNode? content) => Task.FromResult(_done.GetValueOrDefault((string)change["change"]!));
}
