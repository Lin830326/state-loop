using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using StateLoop.Client;

/// <summary>Base test fixture with an isolated temp folder, ledger, and engine.</summary>
abstract class Case : IAsyncDisposable
{
    const string Config = """
        {"policies": [
            {"entity": "note/*", "execution": "engine", "undo": {"mode": "restore"}},
            {"entity": "doc/*", "execution": "engine", "hostChecks": ["seen"]},
            {"entity": "gate/*", "execution": "engine", "approval": {"count": 1, "roles": ["finance"]}},
            {"entity": "price/*", "execution": "worker", "hostChecks": ["positive"], "undo": {"mode": "compensate"}},
            {"entity": "price/slow*", "execution": "worker", "undo": {"mode": "compensate"}}
        ]}
        """;

    readonly List<Engine> _engines = [];

    protected Case()
    {
        Engine = Start(Config);
        (Bot, Amy) = (Engine.Agent("bot", "t1"), Engine.Human("amy", "t1", "finance"));
    }

    protected string Folder { get; } = Directory.CreateTempSubdirectory("sdk-").FullName;
    protected Engine Engine { get; }
    protected Actor Bot { get; }
    protected Actor Amy { get; }

    protected Engine Start(string config, string name = "config.json")
    {
        File.WriteAllText(Path.Combine(Folder, name), config);
        var engine = new Engine(Path.Combine(Folder, "ledger.db"), Path.Combine(Folder, name));
        _engines.Add(engine);
        return engine;
    }

    protected async Task<JsonObject> Propose(string entity, object? content, string baseVersion = "0", string? key = null) =>
        (await Bot.CallAsync("change.propose", new { entity, key = key ?? $"{entity}@{baseVersion}", baseVersion, after = new { inline = content } }))["change"]!.AsObject();

    protected async Task<JsonObject> Get(JsonObject change) => (await Amy.CallAsync("change.get", new { change = change["change"] }))["change"]!.AsObject();

    protected async Task<string> State(JsonObject change) => (string)(await Get(change))["state"]!;

    protected Worker Bridge(Shop shop, string id = "bridge", double lease = 60, Action<TraceLevel, string, Exception?>? log = null)
    {
        var worker = Engine.Worker(id, "t1", TimeSpan.FromSeconds(lease), TimeSpan.FromSeconds(.1), log ?? ((_, _, _) => { }));
        worker.AddCheck("positive", (_, content) => content is null || (int)content["price"]! > 0 ? [] : ["Price must be greater than 0"]);
        worker.AddSystem("price/*", shop.Read, shop.Write, shop.Find);
        return worker;
    }

    protected static async Task Later(Worker worker)
    {
        await Task.Delay(150);
        await worker.TickAsync();
    }

    protected static async Task Until(Func<Task<bool>> ready)
    {
        for (var clock = Stopwatch.StartNew(); clock.Elapsed < TimeSpan.FromSeconds(20); await Task.Delay(100))
            if (await ready()) return;
        throw new Exception("Timed out waiting for condition");
    }

    protected static void Equal(object? got, object? want, string? what = null)
    {
        var (a, b) = (Text(got), Text(want));
        if (a != b) throw new Exception($"{what}\n  got:  {a}\n  want: {b}");

        static string Text(object? value) => JsonSerializer.Serialize(value, new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }

    protected static void Contains(string text, string part)
    {
        if (!text.Contains(part)) throw new Exception($"'{text}' does not contain '{part}'");
    }

    protected static async Task<T> Throws<T>(Func<Task> work) where T : Exception
    {
        try
        {
            await work();
        }
        catch (T error)
        {
            return error;
        }
        throw new Exception($"Expected {typeof(T).Name} to be thrown");
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var engine in _engines) await engine.DisposeAsync();
        await Remove(Folder);
    }

    public static async Task Remove(string folder)
    {
        for (var tries = 1; Directory.Exists(folder) && tries < 50; tries++)
        {
            try
            {
                Directory.Delete(folder, true);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                await Task.Delay(20); // Windows AV or SQLite temp handles may linger briefly
            }
        }
    }
}

/// <summary>Mock external system; <see cref="Mood"/> queues faults for subsequent writes.</summary>
sealed class Shop
{
    readonly Lock _lock = new();
    public Dictionary<string, (int Version, JsonNode? Content)> Rows { get; } = new() { ["price/7"] = (3, new JsonObject { ["price"] = 120 }) };
    public Dictionary<string, Written> Done { get; } = [];
    public List<string> Writes { get; } = [];
    public Queue<Exception> Mood { get; } = [];

    public Task<Current> Read(string entity)
    {
        lock (_lock)
        {
            var (version, content) = Rows.GetValueOrDefault(entity);
            return Task.FromResult(new Current($"{version}", content));
        }
    }

    public Task<Written> Write(JsonObject change, JsonNode? content)
    {
        lock (_lock)
        {
            var mood = Mood.TryDequeue(out var next) ? next : null;
            if (mood is not (null or TimeoutException)) throw mood;
            var entity = (string)change["entity"]!;
            var version = Rows.GetValueOrDefault(entity).Version + 1;
            Rows[entity] = (version, new JsonObject { ["row"] = content }["row"]); // Verify caller can re-parent content JsonNode
            Writes.Add((string)change["change"]!);
            var done = Done[(string)change["change"]!] = new Written($"S-{version}", $"{version}");
            return mood is null ? Task.FromResult(done) : throw mood; // Write committed, but reply was lost
        }
    }

    public Task<Written?> Find(JsonObject change, JsonNode? content)
    {
        lock (_lock) return Task.FromResult(Done.GetValueOrDefault((string)change["change"]!));
    }
}
