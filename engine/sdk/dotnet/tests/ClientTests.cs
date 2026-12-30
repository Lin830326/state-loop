using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using StateLoop.Client;

/// <summary>Parity suite with Python's Client tests (excluding fork, which .NET lacks), plus .NET-specific checks.</summary>
sealed class ClientTests : Case
{
    [Test]
    public async Task ResultAndError()
    {
        Equal((await Propose("note/1", new { a = "caf\u00e9\u2028na\u00efve" }))["state"], "done");
        Equal((await Bot.CallAsync("state.read", new { entity = "note/1" }))["content"], new { a = "caf\u00e9\u2028na\u00efve" });
        var error = await Throws<EngineException>(() => Propose("note/1", new { a = 2 }, key: "other"));
        Equal((error.Code, error.Retry, (string?)error.Details["currentVersion"]).ToString(), "(E_STALE, refresh, 1)");
        Contains(error.Message, "E_STALE: ");
    }

    [Test]
    public async Task WhatCannotBeSent()
    {
        foreach (var number in (double[])[double.NaN, double.PositiveInfinity]) await Throws<ArgumentException>(() => Propose("note/1", new { a = number }));
        foreach (var content in (object[])[new { a = "\ud800" }, new { a = "x\udc00y" }, new Dictionary<string, int> { ["\ud800"] = 1 }, new JsonObject { ["a"] = "\ud800" }, new JsonObject { ["\ud800"] = 1 }])
            Equal((await Throws<EngineException>(() => Propose("note/1", content))).Code, "E_INPUT");
        Equal((await Propose("note/1", new { a = "\ud83d\ude00" }))["state"], "done");
        Equal((await Bot.CallAsync("state.read", new { entity = "note/1" }))["content"], new { a = "😀" });
    }

    [Test]
    public async Task BadConfigSaysWhy()
    {
        var error = await Throws<EngineException>(() => Start("""{"policies": [{"entity": "a/*", "execution": "engine", "nope": 1}]}""", "bad.json").Service("x", "t").CallAsync("engine.describe"));
        Equal(error.Code, "E_ENGINE_GONE");
        Contains(error.Reason, "nope");
    }

    [Test]
    public async Task ManyThreads()
    {
        await Task.WhenAll(Enumerable.Range(0, 8).Select(n => Task.Run(async () =>
        {
            for (var i = 0; i < 20; i++)
            {
                var change = await Propose($"note/{n}-{i}", new { n, i });
                Equal((change["entity"], change["after"]).ToString(), ($"note/{n}-{i}", new JsonObject { ["inline"] = new JsonObject { ["n"] = n, ["i"] = i } }).ToString());
            }
        })));
        Equal((await Bot.ListAsync("change.list").ToListAsync()).Count, 160);
    }

    [Test]
    public async Task EngineKilledWhileBusy()
    {
        var work = Task.WhenAll(Enumerable.Range(0, 6).Select(n => Task.Run(async () =>
        {
            for (var i = 0; i < 10; i++) await Propose($"note/{n}-{i}", new { n });
        })));
        await Until(() => Task.FromResult(Engine.Process is not null));
        await Task.Delay(100);
        Engine.Process!.Kill();
        await work;
        var changes = await Bot.ListAsync("change.list").ToListAsync();
        Equal(changes.Count, 60);
        Equal(changes.Select(change => (string)change["state"]!).Distinct(), new[] { "done" });
    }

    [Test]
    public async Task TimeoutDoesNotMixUpReplies()
    {
        await Propose("note/1", new { a = 1 });
        Engine.Timeout = TimeSpan.Zero;
        var error = await Throws<EngineException>(() => Propose("note/2", new { a = 2 }));
        Equal((error.Code, error.Retry).ToString(), "(E_ENGINE_TIMEOUT, wait)");
        Engine.Timeout = TimeSpan.FromSeconds(30);
        Equal((await Bot.CallAsync("state.read", new { entity = "note/1" }))["content"], new { a = 1 });
        Equal((await Propose("note/2", new { a = 2 }))["state"], "done");
    }

    [Test]
    public async Task CancelledWhileWaiting()
    {
        await using var engine = Fake.Start("silent", Folder);
        using var stop = new CancellationTokenSource(300);
        await Throws<OperationCanceledException>(() => engine.Agent("a", "t").CallAsync("x", cancellationToken: stop.Token));
    }

    [Test]
    public async Task ResultsCanBeKept()
    {
        await Propose("note/1", new { a = 1 });
        var mine = new JsonObject { ["read"] = await Bot.CallAsync("state.read", new { entity = "note/1" }) };
        await foreach (var change in Bot.ListAsync("change.list")) mine["change"] = change;
        Equal((mine["read"]!["content"], mine["change"]!["entity"]).ToString(), $"({new JsonObject { ["a"] = 1 }}, note/1)");
    }

    [Test]
    public async Task Closed()
    {
        await Propose("note/1", new { a = 1 });
        await Engine.CloseAsync();
        Equal((await Throws<EngineException>(() => Propose("note/2", new { a = 1 }))).Code, "E_ENGINE_GONE");
        Engine.Dispose(); // Idempotent dispose
    }

    [Test]
    public async Task FindEngine()
    {
        await Throws<FileNotFoundException>(() => Task.Run(() => Engine.FindEngine(Path.Combine(Folder, "nothing"))));
        var name = OperatingSystem.IsWindows() ? "state-loop-engine.exe" : "state-loop-engine";
        var (engine, path, here) = (Environment.GetEnvironmentVariable("STATE_LOOP_ENGINE"), Environment.GetEnvironmentVariable("PATH"), Environment.CurrentDirectory);
        var own = AppContext.BaseDirectory;
        try
        {
            Environment.SetEnvironmentVariable("STATE_LOOP_ENGINE", null);
            Environment.SetEnvironmentVariable("PATH", ".");
            Environment.CurrentDirectory = Folder;
            File.WriteAllText(name, "");
            await Throws<FileNotFoundException>(() => Task.Run(() => Engine.FindEngine())); // Must not pick up binary from CWD
            Environment.SetEnvironmentVariable("PATH", $".{Path.PathSeparator}{Folder}");
            Equal(Engine.FindEngine(), Path.Combine(Folder, name));
            File.WriteAllText(Path.Combine(own, name), "");
            Equal(Engine.FindEngine(), Path.Combine(own, name)); // Bundled binary takes precedence over PATH
        }
        finally
        {
            File.Delete(Path.Combine(own, name));
            Environment.CurrentDirectory = here;
            Environment.SetEnvironmentVariable("STATE_LOOP_ENGINE", engine);
            Environment.SetEnvironmentVariable("PATH", path);
        }
    }

    [Test]
    public async Task Watch()
    {
        long seq = 0;
        var gate = Propose("gate/1", new { a = 1 });
        await foreach (var news in Amy.WatchAsync())
        {
            Equal((news["change"]!["entity"], news["waitingFor"]![0]!["kind"]).ToString(), "(gate/1, approval)");
            seq = (long)news["event"]!["seq"]!;
            break;
        }
        await gate;
        await Propose("gate/2", new { a = 1 });
        await foreach (var news in Amy.WatchAsync(after: seq))
        {
            Equal(news["change"]!["entity"], "gate/2");
            break;
        }
        // Must throw instead of ending silently when the engine dies
        await Throws<EngineException>(async () => { await foreach (var _ in Amy.WatchAsync()) Amy.Watcher!.Kill(); });
        // Not in finance role; receives nothing
        using var stop = new CancellationTokenSource(1200);
        await Throws<OperationCanceledException>(async () => { await foreach (var news in Engine.Human("bob", "t1").WatchAsync(cancellationToken: stop.Token)) throw new Exception($"{news}"); });
    }

    [Test]
    public async Task ListTurnsThePages()
    {
        for (var i = 0; i < 5; i++) await Propose($"note/{i}", new { i });
        await Propose("doc/1", new { });
        var input = new JsonObject { ["state"] = "done", ["limit"] = 2 };
        Equal((await Bot.ListAsync("change.list", input).ToListAsync()).Select(change => (string)change["entity"]!), Enumerable.Range(0, 5).Select(i => $"note/{i}"));
        Equal(input, new { state = "done", limit = 2 }); // Caller input object must not be mutated
    }

    [Test]
    public async Task MoneyKeepsItsDigits()
    {
        await Propose("note/1", new { b = 1.10m, a = 0.1m, big = 9007199254740994m });
        var content = (await Bot.CallAsync("state.read", new { entity = "note/1" }))["content"]!;
        Equal(content.ToJsonString(), """{"b":1.10,"a":0.1,"big":9007199254740994}"""); // Preserve key order and trailing zeros
        Equal($"{(decimal)content["b"]!}", "1.10");
        Equal((await Throws<EngineException>(() => Propose("note/2", new { a = 12345678901234.567m }))).Code, "E_INPUT");
    }

    [Test]
    public async Task DeepContent()
    {
        JsonNode deep = 1;
        for (var i = 0; i < 58; i++) deep = new JsonArray(deep);
        Equal((await Propose("note/1", deep))["state"], "done");
        Equal((await Bot.CallAsync("state.read", new { entity = "note/1" }))["content"], deep);
        for (var i = 0; i < 20; i++) deep = new JsonArray(deep.DeepClone());
        Equal((await Throws<EngineException>(() => Propose("note/2", deep))).Code[..2], "E_");
    }

    /// <summary>Ensure stderr is drained continuously so a chatty engine never blocks on a full pipe.</summary>
    [Test]
    public async Task NoisyEngineDoesNotStop()
    {
        await using var engine = Fake.Start("noisy", Folder);
        for (var i = 0; i < 3; i++) Equal(await engine.Agent("a", "t").CallAsync("x"), new { }, "reply");
    }

    /// <summary>A truncated reply before exit is discarded and resent once with the same request ID.</summary>
    [Test]
    public async Task HalfAReplyIsSentAgain()
    {
        await using var engine = Fake.Start("half", Folder);
        Equal(await engine.Agent("a", "t").CallAsync("x"), new { });
        var ids = File.ReadAllLines(Path.Combine(Folder, "ids"));
        Equal((ids.Length, ids.Distinct().Count()).ToString(), "(2, 1)");
    }

    /// <summary>Repeated crashes surface stderr diagnostics instead of looping forever.</summary>
    [Test]
    public async Task EngineThatAlwaysDiesSaysWhy()
    {
        await using var engine = Fake.Start("die", Folder);
        var error = await Throws<EngineException>(() => engine.Agent("a", "t").CallAsync("x"));
        Equal(error.Code, "E_ENGINE_GONE");
        Contains(error.Reason, "last line");
        Equal(File.ReadAllLines(Path.Combine(Folder, "ids")).Length, 2);
    }

    [Test]
    public async Task ProgramThatCannotStart()
    {
        var file = Path.Combine(Folder, "engine.exe");
        File.WriteAllText(file, "not an executable");
        await using var engine = new Engine(Path.Combine(Folder, "x.db"), Path.Combine(Folder, "config.json"), file);
        Equal((await Throws<EngineException>(() => engine.Agent("a", "t").CallAsync("x"))).Code, "E_ENGINE_GONE");
    }

    /// <summary>Synchronous blocking on a single-threaded UI SynchronizationContext must not deadlock.</summary>
    [Test]
    public async Task WaitingOnOneThread()
    {
        var done = new TaskCompletionSource();
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new Stuck());
            var change = Bot.CallAsync("change.propose", new { entity = "price/7", key = "k", baseVersion = "3", after = new { inline = new { price = 130 } } }).GetAwaiter().GetResult()["change"]!;
            Bridge(new Shop()).TickAsync().GetAwaiter().GetResult();
            change = Bot.CallAsync("change.get", new { change = change["change"] }).GetAwaiter().GetResult()["change"]!;
            Equal(change["state"], "done");
            Engine.Dispose();
            done.SetResult();
        }) { IsBackground = true };
        thread.Start();
        await done.Task.WaitAsync(TimeSpan.FromSeconds(20));
    }

    /// <summary>Drops posted callbacks, simulating a blocked UI thread.</summary>
    sealed class Stuck : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state) { }
    }

    [Test]
    public async Task CtrlCDoesNotStopTheEngine()
    {
        if (OperatingSystem.IsWindows())
        {
            // Run in an isolated console so Ctrl-C does not affect the test runner
            using var child = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, [typeof(ClientTests).Assembly.Location, "ctrl-c"]) { CreateNoWindow = true, RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8 })!;
            var said = await child.StandardOutput.ReadToEndAsync();
            Equal(said.Trim(), "Ctrl-C handled, same engine");
            return;
        }
        await Propose("note/1", new { a = 1 });
        var before = Engine.Process!;
        foreach (var signal in (string[])["INT", "QUIT", "HUP"]) await Process.Start("kill", [$"-{signal}", $"{before.Id}"]).WaitForExitAsync();
        await Task.Delay(300);
        Equal((await Propose("note/2", new { a = 1 }))["state"], "done");
        Equal(Engine.Process == before, true, "same engine process");
    }
}

/// <summary>Send a real Ctrl-C event on Windows to verify the child engine survives.</summary>
static class CtrlC
{
    [DllImport("kernel32.dll")]
    static extern bool GenerateConsoleCtrlEvent(uint type, uint group);

    [DllImport("kernel32.dll")]
    static extern bool SetConsoleCtrlHandler(nint handler, bool ignore);

    public static async Task<int> Child()
    {
        SetConsoleCtrlHandler(0, false); // Re-enable Ctrl-C delivery in non-interactive CI runners
        var pressed = new TaskCompletionSource();
        Console.CancelKeyPress += (_, press) => { press.Cancel = true; pressed.TrySetResult(); };
        var folder = Directory.CreateTempSubdirectory("sdk-").FullName;
        File.WriteAllText(Path.Combine(folder, "config.json"), """{"policies": [{"entity": "note/*", "execution": "engine"}]}""");
        await using (var engine = new Engine(Path.Combine(folder, "ledger.db"), Path.Combine(folder, "config.json")))
        {
            var bot = engine.Agent("bot", "t1");
            await bot.CallAsync("state.list");
            var before = engine.Process;
            GenerateConsoleCtrlEvent(0, 0);
            await pressed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await Task.Delay(500);
            await bot.CallAsync("state.list");
            Console.WriteLine(engine.Process == before ? "Ctrl-C handled, same engine" : "engine exited");
        }
        await Case.Remove(folder);
        return 0;
    }
}
