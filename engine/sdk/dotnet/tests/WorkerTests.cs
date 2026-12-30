using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json.Nodes;
using StateLoop.Client;

/// <summary>Parity suite with Python's WorkerCase tests.</summary>
sealed class WorkerTests : Case
{
    static object Price(int price) => new { price };

    [Test]
    public async Task CheckWriteUndo()
    {
        var shop = new Shop();
        var worker = Bridge(shop);
        var change = await Propose("price/7", Price(-1), "3");
        await worker.TickAsync();
        Equal((await Get(change))["issues"]!.AsArray().Select(issue => (string)issue!["message"]!), new[] { "Price must be greater than 0" });
        Equal((await Get(change))["before"], new { version = "3", content = Price(120) });
        await Bot.CallAsync("change.revise", new { change = change["change"], baseVersion = "3", after = new { inline = Price(130) } });
        await worker.TickAsync();
        var done = await Get(change);
        Equal(new { a = done["state"], b = done["receipt"], c = done["newVersion"], d = shop.Rows["price/7"].Content }, new { a = "done", b = "S-4", c = "4", d = Price(130) });
        await Bot.CallAsync("change.undo", new { change = change["change"], key = "u1", reason = "Mistake" });
        await worker.TickAsync();
        Equal(new { a = await State(change), b = shop.Rows["price/7"].Version, c = shop.Rows["price/7"].Content }, new { a = "undone", b = 5, c = Price(120) });
    }

    [Test]
    public async Task UndoOfANewOneDeletes()
    {
        var shop = new Shop();
        var worker = Bridge(shop);
        var change = await Propose("price/8", Price(5));
        await worker.TickAsync();
        await Bot.CallAsync("change.undo", new { change = change["change"], key = "u1", reason = "Not needed" });
        await worker.TickAsync();
        Equal((await State(change), shop.Rows["price/8"]).ToString(), "(undone, (2, ))");
    }

    [Test]
    public async Task UndoWithoutTheOldContentIsRefused()
    {
        var shop = new Shop();
        var worker = Bridge(shop);
        var change = await Propose("price/slow1", Price(5)); // Policy has no hostChecks, so before-state was not captured
        await worker.TickAsync();
        var undo = (await Bot.CallAsync("change.undo", new { change = change["change"], key = "u1", reason = "Not needed" }))["change"]!.AsObject();
        await worker.TickAsync();
        Equal((await State(undo), await State(change), shop.Writes.Count).ToString(), "(voided, done, 1)");
        Contains((string)(await Get(undo))["issues"]![0]!["message"]!, "cannot undo automatically");
    }

    [Test]
    public async Task RefusedGoesBackWithTheReason()
    {
        var shop = new Shop();
        shop.Mood.Enqueue(new RefusedException("Accounting period is closed"));
        var change = await Propose("price/7", Price(130), "3");
        await Bridge(shop).TickAsync();
        var now = await Get(change);
        Equal((now["state"], now["issues"]![0]!["message"], shop.Writes.Count).ToString(), "(draft, Accounting period is closed, 0)");
    }

    static string Times(string text, int count) => string.Concat(Enumerable.Repeat(text, count));

    [Test]
    public async Task LongReasonsAndReceiptsAreCut()
    {
        var shop = new Shop();
        var worker = Bridge(shop);
        var n = 0;
        foreach (var (reason, seen) in new[] { (Times("🧾", 5000), Times("🧾", 3997) + "..."), ("broken char \ud83e", "broken char \ufffd"), (" \n ", "External system gave no reason"), ("\u0085", "External system gave no reason") })
        {
            shop.Mood.Enqueue(new RefusedException(reason));
            var refused = await Propose($"price/r{n++}", Price(130));
            await worker.TickAsync();
            var now = await Get(refused);
            Equal((now["state"], now["issues"]!.AsArray().Count, now["issues"]![0]!["message"]).ToString(), $"(draft, 1, {seen})");
        }
        worker.AddSystem("price/long", shop.Read, (_, _) => Task.FromResult(new Written(Times("R", 600), "1")));
        var change = await Propose("price/long", Price(130));
        await worker.TickAsync();
        Equal((await State(change), (await Get(change))["receipt"]).ToString(), $"(done, {Times("R", 509)}...)");
    }

    [Test]
    public async Task TooManyOrLongIssuesAreCut()
    {
        var worker = Bridge(new Shop());
        Issue small = new("careful", "warning"), big = new(Times("é", 5000), Path: Times("p", 2000));
        var n = 0;
        foreach (var (issues, state, count, last) in new (Issue[], string, int, Issue)[]
        {
            ([.. Enumerable.Repeat(small, 1000)], "done", 1000, small),
            ([.. Enumerable.Repeat(small, 1200), "real error"], "draft", 1000, "202 more issues omitted"),
            ([.. Enumerable.Repeat(small, 2000)], "done", 1000, new("1001 more issues omitted", "warning")),
            ([big], "draft", 1, new(Times("é", 3997) + "...", Path: Times("p", 1021) + "...")),
        })
        {
            worker.AddCheck("positive", (_, _) => issues);
            var change = await Propose($"price/i{n++}", Price(1));
            await worker.TickAsync();
            var now = await Get(change);
            var seen = now["issues"]!.AsArray()[^1]!;
            Equal((now["state"], now["issues"]!.AsArray().Count, new Issue((string)seen["message"]!, (string)seen["severity"]!, (string?)seen["path"])).ToString(), (state, count, last).ToString());
        }
        n = 0;
        foreach (var letter in new[] { "é", "🧾", "\u0001" })
        {
            worker.AddCheck("positive", (_, _) => Enumerable.Repeat(big with { Message = Times(letter, 5000) }, 900));
            var many = await Propose($"price/j{n++}", Price(1));
            await worker.TickAsync();
            Equal(await State(many), "draft");
            Contains((string)(await Get(many))["issues"]!.AsArray()[^1]!["message"]!, "more issues omitted");
        }
    }

    [Test]
    public async Task NotDoneIsTriedAgain()
    {
        var shop = new Shop();
        shop.Mood.Enqueue(new NotDoneException("Unreachable"));
        var worker = Bridge(shop);
        var change = await Propose("price/7", Price(130), "3");
        await worker.TickAsync();
        Equal((await State(change), shop.Writes.Count).ToString(), "(approved, 0)");
        await Later(worker);
        Equal((await State(change), shop.Writes.Count).ToString(), "(done, 1)");
    }

    [Test]
    public async Task ChangedWhileWritingStops()
    {
        var shop = new Shop();
        var worker = Bridge(shop);
        worker.AddSystem("price/7", shop.Read, (_, _) =>
        {
            shop.Rows["price/7"] = (4, new JsonObject { ["price"] = 99 }); // Concurrent update right before write (e.g. HTTP 409)
            throw new NotDoneException("Version changed");
        });
        var change = await Propose("price/7", Price(130), "3");
        await worker.TickAsync();
        await worker.TickAsync();
        Equal(await State(change), "approved"); // Backoff not elapsed yet
        await Later(worker);
        Equal(await State(change), "stale");
    }

    [Test]
    public async Task UnknownIsLookedUpNotRepeated()
    {
        foreach (var (entity, mood) in ((string, Exception)[])[("price/a", new TimeoutException("Write committed, but reply was lost")), ("price/b", new IOException("Disconnected before send")), ("price/c", new OperationCanceledException())])
        {
            var shop = new Shop();
            shop.Mood.Enqueue(mood);
            var worker = Bridge(shop);
            var change = await Propose(entity, Price(130));
            await worker.TickAsync();
            Equal(await State(change), "uncertain", entity);
            await Later(worker);
            Equal((await State(change), shop.Writes.Count, shop.Rows[entity].Version).ToString(), "(done, 1, 1)", entity);
        }
    }

    [Test]
    public async Task ChangedBySomeoneElseIsNotWritten()
    {
        var shop = new Shop();
        var change = await Propose("price/slow7", Price(1), "3");
        shop.Rows["price/slow7"] = (4, new JsonObject { ["price"] = 99 });
        await Bridge(shop).TickAsync();
        Equal((await State(change), shop.Writes.Count).ToString(), "(stale, 0)");
    }

    [Test]
    public async Task SlowWriteKeepsItsLease()
    {
        var shop = new Shop();
        var slow = Bridge(shop, lease: .4);
        slow.AddSystem("price/slow*", shop.Read, (change, content) => { Thread.Sleep(1500); return shop.Write(change, content); }); // Even thread-blocking writes must renew leases
        var change = await Propose("price/slow1", Price(1));
        var first = Task.Run(() => slow.TickAsync());
        await Task.Delay(900);
        Equal(await State(change), "executing");
        await Bridge(shop, "other").TickAsync();
        await first;
        Equal((await State(change), shop.Writes.Count).ToString(), "(done, 1)");
    }

    [Test]
    public async Task TwoRunningWorkersWriteOnce()
    {
        var shop = new Shop();
        using var stop = new CancellationTokenSource();
        var running = Task.WhenAll(((string[])["one", "two"]).Select(id => Bridge(shop, id).RunAsync(stop.Token)));
        var changes = new List<JsonObject>();
        for (var n = 0; n < 20; n++) changes.Add(await Propose($"price/n{n}", Price(n + 1)));
        await Until(async () => (await Bot.ListAsync("change.list", new { state = "done" }).ToListAsync()).Count == 20);
        stop.Cancel();
        await running.WaitAsync(TimeSpan.FromSeconds(10));
        Equal(shop.Writes.Order(), changes.Select(change => (string)change["change"]!).Order());
    }

    /// <summary>Reconnects watch stream after death and sweeps missed items without waiting for the next full sweep.</summary>
    [Test]
    public async Task RunGoesOnAfterTheWatchDies()
    {
        var shop = new Shop();
        var said = new ConcurrentQueue<string>();
        var worker = Bridge(shop, log: (_, message, _) => said.Enqueue(message));
        using var stop = new CancellationTokenSource();
        var running = worker.RunAsync(stop.Token);
        var first = await Propose("price/7", Price(130), "3");
        await Until(async () => await State(first) == "done");
        var watcher = worker.Me.Watcher!;
        watcher.Kill();
        var second = await Propose("price/8", Price(5));
        await Until(async () => await State(second) == "done");
        await Until(() => Task.FromResult(worker.Me.Watcher != watcher));
        var third = await Propose("price/9", Price(5));
        var clock = Stopwatch.StartNew();
        await Until(async () => await State(third) == "done");
        Equal(clock.Elapsed.TotalSeconds < 5, true, "handled via watch notification rather than periodic sweep");
        stop.Cancel();
        await running.WaitAsync(TimeSpan.FromSeconds(10));
        Equal(said.Count(message => message.StartsWith("Notification stream stopped")), 1);
    }

    [Test]
    public async Task CheckSeesTheContentTheEngineKeeps()
    {
        var seen = new List<object>();
        var worker = Engine.Worker("checker", "t1");
        worker.AddCheck("seen", async (change, content) =>
        {
            await Task.Yield();
            seen.Add(new { before = change["before"]!.DeepClone(), content });
            return [];
        });
        await Propose("doc/1", new { a = 1 });
        await worker.TickAsync();
        await Propose("doc/1", new { a = 2 }, "1");
        await worker.TickAsync();
        Equal(seen, new object[]
        {
            new { before = new { version = "0", content = (object?)null }, content = new { a = 1 } },
            new { before = new { version = "1", content = new { a = 1 } }, content = new { a = 2 } },
        });
        Equal((await Bot.CallAsync("state.read", new { entity = "doc/1" }))["version"], "2");
    }

    [Test]
    public async Task WarningAndPathReachTheApprover()
    {
        var worker = Engine.Worker("checker", "t1");
        worker.AddCheck("seen", (_, _) => [new("A bit pricey", "warning", "a"), new("Heads up", "warning")]);
        var change = await Propose("doc/1", new { a = 1 });
        await worker.TickAsync();
        var now = await Get(change);
        Equal(now["state"], "done");
        Equal(now["issues"]!.AsArray().Select(issue => $"{issue!["severity"]} {issue["message"]} {issue["path"]}"), new[] { "warning A bit pricey a", "warning Heads up " });
    }

    [Test]
    public async Task ContentElsewhereAndOldContentTooBig()
    {
        var (shop, seen) = (new Shop(), new List<JsonNode?>());
        shop.Rows["price/7"] = (3, new JsonObject { ["text"] = new string('x', 70_000) });
        var worker = Bridge(shop);
        worker.AddCheck("positive", (_, content) => { seen.Add(content); return []; });
        var after = new { @ref = "s3://b/k", sha256 = new string('0', 64) };
        var change = (await Bot.CallAsync("change.propose", new { entity = "price/7", key = "r", baseVersion = "3", after }))["change"]!.AsObject();
        await worker.TickAsync();
        Equal(seen, new[] { after });
        Equal(await State(change), "done");
        change = await Propose("price/7", Price(1), "4");
        shop.Rows["price/7"] = (4, new JsonObject { ["text"] = new string('x', 70_000) });
        await worker.TickAsync();
        Equal(await State(change), "done");
        Equal((await Get(change))["before"], null);
    }

    [Test]
    public async Task WrongConfigEndsRun() =>
        await Throws<EngineException>(() => Start("""{"policies": []}""", "bad.json").Worker("w", "t1").RunAsync());
}
