using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Threading.Channels;

namespace StateLoop.Client;

/// <summary>The external system permanently rejected the content; returned to the proposer for revision.</summary>
public sealed class RefusedException(string reason) : Exception(reason);

/// <summary>Definitely not applied (e.g. unreachable); safe to retry later with the same payload.</summary>
public sealed class NotDoneException(string reason) : Exception(reason);

/// <summary>Current version and content in an external system. Use <c>new Current("0", null)</c> when absent.</summary>
public sealed record Current(string Version, JsonNode? Content);

/// <summary>Result of an external write: external receipt ID and post-write version.</summary>
public sealed record Written(string Receipt, string Version);

/// <summary>Validation issue returned by a host check. Implicitly convertible from <see cref="string"/> (as <c>error</c>).</summary>
/// <param name="Message">Explanation shown to humans and agents.</param>
/// <param name="Severity"><c>error</c> blocks the change; <c>warning</c> informs approvers without blocking.</param>
/// <param name="Path">Optional field path, e.g. <c>lines.0.price</c>.</param>
public sealed record Issue(
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("severity")] string Severity = "error",
    [property: JsonPropertyName("path"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Path = null)
{
    /// <summary>Create an <c>error</c> issue from a plain message string.</summary>
    public static implicit operator Issue(string message) => new(message);
}

/// <summary>
/// Worker loop for host checks, external system writes, and uncertain-outcome reconciliation.
/// Create via <see cref="Engine.Worker"/>, register checks and systems, then call <see cref="RunAsync"/>.
/// For slow writes, split checks and writes into separate processes so agents get check feedback immediately.
/// </summary>
public sealed class Worker
{
    const long Sweep = 60_000; // Fallback sweep interval in ms to catch anything missed by notifications

    // Engine wire limits; truncate client-side so oversized reports are not rejected outright.
    const int ReasonLength = 4000, PathLength = 1024, ReceiptLength = 512, MostIssues = 1000;
    const int AllIssues = 500_000; // Total character budget across all issues (engine line limit is 4 MB)

    readonly TimeSpan _lease, _wait;
    readonly Action<TraceLevel, string, Exception?> _log;
    readonly Dictionary<string, Func<JsonObject, JsonNode?, Task<IEnumerable<Issue>>>> _checks = [];
    readonly Dictionary<string, long> _retry = []; // change ID -> next retry tick
    List<ExternalSystem> _systems = [];

    internal Worker(Actor service, TimeSpan lease, TimeSpan retry, Action<TraceLevel, string, Exception?> log) =>
        (Me, _lease, _wait, _log) = (service, lease, retry, log);

    internal Actor Me { get; }

    static long Now => Environment.TickCount64;

    /// <summary>Register a host check matching a policy <c>hostChecks</c> entry.</summary>
    /// <param name="name">Check name declared in the policy.</param>
    /// <param name="check">
    /// Receives the change and target content (null on deletion) and returns issues (empty if valid).
    /// <c>change["before"]</c> holds <c>{"version", "content"}</c> or null if unknown.
    /// </param>
    public void AddCheck(string name, Func<JsonObject, JsonNode?, Task<IEnumerable<Issue>>> check) => _checks[name] = check;

    /// <inheritdoc cref="AddCheck(string, Func{JsonObject, JsonNode, Task{IEnumerable{Issue}}})"/>
    public void AddCheck(string name, Func<JsonObject, JsonNode?, IEnumerable<Issue>> check) =>
        _checks[name] = (change, content) => Task.FromResult(check(change, content));

    /// <summary>Register an external system using the same entity pattern syntax as policies (e.g. <c>price/*</c>).</summary>
    /// <param name="entity">Exact entity or prefix wildcard pattern.</param>
    /// <param name="read">Read current version and content.</param>
    /// <param name="write">
    /// Apply target content (null on deletion). Throw <see cref="RefusedException"/> on permanent refusal,
    /// <see cref="NotDoneException"/> if definitely not applied; other exceptions are treated as unknown outcome.
    /// </param>
    /// <param name="find">
    /// Check whether this change was applied (return null if not). Requires persisting <c>change["change"]</c>
    /// during <paramref name="write"/>; if omitted, uncertain changes await human resolution.
    /// </param>
    public void AddSystem(string entity, Func<string, Task<Current>> read, Func<JsonObject, JsonNode?, Task<Written>> write, Func<JsonObject, JsonNode?, Task<Written?>>? find = null)
    {
        // Match engine policy precedence: exact match first, then longest prefix.
        _systems = [.. _systems.Append(new(entity, read, write, find)).OrderBy(system => system.Entity.EndsWith('*')).ThenByDescending(system => system.Entity.Length)];
    }

    /// <summary>Run until cancelled; any in-flight write completes before returning.</summary>
    /// <exception cref="EngineException">Initial connection/config error; later errors are logged and retried.</exception>
    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        await TickAsync(cancellationToken).ConfigureAwait(false);
        var nextSweep = Now + Sweep;
        var news = Channel.CreateUnbounded<JsonObject?>();
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var listening = ListenAsync(news.Writer, ending.Token);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await WaitAsync(news.Reader, _retry.Values.Append(nextSweep).Min() - Now, cancellationToken).ConfigureAwait(false);
                if (listening.IsFaulted) await listening.ConfigureAwait(false); // Surface unexpected exceptions from custom log callbacks
                while (!cancellationToken.IsCancellationRequested && news.Reader.TryRead(out var change))
                {
                    if (change is null) nextSweep = Now;
                    else await HandleAsync(change).ConfigureAwait(false);
                }
                foreach (var id in _retry.Where(item => item.Value <= Now).Select(item => item.Key).ToList())
                {
                    if (!cancellationToken.IsCancellationRequested) await HandleAsync(new JsonObject { ["change"] = id }).ConfigureAwait(false);
                }
                if (nextSweep > Now) continue;
                nextSweep = Now + Sweep;
                try
                {
                    await TickAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (EngineException error)
                {
                    _log(TraceLevel.Error, $"Sweep failed, retrying in {Sweep / 1000}s: {error.Message}", null);
                }
            }
        }
        finally
        {
            await ending.CancelAsync().ConfigureAwait(false);
            await listening.ConfigureAwait(false);
        }
    }

    /// <summary>Process all currently actionable changes once and return. Suitable for scheduled jobs.</summary>
    /// <param name="cancellationToken">Stops after finishing the current item.</param>
    public async Task TickAsync(CancellationToken cancellationToken = default)
    {
        foreach (var state in (string[])["draft", "approved", "uncertain"])
        {
            await foreach (var change in Me.ListAsync("change.list", new { state }, CancellationToken.None).ConfigureAwait(false))
            {
                if (cancellationToken.IsCancellationRequested) return;
                if (_retry.GetValueOrDefault(Id(change)) <= Now) await HandleAsync(change).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Stream watch notifications into <paramref name="news"/>; emit null after reconnect to trigger a full sweep.</summary>
    async Task ListenAsync(ChannelWriter<JsonObject?> news, CancellationToken cancellationToken)
    {
        while (true)
        {
            try
            {
                await foreach (var item in Me.WatchAsync(cancellationToken: cancellationToken).ConfigureAwait(false)) news.TryWrite(item["change"]!.AsObject());
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (EngineException error)
            {
                _log(TraceLevel.Error, $"Notification stream stopped, retrying in {_wait.TotalSeconds}s: {error.Message}", null);
            }
            await Task.Delay(_wait, cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            news.TryWrite(null);
        }
    }

    static async Task WaitAsync(ChannelReader<JsonObject?> news, long milliseconds, CancellationToken cancellationToken)
    {
        if (milliseconds <= 0) return;
        using var timer = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timer.CancelAfter(TimeSpan.FromMilliseconds(milliseconds));
        try
        {
            await news.WaitToReadAsync(timer.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Timeout or caller cancellation
        }
    }

    /// <summary>Advance a change until no further local step applies.</summary>
    async Task HandleAsync(JsonObject change)
    {
        var id = Id(change);
        _retry.Remove(id);
        try
        {
            var next = change["state"] is null ? await GetAsync(id).ConfigureAwait(false) : change;
            while (next is not null) next = await StepAsync(next).ConfigureAwait(false);
        }
        catch (EngineException error) when (error.Retry == "refresh")
        {
            _log(TraceLevel.Info, $"{id} no longer actionable: {error.Message}", null);
        }
        catch (EngineException error) when (error.Retry != "wait")
        {
            _log(TraceLevel.Error, $"{id} failed: {error.Message}", null);
        }
        catch (Exception error) when (error is EngineException or NotDoneException)
        {
            _log(TraceLevel.Warning, $"Retrying {id} in {_wait.TotalSeconds}s: {error.Message}", null);
            Later(id);
        }
        catch (Exception error)
        {
            _log(TraceLevel.Error, $"{id} raised an unexpected error, retrying in {_wait.TotalSeconds}s", error);
            Later(id);
        }
    }

    void Later(string id) => _retry[id] = Now + (long)_wait.TotalMilliseconds;

    async Task<JsonObject?> StepAsync(JsonObject change)
    {
        var system = _systems.Find(system => system.Covers((string)change["entity"]!));
        switch ((string)change["state"]!)
        {
            case "draft":
                var check = change["checks"]!.AsObject()
                    .Where(item => (string?)item.Value == "pending" && item.Key.StartsWith("host:", StringComparison.Ordinal))
                    .Select(item => item.Key[5..]).FirstOrDefault(_checks.ContainsKey);
                return check is null ? null : await CheckAsync(change, check, system).ConfigureAwait(false);
            case "approved" when system is not null:
                return await ExecuteAsync(change, system).ConfigureAwait(false);
            case "uncertain" when system?.Find is not null:
                return await SettleAsync(change, system.Find).ConfigureAwait(false);
            default:
                return null;
        }
    }

    async Task<JsonObject> GetAsync(string id) => (await Me.CallAsync("change.get", new { change = id }).ConfigureAwait(false))["change"]!.AsObject();

    /// <summary>
    /// Target content for this change (prior content for compensating undo; external ref object if not inline).
    /// Returns a clone so callers can re-parent the JsonNode freely.
    /// </summary>
    async Task<JsonNode?> ContentAsync(JsonObject change)
    {
        var after = change["after"]!.AsObject();
        if (!after.TryGetPropertyValue("inline", out var content)) return after.DeepClone();
        if (change["undoOf"] is { } original && content is JsonObject undo && undo.ContainsKey("compensate"))
        {
            if ((await GetAsync((string)original!).ConfigureAwait(false))["before"] is not JsonObject before)
                throw new RefusedException("Ledger has no recorded before-state for this change; cannot undo automatically");
            content = before["content"];
        }
        return content?.DeepClone();
    }

    async Task<JsonObject> CheckAsync(JsonObject change, string check, ExternalSystem? system)
    {
        if (system is not null)
        {
            var now = await system.Read((string)change["entity"]!).ConfigureAwait(false);
            change["before"] = new JsonObject { ["version"] = now.Version, ["content"] = now.Content?.DeepClone() };
        }
        else if (change["before"] is null)
        {
            var now = await Me.CallAsync("state.read", new { entity = change["entity"] }).ConfigureAwait(false);
            if (now["version"] is not null) change["before"] = new JsonObject { ["version"] = now["version"]!.DeepClone(), ["content"] = now["content"]?.DeepClone() };
        }
        Issue[] issues;
        try
        {
            issues = [.. await _checks[check](change, await ContentAsync(change).ConfigureAwait(false)).ConfigureAwait(false) ?? []];
        }
        catch (RefusedException refused)
        {
            issues = [refused.Message];
        }
        issues = Fitting(issues);
        var (id, digest) = (Id(change), change["digest"]);
        if (system is not null && change["after"]!.AsObject().ContainsKey("inline"))
        {
            try
            {
                return await DoAsync(change, $"check {check}", "change.report", new { change = id, check, digest, issues, before = change["before"] }).ConfigureAwait(false);
            }
            catch (EngineException error) when (error.Code == "E_LIMIT")
            {
                // Omit before-state if it exceeds the engine size limit
            }
        }
        return await DoAsync(change, $"check {check}", "change.report", new { change = id, check, digest, issues }).ConfigureAwait(false);
    }

    async Task<JsonObject?> ExecuteAsync(JsonObject change, ExternalSystem system)
    {
        var id = Id(change);
        var leaseMs = (long)_lease.TotalMilliseconds;
        var currentVersion = (await system.Read((string)change["entity"]!).ConfigureAwait(false)).Version;
        change = (await Me.CallAsync("change.begin", new { change = id, currentVersion, leaseMs }).ConfigureAwait(false))["change"]!.AsObject();
        var fence = change["fence"]!.DeepClone();
        using var done = new CancellationTokenSource();
        var renewing = RenewAsync(new { change = id, fence, leaseMs }, done.Token);
        object outcome;
        var again = false;
        try
        {
            var written = await system.Write(change, await ContentAsync(change).ConfigureAwait(false)).ConfigureAwait(false);
            outcome = new { change = id, fence, outcome = "done", receipt = Short(written.Receipt, ReceiptLength), newVersion = written.Version };
        }
        catch (RefusedException refused)
        {
            outcome = new { change = id, fence, outcome = "refused", reason = string.IsNullOrWhiteSpace(refused.Message) ? "External system gave no reason" : Short(refused.Message, ReasonLength) };
        }
        catch (NotDoneException reason)
        {
            (outcome, again) = (new { change = id, fence, outcome = "not_done", reason = Short(reason.Message, ReasonLength) }, true);
        }
        catch (Exception error)
        {
            _log(TraceLevel.Error, $"{(string)change["entity"]!} write outcome unknown", error);
            (outcome, again) = (new { change = id, fence, outcome = "unknown" }, true);
        }
        finally
        {
            await done.CancelAsync().ConfigureAwait(false);
            await renewing.ConfigureAwait(false);
        }
        var next = await DoAsync(change, "write", "change.finish", outcome).ConfigureAwait(false);
        if (!again) return next;
        Later(id);
        return null;
    }

    async Task RenewAsync(object input, CancellationToken cancellationToken)
    {
        while (true)
        {
            await Task.Delay(_lease / 3, cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (cancellationToken.IsCancellationRequested) return;
            try
            {
                await Me.CallAsync("change.renew", input, CancellationToken.None).ConfigureAwait(false);
            }
            catch (EngineException error)
            {
                _log(TraceLevel.Warning, $"Failed to renew lease: {error.Message}", null);
            }
        }
    }

    async Task<JsonObject> SettleAsync(JsonObject change, Func<JsonObject, JsonNode?, Task<Written?>> find)
    {
        var found = await find(change, await ContentAsync(change).ConfigureAwait(false)).ConfigureAwait(false);
        var (id, source) = (Id(change), Me.Name);
        return await DoAsync(change, "reconcile", "change.reconcile", found is null
            ? new { change = id, outcome = "not_done", evidence = new { source, note = "Change not found in external system" } }
            : new { change = id, outcome = "done", evidence = new { source, receipt = Short(found.Receipt, ReceiptLength), newVersion = found.Version } }).ConfigureAwait(false);
    }

    async Task<JsonObject> DoAsync(JsonObject change, string what, string op, object input)
    {
        var next = (await Me.CallAsync(op, input).ConfigureAwait(false))["change"]!.AsObject();
        _log(TraceLevel.Info, $"{(string)change["entity"]!} {what}: {(string)next["state"]!}", null);
        return next;
    }

    static string Id(JsonObject change) => (string)change["change"]!;

    /// <summary>Cap strings to <paramref name="most"/> scalar values (suffixing <c>...</c>); lone surrogates become U+FFFD.</summary>
    [return: NotNullIfNotNull(nameof(text))]
    static string? Short(string? text, int most)
    {
        if (text is null) return null;
        Rune[] runes = [.. text.EnumerateRunes().Take(most + 1)];
        return runes.Length > most ? $"{string.Concat(runes.Take(most - 3))}..." : string.Concat(runes);
    }

    /// <summary>Trim issue list to engine limits, appending a summary entry if anything was omitted.</summary>
    static Issue[] Fitting(Issue[] issues)
    {
        var room = AllIssues;
        Issue[] kept = [.. issues.Take(issues.Length > MostIssues ? MostIssues - 1 : MostIssues)
            .Select(issue => issue with { Message = Short(issue.Message, ReasonLength), Path = Short(issue.Path, PathLength) })
            .TakeWhile(issue => (room -= (issue.Message?.Length ?? 0) + (issue.Path?.Length ?? 0) + 50) >= 0)]; // 50 bytes overhead for JSON keys/punctuation
        var left = issues[kept.Length..];
        if (left.Length == 0) return kept;
        return [.. kept, new($"{left.Length} more issues omitted", left.Any(issue => issue.Severity == "error") ? "error" : "warning")];
    }

    sealed record ExternalSystem(string Entity, Func<string, Task<Current>> Read, Func<JsonObject, JsonNode?, Task<Written>> Write, Func<JsonObject, JsonNode?, Task<Written?>>? Find)
    {
        public bool Covers(string entity) =>
            Entity.EndsWith('*') ? entity.StartsWith(Entity[..^1], StringComparison.Ordinal) : entity == Entity;
    }
}
