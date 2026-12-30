using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;

namespace StateLoop.Client;

/// <summary>Identity handle for engine requests. Always construct from trusted host authentication, never user or agent input.</summary>
public sealed class Actor
{
    readonly Engine _engine;
    readonly Dictionary<string, object> _who;
    readonly string[] _watch;

    internal Actor(Engine engine, string kind, string id, string tenant, string[] roles)
    {
        _engine = engine;
        Name = $"{kind}:{id}";
        _who = new() { ["kind"] = kind, ["id"] = id, ["tenant"] = tenant };
        _watch = ["watch", .. engine.Files, "--as", Name, "--tenant", tenant];
        if (roles.Length == 0) return;
        _who["roles"] = roles;
        _watch = [.. _watch, "--roles", string.Join(',', roles)];
    }

    /// <summary>Audit-log identity name, e.g. <c>human:amy</c>.</summary>
    public string Name { get; }

    /// <summary>Most recently spawned watch subprocess (for tests).</summary>
    internal EngineProcess? Watcher { get; private set; }

    /// <summary>Send an operation and return its <c>result</c>.</summary>
    /// <param name="op">Operation name, e.g. <c>change.propose</c>.</param>
    /// <param name="input">Operation input fields matching the spec (anonymous object, <see cref="JsonObject"/>, or dictionary).</param>
    /// <param name="cancellationToken">Cancels waiting for the reply; does not retract a request already sent.</param>
    /// <exception cref="EngineException">Engine rejected the request or failed to reply.</exception>
    public Task<JsonObject> CallAsync(string op, object? input = null, CancellationToken cancellationToken = default) =>
        _engine.RequestAsync(_who, op, input, cancellationToken);

    /// <summary>Iterate through all pages of a list operation, e.g. <c>change.list</c>.</summary>
    /// <inheritdoc cref="CallAsync"/>
    public async IAsyncEnumerable<JsonObject> ListAsync(string op, object? input = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var fields = JsonSerializer.SerializeToNode(input ?? new { }, Json.Options)!.AsObject();
        fields.TryAdd("limit", 100);
        do
        {
            var page = await CallAsync(op, fields, cancellationToken).ConfigureAwait(false);
            var list = page.Select(field => field.Value).OfType<JsonArray>().First();
            var items = list.ToList();
            list.Clear(); // Detach items from the parent JsonArray so callers can re-parent them
            foreach (var item in items) yield return item!.AsObject();
            fields["cursor"] = page["cursor"]?.DeepClone();
        }
        while (fields["cursor"] is not null);
    }

    /// <summary>
    /// Stream notifications relevant to this actor until cancelled or the caller exits the loop.
    /// Throws <see cref="EngineException"/> if the engine stops unexpectedly rather than ending silently.
    /// </summary>
    /// <param name="after">Last processed <c>event.seq</c> to resume after; omit to start with currently pending items.</param>
    /// <param name="cancellationToken">Token to stop watching.</param>
    public async IAsyncEnumerable<JsonObject> WatchAsync(long? after = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var news = Channel.CreateUnbounded<byte[]>();
        string[] arguments = after is null ? _watch : [.. _watch, "--after", $"{after}"];
        var process = new EngineProcess(_engine.Program, arguments, line => news.Writer.TryWrite(line), () => news.Writer.TryComplete());
        Watcher = process;
        try
        {
            await foreach (var line in news.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false)) yield return Json.Parse(line);
            throw await process.GoneAsync().ConfigureAwait(false);
        }
        finally
        {
            await process.CloseAsync().ConfigureAwait(false);
        }
    }
}
