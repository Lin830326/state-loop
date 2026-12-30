using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace StateLoop.Client;

/// <summary>Thread-safe handle to an engine subprocess and its ledger. Starts lazily and restarts automatically on crash.</summary>
public sealed class Engine : IAsyncDisposable, IDisposable
{
    readonly Lock _lock = new();
    Queue<TaskCompletionSource<byte[]?>> _waiting = [];
    bool _closed;

    /// <param name="db">Ledger database path (created if absent).</param>
    /// <param name="config">Config file path.</param>
    /// <param name="engine">Engine binary path; omit to resolve via <see cref="FindEngine"/>.</param>
    /// <param name="timeout">Per-request timeout (default: 30 seconds).</param>
    public Engine(string db, string config, string? engine = null, TimeSpan? timeout = null)
    {
        Files = ["--db", Path.GetFullPath(db), "--config", Path.GetFullPath(config)];
        Program = FindEngine(engine);
        Timeout = timeout ?? TimeSpan.FromSeconds(30);
    }

    internal string Program { get; }
    internal string[] Files { get; init; }
    internal TimeSpan Timeout { get; set; }
    internal EngineProcess? Process { get; private set; }

    /// <summary>AI agent actor (cannot approve changes).</summary>
    public Actor Agent(string id, string tenant) => new(this, "agent", id, tenant, []);

    /// <summary>Human actor. <paramref name="roles"/> is needed when policies require role-based approvals.</summary>
    public Actor Human(string id, string tenant, params string[] roles) => new(this, "human", id, tenant, roles);

    /// <summary>Service actor, e.g. for reporting host checks.</summary>
    public Actor Service(string id, string tenant) => new(this, "service", id, tenant, []);

    /// <summary>Create a <see cref="Client.Worker"/> for host checks and external systems. Use a distinct <paramref name="id"/> per process.</summary>
    /// <param name="id">Worker identifier recorded on audit entries.</param>
    /// <param name="tenant">Tenant handled by this worker (one tenant per worker).</param>
    /// <param name="lease">Write execution lease duration (default: 60 seconds).</param>
    /// <param name="retry">Backoff after <see cref="NotDoneException"/> or unknown outcomes (default: 10 seconds).</param>
    /// <param name="log">Log sink (defaults to writing warnings and errors to stderr).</param>
    public Worker Worker(string id, string tenant, TimeSpan? lease = null, TimeSpan? retry = null, Action<TraceLevel, string, Exception?>? log = null) =>
        new(Service(id, tenant), lease ?? TimeSpan.FromSeconds(60), retry ?? TimeSpan.FromSeconds(10), log ?? LogToStandardError);

    /// <summary>Locate the engine binary: explicit path, <c>STATE_LOOP_ENGINE</c>, bundled native assets, or <c>PATH</c>.</summary>
    /// <exception cref="FileNotFoundException">Binary not found in any search location.</exception>
    public static string FindEngine(string? path = null)
    {
        path ??= Environment.GetEnvironmentVariable("STATE_LOOP_ENGINE");
        if (!string.IsNullOrEmpty(path))
        {
            path = Path.GetFullPath(path);
            return File.Exists(path) ? path : throw new FileNotFoundException($"Engine binary not found: {path}");
        }
        var name = OperatingSystem.IsWindows() ? "state-loop-engine.exe" : "state-loop-engine";
        // Bundled binary sits beside the app, in runtimes/ native search dirs, or in the single-file extract dir.
        string?[] places = [AppContext.BaseDirectory, AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES") as string, Environment.GetEnvironmentVariable("PATH")];
        // Ignore relative PATH entries to prevent CWD hijacking.
        return places.SelectMany(place => (place ?? "").Split(Path.PathSeparator)).Where(Path.IsPathFullyQualified)
            .Select(folder => Path.Combine(folder, name)).FirstOrDefault(File.Exists)
            ?? throw new FileNotFoundException($"{name} not found. Set STATE_LOOP_ENGINE or pass engine");
    }

    /// <summary>Shut down the engine, allowing in-flight requests up to 5 seconds to finish.</summary>
    public async Task CloseAsync()
    {
        EngineProcess? process;
        lock (_lock)
        {
            _closed = true;
            process = Process;
        }
        if (process is not null) await process.CloseAsync().ConfigureAwait(false);
    }

    /// <inheritdoc cref="CloseAsync"/>
    public ValueTask DisposeAsync() => new(CloseAsync());

    /// <inheritdoc cref="CloseAsync"/>
    public void Dispose() => CloseAsync().GetAwaiter().GetResult();

    internal async Task<JsonObject> RequestAsync(object actor, string op, object? input, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var req = new { v = 1, id = Guid.NewGuid().ToString("N"), op, input = input ?? new { } };
        var line = JsonSerializer.SerializeToUtf8Bytes(new { actor, now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), req }, Json.Options);
        // Restart and resend the same request line once if the engine crashes; the engine deduplicates by request id.
        for (var last = false; ; last = true)
        {
            var (process, answer) = Send(line);
            byte[]? text;
            try
            {
                text = await answer.WaitAsync(Timeout, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                throw new EngineException("E_ENGINE_TIMEOUT", $"Engine did not respond within {Timeout.TotalSeconds}s", "wait");
            }
            if (text is null)
            {
                if (last || _closed) throw await process.GoneAsync().ConfigureAwait(false);
                continue;
            }
            var reply = Json.Parse(text);
            if ((bool)reply["ok"]!)
            {
                var result = reply["result"]!.AsObject();
                reply.Remove("result"); // Detach from reply so callers can re-parent the JsonObject
                return result;
            }
            var error = reply["error"]!;
            throw new EngineException((string)error["code"]!, (string)error["message"]!, (string)error["retry"]!, error["details"] as JsonObject);
        }
    }

    (EngineProcess, Task<byte[]?>) Send(byte[] line)
    {
        // Never run user continuations inline on the stdout reader thread, or subsequent replies would stall.
        var answer = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_lock)
        {
            if (_closed) throw new EngineException("E_ENGINE_GONE", "Engine is closed");
            var process = Process ??= Start();
            _waiting.Enqueue(answer);
            process.Send(line);
            return (process, answer.Task);
        }
    }

    EngineProcess Start()
    {
        Queue<TaskCompletionSource<byte[]?>> waiting = _waiting = [];
        EngineProcess? process = null;
        return process = new EngineProcess(Program, Files, Answer, End);

        // Replies arrive in FIFO request order. Do not match by id because malformed input replies have id=null.
        void Answer(byte[]? line)
        {
            TaskCompletionSource<byte[]?>? first;
            lock (_lock) waiting.TryDequeue(out first);
            first?.SetResult(line);
        }

        void End()
        {
            lock (_lock)
            {
                if (Process == process) Process = null;
            }
            _ = process!.CloseAsync();
            while (waiting.Count > 0) Answer(null);
        }
    }

    static void LogToStandardError(TraceLevel level, string message, Exception? error)
    {
        if (level <= TraceLevel.Warning) Console.Error.WriteLine(error is null ? message : $"{message}\n{error}");
    }
}
