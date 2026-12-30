using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace StateLoop.Client;

/// <summary>
/// Managed engine subprocess with dedicated threads for stdin, stdout, and stderr so blocking pipe I/O
/// never starves the ThreadPool. Retains recent stderr lines for crash diagnostics.
/// </summary>
sealed class EngineProcess
{
    readonly Process _process = new();
    readonly BlockingCollection<byte[]> _outbox = [];
    readonly Queue<string> _lastErrors = [];
    readonly Thread _errors;
    readonly Lazy<Task> _closing;
    int _exitCode;

    /// <summary><paramref name="onLine"/> and <paramref name="onEnd"/> must not throw.</summary>
    public EngineProcess(string program, IEnumerable<string> arguments, Action<byte[]> onLine, Action onEnd)
    {
        _closing = new(EndAsync);
        _process.StartInfo = Command(program, arguments);
        try
        {
            _process.Start();
        }
        catch (Win32Exception error)
        {
            throw new EngineException("E_ENGINE_GONE", $"Failed to start engine: {error.Message}", "wait");
        }
        Id = _process.Id;
        var (input, output, errors) = (_process.StandardInput.BaseStream, _process.StandardOutput.BaseStream, _process.StandardError.BaseStream);
        Run(() => Write(input));
        Run(() => { Read(output, onLine); onEnd(); });
        _errors = Run(() => KeepErrors(errors));
    }

    public int Id { get; }

    /// <summary>Enqueue a request line without blocking on engine consumption.</summary>
    public void Send(byte[] line) => _outbox.Add(line);

    /// <summary>Flush queued writes, close stdin, and wait for the engine to exit.</summary>
    public Task CloseAsync() => _closing.Value;

    /// <summary>Build the <see cref="EngineException"/> for an unexpected engine exit.</summary>
    public async Task<EngineException> GoneAsync()
    {
        await CloseAsync().ConfigureAwait(false);
        lock (_lastErrors)
        {
            var reason = _lastErrors.Count > 0 ? string.Join('\n', _lastErrors) : $"exit code {_exitCode}";
            return new EngineException("E_ENGINE_GONE", $"Engine exited: {reason}", "wait");
        }
    }

    public void Kill()
    {
        try
        {
            _process.Kill();
        }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception)
        {
            // Already exited
        }
    }

    static ProcessStartInfo Command(string program, IEnumerable<string> arguments)
    {
        // Detach from terminal Ctrl-C so the host app can shut down cleanly; closing stdin exits the engine.
        // On Windows, CreateNoWindow isolates the child. On Unix, use /bin/sh to ignore INT/QUIT/HUP then exec in place.
        if (!OperatingSystem.IsWindows() && File.Exists("/bin/sh"))
        {
            arguments = ["-c", "trap '' INT QUIT HUP; exec \"$0\" \"$@\"", program, .. arguments];
            program = "/bin/sh";
        }
        return new ProcessStartInfo(program, arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
    }

    static Thread Run(ThreadStart work)
    {
        var thread = new Thread(work) { IsBackground = true, Name = "state-loop-engine" };
        thread.Start();
        return thread;
    }

    void Write(Stream input)
    {
        try
        {
            using (input)
            {
                foreach (var line in _outbox.GetConsumingEnumerable())
                {
                    input.Write(line);
                    input.WriteByte((byte)'\n');
                    input.Flush();
                }
            }
        }
        catch (IOException)
        {
            // Process exited; Read() will complete pending waiters
        }
    }

    static void Read(Stream output, Action<byte[]> onLine)
    {
        using var line = new MemoryStream();
        var buffer = new byte[64 * 1024];
        try
        {
            using (output)
            {
                for (int got; (got = output.Read(buffer)) > 0;)
                {
                    var rest = buffer.AsSpan(0, got);
                    for (int end; (end = rest.IndexOf((byte)'\n')) >= 0; rest = rest[(end + 1)..])
                    {
                        line.Write(rest[..end]);
                        onLine(line.ToArray());
                        line.SetLength(0);
                    }
                    line.Write(rest);
                }
            }
        }
        catch (IOException)
        {
            // Process exited
        }
        // Any trailing bytes without a newline came from a crashed process and are discarded.
    }

    void KeepErrors(Stream errors)
    {
        try
        {
            using var reader = new StreamReader(errors, Encoding.UTF8);
            while (reader.ReadLine() is { } line)
            {
                lock (_lastErrors)
                {
                    if (_lastErrors.Count == 20) _lastErrors.Dequeue();
                    _lastErrors.Enqueue(line);
                }
            }
        }
        catch (IOException)
        {
            // Process exited
        }
    }

    async Task EndAsync()
    {
        _outbox.CompleteAdding();
        try
        {
            await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            Kill();
            await _process.WaitForExitAsync().ConfigureAwait(false);
        }
        _exitCode = _process.ExitCode;
        _process.Dispose();
        _errors.Join(TimeSpan.FromSeconds(2));
    }
}
