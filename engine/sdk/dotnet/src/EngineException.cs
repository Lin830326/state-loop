using System.Text.Json.Nodes;

namespace StateLoop.Client;

/// <summary>
/// Raised when the engine rejects a request.
/// <c>E_ENGINE_GONE</c> and <c>E_ENGINE_TIMEOUT</c> are raised by this SDK when the engine does not reply
/// and the outcome is unknown. Operations with a <c>key</c> can be safely retried with the same payload.
/// </summary>
public sealed class EngineException(string code, string reason, string retry = "no", JsonObject? details = null) : Exception($"{code}: {reason}")
{
    /// <summary>Error code, e.g. <c>E_STALE</c>.</summary>
    public string Code { get; } = code;

    /// <summary>Human-readable reason without the error code prefix.</summary>
    public string Reason { get; } = reason;

    /// <summary>Retry guidance: <c>no</c>, <c>refresh</c>, <c>wait</c>, or <c>human</c>.</summary>
    public string Retry { get; } = retry;

    /// <summary>Structured error metadata, e.g. <c>currentVersion</c> (empty if none).</summary>
    public JsonObject Details { get; } = details ?? [];
}
