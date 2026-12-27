using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace SupportAgentProtocol.Sdk;

public sealed class OsapActionProposal
{
    [JsonPropertyName("agent_key")]
    public required string AgentKey { get; init; }

    [JsonPropertyName("capability")]
    public required string Capability { get; init; }

    [JsonPropertyName("target_resource")]
    public required string TargetResource { get; init; }

    [JsonPropertyName("arguments")]
    public Dictionary<string, object?> Arguments { get; init; } = new();

    [JsonPropertyName("rationale")]
    public required string Rationale { get; init; }

    [JsonPropertyName("rollback_plan")]
    public required string RollbackPlan { get; init; }

    [JsonPropertyName("case_reference")]
    public string CaseReference { get; init; } = string.Empty;

    [JsonPropertyName("stop_conditions")]
    public List<string> StopConditions { get; init; } = new();

    [JsonPropertyName("idempotency_key")]
    public string IdempotencyKey { get; init; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
}

/// <summary>How much an agent used, as numbers (OSAP v1.2). It has no field for a prompt or an answer.</summary>
public sealed class OsapUsageRecord
{
    /// <summary>The agent's own ID for this record. Keep it when you send the record again: each ID counts once.</summary>
    [JsonPropertyName("id")]
    public required string Id { get; init; }

    /// <summary>When it happened. Now, if left out.</summary>
    [JsonPropertyName("at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? At { get; init; }

    /// <summary>Needed with tokens.</summary>
    [JsonPropertyName("model"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Model { get; init; }

    /// <summary>All input tokens, including those read from a cache.</summary>
    [JsonPropertyName("tokens_in"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? TokensIn { get; init; }

    [JsonPropertyName("tokens_out"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? TokensOut { get; init; }

    [JsonPropertyName("tokens_cached"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? TokensCached { get; init; }

    [JsonPropertyName("work_seconds"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public double? WorkSeconds { get; init; }

    [JsonPropertyName("investigations"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? Investigations { get; init; }

    internal void Check()
    {
        if (string.IsNullOrWhiteSpace(Id))
        {
            throw new ArgumentException("Every usage record needs an ID of your own. Keep it when you send the record again.");
        }
        if ((TokensIn ?? TokensOut ?? TokensCached) is not null && string.IsNullOrWhiteSpace(Model))
        {
            throw new ArgumentException("A usage record with tokens needs a model.");
        }
        if (TokensIn is null && TokensOut is null && WorkSeconds is null && Investigations is null)
        {
            throw new ArgumentException("A usage record needs tokens, work seconds or investigations.");
        }
    }
}

public class OsapException : Exception
{
    public int StatusCode { get; }
    public string ErrorCode { get; }

    public OsapException(int statusCode, string errorCode, string message)
        : base($"HTTP {statusCode} {errorCode}: {message}")
    {
        StatusCode = statusCode;
        ErrorCode = errorCode;
    }
}

public sealed class OsapContainedException(int statusCode, string message)
    : OsapException(statusCode, "CONTAINED", message);

public sealed class OsapStaleFenceException(int statusCode, string message)
    : OsapException(statusCode, "STALE_FENCE", message);

public sealed class OsapLockConflictException(int statusCode, string message)
    : OsapException(statusCode, "LOCK_CONFLICT", message);

public sealed class OsapRawShellForbiddenException(int statusCode, string message)
    : OsapException(statusCode, "RAW_SHELL_FORBIDDEN", message);
