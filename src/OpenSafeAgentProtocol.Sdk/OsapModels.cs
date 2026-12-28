using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace OpenSafeAgentProtocol.Sdk;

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

/// <summary>The rules for a status of an operation (OSAP v1.3). A status informs. It never permits a retry.</summary>
public static partial class OsapOutcome
{
    public const string Profile = "osap.outcome.v1";
    private static readonly string[] Unsettled = ["unknown", "provider_pending", "partially_applied", "conflicting_evidence"];
    private static readonly string[] Outcomes = [.. Unsettled, "probable_match", "confirmed_applied", "confirmed_not_applied"];
    private static readonly string[] Risks = ["none", "accepted", "consumed", "expired", "revoked"];

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._:/@#-]{0,127}\z")]
    private static partial Regex IdPattern();

    internal static string? Text(JsonElement item, string name)
        => item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool? Flag(JsonElement item, string name)
        => item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False ? value.GetBoolean() : null;

    private static long? Whole(JsonElement item, string name)
        => item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number) ? number : null;

    private static bool AbsentOrPositive(JsonElement item, string name) => !item.TryGetProperty(name, out _) || Whole(item, name) >= 1;

    private static void Need(bool ok, string what)
    {
        if (!ok)
        {
            throw new OsapUnreliableOutcomeException($"The operation status can't be relied on: {what}.");
        }
    }

    /// <summary>Throws when a status is incomplete or contradicts itself, for example an open outcome without a hold. An unknown field is no error, and permits nothing.</summary>
    public static void Check(JsonElement status)
    {
        Need(Text(status, "profile") == Profile, $"it does not name the profile {Profile}");
        Need(Text(status, "case_reference") is { Length: >= 1 and <= 128 }, "case_reference is missing or wrong");
        foreach (var key in new[] { "business_operation_id", "proposal_id", "actuation_id" })
        {
            Need(IdPattern().IsMatch(Text(status, key) ?? ""), $"{key} is missing or wrong");
        }
        Need(status.TryGetProperty("attempt_ids", out var list) && list.ValueKind == JsonValueKind.Array, "attempt_ids is missing or wrong");
        var attempts = list.EnumerateArray().Select(a => a.ValueKind == JsonValueKind.String ? a.GetString()! : "").ToArray();
        Need(attempts.All(a => IdPattern().IsMatch(a)) && attempts.Distinct(StringComparer.Ordinal).Count() == attempts.Length, "attempt_ids is missing or wrong");
        Need(Whole(status, "revision") >= 1 && Whole(status, "evidence_version") >= 0, "revision or evidence_version is missing or wrong");
        Need(AbsentOrPositive(status, "poll_after_seconds"), "poll_after_seconds is wrong");
        var outcome = Text(status, "execution_outcome");
        var hold = Flag(status, "hold_active");
        var risk = Text(status, "risk_acceptance");
        Need(Outcomes.Contains(outcome), "its execution_outcome is not known");
        Need(hold is not null, "hold_active is missing or wrong");
        Need(hold == true || !Unsettled.Contains(outcome), "the outcome is open and there is no hold");
        Need(outcome == "probable_match" && hold == false ? Text(status, "disposition") == "presumed_fulfilled" : !status.TryGetProperty("disposition", out _), "its disposition does not fit the outcome");
        Need(Risks.Contains(risk) && (risk != "accepted" || outcome == "unknown"), "its risk_acceptance does not fit the outcome");
        Need(status.TryGetProperty("capabilities", out var able) && able.ValueKind == JsonValueKind.Object
            && new[] { "find", "refuses_repeat", "result", "state" }.All(k => Flag(able, k) is not null) && AbsentOrPositive(able, "remembers_for_seconds"), "capabilities is missing or wrong");
    }

    /// <summary>The newer of two statuses of one actuation. The same revision with other content is an error.</summary>
    public static JsonElement Latest(JsonElement? known, JsonElement next)
    {
        Check(next);
        if (known is not { } before)
        {
            return next;
        }
        Check(before);
        if (Text(before, "actuation_id") != Text(next, "actuation_id"))
        {
            throw new OsapUnreliableOutcomeException("These are statuses of two different actuations.");
        }
        var (old, fresh) = (Whole(before, "revision"), Whole(next, "revision"));
        if (old == fresh && !JsonElement.DeepEquals(before, next))
        {
            throw new OsapUnreliableOutcomeException($"Revision {fresh} came twice with different content. Stop and tell a person.");
        }
        return fresh > old ? next : before;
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

/// <summary>An answer about an operation is incomplete or contradicts itself. Make no conflicting change (OSAP v1.3).</summary>
public sealed class OsapUnreliableOutcomeException(string message)
    : OsapException(200, "UNRELIABLE_OUTCOME", message);

public sealed class OsapStaleFenceException(int statusCode, string message)
    : OsapException(statusCode, "STALE_FENCE", message);

public sealed class OsapLockConflictException(int statusCode, string message)
    : OsapException(statusCode, "LOCK_CONFLICT", message);

public sealed class OsapRawShellForbiddenException(int statusCode, string message)
    : OsapException(statusCode, "RAW_SHELL_FORBIDDEN", message);
