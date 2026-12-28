using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace OpenSafeAgentProtocol.Sdk;

public sealed class OsapClient : IDisposable
{
    private readonly string _baseUrl;
    private readonly string _tenantId;
    private readonly string _agentKey;
    private readonly string? _hmacSecret;
    private readonly string? _oidcBearerToken;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    public bool IsContained { get; private set; }

    public OsapClient(
        string baseUrl,
        string tenantId,
        string agentKey,
        string? hmacSecret = null,
        string? oidcBearerToken = null,
        HttpClient? httpClient = null)
    {
        if (string.IsNullOrWhiteSpace(hmacSecret) && string.IsNullOrWhiteSpace(oidcBearerToken))
        {
            throw new ArgumentException("OsapClient requires either hmacSecret or oidcBearerToken (shared API keys are forbidden).");
        }
        _baseUrl = baseUrl.TrimEnd('/');
        _tenantId = tenantId;
        _agentKey = agentKey;
        _hmacSecret = hmacSecret;
        _oidcBearerToken = oidcBearerToken;
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            // Never auto-follow redirects (SSRF / credential-leak defense)
            _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            {
                Timeout = TimeSpan.FromSeconds(30),
            };
            _ownsHttp = true;
        }
    }

    public static Dictionary<string, string> SignRequestHeaders(string agentKey, string secret, byte[] rawBody)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        var prefix = Encoding.UTF8.GetBytes($"{ts}.");
        var material = new byte[prefix.Length + rawBody.Length];
        Buffer.BlockCopy(prefix, 0, material, 0, prefix.Length);
        Buffer.BlockCopy(rawBody, 0, material, prefix.Length, rawBody.Length);
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var sig = Convert.ToHexString(hmac.ComputeHash(material)).ToLowerInvariant();
        return new Dictionary<string, string>
        {
            ["X-OSAP-Agent"] = agentKey,
            ["X-OSAP-Timestamp"] = ts,
            ["X-OSAP-Nonce"] = nonce,
            ["X-OSAP-Signature"] = $"sha256={sig}",
        };
    }

    public Task<JsonDocument> AcquireLeaseAsync(
        string resourceKey,
        string proposedAction,
        string caseReference = "",
        int leaseSeconds = 90,
        CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            agent_key = _agentKey,
            resource_key = resourceKey,
            proposed_action = proposedAction,
            case_reference = caseReference,
            lease_seconds = leaseSeconds,
        };
        return SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/leases/acquire", payload, cancellationToken);
    }

    public Task<JsonDocument> ReleaseLeaseAsync(string lockId, bool promoteQueued = false, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/leases/{Uri.EscapeDataString(lockId)}/release", new { agent_key = _agentKey, promote_queued = promoteQueued }, cancellationToken);

    public Task<JsonDocument> SubmitFindingAsync(
        string caseReference,
        string summary,
        double confidence = 0.8,
        IEnumerable<string>? observations = null,
        string vendor = "",
        string targetResource = "",
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(caseReference) && string.IsNullOrWhiteSpace(targetResource))
        {
            throw new ArgumentException("SubmitFindingAsync requires caseReference or targetResource.");
        }
        var payload = new Dictionary<string, object?>
        {
            ["agent_key"] = _agentKey,
            ["vendor"] = vendor,
            ["summary"] = summary,
            ["confidence"] = confidence,
            ["observations"] = (observations ?? Array.Empty<string>()).ToArray(),
            ["trust"] = "untrusted_external_agent_output",
        };
        if (!string.IsNullOrWhiteSpace(caseReference))
        {
            payload["case_reference"] = caseReference;
        }
        if (!string.IsNullOrWhiteSpace(targetResource))
        {
            payload["target_resource"] = targetResource;
        }
        return SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/findings", payload, cancellationToken);
    }

    public Task<JsonDocument> ProposeActionAsync(OsapActionProposal proposal, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/actions/propose", proposal, cancellationToken);

    /// <summary>May this agent make its approved change now? (OSAP v1.1)</summary>
    public Task<JsonDocument> GetPermitStatusAsync(string permitId, int waitSeconds = 0, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Get, $"/osap/v1/{_tenantId}/permits/{Uri.EscapeDataString(permitId)}{(waitSeconds > 0 ? $"?wait={Math.Min(20, waitSeconds)}" : "")}", null, cancellationToken);

    /// <summary>End the permit. The access closes at once. Call it also when the change was not made. (OSAP v1.1)</summary>
    public Task<JsonDocument> ReportDoneAsync(string permitId, string note = "", CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/permits/{Uri.EscapeDataString(permitId)}/done", new { note }, cancellationToken);

    /// <summary>True only while the agent's own permit is open. Check it right before the change. (OSAP v1.1)</summary>
    public static bool MayChangeNow(JsonElement status, DateTimeOffset? now = null)
        => status.TryGetProperty("may_change_now", out var may) && may.ValueKind == JsonValueKind.True
            && status.TryGetProperty("state", out var state) && state.ValueKind == JsonValueKind.String && state.GetString() == "open"
            && status.TryGetProperty("until", out var until) && until.ValueKind == JsonValueKind.String && until.TryGetDateTimeOffset(out var end)
            && (now ?? DateTimeOffset.UtcNow) < end;

    /// <summary>Say how much this agent used. After an error, send the same records with the same IDs again: each ID counts once. (OSAP v1.2)</summary>
    public Task<JsonDocument> ReportUsageAsync(IEnumerable<OsapUsageRecord> records, CancellationToken cancellationToken = default)
    {
        var list = records.ToArray();
        if (list.Length is < 1 or > 500)
        {
            throw new ArgumentException("One usage report holds 1 to 500 records.");
        }
        foreach (var record in list)
        {
            record.Check();
        }
        return SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/usage", new { records = list }, cancellationToken);
    }

    /// <summary>
    /// Every change of a case whose outcome is still open, from all pages (OSAP v1.3). An empty list means that the control plane said so.
    /// Everything else throws, and then you make no conflicting change. After a lost answer, ask with includeResolved: the change may already be settled.
    /// Not finding it is no reason to ask again for the change.
    /// </summary>
    public async Task<IReadOnlyList<JsonElement>> ListOpenOperationsAsync(string caseReference, bool includeResolved = false, int limit = 25, CancellationToken cancellationToken = default)
    {
        for (var round = 0; round < 3; round++) // an expired cursor means: start again
        {
            var found = await ReadAllPagesAsync(caseReference, includeResolved, Math.Clamp(limit, 1, 100), cancellationToken).ConfigureAwait(false);
            if (found is not null)
            {
                return found;
            }
        }
        throw new OsapUnreliableOutcomeException("The list of open operations changed again and again while it was read.");
    }

    private async Task<List<JsonElement>?> ReadAllPagesAsync(string caseReference, bool includeResolved, int limit, CancellationToken cancellationToken)
    {
        var found = new List<JsonElement>();
        var used = new HashSet<string>(StringComparer.Ordinal);
        string? cursor = null;
        while (true)
        {
            var ask = new Dictionary<string, object> { ["case_reference"] = caseReference, ["include_resolved"] = includeResolved, ["limit"] = limit };
            if (cursor is not null)
            {
                ask["cursor"] = cursor;
            }
            JsonElement page;
            try
            {
                using var answer = await SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/operations/list", ask, cancellationToken).ConfigureAwait(false);
                page = answer.RootElement.Clone();
            }
            catch (OsapException expired) when (expired.StatusCode == 410 && cursor is not null)
            {
                return null;
            }
            if (OsapOutcome.Text(page, "profile") != OsapOutcome.Profile || !page.TryGetProperty("operations", out var operations) || operations.ValueKind != JsonValueKind.Array)
            {
                throw new OsapUnreliableOutcomeException($"The list of open operations does not name the profile {OsapOutcome.Profile}. It does not say that nothing is open.");
            }
            foreach (var operation in operations.EnumerateArray())
            {
                OsapOutcome.Check(operation);
                if (OsapOutcome.Text(operation, "case_reference") != caseReference
                    || (found.Count > 0 && string.CompareOrdinal(OsapOutcome.Text(operation, "actuation_id"), OsapOutcome.Text(found[^1], "actuation_id")) <= 0))
                {
                    throw new OsapUnreliableOutcomeException("The list of open operations shows another case, or is out of order.");
                }
                found.Add(operation);
            }
            if (!page.TryGetProperty("next_cursor", out _))
            {
                return found;
            }
            cursor = OsapOutcome.Text(page, "next_cursor");
            if (string.IsNullOrEmpty(cursor) || used.Count >= 1000 || !used.Add(cursor))
            {
                throw new OsapUnreliableOutcomeException("The list of open operations does not come to an end.");
            }
        }
    }

    /// <summary>Did this change happen? Give the status that you already have as known: an older answer never replaces it. (OSAP v1.3)</summary>
    public async Task<JsonElement> GetOperationStatusAsync(string caseReference, string actuationId, JsonElement? known = null, CancellationToken cancellationToken = default)
    {
        using var answer = await SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/operations/status", new { case_reference = caseReference, actuation_id = actuationId }, cancellationToken).ConfigureAwait(false);
        var status = answer.RootElement.Clone();
        OsapOutcome.Check(status);
        if (OsapOutcome.Text(status, "case_reference") != caseReference || OsapOutcome.Text(status, "actuation_id") != actuationId)
        {
            throw new OsapUnreliableOutcomeException("The answer is about another operation than the one asked for.");
        }
        return OsapOutcome.Latest(known, status);
    }

    /// <summary>Point to evidence with a reference that the control plane issued. It settles nothing. After an error, send the same submission ID again. (OSAP v1.3)</summary>
    public async Task<JsonDocument> SubmitEvidenceAsync(string caseReference, string actuationId, string evidenceRef, string submissionId, CancellationToken cancellationToken = default)
    {
        var answer = await SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/operations/evidence",
            new { case_reference = caseReference, actuation_id = actuationId, evidence_ref = evidenceRef, submission_id = submissionId }, cancellationToken).ConfigureAwait(false);
        var said = answer.RootElement;
        if (OsapOutcome.Text(said, "profile") != OsapOutcome.Profile || OsapOutcome.Text(said, "actuation_id") != actuationId
            || OsapOutcome.Text(said, "submission_id") != submissionId || OsapOutcome.Text(said, "status") != "accepted_for_review")
        {
            answer.Dispose();
            throw new OsapUnreliableOutcomeException("The control plane did not confirm this evidence.");
        }
        return answer;
    }

    public Task<JsonDocument> HandoffCapsuleAsync(object capsule, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/capsules/handoff", capsule, cancellationToken);

    public Task<JsonDocument> GetTrustReceiptAsync(string caseReference, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Get, $"/osap/v1/{_tenantId}/receipts/{Uri.EscapeDataString(caseReference)}", null, cancellationToken);

    private async Task<JsonDocument> SendJsonAsync(HttpMethod method, string path, object? payload, CancellationToken cancellationToken)
    {
        if (IsContained && method != HttpMethod.Get)
        {
            throw new OsapContainedException(403, "Agent already halted by OSAP kill-switch.");
        }
        var raw = payload is not null ? JsonSerializer.SerializeToUtf8Bytes(payload) : Array.Empty<byte>();
        using var req = new HttpRequestMessage(method, $"{_baseUrl}{path}");
        if (method != HttpMethod.Get)
        {
            req.Content = new ByteArrayContent(raw);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        if (!string.IsNullOrWhiteSpace(_hmacSecret))
        {
            foreach (var kv in SignRequestHeaders(_agentKey, _hmacSecret, raw))
            {
                req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }
        }
        else if (!string.IsNullOrWhiteSpace(_oidcBearerToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _oidcBearerToken);
            req.Headers.TryAddWithoutValidation("X-OSAP-Agent", _agentKey);
        }

        using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var code = (int)resp.StatusCode;
            if (text.Contains("CONTAINED", StringComparison.OrdinalIgnoreCase) || text.Contains("EXTERNAL_AGENT_BLOCKED", StringComparison.OrdinalIgnoreCase))
            {
                IsContained = true;
                throw new OsapContainedException(code, text);
            }
            if (text.Contains("STALE_FENCE", StringComparison.OrdinalIgnoreCase))
            {
                throw new OsapStaleFenceException(code, text);
            }
            if (text.Contains("LOCK_CONFLICT", StringComparison.OrdinalIgnoreCase))
            {
                throw new OsapLockConflictException(code, text);
            }
            if (text.Contains("RAW_SHELL_FORBIDDEN", StringComparison.OrdinalIgnoreCase))
            {
                throw new OsapRawShellForbiddenException(code, text);
            }
            throw new OsapException(code, NamedCode(text), text);
        }
        return JsonDocument.Parse(string.IsNullOrWhiteSpace(text) ? "{}" : text);
    }

    /// <summary>The code of an error object (OSAP v1.3). Older answers have none.</summary>
    private static string NamedCode(string text)
    {
        try
        {
            using var error = JsonDocument.Parse(text);
            return OsapOutcome.Text(error.RootElement, "code") is { Length: > 0 } code ? code : "OSAP_ERROR";
        }
        catch (JsonException)
        {
            return "OSAP_ERROR";
        }
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
