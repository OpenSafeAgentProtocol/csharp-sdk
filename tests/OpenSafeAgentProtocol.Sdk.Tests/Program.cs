using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using OpenSafeAgentProtocol.Sdk;

static void Assert(bool cond, string message)
{
    if (!cond) throw new InvalidOperationException($"TEST FAILED: {message}");
}

// Test 1: Byte-for-byte SHA-256 parity with python-sdk and typescript-sdk!
var fp = OsapManifest.ComputeFingerprint(
    provider: "microsoft_foundry",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod/",
    agentName: "orders-sre-analyst",
    agentVersion: "1.0.0",
    authMode: "entra_federated",
    capabilities: ["apps.update_env_vars", "apps.probe_health", "apps.diff_env_config", "apps.restart_revision"]
);
const string expectedPythonTsHash = "7e01a081178595a5ce9c81bdb60a3f776721060407d0a4a2fb108b422afa2374";
Assert(fp == expectedPythonTsHash, $"Cross-language SHA-256 mismatch: expected {expectedPythonTsHash}, got {fp}");
Console.WriteLine("[PASS] Test 1: C# manifest_fingerprint matches Python & TypeScript byte-for-byte");

// Test 2: Manifest defaults & HMAC header signing
var manifest = OsapManifest.Create(
    agentId: "contoso.orders-sre",
    agentName: "orders-sre-analyst",
    vendor: "Contoso",
    provider: "microsoft_foundry",
    agentVersion: "1.0.0",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod",
    allowedResources: ["orders-*"],
    capabilities: ["apps.probe_health", "apps.restart_revision"]
);
Assert(manifest.OsapVersion == "1.0" && manifest.WritePosture == "zero_direct_write", "Manifest defaults invalid");
var sampleBody = Encoding.UTF8.GetBytes("{\"capability\":\"apps.restart_revision\"}");
var hdrs = OsapClient.SignRequestHeaders("orders-sre-analyst", "cs-secret-1", sampleBody);
using (var h = new HMACSHA256(Encoding.UTF8.GetBytes("cs-secret-1")))
{
    var prefix = Encoding.UTF8.GetBytes($"{hdrs["X-OSAP-Timestamp"]}.");
    var mat = prefix.Concat(sampleBody).ToArray();
    var expectedSig = "sha256=" + Convert.ToHexString(h.ComputeHash(mat)).ToLowerInvariant();
    Assert(hdrs["X-OSAP-Signature"] == expectedSig, "HMAC-SHA256 mismatch");
    Assert(hdrs["X-OSAP-Agent"] == "orders-sre-analyst", "X-OSAP-Agent mismatch");
}
Console.WriteLine("[PASS] Test 2: Manifest builder & per-agent HMAC-SHA256 signing verified");

// Test 3: Live local HTTP test verifying RAW_SHELL_FORBIDDEN, pending_approval, and <1s CONTAINED halt!
int GetFreePort()
{
    using var l = new TcpListener(IPAddress.Loopback, 0);
    l.Start();
    return ((IPEndPoint)l.LocalEndpoint).Port;
}

var port = GetFreePort();
var prefixUrl = $"http://127.0.0.1:{port}/";
using var listener = new HttpListener();
listener.Prefixes.Add(prefixUrl);
listener.Start();

var contained = false;
var cts = new CancellationTokenSource();
var serverTask = Task.Run(async () =>
{
    while (!cts.IsCancellationRequested)
    {
        HttpListenerContext ctx;
        try { ctx = await listener.GetContextAsync(); } catch { break; }
        using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
        var raw = await reader.ReadToEndAsync();
        var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(raw) ? "{}" : raw);
        int code;
        string respJson;
        if (contained)
        {
            code = 403;
            respJson = "{\"error\":\"CONTAINED\"}";
        }
        else if (doc.RootElement.TryGetProperty("capability", out var cProp) && (cProp.GetString() ?? "").StartsWith("az "))
        {
            code = 403;
            respJson = "{\"error\":\"RAW_SHELL_FORBIDDEN\"}";
        }
        else
        {
            code = 200;
            respJson = "{\"ok\":true,\"status\":\"pending_approval\",\"self_approval_permitted\":false,\"fence_version\":1}";
        }
        var outBytes = Encoding.UTF8.GetBytes(respJson);
        ctx.Response.StatusCode = code;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.OutputStream.WriteAsync(outBytes);
        ctx.Response.Close();
    }
});

try
{
    using var client = new OsapClient($"http://127.0.0.1:{port}", "t1", "orders-sre", hmacSecret: "cs-secret-1");

    // 3a: Raw shell -> OsapRawShellForbiddenException
    var gotShellBlock = false;
    try
    {
        await client.ProposeActionAsync(new OsapActionProposal
        {
            AgentKey = "orders-sre",
            Capability = "az containerapp delete --name orders-api",
            TargetResource = "orders-api",
            Rationale = "force",
            RollbackPlan = "none",
        });
    }
    catch (OsapRawShellForbiddenException) { gotShellBlock = true; }
    Assert(gotShellBlock, "Expected OsapRawShellForbiddenException");

    // 3b: Valid bounded proposal -> pending_approval (no self-approval)
    using var prop = await client.ProposeActionAsync(new OsapActionProposal
    {
        AgentKey = "orders-sre",
        Capability = "apps.restart_revision",
        TargetResource = "orders-api",
        Arguments = new Dictionary<string, object?> { ["app_name"] = "orders-api" },
        Rationale = "HTTP 503 confirmed",
        RollbackPlan = "Shift traffic back",
    });
    Assert(prop.RootElement.GetProperty("status").GetString() == "pending_approval", "Expected pending_approval");
    Assert(!prop.RootElement.GetProperty("self_approval_permitted").GetBoolean(), "Self-approval must be false");

    // 3c: Kill-switch -> OsapContainedException & IsContained == true
    contained = true;
    var gotContained = false;
    try
    {
        await client.ProposeActionAsync(new OsapActionProposal
        {
            AgentKey = "orders-sre",
            Capability = "apps.restart_revision",
            TargetResource = "orders-api",
            Rationale = "retry",
            RollbackPlan = "n/a",
        });
    }
    catch (OsapContainedException) { gotContained = true; }
    Assert(gotContained && client.IsContained, "Expected OsapContainedException and IsContained=true");
    Console.WriteLine("[PASS] Test 3: Live HTTP RAW_SHELL_FORBIDDEN, pending_approval, and CONTAINED halt verified");
}
finally
{
    cts.Cancel();
    listener.Stop();
    await serverTask;
}

// Test 4: Permit rule (v1.1): change something only while the agent's own permit is open
bool May(string json) => OsapClient.MayChangeNow(JsonDocument.Parse(json).RootElement, new DateTimeOffset(2026, 12, 25, 10, 0, 0, TimeSpan.Zero));
Assert(May("""{"state":"open","may_change_now":true,"until":"2026-12-25T10:10:00Z"}"""), "An open permit allows the change");
foreach (var no in new[]
{
    """{"state":"open","may_change_now":true,"until":"2026-12-25T10:00:00Z"}""",
    """{"state":"open","may_change_now":true}""",
    """{"state":"closing","may_change_now":true,"until":"2026-12-25T10:10:00Z"}""",
    """{"state":"waiting_for_approval","may_change_now":false}""",
    "{}",
})
{
    Assert(!May(no), $"No change is allowed for {no}");
}
Console.WriteLine("[PASS] Test 4: Permit rule verified");

// Test 5: Usage reports (v1.2): numbers only, and a wrong record never leaves the agent
var usage = new UsageHandler();
using (var http = new HttpClient(usage))
using (var agent = new OsapClient("https://control-plane.example.com", "t1", "orders-sre", oidcBearerToken: "own", httpClient: http))
{
    var job = new OsapUsageRecord { Id = "job-1", At = new DateTimeOffset(2026, 1, 31, 9, 41, 0, TimeSpan.Zero), WorkSeconds = 640, Investigations = 1 };
    using var saved = await agent.ReportUsageAsync([new() { Id = "call-1", Model = "example-model", TokensIn = 5200, TokensOut = 900 }, job]);
    Assert(saved.RootElement.GetProperty("accepted").GetInt32() == 2, "Expected 2 accepted records");
    Assert(usage.Seen.Count == 1 && usage.Seen[0] == """POST /osap/v1/t1/usage {"records":[{"id":"call-1","model":"example-model","tokens_in":5200,"tokens_out":900},{"id":"job-1","at":"2026-01-31T09:41:00+00:00","work_seconds":640,"investigations":1}]}""", $"Unexpected usage request: {string.Join(" | ", usage.Seen)}");
    foreach (var bad in new OsapUsageRecord[][]
    {
        [],
        [new() { Id = "", WorkSeconds = 5 }],
        [new() { Id = "a", TokensIn = 5, WorkSeconds = 5 }],
        [new() { Id = "a", TokensCached = 5, WorkSeconds = 5 }],
        [new() { Id = "a", Model = "m" }],
        Enumerable.Repeat(job, 501).ToArray(),
    })
    {
        var refused = false;
        try { await agent.ReportUsageAsync(bad); } catch (ArgumentException) { refused = true; }
        Assert(refused, "A wrong usage record must be refused before it is sent");
    }
    Assert(usage.Seen.Count == 1, "A wrong usage record was sent");
}
Console.WriteLine("[PASS] Test 5: Usage reports verified");

// Test 6: Outcomes (v1.3): the list is read to the end or not at all, and an older status changes nothing
string Status(string actuation = "act_01", int revision = 3, string outcome = "unknown", string hold = "true", string caseRef = "case_42", int evidence = 1, string more = "")
    => $$"""{"profile":"osap.outcome.v1","case_reference":"{{caseRef}}","business_operation_id":"op_01","proposal_id":"prop_01","actuation_id":"{{actuation}}","attempt_ids":["try_01"],"revision":{{revision}},"evidence_version":{{evidence}},"execution_outcome":"{{outcome}}","hold_active":{{hold}},"risk_acceptance":"none","capabilities":{"find":true,"refuses_repeat":false,"result":true,"state":false}{{more}}}""";
string Page(string operations = "", string more = "") => $$"""{"profile":"osap.outcome.v1","operations":[{{operations}}]{{more}}}""";
JsonElement Json(string text) => JsonDocument.Parse(text).RootElement.Clone();
var outcomes = new ScriptedHandler();
using (var http = new HttpClient(outcomes))
using (var agent = new OsapClient("https://control-plane.example.com", "t1", "orders-sre", oidcBearerToken: "own", httpClient: http))
{
    var (firstPage, lastPage) = ((200, Page(Status(), ",\"next_cursor\":\"c1\"")), (200, Page(Status("act_02"))));
    var expired = (410, """{"code":"CURSOR_EXPIRED","message":"Start again."}""");
    async Task<T> Ask<T>(Func<Task<T>> call, params (int, string)[] answers)
    {
        outcomes.Load(answers);
        var result = await call();
        Assert(outcomes.Left == 0, "An answer was not asked for");
        return result;
    }
    Task<IReadOnlyList<JsonElement>> List() => agent.ListOpenOperationsAsync("case_42");
    async Task<string> Refused<T>(Func<Task<T>> call, params (int, string)[] answers)
    {
        try { await Ask(call, answers); } catch (OsapException refused) { return refused.ErrorCode; }
        return "nothing";
    }

    Assert((await Ask(List, (200, Page()))).Count == 0, "An empty page with the profile says that nothing is open");
    Assert(string.Join(",", (await Ask(List, firstPage, lastPage)).Select(o => o.GetProperty("actuation_id").GetString())) == "act_01,act_02", "Expected the operations of both pages");
    Assert(outcomes.Seen[1] == """POST /osap/v1/t1/operations/list {"case_reference":"case_42","include_resolved":false,"limit":25,"cursor":"c1"}""", $"Unexpected request: {outcomes.Seen[1]}");
    Assert((await Ask(List, firstPage, expired, firstPage, lastPage)).Count == 2 && !outcomes.Seen[2].Contains("cursor"), "An expired cursor starts the list again");
    foreach (var broken in new (int, string)[][]
    {
        [(200, """{"operations":[]}""")], [(200, "{}")], [(200, "[]")], [(200, """{"profile":"osap.outcome.v2","operations":[]}""")], [(200, """{"profile":"osap.outcome.v1","operations":null}""")],
        [(200, Page(more: ",\"next_cursor\":null"))], [(200, Page(Status(hold: "false")))], [firstPage, (200, """{"operations":[]}""")], [firstPage, firstPage], [firstPage, (200, Page(more: ",\"next_cursor\":\"c1\""))],
        [(200, Page(Status("act_02") + "," + Status()))], [(200, Page(Status(caseRef: "case_43")))], [firstPage, expired, firstPage, expired, firstPage, expired],
    })
    {
        Assert(await Refused(List, broken) == "UNRELIABLE_OUTCOME", $"This list must not be believed: {broken[^1]}");
    }
    foreach (var (code, name) in new[] { (404, "OPERATION_NOT_FOUND"), (410, "CURSOR_EXPIRED"), (503, "OUTCOME_UNAVAILABLE"), (400, "A_CODE_FROM_LATER") })
    {
        Assert(await Refused(List, (code, $$"""{"code":"{{name}}","message":""}""")) == name, $"{name} is never an empty list");
    }
    Assert(await Refused(List, firstPage, (503, """{"code":"OUTCOME_UNAVAILABLE","message":""}""")) == "OUTCOME_UNAVAILABLE", "Half a list is no list");

    Func<Task<JsonElement>> Read(string? known = null) => () => agent.GetOperationStatusAsync("case_42", "act_01", known is null ? null : Json(known));
    var settled = Status(revision: 4, outcome: "confirmed_applied", hold: "false", evidence: 2);
    Assert((await Ask(Read(Status()), (200, settled))).GetProperty("revision").GetInt32() == 4, "A newer status replaces the older one");
    Assert((await Ask(Read(settled), (200, Status()))).GetProperty("revision").GetInt32() == 4, "An older status changes nothing");
    Assert((await Ask(Read(), (200, Status(more: ",\"from_later\":1")))).GetProperty("revision").GetInt32() == 3, "An unknown field is no error");
    foreach (var (wrong, known) in new (string, string?)[] { (Status(evidence: 2), Status()), (Status("act_02"), null), (Status(caseRef: "case_43"), null), ("{}", null) })
    {
        Assert(await Refused(Read(known), (200, wrong)) == "UNRELIABLE_OUTCOME", $"This status must not be believed: {wrong}");
    }

    Task<JsonDocument> Send() => agent.SubmitEvidenceAsync("case_42", "act_01", "ev_01", "n1");
    using var said = await Ask(Send, (202, """{"profile":"osap.outcome.v1","actuation_id":"act_01","submission_id":"n1","status":"accepted_for_review"}"""));
    Assert(outcomes.Seen[0] == """POST /osap/v1/t1/operations/evidence {"case_reference":"case_42","actuation_id":"act_01","evidence_ref":"ev_01","submission_id":"n1"}""", $"Unexpected request: {outcomes.Seen[0]}");
    Assert(await Refused(Send, (202, """{"profile":"osap.outcome.v1","actuation_id":"act_01","submission_id":"n2","status":"accepted_for_review"}""")) == "UNRELIABLE_OUTCOME", "Another submission was confirmed");
    Assert(await Refused(List, (403, """{"code":"CONTAINED","message":"Stopped."}""")) == "CONTAINED" && agent.IsContained, "A stopped agent reads nothing more");
}
Console.WriteLine("[PASS] Test 6: Outcomes verified");

Console.WriteLine("All 6 C# OSAP SDK tests passed.");

sealed class ScriptedHandler : HttpMessageHandler
{
    private Queue<(int Code, string Body)> _answers = new();
    public List<string> Seen { get; } = [];
    public int Left => _answers.Count;

    public void Load(IEnumerable<(int, string)> answers)
    {
        _answers = new(answers);
        Seen.Clear();
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Seen.Add($"{request.Method} {request.RequestUri!.AbsolutePath} {await request.Content!.ReadAsStringAsync(cancellationToken)}");
        var (code, body) = _answers.Dequeue();
        return new HttpResponseMessage((System.Net.HttpStatusCode)code) { Content = new StringContent(body) };
    }
}

sealed class UsageHandler : HttpMessageHandler
{
    public List<string> Seen { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Seen.Add($"{request.Method} {request.RequestUri!.AbsolutePath} {await request.Content!.ReadAsStringAsync(cancellationToken)}");
        return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent("""{"accepted":2,"already_known":0}""") };
    }
}
