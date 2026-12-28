# Open Safe Agent Protocol — C# / .NET SDK (`OpenSafeAgentProtocol.Sdk`)

Zero-dependency **.NET / C# SDK** for making any Support or SRE AI agent built with **Microsoft Agent Framework**, **Semantic Kernel**, **Azure Functions**, or **ASP.NET Core** **OSAP v1.3 Level 2/3 compliant**.

## Install

```sh
dotnet add package OpenSafeAgentProtocol.Sdk
```

Needs .NET 9 or newer. The package: [`OpenSafeAgentProtocol.Sdk`](https://www.nuget.org/packages/OpenSafeAgentProtocol.Sdk) at NuGet.

## Features
* **Zero third-party dependencies** — pure `System.Text.Json`, `System.Security.Cryptography`, and `System.Net.Http`.
* **Cross-language SHA-256 parity** — `OsapManifest.ComputeFingerprint()` matches `python-sdk` and `typescript-sdk` byte-for-byte.
* **Per-agent authentication** — OIDC workload Bearer token (Entra Managed Identity / FIC), revocable per-agent Bearer token, or timed per-agent HMAC-SHA256 + timestamp + replay nonce.
* **9 agent-side wire operations** — `AcquireLeaseAsync`, `ReleaseLeaseAsync`, `SubmitFindingAsync` (by `caseReference` or `targetResource`), `ProposeActionAsync`, `GetPermitStatusAsync`, `ReportDoneAsync`, `ReportUsageAsync`, `HandoffCapsuleAsync`, and `GetTrustReceiptAsync`.
* **Fail-safe error handling** — typed `OsapContainedException` (auto-halts client on `403 CONTAINED`), `OsapStaleFenceException`, `OsapLockConflictException`, and `OsapRawShellForbiddenException`.

## Quickstart

```csharp
using OpenSafeAgentProtocol.Sdk;

var manifest = OsapManifest.Create(
    agentId: "contoso.orders-sre",
    agentName: "orders-sre-analyst",
    vendor: "Contoso Cloud SRE",
    provider: "microsoft_foundry",
    agentVersion: "1.0.0",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod",
    authMode: "entra_federated",
    allowedResources: ["orders-*"],
    capabilities: ["apps.probe_health", "apps.restart_revision"]
);

using var client = new OsapClient(
    baseUrl: "https://control-plane.example.com",
    tenantId: "tenant_example",
    agentKey: "orders-sre-analyst",
    hmacSecret: Environment.GetEnvironmentVariable("OSAP_AGENT_SECRET")!
);

var result = await client.ProposeActionAsync(new OsapActionProposal
{
    AgentKey = "orders-sre-analyst",
    Capability = "apps.restart_revision",
    TargetResource = "orders-api",
    Arguments = new Dictionary<string, object?> { ["app_name"] = "orders-api" },
    Rationale = "HTTP 503 worker_pool_wedged confirmed by live runner probe.",
    RollbackPlan = "Shift 100% traffic to prior healthy revision via rollback token.",
    CaseReference = "INC0091201"
});
```

## Make One Approved Change Yourself (v1.1)

With a permit, your agent makes an approved change with its own tools. It has no write access before the approval and none afterwards.

```csharp
var permitId = result.RootElement.GetProperty("permit_id").GetString()!;
using var status = await client.GetPermitStatusAsync(permitId, waitSeconds: 20);   // repeat until it is open
if (OsapClient.MayChangeNow(status.RootElement))
{
    // Make exactly the approved change here, and only until "until".
    await client.ReportDoneAsync(permitId, "Restarted it.");                       // the access closes at once
}
```

## Say How Much Your Agent Used (v1.2)

Optional. It lets a company follow all its agents and set a limit. The records hold numbers only, never prompts or answers.

```csharp
using var saved = await client.ReportUsageAsync(
[
    new() { Id = "call-7f3a", At = DateTimeOffset.UtcNow, Model = "example-model", TokensIn = 5200, TokensOut = 900, TokensCached = 4000 },
    new() { Id = "job-1042", At = DateTimeOffset.UtcNow, WorkSeconds = 640, Investigations = 1 },
]);   // {"accepted": 2, "already_known": 0}
```

Give each record an ID of your own. After an error or a timeout, send the same records again: each ID counts once. If your agent runs in the customer's cloud, OpenTelemetry is the better way, because the customer can check those numbers. See [OSAP v1.2](https://github.com/OpenSafeAgentProtocol/specification/blob/main/spec/OSAP-v1.2.md).

## Did My Change Happen? (v1.3)

Optional. You asked for a change and lost the answer, or you take a case over from another agent. Read what is known before you change anything:

```csharp
foreach (var change in await client.ListOpenOperationsAsync("case_42")) // after a lost answer: includeResolved: true
{
    Console.WriteLine($"{change.GetProperty("actuation_id")} {change.GetProperty("execution_outcome")}"); // act_01 unknown
}

var status = await client.GetOperationStatusAsync("case_42", "act_01");
status = await client.GetOperationStatusAsync("case_42", "act_01", known: status); // later: never goes back to an older answer

// Point to evidence, with a reference that the control plane gave you. It settles nothing.
using var saved = await client.SubmitEvidenceAsync("case_42", "act_01", evidenceRef: "ev_01", submissionId: "my-note-1");
```

- **An error never means that nothing is open.** The list follows every page. It throws when a page fails or does not name the profile `osap.outcome.v1`. Then make no conflicting change.
- **No answer permits a retry.** While the outcome is open, wait and read again. This SDK has no function that says you may send a change again.
- An older status never replaces a newer one. The same revision with other content throws.

No control plane has implemented this part yet, and interoperability is not tested. See [OSAP v1.3](https://github.com/OpenSafeAgentProtocol/specification/blob/main/spec/OSAP-v1.3.md).

## Build & Test

```bash
dotnet build src/OpenSafeAgentProtocol.Sdk/OpenSafeAgentProtocol.Sdk.csproj
dotnet run --project tests/OpenSafeAgentProtocol.Sdk.Tests/OpenSafeAgentProtocol.Sdk.Tests.csproj
```

## License

[MITNC-1.0](LICENSE): MIT-style rights for everyone except Anthropic, PBC and its affiliates, as the license defines them. It is source-available and not an OSI-approved open source license. Copies that were released under Apache 2.0 before, such as version 1.3.0 of the SDKs, stay under Apache 2.0.
