# 📡 Azure Scripted Graph Bursts

**Finds applications calling Microsoft Graph with scripted HTTP clients at high volume or with many denied requests.**

---

## 🎯 Purpose

An agent with an app's token enumerates the tenant through Microsoft Graph: users, groups, mailboxes, files, app registrations. It does it with a script, so the user agent is a raw HTTP library (`python-requests`, `urllib`, `curl`) instead of an SDK or a Microsoft service, and it hits many endpoints fast. When the app lacks permissions, the burst is mostly 401s and 403s.

Backup, sync and monitoring apps also call Graph all day, so this is a hunt, not a detection.

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | Graph requests made by service principals |
| 2️⃣ | User agent is a raw scripting client or names an attack framework |
| 3️⃣ | Group per app, user agent and hour |
| 4️⃣ | Keep 100+ requests or 20+ denials |

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (19 lines)</summary>

```kql
let Lookback = 14d;
let Allowlist = dynamic([]);   // app IDs of known automation that uses scripted clients
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(Lookback)
| where isnotempty(ServicePrincipalId)
| where AppId !in (Allowlist)
| where UserAgent has_any ("urllib", "python-requests", "aiohttp", "httpx", "Go-http-client", "okhttp", "artex")
    or UserAgent startswith "curl/" or UserAgent startswith "azure-toolkit/"
| extend Endpoint = tostring(split(RequestUri, "?")[0])
| summarize Requests = count(), Denied = countif(ResponseStatusCode in (401, 403)),
            Endpoints = dcount(Endpoint), SampleEndpoints = make_set(Endpoint, 15),
            IPs = make_set(IPAddress, 10), Start = min(TimeGenerated)
         by AppId, ServicePrincipalId, UserAgent, Hour = bin(TimeGenerated, 1h)
| where Requests >= 100 or Denied >= 20
| extend Severity = case(UserAgent has "artex", "🔴 Critical - Attack framework user agent",
                         Denied >= 20, "🟠 High - Many denied requests",
                         "🟡 Medium - Scripted volume")
| sort by Severity asc, Requests desc
| project Start, Severity, AppId, UserAgent, Requests, Denied, Endpoints, SampleEndpoints, IPs, ServicePrincipalId
```

</details>

---

## 🛠️ Tuning

- Needs **Microsoft Graph activity logs** sent to the workspace (Entra ID diagnostic settings). Graph reads aren't in the Entra audit log.
- Look up `AppId` under Enterprise applications. Known automation goes in `Allowlist`.
- Endpoints like `/users`, `/groups`, `/applications`, `/servicePrincipals` and `/me/messages` in `SampleEndpoints` point to tenant enumeration or mail access.
