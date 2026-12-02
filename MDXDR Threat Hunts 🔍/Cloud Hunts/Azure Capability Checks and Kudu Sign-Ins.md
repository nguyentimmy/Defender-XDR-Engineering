# 🧰 Azure Capability Checks and Kudu Sign-Ins

**Finds callers testing what they can do in Azure: throwaway blob writes, deployment validation sweeps, and App Service publishing sign-ins from new addresses.**

---

## 🎯 Purpose

Agents with Azure credentials check their capabilities before acting, the same way they use DryRun in AWS:
- **Write-and-delete blob tests:** write a blob and delete it within two seconds to prove write access to a storage account.
- **Deployment validation sweeps:** call `deployments/validate` repeatedly across resource groups to see what they could deploy, without deploying anything.
- **Kudu and FTP sign-ins:** use App Service publishing credentials to reach the Kudu console (a shell on the web app) from an address never seen before.

Backup and deployment tools do the first two legitimately, so start with callers you can't name.

---

## 🔍 Detection logic

| Signal | Source | Logic |
| --- | --- | --- |
| 🧪 Blob write test | `StorageBlobLogs` | Same caller writes and deletes the same blob within 2 seconds |
| 📐 Validation sweep | `AzureActivity` | 5+ `deployments/validate` calls by one caller in a minute |
| 🖥️ New Kudu or FTP address | `AppServiceAuditLogs` | Publishing sign-in from an address not seen for that app in the last 90 days |

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (32 lines)</summary>

```kql
let Lookback = 14d;
let Writes = StorageBlobLogs
    | where TimeGenerated > ago(Lookback)
    | where OperationName in ("PutBlob", "PutBlockList") and StatusCode in (200, 201)
    | project WriteTime = TimeGenerated, AccountName, ObjectKey, CallerIpAddress, WriteAgent = UserAgentHeader;
let KnownKudu = AppServiceAuditLogs
    | where TimeGenerated between (ago(90d) .. ago(Lookback))
    | distinct _ResourceId, UserAddress;
union isfuzzy=true
    (StorageBlobLogs
        | where TimeGenerated > ago(Lookback)
        | where OperationName == "DeleteBlob" and StatusCode in (200, 202)
        | project DeleteTime = TimeGenerated, AccountName, ObjectKey, CallerIpAddress
        | join kind=inner Writes on AccountName, ObjectKey, CallerIpAddress
        | where DeleteTime between (WriteTime .. (WriteTime + 2s))
        | summarize Count = count(), Targets = make_set(AccountName, 10), Agents = make_set(WriteAgent, 5),
                    Start = min(WriteTime) by Source = CallerIpAddress
        | project Start, Signal = "🧪 Blob write test", Caller = "", Source, Count, Targets, Agents),
    (AzureActivity
        | where TimeGenerated > ago(Lookback)
        | where OperationNameValue =~ "Microsoft.Resources/deployments/validate/action"
        | summarize Count = count(), Targets = make_set(ResourceGroup, 10), Start = min(TimeGenerated)
                 by Caller, Source = CallerIpAddress, bin(TimeGenerated, 1m)
        | where Count >= 5
        | project Start, Signal = "📐 Validation sweep", Caller, Source, Count, Targets, Agents = dynamic([])),
    (AppServiceAuditLogs
        | where TimeGenerated > ago(Lookback)
        | join kind=leftanti KnownKudu on _ResourceId, UserAddress
        | summarize Count = count(), Targets = make_set(_ResourceId, 5), Agents = make_set(Protocol, 3),
                    Start = min(TimeGenerated) by Caller = User, Source = UserAddress
        | project Start, Signal = "🖥️ New Kudu or FTP address", Caller, Source, Count, Targets, Agents)
| sort by Start desc
```

</details>

---

## 🛠️ Tuning

- Each signal needs its own log source: storage account diagnostic settings (`StorageBlobLogs`), the Azure Activity connector, and App Service diagnostic settings with **AppServiceAuditLogs**. Missing sources are skipped.
- Backup agents, health probes and some SDKs write test blobs. Check `Agents` and add known sources to a filter.
- A Kudu sign-in from a new address soon after a deployment validation sweep by the same person is the strongest combination.
