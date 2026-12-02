# 🎟️ Azure App Token Sprawl

**Finds an application suddenly requesting tokens for many different resources within minutes.**

---

## 🎯 Purpose

Most applications talk to one or two APIs: Microsoft Graph, or Azure Resource Manager, or a storage account. An attacker or agent holding an app's secret or certificate tries every API it can reach (Graph, ARM, Key Vault, Storage, SQL and more) to find out what the app can do.

This hunt compares each service principal's last 14 days with the 30 days before, and only shows apps that have never touched 3+ resources in one 15-minute window before.

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | Successful service principal sign-ins from the last 14 days |
| 2️⃣ | Count distinct resources per app in 15-minute windows |
| 3️⃣ | Keep windows with 3+ resources |
| 4️⃣ | Drop apps that did the same in the 30 days before |

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (21 lines)</summary>

```kql
let Recent = 14d;
let Baseline = 30d;
let Allowlist = dynamic([]);   // service principal IDs of multi-resource apps (backup, CSPM, automation)
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(Recent)
| where ResultType == "0"
| where ServicePrincipalId !in (Allowlist)
| summarize Resources = dcount(ResourceDisplayName), ResourceList = make_set(ResourceDisplayName, 20),
            Sources = make_set(IPAddress, 10), Locations = make_set(Location, 5), Start = min(TimeGenerated)
         by ServicePrincipalName, ServicePrincipalId, AppId, Window = bin(TimeGenerated, 15m)
| where Resources >= 3
| join kind=leftanti (
    AADServicePrincipalSignInLogs
    | where TimeGenerated between (ago(Recent + Baseline) .. ago(Recent)) and ResultType == "0"
    | summarize HistoricResources = dcount(ResourceDisplayName) by ServicePrincipalId, bin(TimeGenerated, 15m)
    | where HistoricResources >= 3
    | distinct ServicePrincipalId
) on ServicePrincipalId
| extend Severity = iff(Resources >= 5, "🟠 High - 5+ resources", "🟡 Medium - 3-4 resources")
| sort by Resources desc
| project Start, Severity, ServicePrincipalName, AppId, Resources, ResourceList, Sources, Locations
```

</details>

---

## 🛠️ Tuning

- New apps and apps that just got new permissions look like this once. Check the app's audit log for recent permission grants.
- Sign-ins from addresses outside your network or from unexpected countries (`Sources`, `Locations`) are the strongest follow-up signal.
- Pairs with the **App & Service Principal Abuse** panel in the AI Autonomous Threats Hunts workbook.
