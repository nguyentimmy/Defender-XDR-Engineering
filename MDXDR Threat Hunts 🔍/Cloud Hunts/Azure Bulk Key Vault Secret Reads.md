# 🗝️ Azure Bulk Key Vault Secret Reads

**Finds one identity reading many secrets across several Key Vaults in a short window.**

---

## 🎯 Purpose

Once an attacker or agent holds an app's or user's token, Key Vault is one of the first places it goes: every secret it can read is another set of credentials. A person reads one or two secrets at a time. An agent enumerates vaults and pulls everything it's allowed to.

Deployment pipelines and apps that load all their config at startup also read many secrets at once, so start with identities you can't name and addresses outside your network. Once you've built an allowlist from this hunt, it can be promoted to a detection.

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | `SecretGet` operations from Key Vault diagnostic logs |
| 2️⃣ | Group by caller (app ID, object ID or UPN) in 15-minute windows |
| 3️⃣ | Keep 20+ reads across 3+ vaults |
| 4️⃣ | Flag callers that have never read secrets in the previous 30 days |

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (27 lines)</summary>

```kql
let Lookback = 7d;
let Allowlist = dynamic([]);   // app IDs and object IDs of pipelines and apps that bulk-read on purpose
let Reads = AzureDiagnostics
    | where TimeGenerated > ago(Lookback + 30d)
    | where ResourceProvider == "MICROSOFT.KEYVAULT" and OperationName == "SecretGet"
    | extend Caller = coalesce(column_ifexists("identity_claim_appid_g", ""),
                               column_ifexists("identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier_g", ""),
                               column_ifexists("identity_claim_upn_s", ""), "unknown"),
             Upn = column_ifexists("identity_claim_upn_s", ""),
             Ip = column_ifexists("CallerIPAddress", ""),
             Secret = tostring(split(column_ifexists("id_s", ""), "/")[4])
    | where Caller !in (Allowlist);
let Seen = Reads
    | where TimeGenerated between (ago(Lookback + 30d) .. ago(Lookback))
    | distinct Caller;
Reads
| where TimeGenerated > ago(Lookback)
| summarize SecretGets = count(), Vaults = dcount(Resource), Secrets = dcount(Secret),
            VaultList = make_set(Resource, 10), SecretSample = make_set(Secret, 15), IPs = make_set(Ip, 10),
            Upn = take_any(Upn), Start = min(TimeGenerated)
         by Caller, Window = bin(TimeGenerated, 15m)
| where SecretGets >= 20 and Vaults >= 3
| join kind=leftouter (Seen | extend Known = true) on Caller
| extend NewCaller = isnull(Known)
| extend Severity = iff(NewCaller, "🟠 High - Caller never read secrets before", "🟡 Medium - Known caller, unusual volume")
| sort by Severity asc, SecretGets desc
| project Start, Severity, Caller, Upn, SecretGets, Secrets, Vaults, VaultList, SecretSample, IPs, NewCaller
```

</details>

---

## 🛠️ Tuning

- Needs Key Vault diagnostic settings sending **AuditEvent** logs to the workspace. Vaults sending to the resource-specific `AZKVAuditLogs` table need the query pointed there instead.
- Look up `Caller` in Entra ID (Enterprise applications or Users). Pipelines and known apps go in `Allowlist`.
- Reads from IP addresses outside your network or Azure datacenters deserve the closest look.
