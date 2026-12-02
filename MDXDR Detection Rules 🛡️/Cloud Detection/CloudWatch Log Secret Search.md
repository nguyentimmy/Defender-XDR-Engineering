# 🔎 CloudWatch Log Secret Search

**Rule 4 of 4** in the Cloud Detection set ([all rules](README.md)) · **Severity:** High / Medium

> **Catches:** `FilterLogEvents` searching log groups for access keys, passwords or presigned URLs, or sweeping many log groups at the maximum limit

---

Attackers with a stolen key search CloudWatch log groups for more credentials: access key prefixes (`AKIA`), passwords, presigned S3 URLs and connection strings that applications logged by mistake. Agents tend to use the maximum result limit (1000) and sweep many log groups. Search terms for secrets are High; a broad sweep at the maximum limit is Medium.

<details>
<summary>📜 Show KQL (21 lines)</summary>

```kql
let SecretTerms = dynamic(["AKIA", "ASIA", "password", "passwd", "secret", "presigned", "X-Amz-Signature", "mongodb",
                           "postgres://", "mysql://", "BEGIN RSA", "api_key", "apikey", "token"]);
let Allowlist = dynamic([]);   // log tools and SIEM forwarders that call FilterLogEvents on purpose
AWSCloudTrail
| where TimeGenerated > ago(1h)
| where EventName in ("FilterLogEvents", "StartQuery")
| where UserIdentityArn !in (Allowlist)
| extend Params = parse_json(RequestParameters)
| extend Limit = toint(Params.limit),
         Pattern = tostring(coalesce(Params.filterPattern, Params.queryString)),
         LogGroup = tostring(coalesce(Params.logGroupName, Params.logGroupIdentifier, Params.logGroupNames))
| extend SecretSearch = Pattern has_any (SecretTerms) or Pattern has "s3://"
| summarize Calls = count(), LogGroups = dcount(LogGroup), SecretSearches = countif(SecretSearch),
            MaxLimitCalls = countif(Limit == 1000),
            Patterns = make_set_if(Pattern, isnotempty(Pattern), 20), SampleLogGroups = make_set(LogGroup, 10),
            FirstSeen = min(TimeGenerated), Account = take_any(RecipientAccountId)
         by UserIdentityArn, UserIdentityAccessKeyId, SourceIpAddress
| where SecretSearches > 0 or (MaxLimitCalls >= 20 and LogGroups >= 5)
| extend Severity = iff(SecretSearches > 0, "High", "Medium")
| project FirstSeen, Severity, UserIdentityArn, UserIdentityAccessKeyId, SourceIpAddress, Calls, SecretSearches,
          MaxLimitCalls, LogGroups, Patterns, SampleLogGroups, Account
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | Cloud - CloudWatch Log Secret Search |
| 🔴 Severity | High (overridden by the `Severity` column) |
| ⏱️ Run every / Lookup data from | 1 hour / 1 hour |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | Account: `Name` = `UserIdentityArn` · IP: `Address` = `SourceIpAddress` |
| 📋 Custom details | `Patterns`, `SampleLogGroups`, `UserIdentityAccessKeyId`, `Calls` |
| 🏷️ Alert name format | `CloudWatch log secret search by {{UserIdentityArn}}` |
| 🎚️ Severity column | `Severity` |
| 🗂️ Alert grouping | Group into one incident when **Account** matches, within 24 hours |

**🛠️ Tuning**
- Your trail must record CloudWatch Logs read calls. `FilterLogEvents` and `StartQuery` are read-only, so they disappear if you exclude read events.
- Engineers searching logs for "token" or "password" while debugging will match. Read `Patterns`: company names next to words like Invoice, Billing or Fund match what Datadog saw from attackers.
- Add log forwarders and SIEM collectors to `Allowlist`.

**🚑 Response:** deactivate the access key in `UserIdentityAccessKeyId`, then check whether the searched log groups actually contain secrets. If they do, rotate those secrets too and fix the logging.

---

## 🧪 Lab Testing

`aws logs filter-log-events --log-group-name <test group> --filter-pattern "AKIA" --limit 1000`

CloudTrail events reach Sentinel in about 15 minutes. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
