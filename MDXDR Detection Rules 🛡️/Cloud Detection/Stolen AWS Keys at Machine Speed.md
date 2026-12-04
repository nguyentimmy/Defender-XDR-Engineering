# ⚡ Stolen AWS Keys at Machine Speed

**Rule 2 of 5** in the Cloud Detection set ([all rules](README.md)) · **Severity:** High

> **Catches:** Several identities checked from one address, bulk EC2 user data reads, or a decrypted parameter followed by SSM SendCommand

---

Three things an agent with stolen keys does in its first minutes, each one too fast or too broad for a person:
- **Identity check sweep:** `GetCallerIdentity` for three or more identities from one outside address within 10 minutes. It's the first call almost every stolen key makes.
- **Bulk user data reads:** `DescribeInstanceAttribute` for `userData` on more than 20 instances in 10 minutes. User data often holds bootstrap secrets.
- **Decrypt then execute:** `GetParameter` with decryption, then SSM `SendCommand` from the same identity within a minute.

<details>
<summary>📜 Show KQL (33 lines)</summary>

```kql
let Allowlist = dynamic([]);   // CI/CD runners and security tools that check many identities on purpose
let External = AWSCloudTrail
    | where TimeGenerated > ago(1h)
    | where SourceIpAddress matches regex @"^\d+\.\d+\.\d+\.\d+$" and not(ipv4_is_private(SourceIpAddress))
    | where UserIdentityType != "AWSService"
    | where SourceIpAddress !in (Allowlist);
union isfuzzy=true
    (External
        | where EventName == "GetCallerIdentity" and UserIdentityType != "AssumedRole"
        | summarize Identities = dcount(UserIdentityArn), Accounts = dcount(RecipientAccountId),
                    Arns = make_set(UserIdentityArn, 10), Timestamp = min(TimeGenerated)
                 by SourceIpAddress, bin(TimeGenerated, 10m)
        | where Identities >= 3
        | project Timestamp, SourceIpAddress, Identity = tostring(Arns[0]), Signal = "Identity check sweep",
                  Detail = strcat(Identities, " identities in ", Accounts, " accounts: ", tostring(Arns))),
    (External
        | where EventName == "DescribeInstanceAttribute" and RequestParameters has "userData"
        | extend Instance = tostring(parse_json(RequestParameters).instanceId)
        | summarize Instances = dcount(Instance), Calls = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
                 by SourceIpAddress, UserIdentityArn, bin(TimeGenerated, 10m)
        | where Instances > 20
        | project Timestamp = First, SourceIpAddress, Identity = UserIdentityArn, Signal = "Bulk EC2 user data reads",
                  Detail = strcat(Instances, " instances, ", Calls, " calls in ", datetime_diff("millisecond", Last, First), " ms")),
    (External
        | where EventName == "GetParameter" and RequestParameters has "withDecryption" and RequestParameters has "true"
        | project DecryptTime = TimeGenerated, SourceIpAddress, UserIdentityArn
        | join kind=inner (External | where EventName == "SendCommand"
            | project SendTime = TimeGenerated, UserIdentityArn, Command = RequestParameters) on UserIdentityArn
        | where SendTime between (DecryptTime .. (DecryptTime + 1m))
        | summarize Timestamp = min(DecryptTime), Command = take_any(Command) by SourceIpAddress, UserIdentityArn
        | project Timestamp, SourceIpAddress, Identity = UserIdentityArn, Signal = "Decrypted parameter then SSM SendCommand",
                  Detail = substring(Command, 0, 300))
| order by Timestamp desc
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | Cloud - Stolen AWS Keys at Machine Speed |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 1 hour |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | IP: `Address` = `SourceIpAddress` · Account: `Name` = `Identity` |
| 📋 Custom details | `Signal`, `Detail` |
| 🏷️ Alert name format | `{{Signal}} from {{SourceIpAddress}}` |
| 🗂️ Alert grouping | Group into one incident when **IP** matches, within 24 hours |

**🛠️ Tuning**
- CI/CD runners and posture tools (Prowler, ScoutSuite, CSPM agents) can check many identities from one address. Add their egress IPs to `Allowlist`.
- Configuration management that reads user data in bulk (rare) will match the second signal. Allowlist its address rather than raising the threshold.

**🚑 Response:** deactivate the access keys behind each `Identity`, revoke role sessions, and check what else the address called. The identity check sweep often comes from a key set leaked in a repo or CI log, so find where the keys came from.

---

## 🧪 Lab Testing

Configure three test profiles and run `for p in a b c; do aws sts get-caller-identity --profile $p; done` from the same machine.

CloudTrail events reach Sentinel in about 15 minutes. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
