# 🧪 AWS DryRun Permission Testing

**Finds identities testing what an AWS key can do with bursts of DryRun and denied calls.**

---

## 🎯 Purpose

`DryRun` asks AWS "would this call be allowed?" without doing anything. Attackers and autonomous agents holding a stolen key fire dozens of them across many actions in a few minutes to map their permissions before they act. A burst of `UnauthorizedOperation` errors across many actions is the same thing done the noisy way.

Terraform plans, CDK diffs and some security tools also use DryRun, so this is a hunt. The detection rule **Cloud - AWS Permission Testing Then Foothold** alerts when a burst is followed by resources being created.

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | CloudTrail calls that came back `DryRunOperation` (allowed) or `UnauthorizedOperation` (denied) |
| 2️⃣ | Group by identity and source address in 5-minute windows |
| 3️⃣ | Keep bursts of 10+ calls across 5+ distinct actions |
| 4️⃣ | Flag whether the identity called `GetCallerIdentity` just before, the usual first call of a stolen key |
| 5️⃣ | Flag whether anything was created afterwards |

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (38 lines)</summary>

```kql
let Lookback = 14d;
let Allowlist = dynamic([]);   // IaC pipeline roles and security tools that dry-run on purpose
let Bursts = materialize(AWSCloudTrail
    | where TimeGenerated > ago(Lookback)
    | where ErrorCode in ("Client.DryRunOperation", "Client.UnauthorizedOperation", "DryRunOperation", "UnauthorizedOperation")
    | where not(UserIdentityArn has_any (Allowlist))
    | summarize Calls = count(), Actions = dcount(EventName), Allowed = countif(ErrorCode has "DryRun"),
                Denied = countif(ErrorCode has "Unauthorized"), Tested = make_set(EventName, 25),
                Agents = make_set(UserAgent, 5), Start = min(TimeGenerated), End = max(TimeGenerated)
             by UserIdentityArn, SourceIpAddress, Window = bin(TimeGenerated, 5m)
    | where Calls >= 10 and Actions >= 5);
let BurstIds = Bursts | distinct UserIdentityArn;
let IdentityChecks = AWSCloudTrail
    | where TimeGenerated > ago(Lookback)
    | where EventName == "GetCallerIdentity" and UserIdentityArn in (BurstIds)
    | join kind=inner (Bursts | project UserIdentityArn, SourceIpAddress, Window, Start) on UserIdentityArn
    | where TimeGenerated between ((Start - 30m) .. Start)
    | distinct UserIdentityArn, SourceIpAddress, Window
    | extend CheckedFirst = true;
let Created = AWSCloudTrail
    | where TimeGenerated > ago(Lookback)
    | where isempty(ErrorCode) and UserIdentityArn in (BurstIds)
    | where EventName startswith "Create" or EventName in ("RunInstances", "AllocateAddress", "ImportKeyPair",
                                                           "AuthorizeSecurityGroupIngress", "AttachUserPolicy", "PutUserPolicy")
    | join kind=inner (Bursts | project UserIdentityArn, SourceIpAddress, Window, End) on UserIdentityArn
    | where TimeGenerated between (End .. (End + 2h))
    | summarize CreatedAfter = make_set(EventName, 10) by UserIdentityArn, SourceIpAddress, Window;
Bursts
| lookup kind=leftouter IdentityChecks on UserIdentityArn, SourceIpAddress, Window
| lookup kind=leftouter Created on UserIdentityArn, SourceIpAddress, Window
| extend CheckedFirst = coalesce(CheckedFirst, false), CreatedCount = coalesce(array_length(CreatedAfter), 0)
| extend SevRank = case(CreatedCount > 0, 1, CheckedFirst, 2, 3)
| extend Severity = case(SevRank == 1, "🔴 High - Resources created after",
                         SevRank == 2, "🟠 Medium - Identity check then testing",
                         "🟡 Low - Testing only")
| sort by SevRank asc, Calls desc
| project Start, Severity, UserIdentityArn, SourceIpAddress, Calls, Actions, Allowed, Denied, Tested,
          CheckedFirst, CreatedAfter, Agents
```

</details>

---

## 🛠️ Tuning

- Add IaC roles (Terraform, CDK, CloudFormation pipelines) to `Allowlist` once you've confirmed them.
- `Agents` helps tell tools apart: Terraform and the AWS CLI name themselves in the user agent, and agents often use a Python SDK (`Boto3`, `botocore`).
- Denied-only bursts from an identity that normally works fine usually mean the key was stolen and the attacker is guessing.
