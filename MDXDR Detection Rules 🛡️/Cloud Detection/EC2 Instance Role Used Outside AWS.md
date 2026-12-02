# 🪪 EC2 Instance Role Used Outside AWS

**Rule 1 of 4** in the Cloud Detection set ([all rules](README.md)) · **Severity:** High / Medium

> **Catches:** An instance role's credentials called AWS from a new public address the role has never used

---

An EC2 instance role's session is named after its instance ID (`.../i-0abc123...`). The instance itself always calls AWS from the same address (its public IP, Elastic IP or NAT gateway). When the same role session shows up from a new public address, someone copied the credentials off the instance, usually through SSRF to the metadata service or a compromised host. High when the outside caller reads secrets, parameters or runs commands.

<details>
<summary>📜 Show KQL (27 lines)</summary>

```kql
let YourEgress = dynamic([]);   // NAT gateway and Elastic IP addresses your instances call AWS from
let Recent = 1h;
let Sensitive = dynamic(["GetSecretValue", "GetSessionToken", "GetParameter", "GetParameters", "GetParametersByPath",
                         "SendCommand", "DescribeInstanceAttribute", "CreateAccessKey", "AssumeRole", "ListBuckets"]);
let RoleCalls = AWSCloudTrail
    | where TimeGenerated > ago(14d)
    | where UserIdentityType == "AssumedRole"
    | where UserIdentityArn matches regex @"/i-[0-9a-f]{8,17}$"
    | where SourceIpAddress matches regex @"^\d+\.\d+\.\d+\.\d+$" and not(ipv4_is_private(SourceIpAddress));
let Known = RoleCalls
    | where TimeGenerated < ago(Recent)
    | distinct UserIdentityArn, SourceIpAddress;
RoleCalls
| where TimeGenerated > ago(Recent)
| where SourceIpAddress !in (YourEgress)
| join kind=leftanti Known on UserIdentityArn, SourceIpAddress
| join kind=inner (RoleCalls | summarize RoleAddresses = dcount(SourceIpAddress) by UserIdentityArn | where RoleAddresses > 1) on UserIdentityArn
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Calls = count(),
            SensitiveCalls = countif(EventName in (Sensitive)),
            Events = make_set(EventName, 20), UserAgents = make_set(UserAgent, 5),
            Account = take_any(RecipientAccountId), Region = take_any(AWSRegion)
         by UserIdentityArn, SourceIpAddress
| extend Role = extract(@"assumed-role/([^/]+)/", 1, UserIdentityArn),
         Instance = extract(@"/(i-[0-9a-f]+)$", 1, UserIdentityArn)
| extend Severity = iff(SensitiveCalls > 0, "High", "Medium")
| project FirstSeen, Severity, Role, Instance, SourceIpAddress, Calls, SensitiveCalls, Events, UserAgents,
          Account, Region, UserIdentityArn, LastSeen
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | Cloud - EC2 Instance Role Used Outside AWS |
| 🔴 Severity | High (overridden by the `Severity` column) |
| ⏱️ Run every / Lookup data from | 1 hour / 14 days |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | IP: `Address` = `SourceIpAddress` · Cloud application: `Name` = `Role` · Host: `HostName` = `Instance` |
| 📋 Custom details | `Events`, `SensitiveCalls`, `UserAgents`, `Account`, `UserIdentityArn` |
| 🏷️ Alert name format | `Instance role {{Role}} used from {{SourceIpAddress}}` |
| 🎚️ Severity column | `Severity` |
| 🗂️ Alert grouping | Group into one incident when **IP** or **Cloud application** matches, within 24 hours |

**🛠️ Tuning**
- Add your NAT gateway and Elastic IP addresses to `YourEgress`.
- An instance whose public IP changes (stop and start without an Elastic IP) shows up once from the new address. If it only made routine calls, it lands as Medium. Give those instances an Elastic IP or add them to `YourEgress`.
- A role needs at least two addresses in 14 days to match, so new instances don't alert on their first hour.

**🚑 Response:** revoke the role's active sessions (IAM console > Roles > Revoke active sessions), check the instance for SSRF or compromise, and look at what the outside address did with `UserIdentityArn` in CloudTrail.

---

## 🧪 Lab Testing

On a test EC2 instance with a role, copy the role credentials from `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` to your laptop, export them and run `aws sts get-caller-identity` and `aws ssm get-parameter --name test`. The instance must have made AWS calls from its own address in the last 14 days.

CloudTrail events reach Sentinel in about 15 minutes. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
