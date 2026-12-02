# 🧪 AWS Permission Testing Then Foothold

**Rule 3 of 4** in the Cloud Detection set ([all rules](README.md)) · **Severity:** High

> **Catches:** A burst of DryRun or denied calls, then key pairs, Elastic IPs, instances or security groups created by the same identity

---

Agents test what a stolen key can do with `DryRun` calls (which answer "allowed" or "denied" without doing anything), then use what works. This rule waits for the second half: the same identity creating a key pair, an Elastic IP, instances, volumes or security groups within two hours of the test burst. A DryRun burst on its own is a hunt (Terraform plans do it); the chain is a detection.

<details>
<summary>📜 Show KQL (30 lines)</summary>

```kql
let Tests = AWSCloudTrail
    | where TimeGenerated > ago(3h)
    | where ErrorCode in ("Client.DryRunOperation", "Client.UnauthorizedOperation", "DryRunOperation", "UnauthorizedOperation")
    | summarize Calls = count(), Actions = dcount(EventName), Allowed = countif(ErrorCode has "DryRun"),
                Tested = make_set(EventName, 25), TestStart = min(TimeGenerated), TestEnd = max(TimeGenerated)
             by UserIdentityArn, SourceIpAddress, bin(TimeGenerated, 5m)
    | where Calls >= 10 and Actions >= 5
    | summarize TestStart = min(TestStart), TestEnd = max(TestEnd), TestCalls = sum(Calls), Allowed = sum(Allowed),
                Tested = make_set(Tested, 25), TestIPs = make_set(SourceIpAddress, 5)
             by UserIdentityArn;
let Foothold = AWSCloudTrail
    | where TimeGenerated > ago(3h)
    | where isempty(ErrorCode)
    | where EventName in ("CreateKeyPair", "ImportKeyPair", "AllocateAddress", "AssociateAddress", "RunInstances",
                          "CreateVolume", "ModifyVolume", "CreateSecurityGroup", "AuthorizeSecurityGroupIngress",
                          "ModifyInstanceAttribute", "CreateAccessKey", "CreateUser", "CreateLoginProfile")
    | extend Params = parse_json(RequestParameters)
    | summarize FootholdStart = min(TimeGenerated), FootholdEvents = make_set(EventName, 15), Kinds = dcount(EventName),
                InstanceTypes = make_set_if(tostring(Params.instanceType), isnotempty(Params.instanceType), 5),
                LargestVolumeGB = max(toint(Params.size)), FootholdIPs = make_set(SourceIpAddress, 5),
                Account = take_any(RecipientAccountId)
             by UserIdentityArn;
Tests
| join kind=inner Foothold on UserIdentityArn
| where FootholdStart between (TestStart .. (TestEnd + 2h))
| where Kinds >= 2
| extend MinutesToFoothold = datetime_diff("minute", FootholdStart, TestEnd),
         SourceIp = tostring(TestIPs[0])
| project TestStart, UserIdentityArn, SourceIp, TestCalls, Allowed, Tested, FootholdStart, MinutesToFoothold,
          FootholdEvents, InstanceTypes, LargestVolumeGB, FootholdIPs, Account
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | Cloud - AWS Permission Testing Then Foothold |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 3 hours |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | Account: `Name` = `UserIdentityArn` · IP: `Address` = `SourceIp` |
| 📋 Custom details | `Tested`, `FootholdEvents`, `InstanceTypes`, `LargestVolumeGB`, `MinutesToFoothold` |
| 🏷️ Alert name format | `Permission testing then foothold by {{UserIdentityArn}}` |
| 🗂️ Alert grouping | Group into one incident when **Account** matches, within 24 hours |

**🛠️ Tuning**
- Infrastructure-as-code pipelines can run DryRun checks and then deploy. Exclude their role ARNs by adding `| where UserIdentityArn !has "<pipeline-role>"` to both lets.
- Large instance types (GPU, `*.metal`) or very large volumes in `InstanceTypes` and `LargestVolumeGB` point to cryptomining.

**🚑 Response:** deactivate the identity's keys, terminate instances it launched, release its Elastic IPs and delete key pairs and security groups it created.

---

## 🧪 Lab Testing

Run 10+ EC2 calls with `--dry-run` across 5+ actions (`run-instances`, `create-volume`, `allocate-address`, `create-key-pair`, `create-security-group`), then create a key pair and allocate an Elastic IP for real. Delete both afterwards.

CloudTrail events reach Sentinel in about 15 minutes. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
