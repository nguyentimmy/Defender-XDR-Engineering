# ☁️ Cloud Attack Detection Rules

Four Microsoft Sentinel scheduled rules for stolen cloud credentials being used at machine speed, the way autonomous attack agents (ARTEX, CyberStrikeAI and others) and human operators with scripts work once they hold an AWS key. Each one has a low false-positive rate in a normal environment, so a hit needs action. Noisier cloud behaviors live in **MDXDR Threat Hunts 🔍 / Cloud Hunts**.

| # | Rule | Severity | Catches |
|---|------|----------|---------|
| 1 | 🪪 EC2 Instance Role Used Outside AWS | High / Medium | An instance role's credentials called AWS from a new public address the role has never used |
| 2 | ⚡ Stolen AWS Keys at Machine Speed | High | Several identities checked from one address, bulk EC2 user data reads, or a decrypted parameter followed by SSM SendCommand |
| 3 | 🧪 AWS Permission Testing Then Foothold | High | A burst of DryRun or denied calls, then key pairs, Elastic IPs, instances or security groups created by the same identity |
| 4 | 🔎 CloudWatch Log Secret Search | High / Medium | `FilterLogEvents` searching log groups for access keys, passwords or presigned URLs, or sweeping many log groups at the maximum limit |

They're adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT), based on intrusions Elastic and Datadog traced to agentic frameworks with stolen AWS keys.

> ⚠️ **Data lake note:** all four rules read **read-only CloudTrail calls** (`GetCallerIdentity`, `DescribeInstanceAttribute`, `GetParameter`, `GetSecretValue`, `FilterLogEvents`, DryRun calls). If you move read-only CloudTrail events to the data lake, keep these event names in the analytics tier or the rules stop firing.

---

## 1. 🪪 EC2 Instance Role Used Outside AWS

An EC2 instance role's session is named after its instance ID (`.../i-0abc123...`). The instance itself always calls AWS from the same address (its public IP, Elastic IP or NAT gateway). When the same role session shows up from a new public address, someone copied the credentials off the instance, usually through SSRF to the metadata service or a compromised host. High when the outside caller reads secrets, parameters or runs commands.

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

## 2. ⚡ Stolen AWS Keys at Machine Speed

Three things an agent with stolen keys does in its first minutes, each one too fast or too broad for a person:
- **Identity check sweep:** `GetCallerIdentity` for three or more identities from one outside address within 10 minutes. It's the first call almost every stolen key makes.
- **Bulk user data reads:** `DescribeInstanceAttribute` for `userData` on more than 20 instances in 10 minutes. User data often holds bootstrap secrets.
- **Decrypt then execute:** `GetParameter` with decryption, then SSM `SendCommand` from the same identity within a minute.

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

## 3. 🧪 AWS Permission Testing Then Foothold

Agents test what a stolen key can do with `DryRun` calls (which answer "allowed" or "denied" without doing anything), then use what works. This rule waits for the second half: the same identity creating a key pair, an Elastic IP, instances, volumes or security groups within two hours of the test burst. A DryRun burst on its own is a hunt (Terraform plans do it); the chain is a detection.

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

## 4. 🔎 CloudWatch Log Secret Search

Attackers with a stolen key search CloudWatch log groups for more credentials: access key prefixes (`AKIA`), passwords, presigned S3 URLs and connection strings that applications logged by mistake. Agents tend to use the maximum result limit (1000) and sweep many log groups. Search terms for secrets are High; a broad sweep at the maximum limit is Medium.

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

## 🛠️ Creating the Rules

Go to **Microsoft Sentinel > Configuration > Analytics > Create > Scheduled query rule** in the Defender portal. Enter the name and severity from the rule's settings, paste the query, map entities, add custom details, the alert name format and (for rules 1 and 4) the severity column, set the schedule and threshold, turn on incident creation and alert grouping, then **Review + create**.

All four need the **AWS S3** data connector (`AWSCloudTrail`) with management read events turned on in the trail.

---

## 🧪 Testing

Use a test AWS account and a test IAM user, never production keys.

| Rule | How to trigger it |
|------|-------------------|
| 🪪 1 | On a test EC2 instance with a role, copy the role credentials from `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` to your laptop, export them and run `aws sts get-caller-identity` and `aws ssm get-parameter --name test`. The instance must have made AWS calls from its own address in the last 14 days. |
| ⚡ 2 | Configure three test profiles and run `for p in a b c; do aws sts get-caller-identity --profile $p; done` from the same machine. |
| 🧪 3 | Run 10+ EC2 calls with `--dry-run` across 5+ actions (`run-instances`, `create-volume`, `allocate-address`, `create-key-pair`, `create-security-group`), then create a key pair and allocate an Elastic IP for real. Delete both afterwards. |
| 🔎 4 | `aws logs filter-log-events --log-group-name <test group> --filter-pattern "AKIA" --limit 1000` |

CloudTrail events reach Sentinel in about 15 minutes. Run each query by hand first, then wait for the next scheduled run.
