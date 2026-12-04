# 🗄️ ARTEX Task Archive Written to S3

**Rule 5 of 5** in the Cloud Detection set ([all rules](README.md)) · **Severity:** High

> **Catches:** ARTEX saving its task archives to one of your S3 buckets

---

ARTEX can store each finished task (findings, recorded traffic, command output) in S3 under the fixed prefix `artex/tasks/task-`. If that prefix shows up in your account, someone is running ARTEX with your AWS credentials: an insider, a tester you didn't know about, or an intruder using a stolen key to store their loot in your own bucket.

<details>
<summary>📜 Show KQL (12 lines)</summary>

```kql
let Allowlist = dynamic([]);   // buckets used by your own authorized ARTEX testing
AWSCloudTrail
| where TimeGenerated > ago(1h)
| where EventName in ("PutObject", "CreateMultipartUpload", "CompleteMultipartUpload")
| extend Params = parse_json(RequestParameters)
| extend Bucket = tostring(Params.bucketName), Key = tostring(Params.key)
| where Key startswith "artex/tasks/task-"
| where Bucket !in (Allowlist)
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Uploads = count(),
            Objects = dcount(Key), SampleKeys = make_set(Key, 10)
         by Bucket, Identity = UserIdentityArn, SourceIpAddress, UserAgent, AWSRegion
| project FirstSeen, LastSeen, Bucket, Identity, SourceIpAddress, Uploads, Objects, SampleKeys, UserAgent, AWSRegion
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | Cloud - ARTEX Task Archive Written to S3 |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 1 hour |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | IP: `Address` = `SourceIpAddress` · Account: `Name` = `Identity` |
| 📋 Custom details | `Bucket`, `Objects`, `SampleKeys` |
| 🏷️ Alert name format | `ARTEX task archive written to {{Bucket}}` |
| 🗂️ Alert grouping | Group into one incident when **Account** matches, within 24 hours |

**🛠️ Tuning**

- ⚠️ `PutObject` is an **S3 data event**, which CloudTrail doesn't log by default. Turn on S3 data events (write only is enough) for the buckets you care about, or the rule never fires. Data events cost extra, so scope them to sensitive buckets if needed.
- If your own team runs ARTEX with S3 archiving, add that bucket to `Allowlist`.

**🚑 Response:** deactivate the access keys behind `Identity`, download the archived tasks to see what was targeted, then check the identity's other CloudTrail activity with **Stolen AWS Keys at Machine Speed** and **AWS Permission Testing Then Foothold**.

---

## 🧪 Lab Testing

With S3 data events on for a lab bucket:
```bash
echo test > archive.tar.gz && aws s3 cp archive.tar.gz s3://<lab-bucket>/artex/tasks/task-test/archive.tar.gz
```

CloudTrail events reach Sentinel in about 15 minutes. Run each query by hand first, then wait for the next scheduled run.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
