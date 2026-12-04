# ☁️ Cloud Attack Detection Rules

Five Microsoft Sentinel scheduled rules for stolen cloud credentials being used at machine speed, the way autonomous attack agents (ARTEX, CyberStrikeAI and others) and human operators with scripts work once they hold an AWS key. Each one has a low false-positive rate in a normal environment, so a hit needs action. Noisier cloud behaviors live in **MDXDR Threat Hunts 🔍 / Cloud Hunts**.

| # | Rule | Severity | Catches |
|---|------|----------|---------|
| 1 | [🪪 EC2 Instance Role Used Outside AWS](EC2%20Instance%20Role%20Used%20Outside%20AWS.md) | High / Medium | An instance role's credentials called AWS from a new public address the role has never used |
| 2 | [⚡ Stolen AWS Keys at Machine Speed](Stolen%20AWS%20Keys%20at%20Machine%20Speed.md) | High | Several identities checked from one address, bulk EC2 user data reads, or a decrypted parameter followed by SSM SendCommand |
| 3 | [🧪 AWS Permission Testing Then Foothold](AWS%20Permission%20Testing%20Then%20Foothold.md) | High | A burst of DryRun or denied calls, then key pairs, Elastic IPs, instances or security groups created by the same identity |
| 4 | [🔎 CloudWatch Log Secret Search](CloudWatch%20Log%20Secret%20Search.md) | High / Medium | `FilterLogEvents` searching log groups for access keys, passwords or presigned URLs, or sweeping many log groups at the maximum limit |
| 5 | [🗄️ ARTEX Task Archive Written to S3](ARTEX%20Task%20Archive%20Written%20to%20S3.md) | High | ARTEX saving task archives under `artex/tasks/task-` in one of your S3 buckets |

They're adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT), based on intrusions Elastic and Datadog traced to agentic frameworks with stolen AWS keys.

> ⚠️ **Data lake note:** rules 1 to 4 read **read-only CloudTrail calls** (`GetCallerIdentity`, `DescribeInstanceAttribute`, `GetParameter`, `GetSecretValue`, `FilterLogEvents`, DryRun calls). If you move read-only CloudTrail events to the data lake, keep these event names in the analytics tier or the rules stop firing.

Each rule has its own file with the query, rule settings, tuning and lab testing steps.

---

## 🛠️ Creating the Rules

Go to **Microsoft Sentinel > Configuration > Analytics > Create > Scheduled query rule** in the Defender portal. Enter the name and severity from the rule's settings, paste the query, map entities, add custom details, the alert name format and (for rules 1 and 4) the severity column, set the schedule and threshold, turn on incident creation and alert grouping, then **Review + create**.

All five need the **AWS S3** data connector (`AWSCloudTrail`) with management read events turned on in the trail. Rule 5 also needs **S3 data events** (write) for the buckets you want covered.
