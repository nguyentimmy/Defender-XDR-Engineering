# ⏱️ Fixed-Rhythm Password Spray

**Rule 19 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High / Medium

> **Catches:** One address failing sign-ins for many users at a steady, machine-timed pace

---

From panel 20. A person typing passwords, or a botnet spread over many addresses, is irregular. An agent or script spraying from one address fires at a fixed interval, often a second or two apart. This rule measures how steady the gaps between failed sign-ins are: the spread of the gaps divided by the average gap (`Rhythm`). The closer to 0, the more mechanical.

| Rhythm | Pattern | Severity |
| --- | --- | --- |
| 0.2 or less | Machine rhythm | High |
| 0.2 to 0.5 | Scripted rhythm | Medium |

<details>
<summary>📜 Show KQL (24 lines)</summary>

```kql
let MinAttempts = 20;
let MinUsers = 5;
let Allowlist = dynamic([]);   // corporate egress IPs, approved testing IPs
let FailCodes = dynamic(["50126", "50034", "50053", "50055", "50057"]);
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1h)
| extend ResultType = tostring(ResultType)
| where ResultType in (FailCodes)
| where isnotempty(IPAddress) and IPAddress !in (Allowlist)
| project TimeGenerated, IPAddress, UserPrincipalName, UserAgent, AppDisplayName, ResultType
| sort by IPAddress asc, TimeGenerated asc
| extend GapSec = iff(prev(IPAddress) == IPAddress, datetime_diff("millisecond", TimeGenerated, prev(TimeGenerated)) / 1000.0, real(null))
| summarize Attempts = count(), Users = dcount(UserPrincipalName), AvgGapSec = round(avg(GapSec), 2),
            GapStdev = round(stdev(GapSec), 2), Lockouts = countif(ResultType == "50053"),
            SampleUsers = make_set(UserPrincipalName, 15), UserAgents = make_set(UserAgent, 5),
            Apps = make_set(AppDisplayName, 5), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
         by IPAddress
| where Attempts >= MinAttempts and Users >= MinUsers
| extend Rhythm = iff(AvgGapSec > 0, round(GapStdev / AvgGapSec, 2), 0.0)
| where Rhythm <= 0.5
| extend Pattern = iff(Rhythm <= 0.2, "Machine rhythm", "Scripted rhythm"),
         Severity = iff(Rhythm <= 0.2, "High", "Medium")
| project FirstSeen, LastSeen, Severity, Pattern, IPAddress, Attempts, Users, Lockouts, AvgGapSec, Rhythm,
          SampleUsers, UserAgents, Apps
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Fixed-Rhythm Password Spray |
| 🟡 Severity | Medium (overridden by the `Severity` column) |
| ⏱️ Run every / Lookup data from | 1 hour / 1 hour |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | IP: `Address` = `IPAddress` |
| 📋 Custom details | `Pattern`, `Attempts`, `Users`, `AvgGapSec`, `Rhythm`, `SampleUsers` |
| 🏷️ Alert name format | `{{Pattern}} password spray from {{IPAddress}}` |
| 🎚️ Severity column | `Severity` |
| 🗂️ Alert grouping | Group into one incident when **IP** matches, within 24 hours |

**🛠️ Tuning**

- A shared egress IP (office NAT, VPN) where many people mistype passwords can look like a spray, but rarely with a steady rhythm. If it fires, add the IP to `Allowlist`.
- A service account with a stale password retries on a fixed timer, but against one user. `MinUsers` filters it out.
- `50034` is "user doesn't exist". Sprays from enumerated or guessed lists hit it a lot, so it's counted.

**🚑 Response:** block the IP with a Conditional Access named location or your firewall, check `SampleUsers` for any success from the same IP in **Suspicious User Agent Sign-Ins**, and reset any user whose password was valid.

---

## 🧪 Lab Testing

Needs a test tenant. From Kali, send 25 failed sign-ins for 5 made-up users in your tenant, 2 seconds apart:
```bash
for i in $(seq 1 25); do
  curl -s -o /dev/null https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token \
    -d "grant_type=password&client_id=1b730954-1685-4b74-9bfd-dac224a7b894&scope=openid&username=spraytest$((i % 5))@<your-domain>&password=Wrong$i!"
  sleep 2
done
```

Sign-in logs take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
