# 🌐 AI Framework IOC Hit

**Rule 16 of 17** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High / Medium

> **Catches:** IPs, domains, hashes and user agents for seven agentic attack frameworks

---

Any medium- or high-confidence indicator from ThreatDefence's combined feed (IPs, domains, file hashes and high-confidence user agents for all seven frameworks) in device, sign-in or web data. Rule 4 keeps the ARTEX-specific probe markers and host artifacts; this rule adds the other frameworks and pulls the feed live, so it stays current without edits.

<details>
<summary>📜 Show KQL (51 lines)</summary>

```kql
let Feed = externaldata(value:string, type:string, confidence:string, context:string, actor:string,
        source:string, source_url:string, reported:string, review_by:string, framework:string)
    [h"https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/sentinel-watchlist.csv"]
    with (format="csv", ignoreFirstRecord=true)
    | where confidence in ("high", "medium");
let IPs = Feed | where type == "ipv4" | project IOC = value, Framework = framework, Confidence = confidence;
let Domains = Feed | where type == "domain" | project IOC = tolower(value), Framework = framework, Confidence = confidence;
let Hashes = Feed | where type == "sha256" | project IOC = tolower(value), Framework = framework, Confidence = confidence;
let UAs = Feed | where type == "user_agent" and confidence == "high" | project value;
let Lookback = 2h;
union isfuzzy=true
    (DeviceNetworkEvents
        | where TimeGenerated > ago(Lookback) and ingestion_time() > ago(1h)
        | join kind=inner IPs on $left.RemoteIP == $right.IOC
        | project TimeGenerated, Source = "Device network (IP)", IOC, Framework, Confidence, IPAddress = RemoteIP,
                  HostName = DeviceName, Account = InitiatingProcessAccountName, Detail = InitiatingProcessCommandLine),
    (DeviceNetworkEvents
        | where TimeGenerated > ago(Lookback) and ingestion_time() > ago(1h)
        | where isnotempty(RemoteUrl)
        | extend Host = extract(@"^(?:[a-z]+://)?([^/:]+)", 1, tolower(RemoteUrl))
        | join kind=inner Domains on $left.Host == $right.IOC
        | project TimeGenerated, Source = "Device network (domain)", IOC, Framework, Confidence, IPAddress = RemoteIP,
                  HostName = DeviceName, Account = InitiatingProcessAccountName, Detail = InitiatingProcessCommandLine),
    (union DeviceProcessEvents, DeviceFileEvents
        | where TimeGenerated > ago(Lookback) and ingestion_time() > ago(1h)
        | where isnotempty(SHA256)
        | extend Hash = tolower(SHA256)
        | join kind=inner Hashes on $left.Hash == $right.IOC
        | project TimeGenerated, Source = "File hash", IOC, Framework, Confidence, IPAddress = "",
                  HostName = DeviceName, Account = InitiatingProcessAccountName, Detail = FolderPath),
    (union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
        | where TimeGenerated > ago(Lookback) and ingestion_time() > ago(1h)
        | join kind=inner IPs on $left.IPAddress == $right.IOC
        | project TimeGenerated, Source = "Entra sign-in (IP)", IOC, Framework, Confidence, IPAddress,
                  HostName = "", Account = UserPrincipalName, Detail = strcat(AppDisplayName, " · ", ResultType)),
    (W3CIISLog
        | where TimeGenerated > ago(Lookback) and ingestion_time() > ago(1h)
        | join kind=inner IPs on $left.cIP == $right.IOC
        | project TimeGenerated, Source = "IIS (IP)", IOC, Framework, Confidence, IPAddress = cIP,
                  HostName = Computer, Account = "", Detail = strcat(csUriStem, "?", csUriQuery)),
    (W3CIISLog
        | where TimeGenerated > ago(Lookback) and ingestion_time() > ago(1h)
        | where csUserAgent has_any (UAs)
        | project TimeGenerated, Source = "IIS (user agent)", IOC = csUserAgent, Framework = "see feed", Confidence = "high",
                  IPAddress = cIP, HostName = Computer, Account = "", Detail = csUriStem)
| extend SevRank = iff(Confidence == "high" or not(Source endswith "(IP)"), 1, 2)
| summarize Hits = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Samples = make_set(Detail, 5), SevRank = min(SevRank)
         by Source, IOC, Framework, IPAddress, HostName, Account
| extend Severity = iff(SevRank == 1, "High", "Medium")
| project-away SevRank
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Agentic Framework IOC Hit |
| 🔴 Severity | High (overridden by the `Severity` column) |
| ⏱️ Run every / Lookup data from | 1 hour / 2 hours |
| 🎯 Alert threshold | Number of results > 0 |
| 🧩 Entities | IP: `IPAddress` · Host: `HostName` · Account: `Account` |
| 📋 Custom details | `Source`, `IOC`, `Framework`, `Samples` |
| 🏷️ Alert name format | `{{Framework}} indicator in {{Source}}` |
| 🎚️ Severity column | `Severity` |
| 🗂️ Alert grouping | Group into one incident when **IP** or **Host** matches, within 24 hours |

**🛠️ Tuning**

- IP indicators are medium confidence (residential proxies and cloud hosts get reused), so IP-only hits are Medium. Domains, hashes and user agents are High.
- `externaldata` pulls the feed on every run. If your workspace can't reach GitHub, import `feeds/sentinel-watchlist.csv` as a watchlist and replace `Feed` with `_GetWatchlist("AgenticIOCs")`.
- Low-confidence indicators are left out on purpose. Review them in the feed if you're investigating a specific framework.

---

## 🧪 Lab Testing

On windows-vm: `curl.exe -m 5 http://update.pentagi.com`. It's PentAGI's update-check domain, so the DNS lookup and connection match.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
