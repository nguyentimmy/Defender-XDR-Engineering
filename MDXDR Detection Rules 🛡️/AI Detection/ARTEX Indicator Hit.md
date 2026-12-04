# 🎯 ARTEX Indicator Hit

**Rule 4 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High

> **Catches:** ARTEX user agents, probe markers, host artifacts, hashes and toolkit domains

---

Any high-confidence ARTEX marker in web, sign-in or endpoint data. Each of these names ARTEX or is unique to its operators, so one hit is enough to alert. Generic agent user agents (norma, HexStrike) are left out of the rule and shown in panel 17 instead.

<details>
<summary>📜 Show KQL (50 lines)</summary>

```kql
let UAs = @"(?i)artex|scopeweaver|spa-api-recon";
let WebMarkers = @"(?i)zzz-nonexistent-xyz123|zzz_nonexistent_abc\.txt|notexist-xyz|artex[_-]?probe|artex_write_probe|artx_persist_ok|artex_control_marker_zz9q|%artex_probe_unset%|callback\?code=aaaa&state=notvalidb64";
let HostPaths = @"(?i)artex-probe-|\\programdata\\artx5v\\|zzartx0000\.php|[\\/](cl1217|f1219a|z1219)\.jsp$|graphics-hook-filter64\.dll|graphics-hook_config\.bin";
let CmdMarkers = @"(?i)artex-probe-|artexprobe|\\programdata\\artx5v|art18-|artex_write_probe|artx_persist_ok|artex_control_marker_zz9q|tomicdd/artex|congdonglinux/artex|microsoftedgeupdatetaskmachine(ua|core)\{(cec15d9b|4c33ce3f)";
let Hashes = dynamic([
    "49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068",
    "3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4",
    "364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab",
    "3f64b0146b323c5716043360e84384a5a197a897f46088df93a910470a29e1a0",
    "2a23e10bfc097e98295cbff8124bd403c4cb677e709b48ccc53d6aca216c3061",
    "da4128aa5d006e05c58f0d240c2d8e5fb02774b6acf314f1230059c7a3498724",
    "d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573"]);
let Domains = dynamic(["nginxmysql.com", "sqlserver-sqlite.com", "ddduuuppp.com",
    "vietnam852.com", "zhzy999.net", "jiancai008.com"]);
union isfuzzy=true
    (W3CIISLog
        | where TimeGenerated > ago(2h) and ingestion_time() > ago(1h)
        | extend Request = strcat(csUriStem, "?", csUriQuery)
        | where csUserAgent matches regex UAs or Request matches regex WebMarkers
        | project TimeGenerated, Source = "IIS", IPAddress = cIP, HostName = Computer, Account = "",
                  Detail = iff(Request matches regex WebMarkers, Request, csUserAgent)),
    (AzureDiagnostics
        | where TimeGenerated > ago(2h) and ingestion_time() > ago(1h)
        | where Category == "ApplicationGatewayAccessLog"
        | where userAgent_s matches regex UAs or requestUri_s matches regex WebMarkers
        | project TimeGenerated, Source = "App Gateway", IPAddress = clientIP_s, HostName = host_s, Account = "",
                  Detail = iff(requestUri_s matches regex WebMarkers, requestUri_s, userAgent_s)),
    (union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
        | where TimeGenerated > ago(2h) and ingestion_time() > ago(1h)
        | where UserAgent matches regex UAs
        | project TimeGenerated, Source = "Entra sign-in", IPAddress, HostName = "", Account = UserPrincipalName,
                  Detail = UserAgent),
    (DeviceFileEvents
        | where TimeGenerated > ago(2h) and ingestion_time() > ago(1h)
        | where FolderPath matches regex HostPaths or SHA256 in (Hashes)
        | project TimeGenerated, Source = "File", IPAddress = "", HostName = DeviceName,
                  Account = InitiatingProcessAccountName, Detail = FolderPath),
    (DeviceProcessEvents
        | where TimeGenerated > ago(2h) and ingestion_time() > ago(1h)
        | where ProcessCommandLine matches regex CmdMarkers or SHA256 in (Hashes) or FolderPath endswith "/app/artex"
        | project TimeGenerated, Source = "Process", IPAddress = "", HostName = DeviceName,
                  Account = AccountName, Detail = ProcessCommandLine),
    (DeviceNetworkEvents
        | where TimeGenerated > ago(2h) and ingestion_time() > ago(1h)
        | where RemoteUrl has_any (Domains)
        | project TimeGenerated, Source = "Network", IPAddress = RemoteIP, HostName = DeviceName,
                  Account = InitiatingProcessAccountName, Detail = RemoteUrl)
| summarize Hits = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Samples = make_set(Detail, 5)
         by Source, IPAddress, HostName, Account
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | ARTEX - Indicator Hit |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 2 hours |
| 🎯 Alert threshold | Number of results > 0 |
| 🧩 Entities | IP: `IPAddress` · Host: `HostName` · Account: `Account` |
| 📋 Custom details | `Source`, `Samples`, `Hits` |
| 🏷️ Alert name format | `ARTEX indicator in {{Source}}` |
| 🗂️ Alert grouping | Group into one incident when **IP** or **Host** matches, within 24 hours |

**🛠️ Tuning**

- The `X-ARTX-KEY` request header is a known marker, but IIS doesn't log request headers by default. Add it as a custom IIS log field if you want it covered.
- Indicators change. Check the ThreatDefence project for new user agents and markers, or import its `sentinel-watchlist.csv` as a watchlist and sweep it in hunts.
- The project's IP addresses are left out on purpose: cloud and VPS addresses get reassigned, so they suit hunting, not alerting.

---

## 🧪 Lab Testing

From Kali: `curl -A "artex-verify/1.0" http://<windows-vm public IP>/zzz-nonexistent-xyz123`. Both the user agent and the path match. A 404 is fine.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
