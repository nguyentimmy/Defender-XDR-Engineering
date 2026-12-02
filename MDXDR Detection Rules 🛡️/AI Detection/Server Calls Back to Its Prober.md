# 🔁 Server Calls Back to Its Prober

**Rule 14 of 17** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High

> **Catches:** A server connecting out to the IP that was probing your web apps

---

One of your servers opened a connection to the same internet address that was probing your web apps. Agentic frameworks catch reverse shells and out-of-band callbacks on the machine that runs the attack, so a callback to the prober usually means a payload ran. PentAGI's listener ports (TCP 28000 to 29999) are flagged.

<details>
<summary>📜 Show KQL (39 lines)</summary>

```kql
let ProbeWindow = 1d;
let Allowlist = dynamic([]);   // vulnerability scanners, monitoring, CDN and load balancer IPs
let Attack = @"(?i)(union(\s|\+|%20)+select|sleep\(|extractvalue|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|\$\{|\{\{|/\.git|/\.env|/\.aws/|wp-config|phpinfo|web\.config|appsettings|\.(bak|sql|old|zip)$)";
let Probers = union isfuzzy=true
    (W3CIISLog
        | where TimeGenerated > ago(ProbeWindow)
        | project TimeGenerated, Prober = cIP, Site = Computer, Url = strcat(csUriStem, "?", csUriQuery), Status = tostring(scStatus)),
    (AzureDiagnostics
        | where TimeGenerated > ago(ProbeWindow)
        | where Category == "ApplicationGatewayAccessLog"
        | project TimeGenerated, Prober = clientIP_s, Site = host_s, Url = requestUri_s, Status = tostring(httpStatus_d))
    | where isnotempty(Prober) and not(coalesce(ipv4_is_private(Prober), false)) and Prober !in (Allowlist)
    | summarize ProbeRequests = count(),
                AttackRequests = countif(Url matches regex Attack),
                Errors = countif(Status startswith "4"),
                ProbedSites = make_set(Site, 5),
                SampleURLs = make_set_if(Url, Url matches regex Attack, 10),
                FirstProbe = min(TimeGenerated)
             by Prober
    | where AttackRequests > 0 or Errors >= 50;
DeviceNetworkEvents
| where TimeGenerated > ago(1h)
| where ActionType in ("ConnectionSuccess", "ConnectionRequest", "ConnectionAttempt")   // Linux logs outbound as ConnectionRequest
| where RemoteIPType == "Public"
| join kind=inner (Probers | project Prober, FirstProbe) on $left.RemoteIP == $right.Prober
| where TimeGenerated >= FirstProbe
| summarize Connections = count(),
            Ports = make_set(RemotePort, 10),
            PentagiPortHits = countif(RemotePort between (28000 .. 29999)),
            Processes = make_set(InitiatingProcessFileName, 10),
            Commands = make_set(InitiatingProcessCommandLine, 5),
            Account = take_any(InitiatingProcessAccountName),
            FirstCallback = min(TimeGenerated)
         by DeviceName, RemoteIP
| lookup kind=inner Probers on $left.RemoteIP == $right.Prober
| extend MinutesToCallback = datetime_diff("minute", FirstCallback, FirstProbe)
| extend Note = iff(PentagiPortHits > 0, "Callback to a PentAGI listener port", "Callback to the probing address")
| project FirstCallback, Note, DeviceName, Account, RemoteIP, MinutesToCallback, Connections, Ports, Processes, Commands,
          ProbeRequests, AttackRequests, ProbedSites, SampleURLs, FirstProbe
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Server Calls Back to Its Prober |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 1 day |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | Host: `HostName` = `DeviceName` · IP: `Address` = `RemoteIP` · Account: `Name` = `Account` |
| 📋 Custom details | `Note`, `Ports`, `Processes`, `Commands`, `SampleURLs` |
| 🏷️ Alert name format | `{{DeviceName}} called back to prober {{RemoteIP}}` |
| 🗂️ Alert grouping | Group into one incident when **Host** or **IP** matches, within 24 hours |

**🛠️ Tuning**

- Needs IIS logs (`W3CIISLog`) or Application Gateway access logs. Without either, the rule returns nothing.
- If IIS sits behind a proxy or load balancer, `cIP` is the proxy's address. Add those addresses to `Allowlist`, or log `X-Forwarded-For` and use it instead.
- A prober must send at least one attack-looking request or 50 errors, so ordinary visitors don't count.

---

## 🧪 Lab Testing

From Kali (public IP), request `http://<windows-vm public IP>/.env`. Then on windows-vm run `Test-NetConnection <Kali public IP> -Port 443`. The connection attempt to the prober is enough.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
