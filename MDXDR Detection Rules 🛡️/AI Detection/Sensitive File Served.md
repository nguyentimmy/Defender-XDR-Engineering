# 🔓 Sensitive File Served

**Rule 3 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High

> **Catches:** A web server returning `.env`, `.git`, keys or configs with a 2xx

---

A web server returned a sensitive file with a 2xx response. Treat every alert as a possible secret exposure.

<details>
<summary>📜 Show KQL (17 lines)</summary>

```kql
let Allowlist = dynamic([]);   // internal scanners that are expected to hit these paths
let SensitivePaths = @"(?i)(/\.env|/\.git(/|$)|/\.aws/|/\.ssh/|/\.htpasswd|/\.npmrc|/\.dockercfg|/\.docker/|/\.kube/|wp-config\.php|/web\.config|/appsettings(\.\w+)?\.json|id_rsa|\.(sql|bak)$)";
W3CIISLog
| where TimeGenerated > ago(2h)
| where ingestion_time() > ago(1h)
| where cIP !in (Allowlist)
| where csUriStem matches regex SensitivePaths
| where tostring(scStatus) startswith "2"
| summarize Hits = count(),
            Paths = make_set(csUriStem, 20),
            MaxBytes = max(scBytes),
            UserAgents = make_set(csUserAgent, 5),
            Site = take_any(csHost),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by SourceIP = cIP, WebServer = Computer
| extend FirstPath = tostring(Paths[0])
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Sensitive File Served |
| 🔴 Severity | High |
| ⏱️ Run every / Lookup data from | 1 hour / 2 hours |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | IP: `Address` = `SourceIP` · Host: `HostName` = `WebServer` · URL: `Url` = `FirstPath` |
| 📋 Custom details | `Paths`, `Hits`, `MaxBytes`, `UserAgents`, `Site` |
| 🏷️ Alert name format | `Sensitive file served by {{WebServer}}: {{FirstPath}}` |
| 🗂️ Alert grouping | Group into one incident when **Host** matches, within 24 hours |

**🛠️ Tuning**
- The path list is narrower than panel 12 on purpose. It leaves out paths that are often legitimate (`/backup` routes, `/actuator/health`, generic `config.json`).
- If an app serves one of these paths on purpose, fix it rather than excluding it. Configs and keys shouldn't be in a web root.

**📋 Response:** confirm the file contents, rotate every credential in it, remove the file from the web root, and check Recon to Sign-In for the same source IP.

---

## 🧪 Lab Testing

Create `C:\inetpub\wwwroot\appsettings.json` with dummy content and request it. IIS doesn't serve unknown extensions like `.env` by default, which is one reason to test with `.json`.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
