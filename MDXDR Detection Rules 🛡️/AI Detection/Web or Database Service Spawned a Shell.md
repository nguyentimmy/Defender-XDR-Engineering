# 🐚 Web or Database Service Spawned a Shell

**Rule 10 of 17** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** IIS, Apache, nginx, Tomcat or SQL Server starting a shell or download tool

---

A web server or database started a shell, script host, or download and recon tool. That usually means a web shell, an injection or `xp_cmdshell`: the point where an attack on an application becomes code running on the server.

<details>
<summary>📜 Show KQL (15 lines)</summary>

```kql
let WebParents = dynamic(["w3wp.exe", "iisexpress.exe", "httpd.exe", "httpd", "apache2", "nginx.exe", "nginx",
    "php-cgi.exe", "php-fpm", "tomcat.exe", "tomcat9.exe"]);
let DbParents = dynamic(["sqlservr.exe", "mysqld.exe", "mysqld", "postgres.exe", "postgres", "oracle.exe", "mongod.exe", "mongod"]);
let Children = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "wscript.exe", "cscript.exe", "mshta.exe",
    "bash", "sh", "dash", "zsh", "certutil.exe", "bitsadmin.exe", "curl.exe", "curl", "wget", "whoami.exe", "whoami",
    "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe", "tasklist.exe", "schtasks.exe", "rundll32.exe",
    "regsvr32.exe", "nc", "ncat", "netcat", "python", "python3", "perl"]);
let ExcludedCmds = dynamic([]);   // known-good command fragments, e.g. a monitoring script
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ (WebParents) or InitiatingProcessFileName in~ (DbParents)
| where FileName in~ (Children)
| where not(ProcessCommandLine has_any (ExcludedCmds))
| project Timestamp, DeviceId, DeviceName, ReportId, AccountName, AccountUpn = InitiatingProcessAccountUpn,
          InitiatingProcessFileName, FileName, ProcessCommandLine, InitiatingProcessCommandLine
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | ARTEX - Web or Database Service Spawned a Shell |
| 🔴 Severity | High |
| 🏷️ Category | Execution |
| ⏱️ Frequency | Continuous (NRT), or every hour if NRT isn't accepted |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | Optional: isolate device, once known-good admin scripts are excluded |

**🛠️ Tuning**

- Java is left out of the rule (it's in panel 18) because Java apps like Jenkins start shells as part of normal work. Add `java.exe` back for servers that only run a web app.
- Some PHP apps call `sh` to send mail. Add those command fragments to `ExcludedCmds`.

**📋 Response:** look at the command line and parent. Check the web root for recently written files (a web shell), and the SQL Server for `xp_cmdshell` being enabled.

---

## 🧪 Lab Testing

On windows-vm with IIS: create an `.aspx` test page that runs `cmd.exe /c whoami`, then request it. Or in SQL Server, enable `xp_cmdshell` and run `EXEC xp_cmdshell 'whoami'`. Remove both afterwards.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
