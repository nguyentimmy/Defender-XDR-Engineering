# 🖥️ ARTEX Console Listening

**Rule 12 of 17** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** A process listening on ARTEX console ports, or the backdoored console binary

---

A process listening on an ARTEX console port (8787, 8788, 8790 or 8890), or the console binary from the backdoored ARTEX container images. Someone running ARTEX inside your network is an authorized tester, an insider or an intruder. This replaces the older GUI listener query, which only checked 8787 and 8788.

<details>
<summary>📜 Show KQL (18 lines)</summary>

```kql
let ConsolePorts = dynamic([8787, 8788, 8790, 8890]);
let KnownListeners = dynamic(["rserver", "rstudio-server", "rsession"]);   // RStudio Server also uses 8787
union
    (DeviceNetworkEvents
        | where Timestamp > ago(1h)
        | where ActionType == "ListeningConnectionCreated"
        | where LocalPort in (ConsolePorts)
        | where InitiatingProcessFileName !in~ (KnownListeners)
        | project Timestamp, DeviceId, DeviceName, ReportId, Signal = strcat("Listening on ", LocalPort),
                  Process = InitiatingProcessFileName, Path = InitiatingProcessFolderPath,
                  CommandLine = InitiatingProcessCommandLine, AccountUpn = InitiatingProcessAccountUpn),
    (DeviceProcessEvents
        | where Timestamp > ago(1h)
        | where FolderPath endswith "/app/artex"
            or (InitiatingProcessFolderPath endswith "/app/artex" and FileName in~ ("sh", "bash"))
        | project Timestamp, DeviceId, DeviceName, ReportId, Signal = "ARTEX console binary",
                  Process = FileName, Path = FolderPath, CommandLine = ProcessCommandLine,
                  AccountUpn = InitiatingProcessAccountUpn)
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | ARTEX - Console Listening |
| 🔴 Severity | High |
| 🏷️ Category | Execution |
| ⏱️ Frequency | Every hour |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | Optional: isolate device, outside approved pentest hosts |

**🛠️ Tuning**

- Other dev tools can use these ports. Add them to `KnownListeners` by process name, or exclude approved pentest hosts by device group.
- A console listening on all interfaces (not just `127.0.0.1`) is worse: it can be reached remotely. Check `LocalIP` in the raw event.

---

## 🧪 Lab Testing

On Kali: `python3 -m http.server 8790`, then stop it.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
