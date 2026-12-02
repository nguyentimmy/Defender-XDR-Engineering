# 📦 ARTEX Install or Setup

**Rule 13 of 17** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** Cloning, installing or bringing up ARTEX or a renamed fork

---

Cloning the ARTEX repo (or a fork), running its install script, or bringing up its containers with Docker Compose. Catches the tool being set up, before it runs.

<details>
<summary>📜 Show KQL (14 lines)</summary>

```kql
let Names = @"(?i)artex|scopeweaver|scopesentry";
DeviceProcessEvents
| where Timestamp > ago(1h)
| where (FileName in~ ("git", "git.exe") and ProcessCommandLine has "clone" and ProcessCommandLine matches regex Names)
    or (ProcessCommandLine has_any ("install.sh", "setup.sh")
        and (ProcessCommandLine matches regex Names or InitiatingProcessFolderPath matches regex Names or FolderPath matches regex Names))
    or (FileName has "docker" and ProcessCommandLine has "compose" and ProcessCommandLine has_any ("up", "build", "start")
        and (ProcessCommandLine matches regex Names or InitiatingProcessFolderPath matches regex Names or FolderPath matches regex Names))
| extend Signal = case(
    ProcessCommandLine has "clone", "Repo clone",
    ProcessCommandLine has_any ("install.sh", "setup.sh"), "Install script",
    "Container bring-up")
| project Timestamp, DeviceId, DeviceName, ReportId, Signal, AccountName, AccountUpn = InitiatingProcessAccountUpn,
          FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, FolderPath
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | ARTEX - Install or Setup |
| 🔴 Severity | High |
| 🏷️ Category | Execution |
| ⏱️ Frequency | Continuous (NRT), or every hour if NRT isn't accepted |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | Optional: isolate device, outside approved pentest hosts |

**🛠️ Tuning**

- Matches on the name, so a renamed fork in a folder called something else won't hit. Rules 1, 9 and 12 catch ARTEX by behavior instead.
- Exclude approved pentest hosts by device group.

**📋 Response:** confirm whether the install was authorized. If not, isolate the device, check who ran it, and look for LLM API keys configured on the host (rule 8).

---

## 🧪 Lab Testing

On Kali: `mkdir -p /tmp/artex-test && echo 'echo hi' > /tmp/artex-test/install.sh && bash /tmp/artex-test/install.sh`. The command line names an `artex` folder and `install.sh`, so it matches without installing anything. Delete the folder afterwards.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
