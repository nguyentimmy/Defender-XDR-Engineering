# 🐳 Offensive AI or C2 Container

**Rule 9 of 17** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** Docker pulling or running an offensive AI agent or C2 framework

---

From panel 16. Docker or Podman pulling or running an offensive AI agent (ARTEX, AntiFox, ScopeWeaver, Cairn, PentAGI, Strix and similar) or a C2 framework (Sliver, Empire, Mythic, Havoc, Covenant, Metasploit).

<details>
<summary>📜 Show KQL (11 lines)</summary>

```kql
let ContainerCli = dynamic(["docker", "docker.exe", "podman", "podman.exe", "nerdctl", "docker-compose", "docker-compose.exe"]);
let OffensiveImages = @"(?i)artex|antifox|scopeweaver|scopesentry|pentestgpt|hexstrike|cairn-worker|vxcontrol/(pentagi|kali-linux)|strix-sandbox|cyberstrike|sliver|bcsecurity|mythic|havoc|covenant|metasploit";
let ExcludedDevices = dynamic([]);   // approved pentest / red team hosts
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName in~ (ContainerCli)
| where ProcessCommandLine has_any ("pull", "run", "create", "compose", "up", "build")
| where ProcessCommandLine matches regex OffensiveImages
| where DeviceName !in~ (ExcludedDevices)
| project Timestamp, DeviceId, DeviceName, ReportId, AccountName, AccountUpn = InitiatingProcessAccountUpn,
          ProcessCommandLine, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Offensive AI or C2 Container |
| 🔴 Severity | High |
| 🏷️ Category | Execution |
| ⏱️ Frequency | Continuous (NRT) |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | Optional: isolate device, once you've excluded approved pentest hosts |

> Recon toolkits (Kali, ProjectDiscovery images) are left out of the rule because admins and developers use them too. They still show in panel 16, and panel 16 ranks any of these Critical when the same host also makes unsanctioned LLM calls.

---

## 🧪 Lab Testing

On Kali with Docker installed: `docker pull sliver-test:latest`. The image doesn't exist, so the pull fails, but the command line is still logged.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
