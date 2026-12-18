# 🛰️ ARTEX Running on a Host

**Rule 18 of 22** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** The marks ARTEX leaves on the machine it runs on: its command shim, its recording proxy login, its skill scripts and its slowed-down scanner flags

---

Rule 12 catches the ARTEX console listening and rule 13 catches the install. This rule catches ARTEX **while it works**, from the processes its agents start. These marks come from the ARTEX source code, and most of them need a code change to remove:
- **Command shim:** agent commands run through a `bash` symlink in a temporary `artex-exec-` folder, and MCP servers start as `artex __artex-exec-drop <uid> <gid> -- <cmd>`.
- **Recording proxy login:** agent shells carry `HTTP_PROXY=http://artex-pace:artex-pace@127.0.0.1:8788`.
- **Skill scripts:** `harvest_static.py`, `spider_mpa.py`, `runtime_harvest.js` and bbot runs writing to `bbot-output`.
- **Noise profile:** scanners started with the exact slow-rate flags ARTEX hands its agents (`--max-rate 2 --max-retries 2`, `-rl 2 -c 1` and others).
- **Container sandbox (ARTEX 0.7.1+, the default):** agent commands run in `artex-worker-<task>` containers through `/usr/local/bin/artex-exec-wrap`, and the egress proxy hands traffic to the recorder as `artex-capture`. Builds with the sandbox on don't show the `artex-pace` login.
- **ARTEX as parent:** the `artex` binary starting a shell, `node` or a scanner directly.

It fires for an insider running ARTEX, an intruder staging from inside your network, or a tester you didn't know about.

<details>
<summary>📜 Show KQL (25 lines)</summary>

```kql
let ArtexMarks = @"__artex-exec-drop|artex-exec-wrap|artex-pace:artex-pace|artex-capture:|harvest_static\.py|spider_mpa\.py|runtime_harvest\.js|-o bbot-output";
let NoiseFlags = @"--max-rate 2 --max-retries 2|-rate-limit 2 -c 1|-rl 2 -[tc] 1|-rate 2 -t 1|--rate-limit 2 --workers 1|--delay=0\.(?:5|2|05)\b";
let ScanTools = dynamic(["nmap", "nuclei", "httpx", "katana", "ffuf", "dalfox", "sqlmap"]);
let ArtexChildren = dynamic(["bash", "sh", "node", "nuclei", "httpx", "katana", "ffuf", "nmap"]);
let ExcludedDevices = dynamic([]);   // approved pentest / red team hosts
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FolderPath contains "/artex-exec-" or InitiatingProcessFolderPath contains "/artex-exec-"
    or ProcessCommandLine matches regex ArtexMarks
    or InitiatingProcessCommandLine has "artex-exec-wrap"
    or (InitiatingProcessFileName =~ "artex" and FileName in~ (ArtexChildren))
    or ((FileName in~ (ScanTools) or ProcessCommandLine contains "sqlmap") and ProcessCommandLine matches regex NoiseFlags)
| where DeviceName !in~ (ExcludedDevices)
| extend Signal = case(
    FolderPath contains "/artex-exec-" or InitiatingProcessFolderPath contains "/artex-exec-", "ARTEX command shim",
    ProcessCommandLine contains "__artex-exec-drop", "ARTEX MCP server launch",
    ProcessCommandLine contains "artex-exec-wrap" or InitiatingProcessCommandLine has "artex-exec-wrap", "ARTEX sandbox command (artex-exec-wrap, 0.7.1+)",
    ProcessCommandLine contains "artex-capture:", "ARTEX egress proxy handing traffic to the recorder",
    ProcessCommandLine contains "artex-pace:artex-pace", "ARTEX recording proxy login",
    ProcessCommandLine matches regex @"harvest_static\.py|spider_mpa\.py|runtime_harvest\.js|-o bbot-output", "ARTEX skill script",
    InitiatingProcessFileName =~ "artex", "Started by the ARTEX binary",
    "ARTEX noise-profile scanner flags")
| project Timestamp, DeviceId, DeviceName, ReportId, Signal, AccountName, AccountUpn = InitiatingProcessAccountUpn,
          FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessFolderPath,
          InitiatingProcessCommandLine
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - ARTEX Running on a Host |
| 🔴 Severity | High |
| 🏷️ Category | Execution |
| ⏱️ Frequency | Every hour |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | None until tuned. Consider **Isolate device** once your test hosts are excluded |

**🛠️ Tuning**

- Hosts where your own team runs ARTEX for authorized testing will match. Add them to `ExcludedDevices`.
- The noise-profile flags are only matched on scanners. Someone who copied ARTEX's slow-scan settings by hand will match too, which is still worth a look.
- Run inside Docker, ARTEX processes still reach Defender from a Linux host with MDE installed, but not from a container platform without the sensor.

---

## 🧪 Lab Testing

Run ARTEX on the Kali VM against your own lab targets. Any task that runs a command should fire it.

To test without ARTEX, on Kali:
```bash
mkdir -p /tmp/artex-exec-test && cp /bin/bash /tmp/artex-exec-test/bash && /tmp/artex-exec-test/bash -c id
nmap --max-rate 2 --max-retries 2 -p 80 127.0.0.1
```

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
