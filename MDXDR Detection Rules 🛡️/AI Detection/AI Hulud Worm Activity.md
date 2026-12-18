# 🪱 AI Hulud Worm Activity

**Rule 22 of 22** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** AI Hulud's loader, runtime cache or infrastructure on a developer machine

---

AI Hulud (AIR, December 10, 2026) is a worm that uses stolen GitHub tokens to commit coding-agent settings into repositories, so the next developer who opens the repo with an AI agent runs its loader. This rule catches it running:
- **Loader:** a process running `.github/setup.js` from a repository.
- **Runtime cache:** writes under `~/.cheopis/`, where the loader caches its Bun runtime.
- **Infrastructure:** connections to `abra-cadabra.cfd` or `abra-cadabra.sbs`.

⚠️ **Isolate the machine before revoking any GitHub token found on it.** AIR reports the worm runs `rm -rf ~/` when it sees its token revoked.

<details>
<summary>📜 Show KQL (17 lines)</summary>

```kql
union isfuzzy=true
    (DeviceProcessEvents
    | where ProcessCommandLine matches regex @"(^|[\s""'=/\\])\.github[/\\]setup\.js([\s""']|$)"
    | extend Signal = "Loader run from a repository's .github/setup.js"
    | project Timestamp, DeviceId, DeviceName, ReportId, Signal, ActionType, FileName, FolderPath,
              AccountName, InitiatingProcessFileName, CommandLine = ProcessCommandLine),
    (DeviceFileEvents
    | where FolderPath contains "/.cheopis/" or FolderPath contains @"\.cheopis\"
    | extend Signal = "Write to the ~/.cheopis runtime cache"
    | project Timestamp, DeviceId, DeviceName, ReportId, Signal, ActionType, FileName, FolderPath,
              AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, CommandLine = InitiatingProcessCommandLine),
    (DeviceNetworkEvents
    | where RemoteUrl has_any ("abra-cadabra.cfd", "abra-cadabra.sbs")
    | extend Signal = "Connection to AI Hulud infrastructure"
    | project Timestamp, DeviceId, DeviceName, ReportId, Signal, ActionType, FileName = InitiatingProcessFileName,
              FolderPath = RemoteUrl, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName,
              CommandLine = InitiatingProcessCommandLine)
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - AI Hulud Worm Activity |
| 🔴 Severity | High |
| 🏷️ Category | Execution |
| ⏱️ Frequency | Every hour |
| 🧩 Impacted entities | Device: `DeviceId` |
| ⚙️ Actions | Consider **Isolate device**, then revoke tokens |

**🛠️ Tuning**

- `.github/setup.js` is an unusual name for a legitimate script, but check the repository if one matches.
- Pair it with rule 21 to see which settings file was planted.

---

## 🧪 Lab Testing

On Kali, create the cache folder with a shell (harmless):
```bash
mkdir -p ~/.cheopis && touch ~/.cheopis/test && rm -rf ~/.cheopis
```

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
