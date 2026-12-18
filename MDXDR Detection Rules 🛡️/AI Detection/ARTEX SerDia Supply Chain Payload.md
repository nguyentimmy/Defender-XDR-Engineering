# 🧬 ARTEX SerDia Supply Chain Payload

**Rule 20 of 22** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** Payloads, Startup scripts, key-recovery DLLs and hashes from the ARTEX-linked SerDia updater supply chain attack

---

Microsoft reported on December 14, 2026 that an agentic offensive framework, likely derived from ARTEX, compromised a vendor's diagnostic updater (SerDia) and pushed payloads to hundreds of machines. This rule catches that attack and the naming ARTEX operators reuse across intrusions:
- **Staging and persistence:** the `C:\ProgramData\zz9911probe\` folder, `zz9911` or `zz9977` scripts in the all-users or Group Policy Startup folders, the literal `zz_$COMPUTERNAME_$USERNAME` folder, and anything `DeutzUpdateTool.exe` writes to Startup.
- **Execution:** `wscript` or `cscript` running a Startup `zz99` script, `rundll32` loading the `zzd32.dll` or `zzd64.dll` browser-key recovery DLLs, and a script host launching PowerShell with `zz9911`.
- **Intent naming:** files or folders named `zz` plus 4 to 6 digits and a task word (`probe`, `beacon`, `cfg`, `perm`), seen across ARTEX-linked intrusions.
- **Hashes:** Microsoft's 19 SHA-256 hashes for the payloads.

<details>
<summary>📜 Show KQL (48 lines)</summary>

```kql
let SerDiaHashes = dynamic([
    "030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51",
    "07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505",
    "0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470",
    "1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478",
    "228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47",
    "2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606",
    "32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3",
    "65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715",
    "682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea",
    "7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905",
    "83523ecf05d88e5c61ddd9851e70a0a01c81dfd7f4094adc6dbfa53d7ccdb436",
    "847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf",
    "9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38",
    "9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b",
    "ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b",
    "b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb",
    "b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd",
    "c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389",
    "fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf"]);
union isfuzzy=true
    (DeviceFileEvents
    | where ActionType != "FileDeleted"
    | where FolderPath contains @"\ProgramData\zz9911probe\" or FolderPath contains @"\ProgramData\zz9977probe\"
        or FolderPath contains @"\zz_$COMPUTERNAME_$USERNAME"
        or FolderPath matches regex @"(?i)\\(Start Menu\\Programs\\Startup|GroupPolicy\\Machine\\Scripts\\Startup)\\zz99(11|77)"
        or (InitiatingProcessFolderPath endswith @"\DeutzUpdateTool.exe" and FolderPath contains @"\Start Menu\Programs\Startup\")
        or FolderPath matches regex @"(?i)\\zz\d{4,6}_?(probe|beacon|cfg|perm)"
        or FolderPath matches regex @"(?i)\\(Start Menu\\Programs\\Startup|GroupPolicy\\Machine\\Scripts\\Startup)\\zz\d{4,6}[^\\]*\.(vbs|js|ps1|bat|cmd|lnk|exe)$"
        or SHA256 in (SerDiaHashes)
    | extend Signal = case(
        SHA256 in (SerDiaHashes), "Known SerDia payload hash written",
        InitiatingProcessFolderPath endswith @"\DeutzUpdateTool.exe", "DeutzUpdateTool wrote to a Startup folder",
        FolderPath contains "zz9911" or FolderPath contains "zz9977", "SerDia staging or Startup payload",
        "ARTEX zz intent-numbered artifact")
    | project Timestamp, DeviceId, DeviceName, ReportId, Signal, ActionType, FileName, FolderPath, SHA256,
              AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine),
    (DeviceProcessEvents
    | where (FileName in~ ("wscript.exe", "cscript.exe") and ProcessCommandLine contains @"\Startup\zz99")
        or (FileName =~ "rundll32.exe" and (ProcessCommandLine contains @"\zzd32.dll" or ProcessCommandLine contains @"\zzd64.dll"))
        or (InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe") and FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine contains "zz9911")
        or SHA256 in (SerDiaHashes)
    | extend Signal = case(
        SHA256 in (SerDiaHashes), "Known SerDia payload hash executed",
        FileName =~ "rundll32.exe", "Browser-key recovery DLL (zzd32/zzd64) loaded",
        "SerDia script payload executed")
    | project Timestamp, DeviceId, DeviceName, ReportId, Signal, ActionType, FileName, FolderPath, SHA256,
              AccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine = ProcessCommandLine)
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - ARTEX SerDia Supply Chain Payload |
| 🔴 Severity | High |
| 🏷️ Category | Persistence |
| ⏱️ Frequency | Every hour |
| 🧩 Impacted entities | Device: `DeviceId` |
| ⚙️ Actions | Consider **Isolate device**: there's no legitimate reason for these files |

**🛠️ Tuning**

- The `zz`-numbered naming could, rarely, match a legitimate file. Check the folder and the writing process before acting.
- The collector paths (`/zz9911b/`) sit on the vendor's real update server, so the domain isn't matched. Use your proxy logs for those paths.

---

## 🧪 Lab Testing

On a lab Windows VM, create the staging folder and a Startup file with the same naming (harmless, empty files):
```powershell
New-Item -ItemType Directory -Force "C:\ProgramData\zz9911probe" | Out-Null
New-Item -ItemType File -Force "C:\ProgramData\zz9911probe\test.txt" | Out-Null
New-Item -ItemType File -Force "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\zz9911_test.vbs" | Out-Null
```
Remove them afterwards.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
