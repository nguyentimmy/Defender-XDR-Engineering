# 🧱 ASR Dashboard (Standalone KQL)

The queries behind the **ASR Dashboard** dashboard, with the workbook parameters replaced so they run as-is in **Microsoft Sentinel Logs** or **Advanced Hunting** in the Defender portal.

- ⏱️ `LookbackWindow` at the top of a query sets the lookback (default 7 days). Queries without it use their own fixed lookback.
- 🎯 Filters such as `TargetDevice` or `TargetUser` start empty, which means everything. Fill them in to narrow down.

> ⚠️ **Disclaimer:** These queries don't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

## 🛡️ ASR Detections

<details>
<summary>📜 Show KQL (24 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
ASR
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Hits = count()
    by Severity, Mode, Rule, DeviceName, Account = InitiatingProcessAccountName,
       FileName, FolderPath, InitiatingProcess = InitiatingProcessFileName,
       InitiatingProcessCmd = substring(InitiatingProcessCommandLine, 0, 300), SHA256
| extend SevOrder = case(Severity == "High", 1, Severity == "Medium", 2, 3)
| project TimeGenerated = FirstSeen, Severity, Hits, Mode, Rule, DeviceName, Account,
          FileName, FolderPath, InitiatingProcess, InitiatingProcessCmd, SHA256, LastSeen, SevOrder
| sort by SevOrder asc, Hits desc
| project-away SevOrder
```

</details>

---

## 📊 ASR Overview Tiles

<details>
<summary>📜 Show KQL (22 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
union
    (ASR | where Mode == "Block" | summarize Value = count() | extend Metric = "🛑 Blocks", Order = 1),
    (ASR | where Mode == "Audit" | summarize Value = count() | extend Metric = "👁️ Audits", Order = 2),
    (ASR | where Mode == "Block" and Severity == "High" | summarize Value = count() | extend Metric = "🔴 High-Impact Blocks", Order = 3),
    (ASR | summarize Value = dcount(DeviceName) | extend Metric = "💻 Devices", Order = 4),
    (ASR | summarize Value = dcount(Rule) | extend Metric = "📏 Rules Triggered", Order = 5)
| sort by Order asc
| project Metric, Value
```

</details>

---

## 📏 ASR Hits by Rule

<details>
<summary>📜 Show KQL (17 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
ASR
| summarize Hits = count() by Rule, Mode
| order by Hits desc
```

</details>

---

## 🥧 Block vs Audit

<details>
<summary>📜 Show KQL (16 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
ASR
| summarize Hits = count() by Mode
```

</details>

---

## 🥧 ASR by Severity

<details>
<summary>📜 Show KQL (17 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
ASR
| where Mode == "Block"
| summarize Hits = count() by Severity
```

</details>

---

## 📈 ASR Hits Over Time

<details>
<summary>📜 Show KQL (19 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
let Top = ASR | summarize C = count() by Rule | top 5 by C | project Rule;
ASR
| extend Rule = iff(Rule in (Top), Rule, "Other")
| summarize Hits = count() by bin(TimeGenerated, 1h), Rule
| render timechart
```

</details>

---

## ⚙️ Top Triggering Processes

<details>
<summary>📜 Show KQL (21 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
ASR
| summarize Hits = count(), Devices = dcount(DeviceName), Rules = make_set(Rule, 5),
            Modes = make_set(Mode, 2), SamplePath = take_any(InitiatingProcessFolderPath),
            LastSeen = max(TimeGenerated)
    by InitiatingProcess = InitiatingProcessFileName, InitiatingProcessSHA256
| extend Rules = strcat_array(Rules, ", "), Modes = strcat_array(Modes, ", ")
| top 15 by Hits desc
```

</details>

---

## 💻 Top Devices

<details>
<summary>📜 Show KQL (21 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
ASR
| summarize Hits = count(), Blocks = countif(Mode == "Block"), HighBlocks = countif(Mode == "Block" and Severity == "High"),
            Rules = make_set(Rule, 5), LastSeen = max(TimeGenerated)
    by DeviceName
| extend Rules = strcat_array(Rules, ", ")
| sort by HighBlocks desc, Hits desc
| take 15
```

</details>

---

## 🎯 Audit-Only Rules

<details>
<summary>📜 Show KQL (22 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let HighRules = dynamic(["Ransomware", "ExecutableEmailContent", "OfficeChildProcess", "ScriptExecutableDownload",
    "PsexecWmiChildProcess", "VulnerableSignedDriver", "PersistenceThroughWmi", "SafeModeReboot"]);
let MedRules = dynamic(["OfficeProcessInjection", "ExecutableOfficeContent", "OfficeMacroWin32ApiCalls", "ObfuscatedScript",
    "UntrustedExecutable", "UntrustedUsbProcess", "AdobeReaderChildProcess", "OfficeCommAppChildProcess", "ImpersonatedSystemTools"]);
let ASR = DeviceEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType startswith "Asr"
    | where ActionType !startswith "AsrLsassCredentialTheft"
    | extend Mode = iff(ActionType endswith "Audited", "Audit", "Block"),
             Rule = replace_regex(ActionType, @"^Asr|(Blocked|Audited)$", "")
    | extend Severity = case(Rule in (HighRules), "High", Rule in (MedRules), "Medium", "Low");
ASR
| summarize Audits = countif(Mode == "Audit"), Blocks = countif(Mode == "Block"),
            Devices = dcount(DeviceName), Processes = dcount(InitiatingProcessFileName),
            TopProcesses = make_set(InitiatingProcessFileName, 5), LastSeen = max(TimeGenerated)
    by Rule, Severity
| where Audits > 0 and Blocks == 0
| extend TopProcesses = strcat_array(TopProcesses, ", ")
| sort by Severity asc, Audits desc
```

</details>
