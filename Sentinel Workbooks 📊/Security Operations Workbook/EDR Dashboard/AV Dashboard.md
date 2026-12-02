# EDR Dashboard 1.0

Sentinel workbook for Microsoft Defender antivirus detections, EDR tampering and sensor health. It shows what AV caught, whether the threat was remediated, attempts to blind the EDR, and which devices aren't reporting.

> **Disclaimer:** This workbook does not replace alert triage. Alerts and incidents should still be investigated for a deeper investigation.

**Parameters:** `DeviceName` (shown as Hostname, optional; leave empty for all devices), `TimeRange`

| Panel | Visualization | Shows |
|---|---|---|
| 🛡️ Antivirus Detections | Grid | Each detection scored by remediation, execution, threat family and path |
| 🥧 AV Detections by Severity | Pie chart | Detections split by the same risk scoring as Antivirus Detections |
| 🦠 AV Overview Tiles | Tiles | Detections, devices, unique threats, not remediated, ran before caught |
| 📈 AV Detections Over Time | Time chart | Detections per hour for the top 5 threats, everything else grouped as Other |
| 🧬 Top Detected Threats | Grid | Top 10 threats with device count, remediation and first/last seen |
| 🤖 AIR Activity | Grid | Every entity AIR gave a verdict on or remediated, across all alert sources, with status |
| 🥧 AIR Remediation Status | Pie chart | AIR entities grouped by remediation status |
| 🔍 Scan Coverage | Tiles | Active devices, scanned in 7 days, full scan in 30 days, no scan, failed scans, coverage % |
| 🚫 Devices Not Scanned | Grid | Active devices with no completed scan in 7+ days, worst first |
| ⚠️ Scan Failures | Grid | Cancelled and failed scans per device |
| 📈 Scans Over Time | Time chart | Completed scans per day, quick vs. full |
| 🧬 Stale Signatures | Grid | Active devices with definitions 3+ days old or failing updates |
| 🛡️ Likely Passive Mode | Grid | Devices where another AV looks primary and Defender isn't scanning |
| 🥷 EDR Evasions | Grid | BYOVD drivers, EDR-killer tools, EDR process/service kills, Defender tampering, Safe Mode abuse, log tampering |
| 💓 Defender Health | Grid | Onboarded devices whose sensor isn't Active (inactive ones ranked by days inactive), plus devices with no sensor at all, with tamper protection state |
| 🖥️ Device Overview | Tiles | Total, onboarded, not onboarded, active, inactive and impaired devices, and onboarding coverage % |
| 🟢 Active vs Inactive Sensors | Pie chart | Onboarded devices split by sensor health state |
| 🥧 Onboarding Status | Pie chart | Onboarded vs. devices found by device discovery that aren't onboarded |
| 🧩 Onboarded vs Not Onboarded | Pie chart | Devices with a Defender sensor vs. machines without one (heartbeat + device discovery) |
| 🚫 Not Onboarded Devices | Grid | Every machine without a Defender sensor, from Azure Monitor heartbeats and Defender device discovery |

**Notes**
- AV panels use `AntivirusDetection` events only. `AntivirusReport` re-reports threats that were already detected, so it's left out to avoid double counting.
- Real-time protection, tamper protection and signature age are in the `DeviceTvm*` tables, which are Defender XDR only and aren't available in Sentinel.

---

## 📝 About Panel

Shown as a text panel at the top of this dashboard in the workbook.

```markdown
## 🎯 Why this exists

Antivirus detections are spread across alerts, device timelines and reports. This tab puts them in one view so infected devices, repeat threats and protection gaps stand out quickly.

- **See what's being caught.** Detections ranked by device, user and threat, with remediation status.
- **Catch protection gaps.** Devices with AV off, outdated signatures, missed scans or tamper protection off.

## 🔗 Quick links (Microsoft Defender)

- 💊 [Device health](https://security.microsoft.com/devicehealth) - AV mode, engine and signature versions
- ⚠️ [Alerts](https://security.microsoft.com/alerts) - antivirus alerts to triage
- 💻 [Devices](https://security.microsoft.com/machines) - isolate, scan or collect an investigation package
- 📋 [Action center](https://security.microsoft.com/action-center/history) - quarantined files and remediation history

> ⚠️ **Disclaimer:** This doesn't replace alert triage. Investigate through the normal IR process.
```

## 🛡️ Antivirus Detections
Grid

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceEvents
| where TimeGenerated {TimeRange}
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType == "AntivirusDetection"
| extend Fields = parse_json(AdditionalFields)
| extend
    ThreatName = tostring(Fields.ThreatName),
    WasRemediated = tostring(Fields.WasRemediated),
    WasExecutingWhileDetected = tostring(Fields.WasExecutingWhileDetected),
    RemediationAction = tostring(Fields.RemediationAction)
| where isnotempty(ThreatName)
| extend
    NotRemediated = WasRemediated =~ "false" or RemediationAction has_any ("Allowed", "NotRemediated", "Failed"),
    WasRunning = WasExecutingWhileDetected =~ "true",
    IsHighImpactFamily = ThreatName has_any (
        "Ransom", "Backdoor", "Mimikatz", "Rootkit", "HackTool", "VirTool", "Exploit",
        "Cobalt", "Meterpreter", "Sliver", "Emotet", "Qakbot", "AsyncRAT",
        "RedLine", "Lumma", "Vidar", "Amadey"
    ),
    RanFromSuspiciousPath = FolderPath has_any (
        "\\Temp\\", "\\AppData\\", "\\Downloads\\", "\\Users\\Public\\",
        "\\ProgramData\\", "\\PerfLogs\\", "/tmp/", "/dev/shm/", "/var/tmp/"
    )
| extend RiskScore = toint(3 + iff(NotRemediated, 4, 0) + iff(WasRunning, 3, 0)
                             + iff(IsHighImpactFamily, 3, 0) + iff(RanFromSuspiciousPath, 1, 0))
| extend Severity = case(RiskScore >= 10, "🔴 Critical", RiskScore >= 7, "🟠 High", RiskScore >= 5, "🟡 Medium", "🟢 Low")
| extend Action = case(
    NotRemediated, "❌ Not Remediated",
    WasRemediated =~ "true", "✅ Remediated / Blocked",
    isnotempty(RemediationAction), RemediationAction,
    "❔ Unknown")
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    Hits = count(),
    Files = make_set(FileName, 5),
    Paths = make_set(FolderPath, 5)
    by Severity, RiskScore, ThreatName, DeviceName, Account = InitiatingProcessAccountName,
       Action, InitiatingProcess = InitiatingProcessFileName, SHA256,
       WasRemediated, WasExecutingWhileDetected, RemediationAction,
       NotRemediated, WasRunning, IsHighImpactFamily, RanFromSuspiciousPath
| project
    TimeGenerated = FirstSeen, Severity, RiskScore, Hits, ThreatName,
    DeviceName, Account, Action,
    Files = strcat_array(Files, ", "), Paths = strcat_array(Paths, ", "),
    InitiatingProcess, SHA256,
    WasRemediated, WasExecutingWhileDetected, RemediationAction,
    NotRemediated, WasRunning, IsHighImpactFamily, RanFromSuspiciousPath,
    LastSeen
| sort by RiskScore desc, TimeGenerated desc
```

**Risk score:** base 3, plus 4 if not remediated, 3 if it was running, 3 for a high-impact family and 1 for a suspicious path. 10+ = Critical, 7+ = High, 5+ = Medium.

## 🥧 AV Detections by Severity
Pie chart. Series colors: Critical red, High orange, Medium yellow, Low green.

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceEvents
| where TimeGenerated {TimeRange}
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType == "AntivirusDetection"
| extend F = parse_json(AdditionalFields)
| extend ThreatName = tostring(F.ThreatName),
         WasRemediated = tostring(F.WasRemediated),
         RemediationAction = tostring(F.RemediationAction)
| where isnotempty(ThreatName)
| extend
    NotRemediated = WasRemediated =~ "false" or RemediationAction has_any ("Allowed", "NotRemediated", "Failed"),
    WasRunning = tostring(F.WasExecutingWhileDetected) =~ "true",
    IsHighImpactFamily = ThreatName has_any (
        "Ransom", "Backdoor", "Mimikatz", "Rootkit", "HackTool", "VirTool", "Exploit",
        "Cobalt", "Meterpreter", "Sliver", "Emotet", "Qakbot", "AsyncRAT",
        "RedLine", "Lumma", "Vidar", "Amadey"),
    RanFromSuspiciousPath = FolderPath has_any (
        "\\Temp\\", "\\AppData\\", "\\Downloads\\", "\\Users\\Public\\",
        "\\ProgramData\\", "\\PerfLogs\\", "/tmp/", "/dev/shm/", "/var/tmp/")
| extend RiskScore = 3 + iff(NotRemediated, 4, 0) + iff(WasRunning, 3, 0)
                       + iff(IsHighImpactFamily, 3, 0) + iff(RanFromSuspiciousPath, 1, 0)
| extend Severity = case(RiskScore >= 10, "Critical", RiskScore >= 7, "High", RiskScore >= 5, "Medium", "Low")
| summarize Detections = count() by Severity
```

## 🦠 AV Overview Tiles
Tiles: Title = `Metric`, Left = `Value`

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
let AV = DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "AntivirusDetection"
    | extend AF = parse_json(AdditionalFields)
    | extend ThreatName = tostring(AF.ThreatName);
union
    (AV | summarize Value = count() | extend Metric = "🦠 Detections", Order = 1),
    (AV | summarize Value = dcount(DeviceName) | extend Metric = "💻 Devices", Order = 2),
    (AV | summarize Value = dcount(ThreatName) | extend Metric = "🧬 Unique Threats", Order = 3),
    (AV | summarize Value = countif(tostring(AF.WasRemediated) =~ "false") | extend Metric = "❌ Not Remediated", Order = 4),
    (AV | summarize Value = countif(tostring(AF.WasExecutingWhileDetected) =~ "true") | extend Metric = "⚠️ Ran Before Caught", Order = 5)
| sort by Order asc
| project Metric, Value
```

## 📈 AV Detections Over Time
Time chart

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
let AV = DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "AntivirusDetection"
    | extend ThreatName = tostring(parse_json(AdditionalFields).ThreatName);
let Top = AV | summarize C = count() by ThreatName | top 5 by C | project ThreatName;
AV
| extend Threat = iff(ThreatName in (Top), ThreatName, "Other")
| summarize Detections = count() by bin(TimeGenerated, 1h), Threat
| render timechart
```

## 🧬 Top Detected Threats
Grid: Bar renderer on `Detections`, Date/Time renderer on `FirstSeen` and `LastSeen`

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceEvents
| where TimeGenerated {TimeRange}
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType == "AntivirusDetection"
| extend AF = parse_json(AdditionalFields)
| summarize Detections = count(), Devices = dcount(DeviceName),
            NotRemediated = countif(tostring(AF.WasRemediated) =~ "false"),
            RanBeforeCaught = countif(tostring(AF.WasExecutingWhileDetected) =~ "true"),
            SamplePath = take_any(FolderPath), SHA256 = take_any(SHA256),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by ThreatName = tostring(AF.ThreatName)
| top 10 by Detections desc
```

## 🤖 AIR Activity
Grid: Date/Time renderer on `LastSeen`

Every entity automated investigation and response (AIR) gave a verdict on or remediated, across all alert sources (antivirus, EDR, custom detections, Office, Identity). Mostly files and processes, plus persistence (registry, services, tasks), IPs, URLs, accounts and emails. Rows that need a look sort first.

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
let Alerts = AlertInfo
    | where TimeGenerated {TimeRange}
    | summarize arg_max(TimeGenerated, Title, Severity, DetectionSource) by AlertId;
let AlertDevices = AlertEvidence
    | where TimeGenerated {TimeRange}
    | where EntityType == "Machine"
    | summarize Device = take_any(DeviceName) by AlertId;
let AirEvidence = AlertEvidence
    | where TimeGenerated {TimeRange}
    | where EntityType != "Machine"
    | extend AF = parse_json(AdditionalFields)
    | extend Verdict = tostring(AF.LastVerdict), Remediation = tostring(AF.LastRemediationState)
    | where isnotempty(Verdict) or isnotempty(Remediation)
    | lookup kind=leftouter Alerts on AlertId
    | lookup kind=leftouter AlertDevices on AlertId
    | extend Device = coalesce(Device, DeviceName)
    | where isempty(TargetDevice) or Device has TargetDevice
    | extend Entity = coalesce(FileName, RegistryKey, RemoteUrl, RemoteIP, AccountUpn, AccountName, EmailSubject, Application)
    | extend Rank = case(
        Remediation has_any ("Failed", "Active", "NotRemediated"), 1,
        Remediation has "Pending", 2,
        Verdict =~ "Malicious" and isempty(Remediation), 3,
        isempty(Remediation), 4,
        5);
AirEvidence
| summarize LastSeen = max(TimeGenerated), Alerts = dcount(AlertId), Devices = dcount(Device),
            DeviceList = make_set(Device, 5), Alert = take_any(Title), Severity = take_any(Severity),
            Source = take_any(DetectionSource), Verdict = take_any(Verdict), Remediation = take_any(Remediation),
            Rank = min(Rank), FolderPath = take_any(FolderPath), SHA256 = take_any(SHA256)
         by EntityType, Entity
| extend Status = case(
    Rank == 1, "🔴 Remediation failed",
    Rank == 2, "🟡 Pending approval",
    Rank == 3, "🟠 Malicious, not remediated",
    Rank == 4, "⚪ Verdict only",
    strcat("🟢 ", Remediation))
| sort by Rank asc, LastSeen desc
| project LastSeen, Status, EntityType, Entity, Verdict, Remediation, Alert, Source, Severity, Devices, DeviceList, Alerts, FolderPath, SHA256
```

**🛠️ Tips**
- **🔴 Remediation failed:** remediate by hand (quarantine, stop the process, remove the persistence) and check why AIR couldn't.
- **🟡 Pending approval:** approve or reject in **Action center**. Devices in **Semi** groups land here.
- **🟠 Malicious, not remediated:** AIR found it malicious but took no action, usually because the device's group has AIR off or set to no automated response.

## 🥧 AIR Remediation Status
Pie chart. Colors: Remediation failed red, Pending approval yellow, Malicious not remediated orange, Verdict only gray, Remediated green.

The same entities as **🤖 AIR Activity**, grouped by status.

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
let Alerts = AlertInfo
    | where TimeGenerated {TimeRange}
    | summarize arg_max(TimeGenerated, Title, Severity, DetectionSource) by AlertId;
let AlertDevices = AlertEvidence
    | where TimeGenerated {TimeRange}
    | where EntityType == "Machine"
    | summarize Device = take_any(DeviceName) by AlertId;
let AirEvidence = AlertEvidence
    | where TimeGenerated {TimeRange}
    | where EntityType != "Machine"
    | extend AF = parse_json(AdditionalFields)
    | extend Verdict = tostring(AF.LastVerdict), Remediation = tostring(AF.LastRemediationState)
    | where isnotempty(Verdict) or isnotempty(Remediation)
    | lookup kind=leftouter Alerts on AlertId
    | lookup kind=leftouter AlertDevices on AlertId
    | extend Device = coalesce(Device, DeviceName)
    | where isempty(TargetDevice) or Device has TargetDevice
    | extend Entity = coalesce(FileName, RegistryKey, RemoteUrl, RemoteIP, AccountUpn, AccountName, EmailSubject, Application)
    | extend Rank = case(
        Remediation has_any ("Failed", "Active", "NotRemediated"), 1,
        Remediation has "Pending", 2,
        Verdict =~ "Malicious" and isempty(Remediation), 3,
        isempty(Remediation), 4,
        5);
AirEvidence
| summarize Rank = min(Rank) by EntityType, Entity
| extend Status = case(
    Rank == 1, "🔴 Remediation failed",
    Rank == 2, "🟡 Pending approval",
    Rank == 3, "🟠 Malicious, not remediated",
    Rank == 4, "⚪ Verdict only",
    "🟢 Remediated")
| summarize Entities = count() by Status
```

## 🔍 Scan Coverage
Tiles: Title = `Metric`, Left = `Value`

Active, onboarded devices against completed Defender Antivirus scans. **Coverage %** is the share of active devices with a completed scan in the last 7 days.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = trim(" ", "{DeviceName}");
let Active = DeviceInfo
    | where TimeGenerated > ago(7d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, DeviceName, OnboardingStatus, SensorHealthState, OSPlatform) by DeviceId
    | where OnboardingStatus == "Onboarded" and SensorHealthState == "Active";
let Scans = DeviceEvents
    | where TimeGenerated > ago(30d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("AntivirusScanCompleted", "AntivirusScanCancelled", "AntivirusScanFailed")
    | extend AF = parse_json(AdditionalFields)
    | extend ScanType = case(tostring(AF.ScanParametersIndex) == "2" or tostring(AF) has "Full", "Full",
                             tostring(AF.ScanParametersIndex) == "1" or tostring(AF) has "Quick", "Quick", "Other")
    | summarize LastScan = maxif(TimeGenerated, ActionType == "AntivirusScanCompleted"),
                LastScanType = take_anyif(ScanType, ActionType == "AntivirusScanCompleted"),
                LastFull = maxif(TimeGenerated, ActionType == "AntivirusScanCompleted" and ScanType == "Full"),
                FailedScans = countif(ActionType != "AntivirusScanCompleted")
             by DeviceId;
Active
| lookup kind=leftouter Scans on DeviceId
| summarize ActiveDevices = count(), Scanned7d = countif(LastScan > ago(7d)), Full30d = countif(isnotnull(LastFull)),
            NoScan30d = countif(isnull(LastScan)), WithFailures = countif(FailedScans > 0)
| extend Coverage = round(100.0 * Scanned7d / max_of(ActiveDevices, 1), 1)
| project Rows = pack_array(
    bag_pack("Metric", "🖥️ Active Devices", "Value", tostring(ActiveDevices)),
    bag_pack("Metric", "✅ Scanned (7d)", "Value", tostring(Scanned7d)),
    bag_pack("Metric", "🔬 Full Scan (30d)", "Value", tostring(Full30d)),
    bag_pack("Metric", "🚫 No Scan (30d)", "Value", tostring(NoScan30d)),
    bag_pack("Metric", "⚠️ Failed or Cancelled Scans", "Value", tostring(WithFailures)),
    bag_pack("Metric", "📊 Scan Coverage", "Value", strcat(Coverage, "%")))
| mv-expand Rows
| project Metric = tostring(Rows.Metric), Value = tostring(Rows.Value)
```

## 🚫 Devices Not Scanned
Grid: Date/Time renderer on `LastScan`, `LastFull` and `LastSeen`

Active, onboarded devices with no completed scan in the last 7 days, worst first. Devices in **passive mode** (another AV is primary) don't run Defender scans and show up here; check them with the AV mode query in Advanced Hunting.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = trim(" ", "{DeviceName}");
let Active = DeviceInfo
    | where TimeGenerated > ago(7d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, DeviceName, OnboardingStatus, SensorHealthState, OSPlatform) by DeviceId
    | where OnboardingStatus == "Onboarded" and SensorHealthState == "Active";
let Scans = DeviceEvents
    | where TimeGenerated > ago(30d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("AntivirusScanCompleted", "AntivirusScanCancelled", "AntivirusScanFailed")
    | extend AF = parse_json(AdditionalFields)
    | extend ScanType = case(tostring(AF.ScanParametersIndex) == "2" or tostring(AF) has "Full", "Full",
                             tostring(AF.ScanParametersIndex) == "1" or tostring(AF) has "Quick", "Quick", "Other")
    | summarize LastScan = maxif(TimeGenerated, ActionType == "AntivirusScanCompleted"),
                LastScanType = take_anyif(ScanType, ActionType == "AntivirusScanCompleted"),
                LastFull = maxif(TimeGenerated, ActionType == "AntivirusScanCompleted" and ScanType == "Full"),
                FailedScans = countif(ActionType != "AntivirusScanCompleted")
             by DeviceId;
Active
| lookup kind=leftouter Scans on DeviceId
| where isnull(LastScan) or LastScan < ago(7d)
| extend DaysSinceScan = iff(isnull(LastScan), long(null), datetime_diff("day", now(), LastScan))
| extend Rank = case(isnull(LastScan), 1, DaysSinceScan >= 14, 2, 3)
| extend Status = case(Rank == 1, "🔴 No scan in 30 days", Rank == 2, "🟠 14+ days", "🟡 7+ days")
| sort by Rank asc, DaysSinceScan desc
| project DeviceName, OSPlatform, Status, DaysSinceScan, LastScan, LastScanType, LastFull,
          FailedScans = coalesce(FailedScans, 0), LastSeen = TimeGenerated
```

## ⚠️ Scan Failures
Grid: Date/Time renderer on `LastSeen`

Cancelled and failed scans per device. Repeated cancellations usually mean a user or a maintenance window stopping scheduled scans; failures point to a broken engine or a scan exclusion problem.

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceEvents
| where TimeGenerated {TimeRange}
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType in ("AntivirusScanCancelled", "AntivirusScanFailed")
| extend AF = parse_json(AdditionalFields)
| extend ScanType = case(tostring(AF.ScanParametersIndex) == "2" or tostring(AF) has "Full", "Full",
                         tostring(AF.ScanParametersIndex) == "1" or tostring(AF) has "Quick", "Quick", "Other")
| summarize Count = count(), LastSeen = max(TimeGenerated), ScanTypes = make_set(ScanType, 3),
            Detail = take_any(substring(AdditionalFields, 0, 300))
         by DeviceName, Result = iff(ActionType == "AntivirusScanFailed", "🔴 Failed", "🟡 Cancelled")
| sort by Result asc, Count desc
```

## 📈 Scans Over Time
Time chart

Completed scans per day, quick vs. full. A sudden drop usually means a scheduled scan policy stopped applying.

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceEvents
| where TimeGenerated {TimeRange}
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType == "AntivirusScanCompleted"
| extend AF = parse_json(AdditionalFields)
| extend ScanType = case(tostring(AF.ScanParametersIndex) == "2" or tostring(AF) has "Full", "Full",
                         tostring(AF.ScanParametersIndex) == "1" or tostring(AF) has "Quick", "Quick", "Other")
| summarize Scans = count() by bin(TimeGenerated, 1d), ScanType
| render timechart
```

## 🧬 Stale Signatures
Grid: Date/Time renderer on `LastUpdate` and `LastFailure`

Active, onboarded devices whose antivirus definitions haven't updated in 3+ days, or whose updates are failing. Stale signatures make every scan less useful.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = trim(" ", "{DeviceName}");
let Active = DeviceInfo
    | where TimeGenerated > ago(7d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, DeviceName, OnboardingStatus, SensorHealthState, OSPlatform) by DeviceId
    | where OnboardingStatus == "Onboarded" and SensorHealthState == "Active";
let Updates = DeviceEvents
    | where TimeGenerated > ago(14d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("AntivirusDefinitionsUpdated", "AntivirusDefinitionsUpdateFailed")
    | summarize LastUpdate = maxif(TimeGenerated, ActionType == "AntivirusDefinitionsUpdated"),
                LastFailure = maxif(TimeGenerated, ActionType == "AntivirusDefinitionsUpdateFailed"),
                Failures = countif(ActionType == "AntivirusDefinitionsUpdateFailed"),
                FailureDetail = take_anyif(substring(AdditionalFields, 0, 300), ActionType == "AntivirusDefinitionsUpdateFailed")
             by DeviceId;
Active
| lookup kind=leftouter Updates on DeviceId
| extend DaysSinceUpdate = iff(isnull(LastUpdate), long(null), datetime_diff("day", now(), LastUpdate)),
         Failures = coalesce(Failures, 0)
| where isnull(LastUpdate) or DaysSinceUpdate >= 3 or Failures > 0
| extend Rank = case(isnull(LastUpdate), 1, DaysSinceUpdate >= 7, 2, Failures > 0 and LastFailure > LastUpdate, 3, 4)
| extend Status = case(Rank == 1, "🔴 No update in 14 days", Rank == 2, "🟠 7+ days old",
                       Rank == 3, "🟡 Latest update failed", "🟡 3+ days old")
| sort by Rank asc, DaysSinceUpdate desc
| project DeviceName, OSPlatform, Status, DaysSinceUpdate, LastUpdate, Failures, LastFailure, FailureDetail
```

⚠️ Definition update events aren't reported on every platform. If every device shows **🔴 No update in 14 days**, your tenant doesn't log them; use the signature version query in Advanced Hunting instead.

## 🛡️ Likely Passive Mode
Grid: Date/Time renderer on `LastDefenderScan` and `LastSeen`

Active, onboarded devices where Defender Antivirus doesn't look like the primary AV. The exact AV mode lives in a TVM table that isn't available in Sentinel, so this panel infers it: another AV or EDR agent running on the device, and no Defender scans in 14 days. Confirm with the AV mode query in Advanced Hunting.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = trim(" ", "{DeviceName}");
let ThirdPartyAgents = datatable(Process:string, Product:string) [
    "csfalconservice.exe", "CrowdStrike Falcon", "csfalconcontainer.exe", "CrowdStrike Falcon", "falcon-sensor", "CrowdStrike Falcon",
    "sentinelagent.exe", "SentinelOne", "sentinelservicehost.exe", "SentinelOne", "sentinel-agent", "SentinelOne",
    "cb.exe", "Carbon Black", "repmgr.exe", "Carbon Black", "cylancesvc.exe", "Cylance",
    "sophoshealth.exe", "Sophos", "savservice.exe", "Sophos", "mcshield.exe", "Trellix / McAfee", "mfemms.exe", "Trellix / McAfee",
    "xagt.exe", "Trellix HX", "ekrn.exe", "ESET", "avp.exe", "Kaspersky", "bdservicehost.exe", "Bitdefender",
    "ccsvchst.exe", "Symantec", "ntrtscan.exe", "Trend Micro", "tmccsf.exe", "Trend Micro",
    "minionhost.exe", "Cybereason", "elastic-endpoint.exe", "Elastic", "wrsa.exe", "Webroot"];
let Active = DeviceInfo
    | where TimeGenerated > ago(7d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, DeviceName, OnboardingStatus, SensorHealthState, OSPlatform, DeviceType) by DeviceId
    | where OnboardingStatus == "Onboarded" and SensorHealthState == "Active";
let Agents = union isfuzzy=true
        (DeviceNetworkEvents | where TimeGenerated > ago(7d) | project DeviceId, Process = tolower(InitiatingProcessFileName)),
        (DeviceProcessEvents | where TimeGenerated > ago(7d) | project DeviceId, Process = tolower(FileName))
    | where Process in ((ThirdPartyAgents | project Process))
    | distinct DeviceId, Process
    | lookup kind=inner ThirdPartyAgents on Process
    | summarize ThirdPartyAV = strcat_array(make_set(Product, 3), ", ") by DeviceId;
let DefenderAV = DeviceEvents
    | where TimeGenerated > ago(14d)
    | where ActionType startswith "Antivirus"
    | summarize LastDefenderScan = maxif(TimeGenerated, ActionType == "AntivirusScanCompleted"),
                LastDefenderEvent = max(TimeGenerated) by DeviceId;
Active
| lookup kind=leftouter Agents on DeviceId
| lookup kind=leftouter DefenderAV on DeviceId
| extend HasThirdParty = isnotempty(ThirdPartyAV), Scanned = isnotnull(LastDefenderScan)
| where HasThirdParty or not(Scanned)
| extend Rank = case(HasThirdParty and not(Scanned), 1, not(Scanned), 2, 3)
| extend Status = case(
    Rank == 1, "🟠 Likely passive: another AV is running, no Defender scans",
    Rank == 2, "🟡 No Defender scans and no other AV found: check AV is on",
    "ℹ️ Another agent is running, but Defender still scans")
| sort by Rank asc, DeviceName asc
| project DeviceName, OSPlatform, DeviceType, Status, ThirdPartyAV, LastDefenderScan, LastDefenderEvent, LastSeen = TimeGenerated
```

**🛠️ Tips**
- **🟠 Likely passive** is expected when another AV is primary (for example servers running CrowdStrike). Defender still provides EDR in block mode and detections there, so make sure EDR in block mode is on.
- **🟡** rows are the ones to worry about: no Defender scans and no other AV seen. Check whether AV is disabled or the device needs the full AV mode check.
- Add any other AV or EDR your environment uses to `ThirdPartyAgents`.

## 🥷 EDR Evasions
Grid

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
let EdrProcesses = dynamic([
    "MsMpEng.exe", "MsSense.exe", "SenseIR.exe", "SenseCncProxy.exe",
    "CSFalconService.exe", "CSFalconContainer.exe",
    "SentinelAgent.exe", "SentinelServiceHost.exe", "SentinelStaticEngine.exe",
    "cb.exe", "RepMgr.exe", "RepUx.exe", "CylanceSvc.exe",
    "SophosHealth.exe", "SAVService.exe", "McShield.exe", "mfemms.exe",
    "ccSvcHst.exe", "SmcGui.exe", "xagt.exe", "TmCCSF.exe", "elastic-agent.exe"
]);
let EdrServices = dynamic([
    "WinDefend", "Sense", "WdNisSvc", "SecurityHealthService", "wscsvc",
    "CSFalconService", "SentinelAgent", "CbDefense", "CylanceSvc",
    "SAVService", "McAfeeFramework", "SepMasterService", "xagt"
]);
let VulnerableDrivers = dynamic([
    "rtcore64.sys", "rtkvhd64.sys", "gdrv.sys", "iqvw64e.sys", "dbutil_2_3.sys",
    "mhyprot2.sys", "procexp152.sys", "aswarpot.sys", "truesight.sys",
    "viragt64.sys", "kprocesshacker.sys", "gmer64.sys", "nvflash.sys",
    "elrawdsk.sys", "atillk64.sys", "speedfan.sys", "winio64.sys"
]);
let EdrKillerTools = dynamic([
    "aukill.exe", "terminator.exe", "edrkillshifter.exe", "edrsilencer.exe",
    "backstab.exe", "edrsandblast.exe", "gmer.exe", "processhacker.exe",
    "pchunter64.exe", "kdu.exe", "spyboy.exe", "zam64.sys"
]);
union isfuzzy=true
// 1. BYOVD - vulnerable signed driver loaded
(
    DeviceImageLoadEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName has_any (VulnerableDrivers)
    | extend Technique = "🔴 BYOVD Vulnerable Driver Load",
             RiskScore = 9,
             Detail = substring(strcat("Driver: ", FileName, " | Path: ", FolderPath, " | By: ", InitiatingProcessFileName), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName = InitiatingProcessAccountName,
              ProcessName = InitiatingProcessFileName, Detail
),
// 1b. BYOVD - vulnerable driver dropped
(
    DeviceFileEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName has_any (VulnerableDrivers)
    | where ActionType in ("FileCreated", "FileModified")
    | extend Technique = "🔴 BYOVD Vulnerable Driver Dropped",
             RiskScore = 9,
             Detail = substring(strcat("Driver: ", FileName, " | Path: ", FolderPath, " | By: ", InitiatingProcessFileName), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName = InitiatingProcessAccountName,
              ProcessName = InitiatingProcessFileName, Detail
),
// 2. EDR-killer tooling
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend CmdArgs = replace_regex(ProcessCommandLine, @'(?i)^\s*"?[^"]*?\.exe"?', "")
    | where tolower(FileName) in~ (EdrKillerTools)
        or (CmdArgs has_any (EdrKillerTools) and CmdArgs has_any (EdrProcesses))
    | extend Technique = "🔴 EDR-Killer Tool Execution",
             RiskScore = 10,
             Detail = substring(strcat(FileName, " | ", CmdArgs, " | Path: ", FolderPath), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName, ProcessName = FileName, Detail
),
// 3. EDR process termination
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend CmdArgs = replace_regex(ProcessCommandLine, @'(?i)^\s*"?[^"]*?\.exe"?', "")
    | where FileName in~ ("taskkill.exe", "tskill.exe", "wmic.exe", "powershell.exe", "pwsh.exe", "pskill.exe", "pskill64.exe")
    | where CmdArgs has_any (EdrProcesses)
    | where CmdArgs has_any ("/f", "/im", "/pid", "Stop-Process", "kill", "terminate", "-Force")
    | extend Technique = "🔴 EDR Process Termination",
             RiskScore = 9,
             Detail = substring(strcat(FileName, " | ", CmdArgs), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName, ProcessName = FileName, Detail
),
// 4. EDR service stop / disable
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend CmdArgs = replace_regex(ProcessCommandLine, @'(?i)^\s*"?[^"]*?\.exe"?', "")
    | where FileName in~ ("sc.exe", "net.exe", "net1.exe", "powershell.exe", "pwsh.exe", "reg.exe")
    | where CmdArgs has_any (EdrServices)
    | where CmdArgs has_any ("stop", "delete", "disabled", "start= disabled", "Stop-Service", "Set-Service", "config", "Remove-Service")
    | extend Technique = "🔴 EDR Service Stop / Disable",
             RiskScore = 9,
             Detail = substring(strcat(FileName, " | ", CmdArgs), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName, ProcessName = FileName, Detail
),
// 5. Defender tampering
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend CmdArgs = replace_regex(ProcessCommandLine, @'(?i)^\s*"?[^"]*?\.exe"?', "")
    | where CmdArgs has_any (
        "DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
        "DisableIOAVProtection", "DisableScriptScanning",
        "DisableArchiveScanning", "DisableBlockAtFirstSeen",
        "DisableAntiSpyware", "DisableAntiVirus",
        "TamperProtection", "MpEnablePus",
        "Add-MpPreference -ExclusionPath", "Add-MpPreference -ExclusionProcess",
        "Add-MpPreference -ExclusionExtension",
        "AmsiScanBuffer", "amsiInitFailed", "AmsiUtils"
    )
    | extend IsExclusion = CmdArgs has "ExclusionPath" or CmdArgs has "ExclusionProcess" or CmdArgs has "ExclusionExtension"
    | extend Technique = iff(IsExclusion, "🟠 Defender Exclusion Added", "🔴 Defender Protection Disabled"),
             RiskScore = iff(IsExclusion, 7, 9),
             Detail = substring(strcat(FileName, " | ", CmdArgs), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName, ProcessName = FileName, Detail
),
// 6. Safe Mode abuse
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend CmdArgs = replace_regex(ProcessCommandLine, @'(?i)^\s*"?[^"]*?\.exe"?', "")
    | where CmdArgs has_any ("bcdedit", "safeboot", "bootstatuspolicy")
    | where CmdArgs has_any ("/set", "safeboot network", "safeboot minimal", "-set")
    | extend Technique = "🔴 Safe Mode Boot Configuration",
             RiskScore = 9,
             Detail = substring(strcat(FileName, " | ", CmdArgs), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName, ProcessName = FileName, Detail
),
// 7. Event log / telemetry tampering
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend CmdArgs = replace_regex(ProcessCommandLine, @'(?i)^\s*"?[^"]*?\.exe"?', "")
    | where CmdArgs has_any (
        "wevtutil cl", "wevtutil sl", "Clear-EventLog", "Remove-EventLog",
        "auditpol /clear", "auditpol /remove", "auditpol /set",
        "fsutil usn deletejournal", "EtwEventWrite", "PatchTraceLogging"
    )
    | extend Technique = "🔴 Event Log / ETW Tampering",
             RiskScore = 9,
             Detail = substring(strcat(FileName, " | ", CmdArgs), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName, ProcessName = FileName, Detail
),
// 8. Native Defender tamper events
(
    DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in (
        "AntivirusDisabled", "AntivirusConfigurationChange",
        "TamperingAttempt", "SecurityLogCleared",
        "AntivirusScanCancelled", "AntivirusEmergencyUpdatesInstalled"
    )
    | extend Technique = "🔴 Native Defender Tamper Event",
             RiskScore = 9,
             Detail = substring(strcat(ActionType, " | ", tostring(AdditionalFields)), 0, 300)
    | project TimeGenerated, Technique, RiskScore, DeviceName,
              AccountName = InitiatingProcessAccountName,
              ProcessName = InitiatingProcessFileName, Detail
)
| extend Severity = case(
    RiskScore >= 9, "🔴 Critical",
    RiskScore >= 7, "🟠 High",
    "🟡 Medium"
)
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    OccurrenceCount = count(),
    Details = make_set(Detail, 3)
    by Technique, Severity, RiskScore, DeviceName, AccountName, ProcessName
| project
    FirstSeen,
    Severity,
    OccurrenceCount,
    Technique,
    DeviceName,
    AccountName,
    ProcessName,
    Details,
    RiskScore,
    LastSeen
| sort by RiskScore desc, OccurrenceCount desc
```

**Note:** `AntivirusScanCancelled` and `AntivirusEmergencyUpdatesInstalled` also happen during normal operation. Remove them from section 8 if that row gets noisy.

## 💓 Defender Health
Grid

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = trim(" ", "{DeviceName}");
let Lookback = 30d;
let MDE = DeviceInfo
    | where TimeGenerated > ago(Lookback)
    | where OnboardingStatus == "Onboarded" or isnotempty(ClientVersion)
    | summarize by Name = tolower(tostring(split(DeviceName, ".")[0]));
let NotOnboarded = union isfuzzy=true
    (Heartbeat
        | where TimeGenerated > ago(Lookback)
        | extend Name = tolower(tostring(split(Computer, ".")[0]))
        | summarize arg_max(TimeGenerated, OSType, ComputerIP, ResourceGroup) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSType, IP = ComputerIP,
                  Source = "Heartbeat (Azure Monitor agent)", Detail = strcat("RG: ", ResourceGroup)),
    (DeviceInfo
        | where TimeGenerated > ago(Lookback)
        | where isnotempty(OnboardingStatus) and OnboardingStatus != "Onboarded"
        | extend Name = tolower(tostring(split(DeviceName, ".")[0]))
        | summarize arg_max(TimeGenerated, OSPlatform, OnboardingStatus, DeviceType, PublicIP) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSPlatform, IP = PublicIP,
                  Source = "Defender device discovery", Detail = strcat(OnboardingStatus, " | ", DeviceType))
    | where Name !in (MDE)
    | where isempty(TargetDevice) or Name has tolower(TargetDevice)
    | summarize LastSeen = max(LastSeen), OS = take_any(OS), IP = take_any(IP),
                Sources = make_set(Source), Detail = take_any(Detail) by Name;
let TP = DeviceRegistryEvents
    | where TimeGenerated > ago(90d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where RegistryKey has @"Microsoft\Windows Defender\Features"
    | where RegistryValueName == "TamperProtection"
    | summarize arg_max(TimeGenerated, RegistryValueData) by DeviceId
    | project DeviceId, TPValue = RegistryValueData, TPChanged = TimeGenerated;
let ActiveHistory = DeviceInfo
    | where TimeGenerated > ago(180d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize LastActive = maxif(TimeGenerated, SensorHealthState == "Active") by DeviceId;
let Unhealthy = DeviceInfo
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, OnboardingStatus, SensorHealthState, OSPlatform) by DeviceName, DeviceId
    | where OnboardingStatus == "Onboarded"
    | where SensorHealthState !in~ ("Active", "")
    | join kind=leftouter TP on DeviceId
    | lookup kind=leftouter ActiveHistory on DeviceId
    | extend IsInactive = SensorHealthState =~ "Inactive"
    | extend DaysInactive = iff(IsInactive, iff(isnull(LastActive), 180, datetime_diff("day", now(), LastActive)), long(null))
    | extend TamperProtection = case(
        TPValue == "5", "✅ On",
        TPValue in ("0", "4"), "⛔ Off",
        OSPlatform !startswith "Windows", "N/A",
        "❔ Unknown")
    | extend SevRank = case(
        TamperProtection == "⛔ Off", 1,
        IsInactive and DaysInactive >= 90, 4,
        IsInactive and DaysInactive >= 60, 3,
        IsInactive and DaysInactive >= 30, 2,
        IsInactive, 1,
        SensorHealthState has "Misconfigured", 1,
        SensorHealthState has "ImpairedCommunication", 2,
        3)
    | extend InactiveAge = case(
        not(IsInactive), "",
        DaysInactive >= 180, "180+ days (none Active in lookback)",
        DaysInactive >= 90, "90+ days: likely decommissioned",
        DaysInactive >= 60, "60-89 days: probably decommissioned",
        DaysInactive >= 30, "30-59 days: confirm with owner",
        "Under 30 days: recently went quiet")
    | project LastSeen = TimeGenerated, SevRank, DeviceName, OSPlatform, SensorHealthState, DaysInactive, InactiveAge, LastActive,
              TamperProtection, TPChanged, OnboardingStatus, Source = "Defender", DeviceId;
union
    Unhealthy,
    (NotOnboarded
        | project LastSeen, SevRank = 1, DeviceName = Name, OSPlatform = OS, SensorHealthState = "No sensor",
                  TamperProtection = "N/A", OnboardingStatus = "⚠️ Not Onboarded", Source = strcat_array(Sources, ", "))
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", SevRank == 3, "🟡 Medium", "🔵 Low")
| sort by SevRank asc, LastSeen desc
| project LastSeen, Severity, DeviceName, OSPlatform, SensorHealthState, DaysInactive, InactiveAge, LastActive,
          TamperProtection, TPChanged, OnboardingStatus, Source, DeviceId
```

**Inactive sensors are ranked by how long they've been silent**, measured from the last time `DeviceInfo` showed the sensor as Active (180-day lookback):

| Days inactive | Severity | Usually means |
|---|---|---|
| Under 30 | 🔴 Critical | Recently went quiet: offline, traveling, or the sensor broke |
| 30–59 | 🟠 High | Confirm with the owner |
| 60–89 | 🟡 Medium | Probably decommissioned or rebuilt |
| 90+ | 🔵 Low | Likely decommissioned: offboard it to clean up the device list |

Defender only marks a sensor Inactive after about 7 days without contact, so the count starts there. A device rebuilt under the same name gets a new DeviceId, and its old record ages into Low.

`TamperProtection` comes from registry changes in the last 90 days. A device that hasn't changed the setting shows **Unknown**.

**⚠️ Not Onboarded** rows have no Defender sensor at all, using the same 30-day logic as the [Not Onboarded Devices](#-not-onboarded-devices) panel.

## 🖥️ Device Overview
Tiles: Title = `Metric`, Left = `Value`

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = trim(" ", "{DeviceName}");
let Lookback = 30d;
let MDE = DeviceInfo
    | where TimeGenerated > ago(Lookback)
    | where OnboardingStatus == "Onboarded" or isnotempty(ClientVersion)
    | summarize by Name = tolower(tostring(split(DeviceName, ".")[0]));
let NotOnboarded = union isfuzzy=true
    (Heartbeat
        | where TimeGenerated > ago(Lookback)
        | extend Name = tolower(tostring(split(Computer, ".")[0]))
        | summarize arg_max(TimeGenerated, OSType, ComputerIP, ResourceGroup) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSType, IP = ComputerIP,
                  Source = "Heartbeat (Azure Monitor agent)", Detail = strcat("RG: ", ResourceGroup)),
    (DeviceInfo
        | where TimeGenerated > ago(Lookback)
        | where isnotempty(OnboardingStatus) and OnboardingStatus != "Onboarded"
        | extend Name = tolower(tostring(split(DeviceName, ".")[0]))
        | summarize arg_max(TimeGenerated, OSPlatform, OnboardingStatus, DeviceType, PublicIP) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSPlatform, IP = PublicIP,
                  Source = "Defender device discovery", Detail = strcat(OnboardingStatus, " | ", DeviceType))
    | where Name !in (MDE)
    | where isempty(TargetDevice) or Name has tolower(TargetDevice)
    | summarize LastSeen = max(LastSeen), OS = take_any(OS), IP = take_any(IP),
                Sources = make_set(Source), Detail = take_any(Detail) by Name;
let H = DeviceInfo
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, OnboardingStatus, SensorHealthState) by DeviceId
    | where OnboardingStatus == "Onboarded";
let Onboarded = toscalar(H | count);
let Missing = toscalar(NotOnboarded | count);
let Total = Onboarded + Missing;
H
| summarize Active = countif(SensorHealthState == "Active"),
            Inactive = countif(SensorHealthState == "Inactive"),
            Impaired = countif(SensorHealthState has_any ("Impaired", "Misconfigured"))
| project Rows = pack_array(
    bag_pack("Metric", "🖥️ Total Devices", "Value", tostring(Total)),
    bag_pack("Metric", "💻 Onboarded", "Value", tostring(Onboarded)),
    bag_pack("Metric", "🚫 Not Onboarded", "Value", tostring(Missing)),
    bag_pack("Metric", "✅ Active", "Value", tostring(Active)),
    bag_pack("Metric", "⛔ Inactive", "Value", tostring(Inactive)),
    bag_pack("Metric", "⚠️ Impaired", "Value", tostring(Impaired)),
    bag_pack("Metric", "📊 Onboarding Coverage", "Value", strcat(round(100.0 * Onboarded / max_of(Total, 1), 1), "%")))
| mv-expand Rows
| project Metric = tostring(Rows.Metric), Value = tostring(Rows.Value)
```

**Onboarding Coverage** is onboarded devices out of all devices, onboarded plus not onboarded. Sensor health (Active, Inactive, Impaired) is in its own tiles and the **Active vs Inactive Sensors** pie.

## 🟢 Active vs Inactive Sensors
Pie chart. Colors: Active green, Inactive red, Impaired orange, Unknown gray.

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceInfo
| where TimeGenerated {TimeRange}
| where isempty(TargetDevice) or DeviceName has TargetDevice
| summarize arg_max(TimeGenerated, OnboardingStatus, SensorHealthState) by DeviceId
| where OnboardingStatus == "Onboarded"
| extend Status = case(
    SensorHealthState == "Active", "✅ Active",
    SensorHealthState == "Inactive", "⛔ Inactive",
    SensorHealthState has_any ("Impaired", "Misconfigured"), "⚠️ Impaired",
    "❔ Unknown")
| summarize Devices = count() by Status
```

Onboarded devices only. Devices without a sensor are in **Onboarded vs Not Onboarded**.

## 🥧 Onboarding Status
Pie chart. Colors: Onboarded green, Not Onboarded orange, Unsupported red, Insufficient Info gray.

⏱️ **Time range:** TimeRange parameter.

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceInfo
| where TimeGenerated {TimeRange}
| where isempty(TargetDevice) or DeviceName has TargetDevice
| summarize arg_max(TimeGenerated, OnboardingStatus) by DeviceId
| extend Status = case(
    OnboardingStatus == "Onboarded", "✅ Onboarded",
    OnboardingStatus == "Can be onboarded", "⚠️ Not Onboarded",
    OnboardingStatus == "Unsupported", "⛔ Unsupported",
    "❔ Insufficient Info")
| summarize Devices = count() by Status
```

"Not Onboarded" only shows devices that Defender's device discovery found on the network. With discovery off, or nothing unmanaged on the network, this pie is all Onboarded.

## 🧩 Onboarded vs Not Onboarded
Pie chart. Colors: Onboarded green, Not Onboarded orange.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = tolower(trim(" ", "{DeviceName}"));
let Lookback = 30d;
let MDE = DeviceInfo
    | where TimeGenerated > ago(Lookback)
    | where OnboardingStatus == "Onboarded" or isnotempty(ClientVersion)
    | summarize by Name = tolower(tostring(split(DeviceName, ".")[0]));
let NotOnboarded = union isfuzzy=true
    (Heartbeat
        | where TimeGenerated > ago(Lookback)
        | extend Name = tolower(tostring(split(Computer, ".")[0]))
        | summarize arg_max(TimeGenerated, OSType, ComputerIP, ResourceGroup) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSType, IP = ComputerIP,
                  Source = "Heartbeat (Azure Monitor agent)", Detail = strcat("RG: ", ResourceGroup)),
    (DeviceInfo
        | where TimeGenerated > ago(Lookback)
        | where isnotempty(OnboardingStatus) and OnboardingStatus != "Onboarded"
        | extend Name = tolower(tostring(split(DeviceName, ".")[0]))
        | summarize arg_max(TimeGenerated, OSPlatform, OnboardingStatus, DeviceType, PublicIP) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSPlatform, IP = PublicIP,
                  Source = "Defender device discovery", Detail = strcat(OnboardingStatus, " | ", DeviceType))
    | where Name !in (MDE)
    | where isempty(TargetDevice) or Name has tolower(TargetDevice)
    | summarize LastSeen = max(LastSeen), OS = take_any(OS), IP = take_any(IP),
                Sources = make_set(Source), Detail = take_any(Detail) by Name;
MDE
| where isempty(TargetDevice) or Name has TargetDevice
| summarize Devices = count()
| extend Status = "✅ Onboarded"
| union (NotOnboarded | summarize Devices = count() | extend Status = "⚠️ Not Onboarded")
| where Devices > 0
| project Status, Devices
```

Uses the same 30-day logic as **Not Onboarded Devices**, so the orange slice matches that panel's row count.

## 🚫 Not Onboarded Devices
Grid

Every machine without a Defender sensor in the last 30 days, from two sources: machines sending Azure Monitor heartbeats that don't match a Defender device, and devices Defender discovered on the network but isn't protecting. Devices are matched on short hostname.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = tolower(trim(" ", "{DeviceName}"));
let Lookback = 30d;
let MDE = DeviceInfo
    | where TimeGenerated > ago(Lookback)
    | where OnboardingStatus == "Onboarded" or isnotempty(ClientVersion)
    | summarize by Name = tolower(tostring(split(DeviceName, ".")[0]));
let NotOnboarded = union isfuzzy=true
    (Heartbeat
        | where TimeGenerated > ago(Lookback)
        | extend Name = tolower(tostring(split(Computer, ".")[0]))
        | summarize arg_max(TimeGenerated, OSType, ComputerIP, ResourceGroup) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSType, IP = ComputerIP,
                  Source = "Heartbeat (Azure Monitor agent)", Detail = strcat("RG: ", ResourceGroup)),
    (DeviceInfo
        | where TimeGenerated > ago(Lookback)
        | where isnotempty(OnboardingStatus) and OnboardingStatus != "Onboarded"
        | extend Name = tolower(tostring(split(DeviceName, ".")[0]))
        | summarize arg_max(TimeGenerated, OSPlatform, OnboardingStatus, DeviceType, PublicIP) by Name
        | project Name, LastSeen = TimeGenerated, OS = OSPlatform, IP = PublicIP,
                  Source = "Defender device discovery", Detail = strcat(OnboardingStatus, " | ", DeviceType))
    | where Name !in (MDE)
    | where isempty(TargetDevice) or Name has tolower(TargetDevice)
    | summarize LastSeen = max(LastSeen), OS = take_any(OS), IP = take_any(IP),
                Sources = make_set(Source), Detail = take_any(Detail) by Name;
NotOnboarded
| extend Status = "⚠️ Not Onboarded"
| project Status, Name, OS, LastSeen, IP, Sources, Detail
| sort by LastSeen desc
```
