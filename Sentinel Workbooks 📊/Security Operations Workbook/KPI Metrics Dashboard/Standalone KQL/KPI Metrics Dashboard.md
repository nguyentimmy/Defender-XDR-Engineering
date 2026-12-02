# 📊 KPI Metrics (Standalone KQL)

The queries behind the **KPI Metrics** dashboard, with the workbook parameters replaced so they run as-is in **Microsoft Sentinel Logs** or **Advanced Hunting** in the Defender portal.

- ⏱️ `LookbackWindow` at the top of a query sets the lookback (default 7 days). Queries without it use their own fixed lookback.
- 🎯 Filters such as `TargetDevice` or `TargetUser` start empty, which means everything. Fill them in to narrow down.

> ⚠️ **Disclaimer:** These queries don't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

## 📊 KPI Summary

<details>
<summary>📜 Show KQL (29 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Inc = SecurityIncident
    | where TimeGenerated > ago(LookbackWindow)
    | where CreatedTime > ago(LookbackWindow)
    | summarize arg_max(TimeGenerated, *),
                FirstAck = minif(TimeGenerated, Status != "New" or isnotempty(tostring(Owner.assignedTo)))
             by IncidentNumber
    | extend MTTD = datetime_diff("minute", CreatedTime, FirstActivityTime) / 60.0,
             MTTA = datetime_diff("minute", FirstAck, CreatedTime) / 60.0,
             MTTR = iff(Status == "Closed", datetime_diff("minute", ClosedTime, CreatedTime) / 60.0, real(null));
Inc
| summarize MTTD = avgif(MTTD, MTTD >= 0),
            MTTA = avgif(MTTA, MTTA >= 0),
            MTTR = avgif(MTTR, MTTR >= 0),
            Closed = countif(Status == "Closed"),
            Classified = countif(isnotempty(Classification)),
            TP = countif(Classification == "TruePositive"),
            BP = countif(Classification == "BenignPositive"),
            FP = countif(Classification == "FalsePositive")
| extend Rows = pack_array(
    bag_pack("Metric", "🔎 MTTD", "Value", iff(isnan(MTTD) or isnull(MTTD), "-", strcat(round(MTTD, 1), " h"))),
    bag_pack("Metric", "⏱️ MTTA", "Value", iff(isnan(MTTA) or isnull(MTTA), "-", strcat(round(MTTA, 1), " h"))),
    bag_pack("Metric", "🏁 MTTR", "Value", iff(isnan(MTTR) or isnull(MTTR), "-", strcat(round(MTTR, 1), " h"))),
    bag_pack("Metric", "✅ Closed", "Value", tostring(Closed)),
    bag_pack("Metric", "🎯 True Positive", "Value", iff(Classified == 0, "-", strcat(round(100.0 * TP / Classified, 0), "%"))),
    bag_pack("Metric", "🟢 Benign Positive", "Value", iff(Classified == 0, "-", strcat(round(100.0 * BP / Classified, 0), "%"))),
    bag_pack("Metric", "⚪ False Positive", "Value", iff(Classified == 0, "-", strcat(round(100.0 * FP / Classified, 0), "%"))))
| mv-expand Row = Rows
| project Metric = tostring(Row.Metric), Value = tostring(Row.Value)
```

</details>

---

## ⏱️ Response Times by Severity

<details>
<summary>📜 Show KQL (19 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *),
            FirstAck = minif(TimeGenerated, Status != "New" or isnotempty(tostring(Owner.assignedTo)))
         by IncidentNumber
| extend MTTD = datetime_diff("minute", CreatedTime, FirstActivityTime) / 60.0,
         MTTA = datetime_diff("minute", FirstAck, CreatedTime) / 60.0,
         MTTR = iff(Status == "Closed", datetime_diff("minute", ClosedTime, CreatedTime) / 60.0, real(null))
| summarize Incidents = count(),
            AvgMTTD = round(avgif(MTTD, MTTD >= 0), 1), MedMTTD = round(percentileif(MTTD, 50, MTTD >= 0), 1),
            AvgMTTA = round(avgif(MTTA, MTTA >= 0), 1), MedMTTA = round(percentileif(MTTA, 50, MTTA >= 0), 1),
            AvgMTTR = round(avgif(MTTR, MTTR >= 0), 1), MedMTTR = round(percentileif(MTTR, 50, MTTR >= 0), 1)
         by Severity
| extend SevOrder = case(Severity == "High", 1, Severity == "Medium", 2, Severity == "Low", 3, 4)
| sort by SevOrder asc
| project Severity = case(Severity == "High", "🔴 High", Severity == "Medium", "🟠 Medium", Severity == "Low", "🟡 Low", "⚪ Informational"),
          Incidents, AvgMTTD, MedMTTD, AvgMTTA, MedMTTA, AvgMTTR, MedMTTR
```

</details>

---

## 📈 MTTA & MTTR Trend

<details>
<summary>📜 Show KQL (13 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *),
            FirstAck = minif(TimeGenerated, Status != "New" or isnotempty(tostring(Owner.assignedTo)))
         by IncidentNumber
| extend MTTA = datetime_diff("minute", FirstAck, CreatedTime) / 60.0,
         MTTR = iff(Status == "Closed", datetime_diff("minute", ClosedTime, CreatedTime) / 60.0, real(null))
| summarize ['MTTA (h)'] = round(avgif(MTTA, MTTA >= 0), 1), ['MTTR (h)'] = round(avgif(MTTR, MTTR >= 0), 1)
         by Week = startofweek(CreatedTime)
| sort by Week asc
| render linechart
```

</details>

---

## 📉 Created vs. Closed

<details>
<summary>📜 Show KQL (9 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Inc = SecurityIncident
    | where TimeGenerated > ago(LookbackWindow)
    | summarize arg_max(TimeGenerated, *) by IncidentNumber;
union
    (Inc | where CreatedTime > ago(LookbackWindow) | summarize Incidents = count() by Day = bin(CreatedTime, 1d) | extend Series = "Created"),
    (Inc | where Status == "Closed" and ClosedTime > ago(LookbackWindow) | summarize Incidents = count() by Day = bin(ClosedTime, 1d) | extend Series = "Closed")
| sort by Day asc
| render linechart
```

</details>

---

## 👥 Analyst Workload

<details>
<summary>📜 Show KQL (22 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *),
            FirstAck = minif(TimeGenerated, Status != "New" or isnotempty(tostring(Owner.assignedTo)))
         by IncidentNumber
| extend Analyst = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), "Unassigned"),
         MTTA = datetime_diff("minute", FirstAck, CreatedTime) / 60.0,
         MTTR = iff(Status == "Closed", datetime_diff("minute", ClosedTime, CreatedTime) / 60.0, real(null))
| summarize Assigned = count(),
            Open = countif(Status != "Closed"),
            Closed = countif(Status == "Closed"),
            HighSeverity = countif(Severity == "High"),
            AvgMTTA = round(avgif(MTTA, MTTA >= 0), 1),
            AvgMTTR = round(avgif(MTTR, MTTR >= 0), 1),
            TP = countif(Classification == "TruePositive"),
            Classified = countif(isnotempty(Classification))
         by Analyst
| extend TruePositiveRate = iff(Classified == 0, "-", strcat(round(100.0 * TP / Classified, 0), "%"))
| sort by Open desc, Assigned desc
| project Analyst, Assigned, Open, Closed, HighSeverity, AvgMTTA, AvgMTTR, TruePositiveRate
```

</details>

---

## 📂 Incidents by Analyst and Status

<details>
<summary>📜 Show KQL (8 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend Analyst = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), "Unassigned")
| summarize Incidents = count() by Analyst, Status
| render barchart kind=stacked
```

</details>

---

## 🏷️ Classification Rates

<details>
<summary>📜 Show KQL (12 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed"
| extend Classification = case(Classification == "TruePositive", "🎯 True Positive",
                               Classification == "BenignPositive", "🟢 Benign Positive",
                               Classification == "FalsePositive", "⚪ False Positive",
                               "❔ Undetermined")
| summarize Incidents = count() by Classification
| sort by Incidents desc
```

</details>

---

## 🔧 Tuning Candidates

<details>
<summary>📜 Show KQL (19 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let MinClosed = 5;
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed"
| summarize Closed = count(),
            TruePositive = countif(Classification == "TruePositive"),
            BenignPositive = countif(Classification == "BenignPositive"),
            FalsePositive = countif(Classification == "FalsePositive"),
            TopReason = take_anyif(ClassificationReason, Classification in ("BenignPositive", "FalsePositive")),
            AvgHoursToClose = round(avg(datetime_diff("minute", ClosedTime, CreatedTime) / 60.0), 1)
         by Title
| where Closed >= MinClosed
| extend NoiseRate = round(100.0 * (BenignPositive + FalsePositive) / Closed, 0)
| sort by NoiseRate desc, Closed desc
| take 15
| project Title, Closed, NoiseRate, TruePositive, BenignPositive, FalsePositive, TopReason, AvgHoursToClose
```

</details>
