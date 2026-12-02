# 🗂️ Incident Dashboard (Standalone KQL)

The queries behind the **Incident Dashboard** dashboard, with the workbook parameters replaced so they run as-is in **Microsoft Sentinel Logs** or **Advanced Hunting** in the Defender portal.

- ⏱️ `LookbackWindow` at the top of a query sets the lookback (default 7 days). Queries without it use their own fixed lookback.
- 🎯 Filters such as `TargetDevice` or `TargetUser` start empty, which means everything. Fill them in to narrow down.

> ⚠️ **Disclaimer:** These queries don't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

## 📊 Incident Summary

<details>
<summary>📜 Show KQL (36 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let SlaHours = dynamic({"High": 4, "Medium": 24, "Low": 72, "Informational": 168});
let Inc = SecurityIncident
    | where TimeGenerated > ago(LookbackWindow)
    | where CreatedTime > ago(LookbackWindow)
    | summarize arg_max(TimeGenerated, *),
                FirstAck = minif(TimeGenerated, Status != "New" or isnotempty(tostring(Owner.assignedTo)))
             by IncidentNumber
    | extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
    | where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
    | extend IsOpen = Status != "Closed",
             AgeHours = datetime_diff("minute", iff(Status == "Closed", ClosedTime, now()), CreatedTime) / 60.0,
             AckHours = datetime_diff("minute", FirstAck, CreatedTime) / 60.0;
Inc
| summarize Total = count(),
            Open = countif(IsOpen),
            Unassigned = countif(IsOpen and isempty(OwnerName)),
            OpenHigh = countif(IsOpen and Severity == "High"),
            Breached = countif(IsOpen and AgeHours > todouble(SlaHours[Severity])),
            Closed = countif(not(IsOpen)),
            MTTA = avgif(AckHours, AckHours >= 0),
            MTTR = avgif(AgeHours, not(IsOpen)),
            TP = countif(Classification == "TruePositive"),
            Classified = countif(isnotempty(Classification))
| extend Rows = pack_array(
    bag_pack("Metric", "🗂️ Total", "Value", tostring(Total)),
    bag_pack("Metric", "📂 Open", "Value", tostring(Open)),
    bag_pack("Metric", "🙋 Unassigned", "Value", tostring(Unassigned)),
    bag_pack("Metric", "🔴 Open High", "Value", tostring(OpenHigh)),
    bag_pack("Metric", "⏰ SLA Breached", "Value", tostring(Breached)),
    bag_pack("Metric", "✅ Closed", "Value", tostring(Closed)),
    bag_pack("Metric", "⏱️ MTTA", "Value", iff(isnan(MTTA) or isnull(MTTA), "-", strcat(round(MTTA, 1), " h"))),
    bag_pack("Metric", "🏁 MTTR", "Value", iff(isnan(MTTR) or isnull(MTTR), "-", strcat(round(MTTR, 1), " h"))),
    bag_pack("Metric", "🎯 True Positive Rate", "Value", iff(Classified == 0, "-", strcat(round(100.0 * TP / Classified, 0), "%"))))
| mv-expand Row = Rows
| project Metric = tostring(Row.Metric), Value = tostring(Row.Value)
```

</details>

---

## 📋 Open Incident Queue

<details>
<summary>📜 Show KQL (33 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let SlaHours = dynamic({"High": 4, "Medium": 24, "Low": 72, "Informational": 168});
let StaleHours = 24;
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status != "Closed"
| extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
| where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
| extend AgeHours = round(datetime_diff("minute", now(), CreatedTime) / 60.0, 1),
         SinceUpdateHours = round(datetime_diff("minute", now(), LastModifiedTime) / 60.0, 1),
         Sla = todouble(SlaHours[Severity])
| extend Flags = strcat_array(array_concat(
    iff(AgeHours > Sla, dynamic(["⏰ SLA Breached"]), dynamic([])),
    iff(isempty(OwnerName), dynamic(["🙋 Unassigned"]), dynamic([])),
    iff(SinceUpdateHours > StaleHours, dynamic(["💤 Stale"]), dynamic([]))), " ")
| extend SevOrder = case(Severity == "High", 1, Severity == "Medium", 2, Severity == "Low", 3, 4)
| extend Breach = iff(AgeHours > Sla, 0, 1)
| sort by Breach asc, SevOrder asc, AgeHours desc
| project
    Incident = IncidentNumber,
    Title,
    Severity = case(Severity == "High", "🔴 High", Severity == "Medium", "🟠 Medium", Severity == "Low", "🟡 Low", "⚪ Informational"),
    Status,
    Owner = iff(isempty(OwnerName), "Unassigned", OwnerName),
    Flags,
    AgeHours,
    SinceUpdateHours,
    Alerts = toint(AdditionalData.alertsCount),
    Products = strcat_array(todynamic(AdditionalData.alertProductNames), ", "),
    Tactics = strcat_array(todynamic(AdditionalData.tactics), ", "),
    CreatedTime,
    IncidentUrl
```

</details>

---

## 🥧 Incidents by Severity

<details>
<summary>📜 Show KQL (10 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
| where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
| extend Severity = case(Severity == "High", "🔴 High", Severity == "Medium", "🟠 Medium", Severity == "Low", "🟡 Low", "⚪ Informational")
| summarize Incidents = count() by Severity
| sort by Incidents desc
```

</details>

---

## 📂 Incidents by Status

<details>
<summary>📜 Show KQL (8 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
| where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
| summarize Incidents = count() by Status
```

</details>

---

## 🏷️ Closed by Classification

<details>
<summary>📜 Show KQL (15 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed"
| extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
| where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
| extend Classification = case(Classification == "TruePositive", "🎯 True Positive",
                               Classification == "BenignPositive", "🟢 Benign Positive",
                               Classification == "FalsePositive", "⚪ False Positive",
                               "❔ Undetermined"),
         Reason = iff(isempty(ClassificationReason), "Not set", ClassificationReason)
| summarize Incidents = count() by Classification, Reason
| sort by Incidents desc
```

</details>

---

## 🔁 Top 10 Recurring Incidents

<details>
<summary>📜 Show KQL (22 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
| where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
| extend SevRank = case(Severity == "High", 4, Severity == "Medium", 3, Severity == "Low", 2, 1)
| summarize Incidents = count(),
            Open = countif(Status != "Closed"),
            TruePositive = countif(Classification == "TruePositive"),
            BenignOrFalse = countif(Classification in ("BenignPositive", "FalsePositive")),
            SevRank = max(SevRank),
            Products = take_any(strcat_array(todynamic(AdditionalData.alertProductNames), ", ")),
            AvgHoursToClose = round(avgif(datetime_diff("minute", ClosedTime, CreatedTime) / 60.0, Status == "Closed"), 1),
            FirstSeen = min(CreatedTime),
            LastSeen = max(CreatedTime)
         by Title
| top 10 by Incidents desc
| extend NoiseRate = iff(TruePositive + BenignOrFalse == 0, "-", strcat(round(100.0 * BenignOrFalse / (TruePositive + BenignOrFalse), 0), "%")),
         Severity = case(SevRank == 4, "🔴 High", SevRank == 3, "🟠 Medium", SevRank == 2, "🟡 Low", "⚪ Informational")
| project Title, Incidents, Open, Severity, TruePositive, BenignOrFalse, NoiseRate, AvgHoursToClose, Products, FirstSeen, LastSeen
```

</details>

---

## 🎯 Most Involved Entities

<details>
<summary>📜 Show KQL (29 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Inc = SecurityIncident
    | where TimeGenerated > ago(LookbackWindow)
    | where CreatedTime > ago(LookbackWindow)
    | summarize arg_max(TimeGenerated, *) by IncidentNumber
    | extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
    | where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
    | mv-expand AlertId = AlertIds to typeof(string)
    | project IncidentNumber, Status, Severity, AlertId;
let Alerts = SecurityAlert
    | where TimeGenerated > ago(LookbackWindow)
    | summarize arg_max(TimeGenerated, Entities) by SystemAlertId;
Inc
| join kind=inner Alerts on $left.AlertId == $right.SystemAlertId
| mv-apply E = parse_json(Entities) on (
    extend T = tolower(tostring(E.Type))
    | extend Entity = case(
        T == "host", tolower(coalesce(tostring(E.HostName), tostring(E.FQDN))),
        T == "account", tolower(iff(isnotempty(tostring(E.UPNSuffix)), strcat(tostring(E.Name), "@", tostring(E.UPNSuffix)), tostring(E.Name))),
        T == "ip", tostring(E.Address),
        "")
    | where isnotempty(Entity)
    | project Type = case(T == "host", "🖥️ Host", T == "account", "👤 Account", "🌐 IP"), Entity)
| summarize Incidents = dcount(IncidentNumber),
            OpenIncidents = dcountif(IncidentNumber, Status != "Closed"),
            HighIncidents = dcountif(IncidentNumber, Severity == "High"),
            IncidentNumbers = make_set(IncidentNumber, 10)
         by Type, Entity
| top 15 by Incidents desc
```

</details>

---

## 📈 Incidents Over Time by Severity

<details>
<summary>📜 Show KQL (9 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
SecurityIncident
| where TimeGenerated > ago(LookbackWindow)
| where CreatedTime > ago(LookbackWindow)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend OwnerName = coalesce(tostring(Owner.assignedTo), tostring(Owner.email), tostring(Owner.userPrincipalName))
| where "*" == "*" or iff(isempty(OwnerName), "Unassigned", OwnerName) == "*"
| summarize Incidents = count() by bin(CreatedTime, 1d), Severity
| render timechart
```

</details>
