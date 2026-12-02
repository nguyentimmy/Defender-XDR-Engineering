# 📡 SIEM Dashboard

The SIEM Dashboard tab of the Security Operations Workbook covers the health of the SIEM itself: how much data is coming in and what it costs, whether connectors and agents are still sending, how late data arrives, and whether analytics and automation rules are running. If a table goes quiet, every detection built on it goes quiet too, so this is the view that tells you how far to trust the others.

| Panel | Visualization | Shows |
|---|---|---|
| 📊 Ingestion Summary | Tiles | GB today, 7-day daily average, last 30 days, estimated monthly cost, free data, active tables |
| 📈 Daily Ingestion by Table | Column chart (stacked) | GB per day for the top 10 tables, with the rest grouped as Other |
| 💹 Daily Cost Trend | Line chart | 60 days of daily cost vs. expected cost and a spike threshold |
| 📈 Daily Cost by Table | Line chart | Daily cost of the top 5 tables plus Other |
| 🔝 Top Tables | Grid | GB, share of total, change from the previous period and estimated cost per table |
| 💰 Monthly Cost | Grid | Billable GB, ingestion, retention and total cost per month for the last 12 months, with month-over-month change |
| 💵 Overall Cost | Grid | Ingestion, retention and total cost per table, share of the bill, and data lake savings |
| 🚨 Ingestion Anomalies | Grid | Tables with an unusual spike or drop in the last 3 days |
| 🖥️ Top Noisy Sources | Grid | The hosts, firewalls and devices sending the most billable data |
| ⏱️ Last Seen per Table | Grid | Minutes since each key table last received data, against a per-table threshold |
| 🔌 Connector Health | Grid | Latest status, failures and last success for each data connector |
| 📉 Silent Sources | Grid | Hosts and appliances that sent data last week but nothing in the last 24 hours |
| 🐢 Ingestion Latency | Grid | Average, p95 and max delay between event time and ingestion per table |
| 🫀 Agent Heartbeat | Grid | Azure Monitor Agent machines that stopped sending heartbeats |
| ⚠️ Rule & Automation Failures | Grid | Analytics and automation rules that failed or warned |

**Notes**
- **Connector Health** and **Rule & Automation Failures** read `SentinelHealth`. Turn it on in **Sentinel > Settings > Settings > Auditing and health monitoring**. Not every connector reports health; Defender XDR, Threat Intelligence, AWS S3 and codeless (CCF) connectors do.
- Cost is an estimate. Set `PricePerGB` to your effective rate (pay-as-you-go or commitment tier, Sentinel plus Log Analytics).
- **Last Seen per Table** only checks the tables in its list. Add the tables your detections depend on and set a threshold for each.
- Panels that scan raw tables (Top Noisy Sources, Silent Sources, Latency) use short fixed lookbacks to keep them fast.

---

## 📊 Ingestion Summary
Tiles. Title: `Metric`, Left: `Value`.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (29 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
let PricePerGB = 5.2;           // your effective $/GB (Sentinel + Log Analytics, after commitment discounts)
let AnalyticsRetention = 0.10;  // analytics retention beyond 90 days, $/GB/month
let LakeStorage = 0.026;        // data lake storage, $/GB/month (billed after 6:1 compression)
let AnalyticsDays = max_of(toint(toscalar(Usage | summarize datetime_diff("day", now(), min(TimeGenerated)))), 90);  // auto-detected: age of the oldest Usage record
let TotalDays = AnalyticsDays;  // raise only if you keep data in the data lake past analytics retention
let U = Usage | where TimeGenerated > ago(30d);
let Today = toscalar(U | where TimeGenerated > startofday(now()) and IsBillable == true | summarize sum(Quantity) / 1024.0);
let Avg7 = toscalar(U | where TimeGenerated > ago(7d) and IsBillable == true | summarize sum(Quantity) / 1024.0 / 7);
let Month = toscalar(U | where IsBillable == true | summarize sum(Quantity) / 1024.0);
let Free = toscalar(U | where IsBillable == false | summarize sum(Quantity) / 1024.0);
let Tables = toscalar(U | where TimeGenerated > ago(1d) and Quantity > 0 | summarize dcount(DataType));
let AllGB = Month + Free;
let IngestCost = Avg7 * 30 * PricePerGB;
let RetCost = AllGB * (max_of(AnalyticsDays - 90, 0) / 30.4) * AnalyticsRetention
            + (AllGB / 6.0) * (max_of(TotalDays - AnalyticsDays, 0) / 30.4) * LakeStorage;
let LakeRetCost = (AllGB / 6.0) * (max_of(TotalDays - 90, 0) / 30.4) * LakeStorage;
print Rows = pack_array(
    bag_pack("Metric", "📥 Today", "Value", strcat(round(Today, 2), " GB")),
    bag_pack("Metric", "📅 7-Day Daily Avg", "Value", strcat(round(Avg7, 2), " GB")),
    bag_pack("Metric", "🗓️ Last 30 Days", "Value", strcat(round(Month, 1), " GB")),
    bag_pack("Metric", "💰 Est. Monthly Ingestion Cost", "Value", strcat("$", round(IngestCost, 0))),
    bag_pack("Metric", "💾 Est. Monthly Retention Cost", "Value", strcat("$", round(RetCost, 0))),
    bag_pack("Metric", "🧮 Est. Total Monthly Cost", "Value", strcat("$", round(IngestCost + RetCost, 0))),
    bag_pack("Metric", "🏞️ Retention with Data Lake", "Value", strcat("$", round(iff(AnalyticsDays > 90, LakeRetCost, RetCost), 0))),
    bag_pack("Metric", "🆓 Free Data (30d)", "Value", strcat(round(Free, 1), " GB")),
    bag_pack("Metric", "🗂️ Active Tables", "Value", tostring(Tables)))
| mv-expand Row = Rows
| project Metric = tostring(Row.Metric), Value = tostring(Row.Value)
```

</details>

**💾 Retention Cost** is the steady-state monthly cost once the workspace has filled its full retention, with retention auto-detected from the age of the oldest `Usage` record. **🏞️ Retention with Data Lake** keeps the same total retention but with only 90 days in analytics. For per-table numbers, see **💵 Overall Cost** below.

## 📈 Daily Ingestion by Table
Column chart, stacked. Billable data only.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (13 lines)</summary>

```kql
// Time range: TimeRange parameter
let Top = Usage
    | where TimeGenerated {TimeRange}
    | where IsBillable == true
    | summarize GB = sum(Quantity) by DataType
    | top 10 by GB
    | project DataType;
Usage
| where TimeGenerated {TimeRange}
| where IsBillable == true
| extend Table = iff(DataType in (Top), DataType, "Other")
| summarize GB = round(sum(Quantity) / 1024.0, 3) by bin(TimeGenerated, 1d), Table
| render columnchart
```

</details>

## 💹 Daily Cost Trend
Line chart. Last 60 days of daily ingestion cost against the expected cost (weekly pattern included) and a spike threshold. Days where **Daily Cost** climbs above **Spike Threshold** are cost spikes; check **🚨 Ingestion Anomalies** and **🖥️ Top Noisy Sources** for the cause.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (12 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
let PricePerGB = 5.2;   // your effective $/GB (Sentinel + Log Analytics, after commitment discounts)
Usage
| where TimeGenerated > startofday(ago(60d))
| where IsBillable == true
| make-series MB = sum(Quantity) default = 0 on TimeGenerated from startofday(ago(60d)) to startofday(now()) step 1d
| extend DailyCost = series_multiply(MB, PricePerGB / 1024.0)
| extend (Flags, Score, Expected) = series_decompose_anomalies(DailyCost, 2.5, 7, "linefit")
| extend Stats = series_stats_dynamic(series_subtract(DailyCost, Expected))
| extend SpikeThreshold = series_add(Expected, repeat(2.5 * todouble(Stats.stdev), array_length(DailyCost)))
| project TimeGenerated, DailyCost, Expected, SpikeThreshold
| render timechart
```

</details>

## 📈 Daily Cost by Table
Line chart. Daily ingestion cost for the 5 most expensive tables over the selected range, everything else grouped as Other. A table whose line jumps is the one driving a spike.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (14 lines)</summary>

```kql
// Time range: TimeRange parameter
let PricePerGB = 5.2;
let Top = Usage
    | where TimeGenerated {TimeRange}
    | where IsBillable == true
    | summarize MB = sum(Quantity) by DataType
    | top 5 by MB
    | project DataType;
Usage
| where TimeGenerated {TimeRange}
| where IsBillable == true
| extend Table = iff(DataType in (Top), DataType, "Other")
| summarize Cost = round(sum(Quantity) / 1024.0 * PricePerGB, 2) by bin(TimeGenerated, 1d), Table
| render timechart
```

</details>

## 🔝 Top Tables
Grid. Compares the selected range with the same-length period before it.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (24 lines)</summary>

```kql
// Time range: TimeRange parameter
let PricePerGB = 5.2;
let Start = {TimeRange:start};
let End = {TimeRange:end};
let Span = End - Start;
let Cur = Usage
    | where TimeGenerated between (Start .. End)
    | where IsBillable == true
    | summarize GB = sum(Quantity) / 1024.0 by DataType, Solution;
let Prev = Usage
    | where TimeGenerated between ((Start - Span) .. Start)
    | where IsBillable == true
    | summarize PrevGB = sum(Quantity) / 1024.0 by DataType;
let Total = toscalar(Cur | summarize sum(GB));
Cur
| lookup kind=leftouter Prev on DataType
| extend PctOfTotal = round(100.0 * GB / Total, 1),
         Change = case(isnull(PrevGB) or PrevGB == 0, "🆕 New",
                       GB > PrevGB * 1.5, strcat("📈 +", round(100.0 * (GB - PrevGB) / PrevGB, 0), "%"),
                       GB < PrevGB * 0.5, strcat("📉 ", round(100.0 * (GB - PrevGB) / PrevGB, 0), "%"),
                       strcat(round(100.0 * (GB - PrevGB) / PrevGB, 0), "%")),
         EstCost = round(GB * PricePerGB, 2)
| sort by GB desc
| project Table = DataType, Solution, GB = round(GB, 3), PctOfTotal, PrevGB = round(PrevGB, 3), Change, EstCost
```

</details>

## 💰 Monthly Cost
Grid. Billable ingestion, ingestion cost, retention cost and total cost per calendar month for the last 12 months. The current month is month to date.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (35 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
let PricePerGB = 5.2;           // your effective $/GB (Sentinel + Log Analytics, after commitment discounts)
let AnalyticsRetention = 0.10;  // analytics retention beyond 90 days, $/GB/month
let LakeStorage = 0.026;        // data lake storage, $/GB/month (billed after 6:1 compression)
let AnalyticsDays = max_of(toint(toscalar(Usage | summarize datetime_diff("day", now(), min(TimeGenerated)))), 90);  // auto-detected: age of the oldest Usage record
let TotalDays = AnalyticsDays;  // raise only if you keep data in the data lake past analytics retention
let AnalyticsMonths = AnalyticsDays / 30.4;
let TotalMonths = TotalDays / 30.4;
let Monthly = Usage
    | where TimeGenerated > startofmonth(ago(730d))
    | summarize GB = sumif(Quantity, IsBillable == true) / 1024.0, AllGB = sum(Quantity) / 1024.0
             by Month = startofmonth(TimeGenerated);
// Retention for a month = data still stored that month, by age: 0-3 months free, 3 months to AnalyticsDays
// billed as analytics retention, AnalyticsDays to TotalDays billed as data lake storage
let Retention = Monthly
    | project Month, k = 1
    | join kind=inner (Monthly | project SourceMonth = Month, SourceGB = AllGB, k = 1) on k
    | extend Age = datetime_diff("month", Month, SourceMonth)
    | where Age >= 3
    | summarize RetentionCost = sumif(SourceGB, Age < AnalyticsMonths) * AnalyticsRetention
                              + sumif(SourceGB / 6.0, Age >= AnalyticsMonths and Age < TotalMonths) * LakeStorage
             by Month;
Monthly
| where Month > startofmonth(ago(365d))
| join kind=leftouter Retention on Month
| sort by Month asc
| extend PrevGB = prev(GB)
| extend IngestionCost = round(GB * PricePerGB, 2),
         RetentionCost = round(coalesce(RetentionCost, 0.0), 2)
| extend TotalCost = round(IngestionCost + RetentionCost, 2),
         Change = iff(isnull(PrevGB) or PrevGB == 0, "",
                      strcat(iff(GB >= PrevGB, "📈 +", "📉 "), round(100.0 * (GB - PrevGB) / PrevGB, 0), "%")),
         Note = iff(Month == startofmonth(now()), "⏳ Month to date", "")
| sort by Month desc
| project Month = format_datetime(Month, "yyyy-MM"), GB = round(GB, 1), IngestionCost, RetentionCost, TotalCost, Change, Note
```

</details>

**RetentionCost** is estimated from the monthly volumes in `Usage`: data older than 3 months is billed as analytics retention until `AnalyticsDays`, then as data lake storage until `TotalDays`. It only counts data still in `Usage`, so the oldest months may show less retention than you actually paid. Retention is auto-detected from the oldest `Usage` record; set `TotalDays` higher only if you also keep data in the data lake.

## 💵 Overall Cost
Grid. Monthly ingestion, retention and total cost per table, with each table's share of the bill and what moving data older than 90 days to the data lake would save. The first row is the total across all tables.

Retention is auto-detected from the age of the oldest `Usage` record, so the query works in any workspace without edits. Retention settings themselves aren't in any log: for per-table overrides or data lake retention, paste the output of this CLI command into `Settings`.

```bash
az monitor log-analytics workspace table list -g <resource-group> --workspace-name <workspace> \
  --query "[?totalRetentionInDays!=null].{t:name, a:retentionInDays, r:totalRetentionInDays}" -o tsv \
  | awk '{printf "    \"%s\", %s, %s,\n", $1, $2, $3}'
```

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (44 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
let PricePerGB          = 5.2;    // your effective $/GB (Sentinel + Log Analytics, after commitment discounts)
let AnalyticsRetention  = 0.10;   // analytics retention beyond 90 days, $/GB/month
let LakeStorage         = 0.026;  // data lake storage, $/GB/month (billed after 6:1 compression)
let FreeDays            = 90;
let DefaultAnalytics    = max_of(toint(toscalar(Usage | summarize datetime_diff("day", now(), min(TimeGenerated)))), FreeDays);  // auto-detected
let DefaultTotal        = DefaultAnalytics;
let Settings = datatable(Table:string, AnalyticsDays:int, TotalDays:int) [
    // optional per-table overrides from the CLI command, e.g. "AWSCloudTrail", 90, 365,
];
let PerTable = Usage
    | where TimeGenerated > ago(30d)
    | summarize MonthlyGB = sum(Quantity) / 1024.0, Billable = max(toint(IsBillable)),
                Solutions = make_set(Solution, 3) by Table = DataType
    | where MonthlyGB > 0
    | join kind=leftouter Settings on Table
    | extend AnalyticsDays = coalesce(AnalyticsDays, DefaultAnalytics), TotalDays = coalesce(TotalDays, DefaultTotal)
    | extend LakeDays = max_of(TotalDays - AnalyticsDays, 0)
    | extend IngestCost    = iff(Billable == 1, MonthlyGB * PricePerGB, 0.0),
             RetentionCost = MonthlyGB * (max_of(AnalyticsDays - FreeDays, 0) / 30.4) * AnalyticsRetention
                           + (MonthlyGB / 6.0) * (LakeDays / 30.4) * LakeStorage
    | extend TotalCost = IngestCost + RetentionCost
    | extend SuggestedRetCost = iff(AnalyticsDays > FreeDays,
                                    (MonthlyGB / 6.0) * (max_of(TotalDays - FreeDays, 0) / 30.4) * LakeStorage,
                                    RetentionCost)
    | extend MonthlySavings = RetentionCost - SuggestedRetCost;
let GrandTotal = toscalar(PerTable | summarize sum(TotalCost));
union
    (PerTable
        | extend Plan = iff(Billable == 1, "💳 Billable", "🆓 Free ingestion"),
                 Tip = case(MonthlySavings >= 50, "💡 Move data older than 90 days to the data lake",
                            Billable == 0 and RetentionCost > 0, "🆓 Free to ingest, paid to retain",
                            ""),
                 SortKey = 1),
    (PerTable
        | summarize MonthlyGB = sum(MonthlyGB), IngestCost = sum(IngestCost), RetentionCost = sum(RetentionCost),
                    TotalCost = sum(TotalCost), SuggestedRetCost = sum(SuggestedRetCost), MonthlySavings = sum(MonthlySavings)
        | extend Table = "📊 All tables", Plan = "", Tip = "", SortKey = 0)
| extend PctOfTotal = round(100.0 * TotalCost / max_of(GrandTotal, 1.0), 1)
| sort by SortKey asc, TotalCost desc
| project Table, Plan, MonthlyGB = round(MonthlyGB, 1), DailyGB = round(MonthlyGB / 30, 2), AnalyticsDays, LakeDays,
          IngestCost = round(IngestCost, 0), RetentionCost = round(RetentionCost, 0), TotalCost = round(TotalCost, 0),
          PctOfTotal, SuggestedRetCost = round(SuggestedRetCost, 0), MonthlySavings = round(MonthlySavings, 0),
          Tip, Solutions
```

</details>

| Column | Meaning |
|---|---|
| 💳 / 🆓 **Plan** | Billable ingestion, or free to ingest (some Microsoft and Defender data) |
| **IngestCost** | Monthly ingestion cost at `PricePerGB` |
| **RetentionCost** | Monthly retention cost once the table has filled its full retention (analytics past 90 days, plus data lake) |
| **TotalCost** | Ingestion + retention |
| **PctOfTotal** | The table's share of the whole bill |
| **SuggestedRetCost** / **MonthlySavings** | Retention cost with only 90 days in analytics and the rest in the data lake, and how much that saves |

Free tables still show retention cost: ingestion is free, retention past 90 days isn't. If retention was raised recently, today's bill is still climbing toward **RetentionCost**.

## 🚨 Ingestion Anomalies
Grid. Daily volume per table over 30 days, flagged where the last 3 days fall outside the expected range. A drop is often a broken connector; a spike is often a misconfigured source or noisy new logging.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (14 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
Usage
| where TimeGenerated > ago(30d)
| where IsBillable == true
| make-series MB = sum(Quantity) default = 0 on TimeGenerated from startofday(ago(30d)) to startofday(now()) step 1d by DataType
| extend (Flags, Score, Baseline) = series_decompose_anomalies(MB, 2.5, -1, "linefit")
| mv-expand TimeGenerated to typeof(datetime), MB to typeof(double), Flags to typeof(int), Baseline to typeof(double)
| where TimeGenerated >= startofday(ago(3d)) and Flags != 0
| project Day = TimeGenerated,
          Table = DataType,
          Direction = iff(Flags > 0, "📈 Spike", "📉 Drop"),
          GB = round(MB / 1024.0, 3),
          ExpectedGB = round(Baseline / 1024.0, 3)
| sort by Day desc, Table asc
```

</details>

## 🖥️ Top Noisy Sources
Grid. Last 24 hours. Shows which machines or appliances drive volume in each table.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (9 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
union withsource = Table isfuzzy = true
    SecurityEvent, Syslog, CommonSecurityLog, Event, W3CIISLog,
    DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceEvents, DeviceRegistryEvents, DeviceImageLoadEvents
| where TimeGenerated > ago(1d)
| where _IsBillable == true
| extend Source = tolower(coalesce(column_ifexists("DeviceName", ""), column_ifexists("Computer", ""), column_ifexists("DeviceVendor", "")))
| summarize MB = round(sum(_BilledSize) / 1024.0 / 1024.0, 2), Events = count() by Table, Source
| top 25 by MB desc
```

</details>

## ⏱️ Last Seen per Table
Grid. Edit the list to match the tables your detections depend on. `MaxMinutes` is how long a table can be quiet before it's flagged.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (21 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
let Expected = datatable(Table:string, MaxMinutes:long) [
    "SigninLogs", 60, "AADNonInteractiveUserSignInLogs", 60, "AuditLogs", 120, "OfficeActivity", 120,
    "SecurityEvent", 60, "DeviceProcessEvents", 30, "DeviceNetworkEvents", 30, "DeviceEvents", 60,
    "EmailEvents", 120, "CommonSecurityLog", 30, "Syslog", 60, "AzureActivity", 240, "SecurityAlert", 1440, "Heartbeat", 15];
let Seen = union withsource = Table isfuzzy = true
        SigninLogs, AADNonInteractiveUserSignInLogs, AuditLogs, OfficeActivity, SecurityEvent,
        DeviceProcessEvents, DeviceNetworkEvents, DeviceEvents, EmailEvents, CommonSecurityLog, Syslog,
        AzureActivity, SecurityAlert, Heartbeat
    | where TimeGenerated > ago(2d)
    | summarize LastEvent = max(TimeGenerated), LastIngested = max(ingestion_time()) by Table;
Expected
| join kind=leftouter Seen on Table
| extend MinutesSince = iff(isnull(LastIngested), long(null), datetime_diff("minute", now(), LastIngested))
| extend Status = case(isnull(LastIngested), "⚫ No data (2d)",
                       MinutesSince > MaxMinutes * 4, "🔴 Stopped",
                       MinutesSince > MaxMinutes, "🟡 Late",
                       "🟢 OK")
| extend SevRank = case(Status startswith "⚫", 1, Status startswith "🔴", 2, Status startswith "🟡", 3, 4)
| sort by SevRank asc, MinutesSince desc
| project Table, Status, MinutesSince, MaxMinutes, LastIngested, LastEvent
```

</details>

## 🔌 Connector Health
Grid. Needs `SentinelHealth` turned on.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (13 lines)</summary>

```kql
// Time range: TimeRange parameter
SentinelHealth
| where TimeGenerated {TimeRange}
| where SentinelResourceType == "Data connector"
| summarize arg_max(TimeGenerated, Status, Reason, Description),
            Failures = countif(Status == "Failure"),
            LastSuccess = maxif(TimeGenerated, Status == "Success")
         by SentinelResourceName, SentinelResourceKind
| extend Health = case(Status == "Success", "🟢 Healthy", Status == "Failure", "🔴 Failing", strcat("🟡 ", Status))
| extend SevRank = case(Health startswith "🔴", 1, Health startswith "🟡", 2, 3)
| sort by SevRank asc, Failures desc
| project Connector = SentinelResourceName, Kind = SentinelResourceKind, Health, Failures, LastSuccess,
          LastEvent = TimeGenerated, Reason, Description
```

</details>

## 📉 Silent Sources
Grid. Sources that sent data in the 7 days before yesterday but nothing in the last 24 hours. Common causes: a decommissioned server, a stopped agent or a firewall that lost its Syslog target.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (10 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
union withsource = Table isfuzzy = true SecurityEvent, Syslog, CommonSecurityLog, Event, W3CIISLog
| where TimeGenerated > ago(8d)
| extend Source = tolower(coalesce(column_ifexists("DeviceName", ""), column_ifexists("Computer", "")))
| where isnotempty(Source)
| summarize LastSeen = max(TimeGenerated), EventsPriorWeek = countif(TimeGenerated < ago(1d)) by Table, Source
| where LastSeen < ago(1d) and EventsPriorWeek > 0
| extend HoursSilent = datetime_diff("hour", now(), LastSeen)
| sort by HoursSilent desc
| project Table, Source, HoursSilent, LastSeen, EventsPriorWeek
```

</details>

## 🐢 Ingestion Latency
Grid. Last 6 hours. Late data delays every scheduled rule that reads it: a rule that runs every 5 minutes can miss events that arrive 20 minutes late.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (14 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
union withsource = Table isfuzzy = true
    SigninLogs, AuditLogs, OfficeActivity, SecurityEvent, DeviceProcessEvents, DeviceNetworkEvents,
    EmailEvents, CommonSecurityLog, Syslog, SecurityAlert
| where TimeGenerated > ago(6h)
| extend LatencyMin = datetime_diff("second", ingestion_time(), TimeGenerated) / 60.0
| summarize AvgMin = round(avg(LatencyMin), 1),
            P95Min = round(percentile(LatencyMin, 95), 1),
            MaxMin = round(max(LatencyMin), 1),
            Events = count()
         by Table
| extend Status = case(P95Min > 30, "🔴 Slow", P95Min > 10, "🟡 Lagging", "🟢 OK")
| sort by P95Min desc
| project Table, Status, AvgMin, P95Min, MaxMin, Events
```

</details>

## 🫀 Agent Heartbeat
Grid. Azure Monitor Agent machines, worst first.

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (8 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
Heartbeat
| where TimeGenerated > ago(7d)
| summarize arg_max(TimeGenerated, Category, Version, OSType, OSName, ComputerIP, ResourceGroup) by Computer
| extend MinutesSince = datetime_diff("minute", now(), TimeGenerated)
| extend Status = case(MinutesSince > 1440, "🔴 Offline > 1 day", MinutesSince > 15, "🟡 Missed heartbeats", "🟢 Healthy")
| sort by MinutesSince desc
| project Computer, Status, MinutesSince, LastHeartbeat = TimeGenerated, Agent = Category, Version, OSType, OSName, ComputerIP, ResourceGroup
```

</details>

## ⚠️ Rule & Automation Failures
Grid. Needs `SentinelHealth` turned on. Only rules with at least one failure or warning in the range.

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (15 lines)</summary>

```kql
// Time range: TimeRange parameter
SentinelHealth
| where TimeGenerated {TimeRange}
| where SentinelResourceType in ("Analytics Rule", "Automation rule")
| summarize arg_max(TimeGenerated, Status, Reason, Description),
            Runs = count(),
            Issues = countif(Status != "Success"),
            LastIssue = maxif(TimeGenerated, Status != "Success"),
            Reasons = make_set_if(Reason, Status != "Success", 3)
         by SentinelResourceName, SentinelResourceType, SentinelResourceKind
| where Issues > 0
| extend Health = case(Status == "Success", "🟡 Recovered", Status == "Failure", "🔴 Failing", strcat("🟡 ", Status))
| sort by Issues desc
| project Rule = SentinelResourceName, Type = SentinelResourceType, Kind = SentinelResourceKind, Health, Issues, Runs,
          LastIssue, Reasons, LatestStatus = Status, Description
```

</details>

---

## 📝 About Panel

Shown as a text panel at the top of this dashboard in the workbook.

<details>
<summary>📝 Show About panel text</summary>

```markdown
## 🎯 Why this exists

The SIEM is only as good as the data in it, and data costs money. This tab shows what's coming in and what it costs, and whether connectors, agents and rules are healthy, so gaps and cost spikes are caught early.

- **Cost.** Ingestion and retention cost per day, month and table, with spikes flagged and data lake savings estimated.
- **Health.** Silent sources, late data, failing connectors and failing rules.

## 🔗 Quick links (Azure)

- 💰 [Cost Management](https://portal.azure.com/#view/Microsoft_Azure_CostManagement/Menu/~/overview) - actual Sentinel and Log Analytics spend
- 🗄️ [Log Analytics workspaces](https://portal.azure.com/#browse/Microsoft.OperationalInsights%2Fworkspaces) - tables, retention and data collection rules
- 🔎 [Advanced hunting](https://security.microsoft.com/v2/advanced-hunting) - query any table behind these panels

> ⚠️ **Disclaimer:** Costs are estimates from `Usage` and the prices set in each query. Check Cost Management for the actual bill.
```

</details>
