# 📧 Email Investigation KQL

The queries behind the **Email Investigation** dashboard, with the workbook parameters replaced so they run as-is in **Microsoft Sentinel Logs** or **Advanced Hunting** in the Defender portal.

- ⏱️ `LookbackWindow` at the top of a query sets the lookback (default 7 days). Queries without it use their own fixed lookback.
- 🎯 Filters such as `TargetDevice` or `TargetUser` start empty, which means everything. Fill them in to narrow down.

> ⚠️ **Disclaimer:** These queries don't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

## 📊 Email Summary

<details>
<summary>📜 Show KQL (56 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Msgs = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId;
let Ids = Msgs | distinct NetworkMessageId;
let C = toscalar(UrlClickEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where NetworkMessageId in (Ids)
    | summarize Clicks = count(), Reached = countif(ActionType == "ClickAllowed" or IsClickedThrough == true)
    | project pack_all());
let Qr = toscalar(EmailUrlInfo
    | where TimeGenerated > ago(LookbackWindow)
    | where NetworkMessageId in (Ids)
    | where UrlLocation =~ "QRCode"
    | summarize dcount(NetworkMessageId));
let Removed = EmailPostDeliveryEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where NetworkMessageId in (Ids)
    | where Action matches regex "(?i)delete|junk|quarantine"
    | distinct NetworkMessageId, RecipientEmailAddress = tolower(RecipientEmailAddress)
    | extend IsRemoved = true;
Msgs
| extend RecipientEmailAddress = tolower(RecipientEmailAddress)
| lookup kind=leftouter Removed on NetworkMessageId, RecipientEmailAddress
| extend IsRemoved = coalesce(IsRemoved, false), IsThreat = isnotempty(ThreatTypes)
| summarize Messages = dcount(NetworkMessageId), Recipients = dcount(RecipientEmailAddress), Senders = dcount(SenderFromAddress),
            Threats = countif(IsThreat),
            Inbox = countif(DeliveryAction == "Delivered" and DeliveryLocation has "Inbox"),
            Junk = countif(DeliveryLocation has "Junk"),
            Blocked = countif(DeliveryAction == "Blocked"),
            Removed = countif(IsRemoved),
            ThreatInInbox = countif(IsThreat and DeliveryAction == "Delivered" and DeliveryLocation has "Inbox" and not(IsRemoved))
| extend Clicks = coalesce(tolong(C.Clicks), 0), Reached = coalesce(tolong(C.Reached), 0)
| project Rows = pack_array(
    bag_pack("Metric", "📨 Messages", "Value", Messages),
    bag_pack("Metric", "👥 Recipients", "Value", Recipients),
    bag_pack("Metric", "📤 Senders", "Value", Senders),
    bag_pack("Metric", "☣️ Threat Deliveries", "Value", Threats),
    bag_pack("Metric", "📥 In Inbox", "Value", Inbox),
    bag_pack("Metric", "🗑️ In Junk", "Value", Junk),
    bag_pack("Metric", "⛔ Blocked", "Value", Blocked),
    bag_pack("Metric", "🧹 Removed After Delivery", "Value", Removed),
    bag_pack("Metric", "⚠️ Threats Still in Inbox", "Value", ThreatInInbox),
    bag_pack("Metric", "🖱️ Clicks", "Value", Clicks),
    bag_pack("Metric", "🔓 Clicks That Reached the URL", "Value", Reached),
    bag_pack("Metric", "🔳 Messages with QR Code Links", "Value", coalesce(tolong(Qr), 0)))
| mv-expand Rows
| project Metric = tostring(Rows.Metric), Value = tolong(Rows.Value)
```

</details>

---

## 📈 Delivery Over Time

<details>
<summary>📜 Show KQL (15 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
EmailEvents
| where TimeGenerated > ago(LookbackWindow)
| where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
| where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
| where isempty(Recipient) or RecipientEmailAddress contains Recipient
| where isempty(SubjectText) or Subject contains SubjectText
| where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId
| extend Verdict = case(ThreatTypes has "Malware", "Malware", ThreatTypes has "Phish", "Phish", ThreatTypes has "Spam", "Spam", "Clean")
| summarize Deliveries = count() by bin(TimeGenerated, 1h), Verdict
| render timechart
```

</details>

---

## 👥 Recipients

<details>
<summary>📜 Show KQL (43 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Msgs = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId;
let Ids = Msgs | distinct NetworkMessageId;
let Clicks = UrlClickEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where NetworkMessageId in (Ids)
    | summarize Clicks = count(),
                Reached = countif(ActionType == "ClickAllowed" or IsClickedThrough == true),
                LastClick = max(TimeGenerated)
             by RecipientEmailAddress = tolower(AccountUpn);
let Removed = EmailPostDeliveryEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where NetworkMessageId in (Ids)
    | where Action matches regex "(?i)delete|junk|quarantine"
    | summarize Removed = dcount(NetworkMessageId), RemovedBy = make_set(ActionType, 3)
             by RecipientEmailAddress = tolower(RecipientEmailAddress);
Msgs
| extend RecipientEmailAddress = tolower(RecipientEmailAddress)
| summarize Messages = dcount(NetworkMessageId),
            Threats = dcountif(NetworkMessageId, isnotempty(ThreatTypes)),
            InInbox = dcountif(NetworkMessageId, DeliveryAction == "Delivered" and DeliveryLocation has "Inbox"),
            Blocked = dcountif(NetworkMessageId, DeliveryAction == "Blocked"),
            FirstReceived = min(TimeGenerated), LastReceived = max(TimeGenerated)
         by RecipientEmailAddress
| lookup kind=leftouter Clicks on RecipientEmailAddress
| lookup kind=leftouter Removed on RecipientEmailAddress
| extend Clicks = coalesce(Clicks, 0), Reached = coalesce(Reached, 0), Removed = coalesce(Removed, 0)
| extend SevRank = case(Reached > 0, 1, Clicks > 0, 2, InInbox > Removed, 3, Removed > 0, 4, 5)
| extend Status = case(SevRank == 1, "🔴 Reached URL", SevRank == 2, "🟠 Click Blocked", SevRank == 3, "🟡 Still in Inbox",
                       SevRank == 4, "🟢 Removed", "⚪ Junk / Blocked")
| sort by SevRank asc, Threats desc, LastReceived desc
| project Status, RecipientEmailAddress, Messages, Threats, InInbox, Blocked, Removed, RemovedBy, Clicks, Reached, LastClick,
          FirstReceived, LastReceived
```

</details>

---

## 📬 Messages

<details>
<summary>📜 Show KQL (43 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Msgs = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId;
let Ids = Msgs | distinct NetworkMessageId;
let Clicks = UrlClickEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where NetworkMessageId in (Ids)
    | summarize Clicks = count(), Reached = countif(ActionType == "ClickAllowed" or IsClickedThrough == true)
             by NetworkMessageId, RecipientEmailAddress = tolower(AccountUpn);
let Post = EmailPostDeliveryEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where NetworkMessageId in (Ids)
    | summarize PostDelivery = make_set(strcat(Action, " (", ActionType, ")"), 3)
             by NetworkMessageId, RecipientEmailAddress = tolower(RecipientEmailAddress);
Msgs
| extend RecipientEmailAddress = tolower(RecipientEmailAddress)
| lookup kind=leftouter Clicks on NetworkMessageId, RecipientEmailAddress
| lookup kind=leftouter Post on NetworkMessageId, RecipientEmailAddress
| extend Clicks = coalesce(Clicks, 0), Reached = coalesce(Reached, 0), WasActioned = coalesce(array_length(PostDelivery), 0) > 0
| extend Auth = parse_json(AuthenticationDetails)
| extend SPF = tostring(Auth.SPF), DKIM = tostring(Auth.DKIM), DMARC = tostring(Auth.DMARC), CompAuth = tostring(Auth.CompAuth)
| extend IsThreat = isnotempty(ThreatTypes)
| extend SevRank = case(
    IsThreat and Reached > 0, 1,
    IsThreat and DeliveryAction == "Delivered" and DeliveryLocation has "Inbox" and not(WasActioned), 2,
    IsThreat and DeliveryAction == "Delivered", 3,
    IsThreat, 4,
    5)
| extend Severity = case(SevRank == 1, "🔴 Threat Clicked", SevRank == 2, "🟠 Threat in Inbox", SevRank == 3, "🟡 Threat Delivered",
                         SevRank == 4, "⚪ Threat Blocked", "🟢 No Threat Detected")
| sort by SevRank asc, TimeGenerated desc
| project TimeGenerated, Severity, RecipientEmailAddress, SenderFromAddress, SenderMailFromAddress, SenderDisplayName, Subject,
          EmailDirection, DeliveryAction, DeliveryLocation, ThreatTypes, DetectionMethods, SPF, DKIM, DMARC, CompAuth,
          SenderIPv4, UrlCount, AttachmentCount, Clicks, Reached, PostDelivery, NetworkMessageId, InternetMessageId
```

</details>

---

## 🔗 URLs

<details>
<summary>📜 Show KQL (33 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Ids = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId
    | distinct NetworkMessageId;
let Clicks = UrlClickEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where NetworkMessageId in (Ids)
    | summarize Clicks = count(),
                Reached = countif(ActionType == "ClickAllowed" or IsClickedThrough == true),
                BlockedClicks = countif(ActionType has "Blocked"),
                Clickers = make_set(AccountUpn, 5)
             by Url;
EmailUrlInfo
| where TimeGenerated > ago(LookbackWindow)
| where NetworkMessageId in (Ids)
| summarize Messages = dcount(NetworkMessageId), FoundIn = make_set(UrlLocation, 3) by Url, UrlDomain
| lookup kind=leftouter Clicks on Url
| extend Clicks = coalesce(Clicks, 0), Reached = coalesce(Reached, 0), BlockedClicks = coalesce(BlockedClicks, 0)
| extend Status = case(Reached > 0, "🔴 Reached", BlockedClicks > 0, "🟠 Click Blocked", Clicks > 0, "🟡 Clicked", "⚪ Not Clicked")
// QR code links are scanned on a phone, outside Safe Links and the corporate device, so clicks can't be seen
| extend IsQr = set_has_element(FoundIn, "QRCode")
| extend Source = iff(IsQr, "🔳 QR code (phone scan, clicks not visible)", strcat_array(FoundIn, ", "))
| sort by Reached desc, IsQr desc, Clicks desc, Messages desc
| project Status, Source, UrlDomain, Url, Messages, Clicks, Reached, BlockedClicks, Clickers
```

</details>

---

## 📎 Attachments

<details>
<summary>📜 Show KQL (37 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Ids = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId
    | distinct NetworkMessageId;
let Files = EmailAttachmentInfo
    | where TimeGenerated > ago(LookbackWindow)
    | where NetworkMessageId in (Ids)
    | summarize Messages = dcount(NetworkMessageId), Recipients = dcount(RecipientEmailAddress),
                ThreatTypes = make_set_if(ThreatTypes, isnotempty(ThreatTypes), 3),
                DetectionMethods = make_set_if(DetectionMethods, isnotempty(DetectionMethods), 3)
             by FileName, FileType, SHA256;
let Hashes = Files | where isnotempty(SHA256) | distinct SHA256;
let OnDisk = DeviceFileEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where SHA256 in (Hashes)
    | summarize DevicesWithFile = dcount(DeviceName), Devices = make_set(DeviceName, 5) by SHA256;
let Ran = DeviceProcessEvents
    | where TimeGenerated between (ago(LookbackWindow) .. now())
    | where SHA256 in (Hashes)
    | summarize DevicesExecuted = dcount(DeviceName) by SHA256;
Files
| lookup kind=leftouter OnDisk on SHA256
| lookup kind=leftouter Ran on SHA256
| extend DevicesWithFile = coalesce(DevicesWithFile, 0), DevicesExecuted = coalesce(DevicesExecuted, 0)
| extend RiskRank = case(DevicesExecuted > 0, 1, DevicesWithFile > 0, 2, array_length(ThreatTypes) > 0, 3, 4)
| extend Risk = case(RiskRank == 1, "🔴 Executed", RiskRank == 2, "🟠 On Disk", RiskRank == 3, "🟡 Malicious, Not on Disk", "🟢 No Threat Detected")
| sort by RiskRank asc, Messages desc
| project Risk, FileName, FileType, SHA256, Messages, Recipients, ThreatTypes, DetectionMethods, DevicesWithFile, DevicesExecuted, Devices
```

</details>

---

## 🖱️ Clicks

<details>
<summary>📜 Show KQL (20 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Ids = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId
    | distinct NetworkMessageId;
UrlClickEvents
| where TimeGenerated between (ago(LookbackWindow) .. now())
| where NetworkMessageId in (Ids)
| extend Result = case(IsClickedThrough == true, "🔴 Clicked Through Warning", ActionType == "ClickAllowed", "🟠 Allowed",
                       ActionType has "Blocked", "🟢 Blocked", ActionType)
| sort by TimeGenerated desc
| project TimeGenerated, Result, AccountUpn, Url, ActionType, IsClickedThrough, IPAddress, Workload, ThreatTypes, DetectionMethods, NetworkMessageId
```

</details>

---

## 🧹 Post-Delivery Actions

<details>
<summary>📜 Show KQL (19 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Ids = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId
    | distinct NetworkMessageId;
EmailPostDeliveryEvents
| where TimeGenerated between (ago(LookbackWindow) .. now())
| where NetworkMessageId in (Ids)
| sort by TimeGenerated desc
| project TimeGenerated, RecipientEmailAddress, Action, ActionType, ActionTrigger, ActionResult, DeliveryLocation,
          ThreatTypes, DetectionMethods, NetworkMessageId
```

</details>

---

## 📤 Sender Profile

<details>
<summary>📜 Show KQL (34 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let Sender = "";   // sender address, domain or display name
let Recipient = "";   // recipient address or domain
let SubjectText = "";   // subject or part of it
let MessageId = "";   // NetworkMessageId or InternetMessageId (required)
let Senders = EmailEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isnotempty(Sender) or isnotempty(Recipient) or isnotempty(SubjectText) or isnotempty(MessageId)
    | where isempty(Sender) or SenderFromAddress contains Sender or SenderMailFromAddress contains Sender or SenderDisplayName contains Sender
    | where isempty(Recipient) or RecipientEmailAddress contains Recipient
    | where isempty(SubjectText) or Subject contains SubjectText
    | where isempty(MessageId) or NetworkMessageId == MessageId or InternetMessageId contains MessageId
    | distinct SenderFromAddress;
EmailEvents
| where TimeGenerated > ago(30d)
| where SenderFromAddress in (Senders)
| extend DMARC = tostring(parse_json(AuthenticationDetails).DMARC)
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Messages = dcount(NetworkMessageId), Recipients = dcount(RecipientEmailAddress),
            Threats = dcountif(NetworkMessageId, isnotempty(ThreatTypes)),
            DmarcFails = countif(DMARC == "fail"),
            DisplayNames = make_set(SenderDisplayName, 5), MailFromDomains = make_set(SenderMailFromDomain, 5),
            SenderIPs = make_set(SenderIPv4, 5), Directions = make_set(EmailDirection, 3)
         by SenderFromAddress, SenderFromDomain
| extend Flags = strcat_array(set_difference(pack_array(
        iff(FirstSeen > ago(7d), "🆕 New sender", ""),
        iff(DmarcFails > 0, "❌ DMARC fail", ""),
        iff(array_length(set_difference(MailFromDomains, pack_array(SenderFromDomain))) > 0, "🔀 MailFrom mismatch", ""),
        iff(array_length(DisplayNames) > 1, "🎭 Multiple display names", ""),
        iff(Threats > 0, "☣️ Sent threats", "")), dynamic([""])), ", ")
| sort by Threats desc, Recipients desc
| take 50
| project SenderFromAddress, Flags, FirstSeen, LastSeen, Messages, Recipients, Threats, DmarcFails, DisplayNames,
          MailFromDomains, SenderIPs, Directions
```

</details>
