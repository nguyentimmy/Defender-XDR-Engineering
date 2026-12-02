# 🧬 DCSync: Directory Replication by a Non-Domain Controller

**Detection rule: fires when an account or machine that isn't a domain controller requests directory replication.**

---

## 🎯 Purpose

DCSync abuses the replication protocol domain controllers use to stay in sync. An attacker with replication rights (Domain Admins, or an account someone granted `Replicating Directory Changes All`) asks a DC to replicate password data and gets every hash in the domain, including `krbtgt`, without touching the DC's disk. Mimikatz, Impacket `secretsdump` and the autonomous attack agents all do it.

Only domain controllers and a few known sync accounts (Microsoft Entra Connect) should ever replicate. Anything else is a confirmed attack or a dangerous misconfiguration, so this is a detection, not a hunt.

---

## 🔍 How it works

Union of two branches, so it works with either data source.

| Branch | Source | Trigger |
| --- | --- | --- |
| **Defender for Identity** | `IdentityDirectoryEvents` | A `Directory Services replication` event from a device that isn't a domain controller |
| **Windows Security events** | `SecurityEvent` 4662 | Replication rights (`DS-Replication-Get-Changes`, `-All`, `-In-Filtered-Set`) used by an account that isn't a computer account or a known sync account |

Defender for Identity also raises its own **Suspected DCSync attack** alert. This rule is the Sentinel-side backup and the place to tune exclusions you control.

---

## ⚙️ Rule configuration

| Setting | Value |
| --- | --- |
| **Name** | Identity - DCSync Replication by a Non-Domain Controller |
| **Frequency** | 15 min |
| **Lookback** | 1 hour |
| **Severity** | High |
| **Grouping** | Group into one incident when **Account** matches, within 24 hours |
| **Entities** | Account: `Name` = `Account` · Host: `HostName` = `SourceDevice` · IP: `Address` = `SourceIp` |
| **Custom details** | `Source`, `Rights`, `Events` |
| **Alert name format** | `DCSync by {{Account}} from {{SourceDevice}}` |

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (29 lines)</summary>

```kql
let DomainControllers = dynamic([]);   // DC host names, short or FQDN
let SyncAccounts = dynamic([]);        // Entra Connect and other accounts allowed to replicate, e.g. "svc-aadsync"
let ReplicationGuids = dynamic(["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",    // DS-Replication-Get-Changes
                                "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",    // DS-Replication-Get-Changes-All
                                "89e95b76-444d-4c62-991a-0facbeda640c"]);  // DS-Replication-Get-Changes-In-Filtered-Set
union isfuzzy=true
    (IdentityDirectoryEvents
        | where TimeGenerated > ago(1h)
        | where ActionType == "Directory Services replication"
        | extend SourceDevice = coalesce(DeviceName, tostring(AdditionalFields["FROM.DEVICE"]), tostring(AdditionalFields.SourceComputerDnsName))
        | where tostring(split(SourceDevice, ".")[0]) !in~ (DomainControllers) and SourceDevice !in~ (DomainControllers)
        | where AccountName !in~ (SyncAccounts) and AccountName !startswith "MSOL_"
        | summarize FirstSeen = min(TimeGenerated), Events = count(), Targets = make_set(DestinationDeviceName, 5)
                 by Account = AccountName, SourceDevice, SourceIp = IPAddress
        | extend Source = "Defender for Identity", Rights = "Directory Services replication"),
    (SecurityEvent
        | where TimeGenerated > ago(1h)
        | where EventID == 4662
        | where Properties has_any (ReplicationGuids)
        | where SubjectUserName !endswith "$"
        | where SubjectUserName !in~ (SyncAccounts) and SubjectUserName !startswith "MSOL_"
        | extend Right = case(Properties has "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "Get-Changes-All",
                              Properties has "89e95b76-444d-4c62-991a-0facbeda640c", "Get-Changes-In-Filtered-Set",
                              "Get-Changes")
        | summarize FirstSeen = min(TimeGenerated), Events = count(), RightsSet = make_set(Right), Targets = make_set(Computer, 5)
                 by Account = strcat(SubjectDomainName, "\\", SubjectUserName)
        | extend Source = "Security event 4662", Rights = strcat_array(RightsSet, ", "), SourceDevice = "", SourceIp = "")
| project FirstSeen, Account, SourceDevice, SourceIp, Source, Rights, Events, Targets
| sort by FirstSeen asc
```

</details>

---

## 🛠️ Tuning

- **Exclusions:** add your DCs to `DomainControllers` and Entra Connect or other sync accounts to `SyncAccounts`. Keep both lists short and reviewed. An attacker who gets added to either is invisible.
- **4662 needs auditing:** turn on **Audit Directory Service Access** (success) on domain controllers, with a SACL on the domain root for replication rights. Without it, only the Defender for Identity branch works.
- **4662 has no source address.** It shows which account replicated, not from where. Use the Defender for Identity branch or `IdentityLogonEvents` around `FirstSeen` to find the machine.
- `Get-Changes-All` is the right that returns password hashes. `Get-Changes` alone is less severe but still shouldn't come from a user account.

---

## 🚑 Response

1. Disable the account and isolate the source machine.
2. Assume every hash in the domain is compromised: reset `krbtgt` **twice** (with a replication interval in between), then reset privileged and service account passwords.
3. Find out how the account got replication rights. Check the domain root's ACL and recent changes to Domain Admins, Enterprise Admins and Administrators.

---

## 🧪 Testing

In a lab domain only: from a domain-joined non-DC machine, as a Domain Admin, run `mimikatz "lsadump::dcsync /domain:<domain> /user:krbtgt"` or `secretsdump.py <domain>/<admin>@<DC IP> -just-dc-user krbtgt`. Both trigger the rule within about 15 minutes.
