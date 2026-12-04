# 🎫 Kerberos Enumeration or Logon Fan-Out

**Rule 15 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High / Medium

> **Catches:** kerbrute enumeration or spraying, and network logons to many hosts from one IP

---

From panel 24. One address sends Kerberos requests for many accounts that don't exist or have the wrong password (kerbrute user enumeration or spraying), or logs on over the network to many hosts within 10 minutes (NetExec, Impacket or WinRM fan-out). Cairn's worker image ships kerbrute and NetExec. An address doing both ranks High.

<details>
<summary>📜 Show KQL (42 lines)</summary>

```kql
let Window = 1h;
let Allowlist = dynamic([]);   // management, backup, monitoring and vulnerability-scanner hosts
let MinAccounts = 25;          // distinct accounts per address in 10 minutes
let MinHosts = 10;             // distinct hosts logged on to per address in 10 minutes
let Kerberos = SecurityEvent
    | where TimeGenerated > ago(Window)
    | where EventID in (4768, 4771)
    | extend Src = trim_start(@"::ffff:", IpAddress), Code = tostring(Status)
    | where isnotempty(Src) and Src !in ("-", "::1", "127.0.0.1") and Src !in (Allowlist)
    | summarize Events = count(),
                Targets = dcount(TargetUserName),
                UnknownUsers = countif(EventID == 4768 and Code =~ "0x6"),
                BadPasswords = countif(EventID == 4771 and Code =~ "0x18"),
                Sample = make_set(TargetUserName, 15),
                FirstSeen = min(TimeGenerated),
                LastSeen = max(TimeGenerated)
             by Src, bin(TimeGenerated, 10m)
    | where Targets >= MinAccounts and (UnknownUsers >= 10 or BadPasswords >= 10)
    | extend Signal = iff(BadPasswords > UnknownUsers, "Kerberos password spray", "Kerberos user enumeration"), Account = "";
let FanOut = SecurityEvent
    | where TimeGenerated > ago(Window)
    | where EventID == 4624 and LogonType == 3 and AuthenticationPackageName in ("NTLM", "Kerberos")
    | extend Src = trim_start(@"::ffff:", IpAddress)
    | where isnotempty(Src) and Src !in ("-", "::1", "127.0.0.1") and Src !in (Allowlist)
    | summarize Events = count(),
                Targets = dcount(Computer),
                Sample = make_set(Computer, 15),
                Account = take_any(TargetUserName),
                FirstSeen = min(TimeGenerated),
                LastSeen = max(TimeGenerated)
             by Src, bin(TimeGenerated, 10m)
    | where Targets >= MinHosts
    | extend Signal = "Network logons to many hosts";
let Hits = union Kerberos, FanOut
    | project FirstSeen, Signal, Src, Account, Events, Targets, Sample, LastSeen;
let Both = Hits
    | summarize Kinds = dcount(iff(Signal startswith "Kerberos", "kerberos", "fanout")) by Src
    | where Kinds == 2
    | project Src;
Hits
| extend Severity = iff(Src in (Both), "High", "Medium")
| project FirstSeen, Severity, Signal, IPAddress = Src, Account, Events, Targets, Sample, LastSeen
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Kerberos Enumeration or Logon Fan-Out |
| 🟡 Severity | Medium (overridden by the `Severity` column) |
| ⏱️ Run every / Lookup data from | 1 hour / 1 hour |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | IP: `Address` = `IPAddress` · Account: `Name` = `Account` |
| 📋 Custom details | `Signal`, `Targets`, `Sample` |
| 🏷️ Alert name format | `{{Signal}} from {{IPAddress}}` |
| 🎚️ Severity column | `Severity` |
| 🗂️ Alert grouping | Group into one incident when **IP** matches, within 24 hours |

**🛠️ Tuning**

- Needs Windows Security events in `SecurityEvent` from domain controllers (4768, 4771) and servers (4624), collected at the **Common** or **All Events** level.
- SCCM, backup, monitoring and vulnerability scanners log on to many hosts. Add their IPs to `Allowlist` instead of raising `MinHosts`.

---

## 🧪 Lab Testing

Needs a domain controller sending Security events. From Kali: `kerbrute userenum -d <domain> --dc <DC IP> users.txt` with 30 or more made-up names.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
