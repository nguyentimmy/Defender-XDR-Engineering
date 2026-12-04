# ⌨️ Bracketed Paste in Shell Input

**Finds the terminal paste codes `ESC[200~` and `ESC[201~` showing up in commands on Linux hosts, a sign an AI agent is typing into a raw shell.**

---

## 🎯 Purpose

AI attack agents like ARTEX drive interactive sessions (reverse shells, SSH, database clients) with tools that send several lines at once. The library wraps them in the terminal's bracketed-paste codes `ESC[200~` and `ESC[201~`. A real terminal hides those codes, but a raw reverse shell doesn't, so the shell receives `^[[200~` in front of the first command and `^[[201~` after the last, and usually prints "command not found" for both.

These codes are rare in any other source, and they're fixed in the library. It's low confidence on its own, so it's a hunt. A hit on a server that should never have an interactive shell is worth a close look.

---

## 🚨 The key signals

| Signal | Meaning |
| --- | --- |
| 🐚 Paste codes in a process command line | 🟠 A command reached a shell with the codes still attached |
| 📜 Paste codes in Syslog | 🟡 A shell error or TTY audit line holding the codes, usually "command not found" |
| 🌐 Parent is a web, database or network service | 🔴 Raise it: a reverse shell is the likely source |

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | `DeviceProcessEvents` and `DeviceEvents` command lines holding `[200~` or `[201~` |
| 2️⃣ | `Syslog` messages holding the codes, or their hex form from auditd TTY logging |
| 3️⃣ | Flag a parent that's a web server, database, `nc`/`socat` or a scripting runtime |
| 4️⃣ | Score and rank |

Tunable: `LookbackTime` (7 days), `ExcludedDevices`.

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (30 lines)</summary>

```kql
let LookbackTime = 7d;
let ExcludedDevices = dynamic([]);   // dev or jump hosts where people paste into raw shells
let RiskyParents = dynamic(["nc", "ncat", "netcat", "socat", "nginx", "apache2", "httpd", "php-fpm", "java", "node",
    "python", "python3", "perl", "ruby", "mysqld", "postgres", "sqlservr", "tomcat"]);
union isfuzzy=true
    (DeviceProcessEvents
        | where Timestamp > ago(LookbackTime)
        | where ProcessCommandLine contains "[200~" or ProcessCommandLine contains "[201~"
        | project TimeGenerated = Timestamp, DeviceName, Source = "🐚 Process command line", Account = AccountName,
                  Process = FileName, Parent = InitiatingProcessFileName, Detail = ProcessCommandLine),
    (DeviceEvents
        | where Timestamp > ago(LookbackTime)
        | where ProcessCommandLine contains "[200~" or tostring(AdditionalFields) contains "[200~"
        | project TimeGenerated = Timestamp, DeviceName, Source = "🐚 Device event", Account = AccountName,
                  Process = FileName, Parent = InitiatingProcessFileName, Detail = strcat(ActionType, " ", ProcessCommandLine)),
    (Syslog
        | where TimeGenerated > ago(LookbackTime)
        | where SyslogMessage contains "[200~" or SyslogMessage contains "[201~" or SyslogMessage contains "1b5b3230307e"
        | project TimeGenerated, DeviceName = Computer, Source = "📜 Syslog", Account = "",
                  Process = ProcessName, Parent = "", Detail = SyslogMessage)
| where DeviceName !in~ (ExcludedDevices)
| extend RiskyParent = tolower(replace_regex(Parent, @"[\d.]+$", "")) in (RiskyParents) or tolower(Parent) in (RiskyParents)
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Hits = count(),
            Sources = make_set(Source, 3), Accounts = make_set(Account, 5), Parents = make_set(Parent, 5),
            RiskyParent = max(toint(RiskyParent)), Samples = make_set(substring(Detail, 0, 300), 5)
         by DeviceName
| extend RiskScore = 4 + iff(RiskyParent == 1, 5, 0) + iff(Sources has "Process", 2, 0) + iff(Hits >= 5, 1, 0)
| extend Severity = case(RiskScore >= 9, "🔴 Critical", RiskScore >= 6, "🟠 High", "🟡 Medium")
| sort by RiskScore desc, Hits desc
| project FirstSeen, LastSeen, Severity, RiskScore, DeviceName, Hits, Sources, Parents, Accounts, Samples
```

</details>

---

## 📋 What the columns tell you

| Column | Use it for |
| --- | --- |
| `DeviceName` | The host the agent has a shell on |
| `Parents` | What owns the shell. A web server, database or `nc`/`socat` points to a reverse shell |
| `Samples` | The commands the agent sent. Everything between the codes is the model's input |
| `Sources` | Process events give the command, Syslog gives the shell's error line |

---

## 🛠️ Tuning

- Developers pasting into odd terminals (serial consoles, some web terminals) can produce the codes. Add those hosts to `ExcludedDevices`.
- The Syslog part needs Linux shell errors or auditd TTY logging (`pam_tty_audit`) sent to the workspace with the Azure Monitor Agent. Without it, only the Defender part runs.

---

## 🚑 Response

1. Open the device in the **Device Investigation** dashboard and look at what the risky parent did in the hour before the first hit.
2. Find how the shell started: a web exploit, a stolen SSH key or an exposed service.
3. Isolate the device if the parent is a web or database service.

> ⚠️ This hunt doesn't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

## 🧪 Lab Testing

On Kali: `bash -c $'\e[200~echo paste-test\e[201~'`. It fails with "command not found" and leaves the codes in the command line.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT).
