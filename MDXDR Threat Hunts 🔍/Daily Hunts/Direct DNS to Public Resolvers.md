# 🌐 Direct DNS to Public Resolvers

**Finds hosts sending DNS straight to many public resolvers at once, skipping your own DNS servers, the way recon tools like dnsx and massdns resolve targets.**

---

## 🎯 Purpose

Normal machines send DNS to your internal resolvers or one or two upstream servers. Recon tools resolve large target lists by spreading queries across a list of public resolvers. ARTEX's enrichment engine does exactly this for every new domain it finds, sending UDP/53 to eight public resolvers past your DNS servers. A host talking to five or more of them in an hour is running a resolver tool, not browsing.

---

## 🚨 The key signals

| Signal | Meaning |
| --- | --- |
| 🧰 Known recon tool | 🔴 `dnsx`, `massdns`, `puredns`, `subfinder`, `amass`, `bbot` or `artex` sent the queries |
| 🌐 5+ public resolvers in an hour | 🟠 A resolver fan-out from one host |
| 🖥️ Server, not a workstation | Raise it: servers rarely run this kind of tool |

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | `DeviceNetworkEvents` to port 53 on a list of well-known public resolvers |
| 2️⃣ | Group by device, process and hour |
| 3️⃣ | Keep groups that reached `MinResolvers` (5) or more resolvers |
| 4️⃣ | Flag known recon tools and server devices |
| 5️⃣ | Score and rank |

Tunable: `LookbackTime` (7 days), `MinResolvers` (5), `ExcludedProcesses`, `ExcludedDevices`.

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (29 lines)</summary>

```kql
let LookbackTime = 7d;
let MinResolvers = 5;
let ExcludedDevices = dynamic([]);     // DNS servers, approved recon or pentest hosts
let ExcludedProcesses = dynamic([]);   // VPN or DNS clients that rotate resolvers on purpose
let PublicResolvers = dynamic(["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2", "94.140.14.14", "94.140.15.15", "76.76.2.0", "185.228.168.9"]);
let ReconTools = dynamic(["dnsx", "massdns", "puredns", "shuffledns", "subfinder", "amass", "bbot", "artex", "dnsrecon", "fierce"]);
let Servers = DeviceInfo
    | where Timestamp > ago(LookbackTime)
    | summarize arg_max(Timestamp, DeviceType) by DeviceName
    | where DeviceType =~ "Server"
    | project DeviceName;
DeviceNetworkEvents
| where Timestamp > ago(LookbackTime)
| where RemotePort == 53 and RemoteIP in (PublicResolvers)
| where DeviceName !in~ (ExcludedDevices) and InitiatingProcessFileName !in~ (ExcludedProcesses)
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Resolvers = dcount(RemoteIP),
            ResolverList = make_set(RemoteIP, 15), Connections = count(),
            CommandLine = take_any(substring(InitiatingProcessCommandLine, 0, 300)),
            Account = take_any(InitiatingProcessAccountName)
         by DeviceName, Process = InitiatingProcessFileName, Path = InitiatingProcessFolderPath, Hour = bin(Timestamp, 1h)
| where Resolvers >= MinResolvers
| extend IsReconTool = tolower(Process) in (ReconTools) or CommandLine has_any (ReconTools),
         IsServer = DeviceName in (Servers)
| extend RiskScore = 5 + iff(IsReconTool, 5, 0) + iff(IsServer, 2, 0) + iff(Resolvers >= 8, 1, 0)
| extend Severity = case(IsReconTool, "🔴 Critical", RiskScore >= 7, "🟠 High", "🟡 Medium")
| sort by RiskScore desc, Resolvers desc
| project FirstSeen, LastSeen, Severity, RiskScore, DeviceName, Account, Process, Path, CommandLine,
          Resolvers, ResolverList, Connections, IsReconTool, IsServer
```

</details>

---

## 📋 What the columns tell you

| Column | Use it for |
| --- | --- |
| `Process`, `Path`, `CommandLine` | Which tool sent the queries. A binary in `/tmp`, a home folder or a container is worth more than a system process |
| `Resolvers`, `ResolverList` | How wide the fan-out was. dnsx uses its full built-in list |
| `IsServer` | Recon tools on a server suggest an intruder staging from inside |

---

## 🛠️ Tuning

- Some VPN clients, DNS benchmarking tools and network monitoring agents rotate public resolvers. Add them to `ExcludedProcesses`.
- Your pentest or red team hosts will match. Add them to `ExcludedDevices`.
- Defender doesn't record every UDP flow on every platform. Run the lab test to confirm your sensors log DNS to public resolvers before relying on this hunt.

---

## 🚑 Response

1. Check what else the process did in the **Device Investigation** dashboard: scanners, web requests and outbound connections in the same hour.
2. If it isn't an approved tool, isolate the device and find how the tool got there.

> ⚠️ This hunt doesn't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

## 🧪 Lab Testing

On Kali: `for r in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112; do dig @$r example.com +short; done`

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT).
