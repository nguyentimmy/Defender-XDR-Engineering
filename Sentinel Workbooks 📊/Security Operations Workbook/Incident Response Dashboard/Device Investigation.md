# 🛡️ Device Investigation

**On-demand investigation and threat hunting for a single endpoint, Windows or Linux, from the first attempt to full compromise.**

Parameterized Microsoft Sentinel / Defender XDR workbook that pulls every suspicious signal on a device into one risk-scored, severity-ranked timeline.

---

## 🎯 Why this exists

Working a suspect device normally means opening a dozen separate queries across process, registry, file, network, and logon telemetry, then lining up timestamps by hand and deciding which hits matter. During an active incident, that setup work is the bottleneck, not the analysis.

This workbook collapses all of it into a single view:

- **Catches the noisier activity that may go undetected.** Many of these signals never reach the bar for an alert on their own: recon commands, LOLBin use, account changes, downloads to temp folders. Here they show up together, so the pattern becomes obvious.
- **One view instead of many alerts.** Rather than clicking through separate alerts and log tables, you get one chronological, risk-ranked table that is easier to read and faster to act on.
- **Export-ready.** Results can be exported (CSV or Excel) straight from the workbook, so the timeline drops directly into an IR report or ticket.

Use it when a device surfaces in an alert, appears on the endpoint dashboard, belongs to a user under investigation, or was targeted and you need to know whether the attack got in.

> ⚠️ **Disclaimer:** This workbook does not replace alert triage. Alerts and incidents should still be investigated through the normal triage and IR process for a deeper investigation. Use it as a supplemental view to surface related activity and context that may not generate an alert on its own.

---

## ⚖️ Risk Score

Every event gets a `RiskScore` (0–10) and a Severity label: 🔴 Critical / 🟠 High / 🟡 Medium / ⚪ Low. The score is based on how dangerous the technique is, with a boost for high-confidence recon and hard signals. Results sort worst-first, so the top of the table is always what needs attention first. Duplicate events from the same process are collapsed into a single row with a **Hits** count. A **DeviceGroup** column shows the Defender device group and registry tag (for example `Consulting [Dept-Consulting]`), so a hit on a pentest or admin box reads differently from the same hit on a standard laptop.

---

## 🧭 Phases

Every row also gets a **Phase**, so the same view works before, during and after a compromise:

| Phase | Covers |
| --- | --- |
| 1️⃣ Pre-Compromise | Targeting and attempts: risky files delivered, admin ports reached from the internet, brute force, threats Defender blocked or removed |
| 2️⃣ Initial Access | First foothold: Office or script spawns, ClickFix pastes, download and execute, malicious PowerShell, LOLBin execution, logons after failures, external remote logons |
| 3️⃣ Post-Compromise | Persistence, credential access, evasion, discovery, lateral movement, C2, exfil and impact |
| 🚨 Alert | Defender XDR alerts on the device |

Filter on **Phase** to answer "was it only targeted?" (Pre-Compromise rows only) versus "did it get in, and what happened next?".

---

## 🔍 What it searches for

| Category | Signals |
| --- | --- |
| **Targeting & Attempts** | Risky files delivered from the internet or Outlook (executables, scripts, LNK, ISO, macro documents), admin and database ports reached from the internet, brute force, threats Defender blocked |
| **Initial Access** | Office apps and script hosts (Word, Excel, Outlook, wscript, mshta) spawning shells or LOLBins; **ClickFix** fake-CAPTCHA commands pasted into the Run dialog (RunMRU) or launched from Explorer |
| **Execution** | Malicious PowerShell (download, encoded, hidden), LOLBin proxy execution (certutil, bitsadmin, mshta, regsvr32, rundll32, msiexec), Linux download-and-execute and run-from-/tmp |
| **Persistence** | Run keys, Winlogon, scheduled tasks, services, WMI subscriptions, Startup folder drops; Linux cron, systemd, authorized_keys, shell profiles, PAM |
| **Privilege Escalation** | Token manipulation; Linux setuid/setcap, container escapes, GTFOBins shells, public exploits |
| **Credential Access** | LSASS dumping, Mimikatz, SAM/SYSTEM hive saves, NTDS and DCSync, browser credential stores; Linux /etc/shadow, SSH keys, cloud credential files |
| **Defense Evasion** | Defender and EDR tampering, log clearing, AMSI bypass, safe mode abuse, BYOVD driver loads; Linux auditd/mdatp tampering, history wiping, timestomping |
| **Discovery** | AD and Kerberos recon, BloodHound, share and session enumeration, security product discovery; Linux scanners, secret hunting, cloud metadata queries |
| **Lateral Movement** | PsExec, WMI, PowerShell remoting, admin shares; Linux impacket, evil-winrm, netexec |
| **Command & Control** | Reverse shells and backdoors (Windows and Linux), LOLBin network egress, unauthorized remote tools, tunneling tools |
| **Collection & Exfil** | Password-protected archives, rclone/MEGA, curl uploads, file-sharing sites, USB mounts; Linux archive staging and uploads |
| **Impact** | Shadow copy deletion, recovery sabotage, mass file encryption, ransom notes; Linux destructive commands, cryptominers |
| **Logons & Network** | Brute force, logon after failures, external remote logons, service account logons, new listeners, suspicious ports, network scans |
| **Alerts & Detections** | Defender AV, ASR, Exploit Guard, and SmartScreen hits, plus MDE alerts and custom detection rules on the host |

---

## 📊 Visualization of the Dashboard
![Device Investigation dashboard](../../../images/ir-device-triage.png)

---

## 🔍 KQL
⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (1570 lines)</summary>

```kql
// Time range: TimeRange parameter
// ============================================================
// DEVICE INVESTIGATION - Workbook (Parameterized, Risk-Scored, Phase-Tagged)
// ============================================================
let TargetDevice = "{DeviceName}";
let BenignParents = dynamic([
    "msedge.exe", "msedgewebview2.exe",
    "MicrosoftEdgeUpdate.exe", "IntuneManagementExtension.exe",
    "backgroundTaskHost.exe", "GoogleUpdate.exe", "TrustedInstaller.exe"
]);
let HardSignalKeywords = dynamic([
    "Credential Access", "Ransomware Prep", "Backdoor", "Defense Evasion",
    "Account Manipulation", "Registry Modification", "Malicious PowerShell",
    "Initial Access"
]);
let TrustedProcs = dynamic([
    "MsMpEng.exe", "MsSense.exe", "SenseIR.exe", "SenseNdr.exe",
    "CSFalconService.exe", "CSFalconContainer.exe", "wdavdaemon", "mdatp",
    "falcon-sensor", "svchost.exe", "System", "csrss.exe", "wininit.exe",
    "services.exe", "WerFault.exe"
]);
let ServiceAccounts = dynamic([
    "www-data", "apache", "nginx", "postgres", "mysql", "nobody", "daemon",
    "guest", "defaultaccount", "wdagutilityaccount"
]);
union isfuzzy=true
// ============================================================
// TA0002 EXECUTION -- T1059 malicious PowerShell (download/encode/hidden)
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ ("powershell.exe", "pwsh.exe")
    | where ProcessCommandLine has_any (
        "DownloadFile", "DownloadString", "DownloadData",
        "Invoke-Expression", "IEX", "iex(",
        "EncodedCommand", "-enc ", "-ec ",
        "FromBase64String",
        "Net.WebClient", "WebRequest", "Start-BitsTransfer",
        "Invoke-WebRequest", "curl ", "wget ")
        or (ProcessCommandLine has "-WindowStyle Hidden"
            and ProcessCommandLine has "-ExecutionPolicy Bypass")
        or (ProcessCommandLine has "-NonInteractive"
            and ProcessCommandLine has "-NoProfile"
            and ProcessCommandLine has_any ("http", "ftp", "\\\\"))
    | project TimeGenerated, Signal = "⚡ Malicious PowerShell", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("PS: ", substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// TA0003 PERSISTENCE -- T1547 autostart keys (registry-state source)
// ============================================================
(
    DeviceRegistryEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
    | where RegistryKey has_any (
        "CurrentVersion\\Run", "CurrentVersion\\RunOnce",
        "Winlogon\\Shell", "Winlogon\\Userinit", "Policies\\Explorer\\Run",
        "CurrentVersion\\RunServices", "CurrentVersion\\RunServicesOnce",
        "BootExecute", "AppInit_DLLs", "Image File Execution Options")
    | project TimeGenerated, Signal = "🔧 Registry Persistence", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = "",
              SHA256 = InitiatingProcessSHA256,
              Detail = strcat("Reg: ", RegistryValueName, " = ",
                             substring(RegistryValueData, 0, 200))
),
// ============================================================
// TA0003 PERSISTENCE -- T1053.005 / T1543 scheduled tasks & services
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ProcessCommandLine has_any (
        "schtasks /create", "/sc onlogon", "/sc onstart",
        "/sc onstartup", "/ru system",
        "New-ScheduledTask", "Register-ScheduledTask",
        "sc create", "New-Service")
    | project TimeGenerated, Signal = "🔧 Task/Service Persistence", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Task/Svc: ", substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// TA0003/TA0004 PERSISTENCE/PRIVESC -- T1098 account manipulation
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where (ProcessCommandLine has "localgroup" and
             ProcessCommandLine has_any ("/add", "/delete"))
        or (ProcessCommandLine has "net user" and
            ProcessCommandLine has_any ("/add", "/delete"))
        or ProcessCommandLine has "/active:yes"
        or ProcessCommandLine has "/active:no"
        or ProcessCommandLine has_any (
            "New-LocalUser", "Add-LocalGroupMember",
            "Set-LocalUser", "Enable-LocalUser", "Disable-LocalUser",
            "Remove-LocalGroupMember",
            "net localgroup administrators",
            "net localgroup \"remote desktop users\"")
    | project TimeGenerated, Signal = "👤 Account Manipulation", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Account: ", substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// TA0005 DEFENSE EVASION -- T1112 persistence/RDP/AV registry mods (reg.exe)
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ ("reg.exe", "regedit.exe")
        and ProcessCommandLine has_any ("add", "delete", "import")
        and ProcessCommandLine has_any (
            "CurrentVersion\\Run", "CurrentVersion\\RunOnce",
            "Terminal Server", "fDenyTSConnections", "AllowTSConnections",
            "DisableAntiSpyware", "DisableAntiVirus",
            "Winlogon", "AppInit_DLLs", "Image File Execution Options",
            "SecurityProviders", "Lsa", "DisabledComponents")
    | project TimeGenerated, Signal = "📝 Registry Modification", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Reg mod: ", substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// TA0005 DEFENSE EVASION -- T1562/T1070 impair defenses, clear logs, AMSI
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ProcessCommandLine has_any (
        "DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
        "Set-MpPreference", "Add-MpPreference -ExclusionPath",
        "DisableAntiSpyware", "DisableAntiVirus",
        "wevtutil cl", "Clear-EventLog", "auditpol /clear",
        "fsutil usn deletejournal", "TamperProtection",
        "AmsiScanBuffer", "amsiInitFailed",
        "Remove-MpPreference", "Set-MpPreference -Disable")
    | project TimeGenerated, Signal = "🥷 Defense Evasion", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Evasion: ", substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// TA0006 CREDENTIAL ACCESS -- T1003.001 LSASS dumping / cred tooling
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ProcessCommandLine has_any (
        "Mimikatz", "sekurlsa", "logonpasswords", "lsadump",
        "procdump", "comsvcs.dll", "MiniDumpWriteDump", "nanodump",
        "lsass.dmp", "Out-Minidump", "pypykatz", "lsassy",
        "Invoke-Mimikatz", "DumpCreds")
        or (ProcessCommandLine has "comsvcs" and ProcessCommandLine has "lsass")
        or (ProcessCommandLine has "\\lsass")
        or (FileName =~ "procdump.exe" and ProcessCommandLine has "lsass")
    | project TimeGenerated, Signal = "🔑 Credential Access", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Cred: ", substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// TA0007 DISCOVERY -- T1087/T1069/T1558/T1082/T1016/T1018 recon
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend ReconCategory = case(
        ProcessCommandLine has_any (
            "net group \"domain admins\"", "net group \"enterprise admins\"",
            "net group \"domain controllers\"", "net localgroup administrators",
            "net accounts /domain", "dsquery", "dsget", "adfind",
            "Get-ADUser", "Get-ADGroup", "Get-ADComputer", "Get-ADDomain",
            "Get-DomainUser", "Get-NetUser", "Get-NetGroup",
            "Get-DomainController", "Get-NetDomainController"),
            "🔴 AD Enumeration",
        ProcessCommandLine has_any (
            "SharpHound", "Invoke-BloodHound", "-CollectionMethod",
            "bloodhound", "azurehound", "Get-DomainTrust", "Get-ForestTrust"),
            "🔴 BloodHound/AD Mapping",
        ProcessCommandLine has_any (
            "setspn -q", "setspn -l", "Get-DomainSPNTicket",
            "Invoke-Kerberoast", "GetUserSPNs", "Rubeus kerberoast"),
            "🔴 Kerberos/SPN Recon",
        ProcessCommandLine has_any (
            "az account", "az ad", "aws sts get-caller-identity",
            "aws iam", "gcloud auth", "Get-AzureADUser", "Get-MgUser",
            "Connect-AzAccount", "Get-AzRoleAssignment",
            "kubectl get secrets"),
            "🔴 Cloud/Identity Recon",
        ProcessCommandLine has_any (
            "net view", "net share", "net session", "net use",
            "Get-NetShare", "Get-NetSession", "Find-DomainShare",
            "PsLoggedon", "quser", "qwinsta", "query session"),
            "🟠 Share/Session Discovery",
        ProcessCommandLine has_any (
            "net user", "net localgroup", "whoami /priv", "whoami /groups",
            "whoami /all", "Get-LocalUser", "Get-LocalGroupMember",
            "cmdkey /list", "wmic useraccount"),
            "🟠 Local Account/Priv Enum",
        (ProcessCommandLine has_any (
            "Get-MpComputerStatus", "Get-MpPreference", "sc query windefend",
            "tasklist /svc", "fltmc", "driverquery")
            and ProcessCommandLine has_any (
                "defender", "crowdstrike", "sentinel",
                "cylance", "sophos", "mcafee", "falcon")),
            "🟠 Security Product Discovery",
        ProcessCommandLine has_any (
            "ipconfig", "arp -a", "arp /a", "route print", "netstat",
            "nltest /dclist", "nltest /domain_trusts", "nbtstat",
            "Resolve-DnsName", "ping -n"),
            "🟡 Network Discovery",
        ProcessCommandLine has_any (
            "systeminfo", "hostname", "wmic os", "wmic computersystem",
            "Get-ComputerInfo", "Get-WmiObject Win32_",
            "reg query", "wmic qfe", "wmic product"),
            "🟡 Host/System Enum",
        FileName in~ (
            "whoami.exe", "net.exe", "net1.exe", "nltest.exe",
            "systeminfo.exe", "ipconfig.exe", "arp.exe", "route.exe",
            "quser.exe", "tasklist.exe", "netstat.exe", "wmic.exe",
            "dsquery.exe"),
            "🟡 Recon Binary",
        ""
    )
    | where isnotempty(ReconCategory)
    | project TimeGenerated, Signal = "🔍 Discovery/Recon", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat(ReconCategory, ": ", FileName, " ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// TA0008 LATERAL MOVEMENT -- T1021 remote exec, PsExec, WMI, WinRM
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ ("psexec.exe", "psexesvc.exe", "paexec.exe")
        or ProcessCommandLine has_any (
            "Invoke-Command", "Enter-PSSession", "New-PSSession",
            "wmic /node", "\\admin$", "\\c$",
            "Invoke-WMIMethod", "Invoke-SMBExec",
            "winrs -r", "winrs.exe")
    | project TimeGenerated, Signal = "↔️ Lateral Movement", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Lateral: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// TA0011 COMMAND & CONTROL -- T1059/T1071 backdoor / reverse shell
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ProcessCommandLine has_any (
            "nc.exe -e", "ncat", "-e cmd", "-e /bin/sh", "-e powershell",
            "socat", "/bin/bash -i", "bash -i", "sh -i",
            "Invoke-PowerShellTcp", "Nishang", "powercat",
            "Invoke-Shellcode", "Invoke-ReverseShell")
        or (ProcessCommandLine has "System.Net.Sockets.TCPClient"
            and ProcessCommandLine has_any ("GetStream", "sendback", "iex"))
        or (ProcessCommandLine has "\\\\.\\pipe\\"
            and ProcessCommandLine has_any ("cmd", "powershell"))
        or (ProcessCommandLine has_any ("python", "python3")
            and ProcessCommandLine has_any (
                "socket.socket", "SOCK_STREAM", "pty.spawn"))
        or (InitiatingProcessFileName in~ (
                "w3wp.exe", "httpd.exe", "nginx.exe",
                "tomcat.exe", "php-cgi.exe")
            and FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe"))
    | project TimeGenerated, Signal = "🐚 Backdoor / Reverse Shell", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Shell: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// TA0011 COMMAND & CONTROL -- T1071.001 LOLBin network egress
// ============================================================
(
    DeviceNetworkEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where InitiatingProcessFileName in~ (
        "powershell.exe", "pwsh.exe", "cmd.exe",
        "rundll32.exe", "regsvr32.exe", "mshta.exe",
        "wscript.exe", "cscript.exe", "certutil.exe")
    | where RemoteIPType == "Public"
    | where not(InitiatingProcessCommandLine contains "OpenRead"
        and InitiatingProcessCommandLine contains "CanRead")
    | where not(tolower(RemoteUrl) has_any (
        "google.com", "gstatic.com", "msftconnecttest.com",
        "msftncsi.com", "microsoft.com", "windowsupdate.com",
        "azure.com", "azureedge.net"))
    | project TimeGenerated, Signal = "🌐 LOLBin Network Egress", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = "",
              SHA256 = InitiatingProcessSHA256,
              Detail = strcat("Egress: ", InitiatingProcessFileName, " -> ",
                             iff(isnotempty(RemoteUrl), strcat(RemoteUrl, " (", RemoteIP, ")"), RemoteIP),
                             ":", RemotePort)
),
// ============================================================
// TA0011 COMMAND & CONTROL -- T1219/T1572 remote tools & tunnels
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ (
        "AnyDesk.exe", "RustDesk.exe", "QuickAssist.exe", "AeroAdmin.exe",
        "Supremo.exe", "ammyy.exe", "aa_v3.exe", "GetScreen.exe",
        "ScreenConnect.Client.exe", "ConnectWiseControl.Client.exe",
        "SplashtopSOS.exe", "LogMeIn.exe", "GoToAssist.exe",
        "ZohoAssist.exe", "RemotePC.exe", "meshagent.exe", "dwagent.exe",
        "RemoteUtilities.exe", "rutserv.exe", "Radmin.exe",
        "winvnc.exe", "tvnserver.exe", "uvnc_service.exe", "vncviewer.exe",
        "ngrok.exe", "frpc.exe", "chisel.exe", "cloudflared.exe", "plink.exe")
    | where FileName !in~ (
        "TeamViewer.exe", "TeamViewer_Service.exe", "tv_w32.exe",
        "tv_x64.exe", "BeyondTrust.exe", "bomgar-scc.exe", "raserver.exe")
    | extend IsTunneler = FileName in~ (
        "ngrok.exe", "frpc.exe", "chisel.exe", "cloudflared.exe", "plink.exe")
    | project TimeGenerated,
              Signal = iff(IsTunneler, "🕳️ Tunneling Tool",
                                       "🖥️ Unauthorized Remote Tool"),
              DeviceName, Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat(iff(IsTunneler, "Tunnel: ", "RAT: "),
                             FileName, " ", substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// TA0040 IMPACT -- T1490 ransomware prep / recovery sabotage
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ProcessCommandLine has_any (
        "vssadmin delete shadows", "wmic shadowcopy delete",
        "Win32_ShadowCopy", "bcdedit /set recoveryenabled no",
        "bcdedit /set safeboot", "wbadmin delete catalog",
        "vssadmin resize shadowstorage", "diskshadow",
        "del /s /f /q", "cipher /w")
    | project TimeGenerated, Signal = "💥 Ransomware Prep", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Recovery sabotage: ",
                             substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// CROSS-CUTTING -- native Defender detections on this host
// ============================================================
(
    DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in (
        "AntivirusDetection", "AntivirusDetectionNotBlocked",
        "SecurityLogCleared", "ExploitGuardNetworkProtectionBlocked",
        "SmartScreenUrlWarning", "TamperingAttempt",
        "ControlledFolderAccessViolationBlocked")
        or (ActionType startswith "Asr" and ActionType endswith "Blocked")
    | extend AF = parse_json(AdditionalFields)
    | extend Remediated = tostring(AF.WasRemediated)
    | project TimeGenerated, Signal = "🛡️ Defender Detection", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              ThreatName = case(
                  ActionType startswith "Asr",
                      strcat("ASR: ", replace_regex(replace_regex(ActionType, @"^Asr", ""), @"Blocked$", "")),
                  ActionType startswith "ExploitGuard", "Network Protection",
                  ActionType startswith "ControlledFolderAccess", "Controlled Folder Access",
                  tostring(AF.ThreatName)),
              Action = case(
                  ActionType startswith "Antivirus" and Remediated =~ "true", "✅ AV Blocked/Remediated",
                  ActionType startswith "Antivirus", "⚠️ AV Detected - NOT remediated",
                  ActionType endswith "Blocked", "✅ Blocked",
                  ActionType endswith "Warning", "⚠️ Warned",
                  ""),
              Detail = strcat(ActionType, " | ", substring(FolderPath, 0, 180))
),
// ============================================================
// AntivirusReport (rescans of already-known files) - one row per device per hour
// instead of one row per file, to cut noise
// ============================================================
(
    DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "AntivirusReport"
    | summarize TimeGenerated = max(TimeGenerated),
                Files = dcount(FileName),
                Names = make_set(FileName, 5)
        by DeviceName, HourBin = bin(TimeGenerated, 1h)
    | project TimeGenerated, Signal = "🛡️ Defender Detection", DeviceName,
              Account = "",
              InitiatingProcess = "",
              InitiatingProcessCmd = "",
              ChildProcess = "",
              SHA256 = "",
              Detail = strcat("AntivirusReport | ", tostring(Files), " file(s) rescanned: ",
                             substring(strcat_array(Names, ", "), 0, 150))
),
// ============================================================
// v4.1 MDE ALERTS -- custom detection rules + built-in EDR/AV alerts
// One row per alert per device. Severity comes from the alert itself.
// ============================================================
(
    AlertInfo
    | where TimeGenerated {TimeRange}
    | summarize arg_max(TimeGenerated, *) by AlertId
    | join kind=inner (
        AlertEvidence
        | where TimeGenerated {TimeRange}
        | where isnotempty(DeviceName)
        | where isempty(TargetDevice) or DeviceName has TargetDevice
        | summarize Account = take_anyif(AccountName, isnotempty(AccountName)),
                    Cmd = take_anyif(ProcessCommandLine, isnotempty(ProcessCommandLine)),
                    Proc = take_anyif(FileName, isnotempty(FileName)),
                    Hash = take_anyif(SHA256, isnotempty(SHA256)),
                    Threat = take_anyif(ThreatFamily, isnotempty(ThreatFamily)),
                    Path = take_anyif(FolderPath, isnotempty(FolderPath))
                    by AlertId, DeviceName
    ) on AlertId
    | project TimeGenerated,
              Signal = case(Severity =~ "High", "🚨 Alert (High)",
                            Severity =~ "Medium", "🚨 Alert (Medium)",
                            Severity =~ "Low", "🚨 Alert (Low)",
                            "🚨 Alert (Info)"),
              DeviceName,
              Account = tostring(Account),
              InitiatingProcess = "",
              InitiatingProcessCmd = tostring(Cmd),
              ChildProcess = tostring(Proc),
              SHA256 = tostring(Hash),
              ThreatName = tostring(Threat),
              Detail = strcat(DetectionSource, " | ", Title)
),
// ============================================================
// LINUX CREDENTIAL ACCESS -- T1003.008 / T1552 / T1555
// shadow file, cracking tools, key and cloud credential files, /proc scraping
// (sudo wrapper rows excluded; the child process row still shows)
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where ProcessCommandLine has_any ("/etc/shadow", "/etc/gshadow", "/etc/security/opasswd")
        or FileName in~ ("john", "hashcat", "hydra", "medusa", "ncrack", "patator",
                         "unshadow", "mimipenguin", "lazagne", "gcore")
        or (FileName in~ ("cat", "less", "more", "head", "tail", "cp", "scp", "base64",
                          "strings", "xxd", "tar", "zip", "grep", "curl")
            and ProcessCommandLine has_any ("id_rsa", "id_ed25519", "id_ecdsa",
                "credentials", ".kube/config", ".docker/config.json",
                ".git-credentials", ".netrc", ".pgpass", ".my.cnf")
            and ProcessCommandLine has_any (".aws", ".ssh", ".kube", ".docker", ".git-credentials",
                ".netrc", ".pgpass", ".my.cnf"))
        or (FileName in~ ("cat", "strings", "grep", "dd", "xxd")
            and ProcessCommandLine has "/proc/"
            and ProcessCommandLine has_any ("environ", "mem", "maps"))
        or (FileName =~ "gdb" and ProcessCommandLine contains " -p ")
    | project TimeGenerated, Signal = "🔑 Credential Access", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux cred: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX ACCOUNT MANIPULATION -- T1136.001 / T1098
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where FileName in~ ("useradd", "adduser", "userdel", "deluser", "usermod", "groupadd",
                          "gpasswd", "chpasswd", "passwd", "vipw", "visudo", "newusers")
        or (FileName in~ ("tee", "sed", "echo", "printf", "cp", "mv")
            and ProcessCommandLine has_any ("/etc/passwd", "/etc/sudoers", "NOPASSWD"))
    | project TimeGenerated, Signal = "👤 Account Manipulation", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux account: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX PERSISTENCE (process view) -- T1053.003 / T1543.002 / T1098.004 / T1556
// Excludes your own baseline: /etc/cron.d/mdatp and enabling auditd/mdatp/cron
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where (FileName =~ "crontab" and not(ProcessCommandLine has_any (" -l", "-l ")))
        or FileName in~ ("at", "batch", "update-rc.d", "chkconfig")
        or ProcessCommandLine has_any ("/etc/crontab", "/var/spool/cron", "/etc/rc.local",
                                       "/etc/ld.so.preload", "/etc/init.d/",
                                       "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly")
        or (ProcessCommandLine has "authorized_keys"
            and FileName in~ ("tee", "cp", "mv", "sed", "echo", "ssh-copy-id", "cat"))
        or (FileName in~ ("tee", "sed", "cp", "mv")
            and ProcessCommandLine has_any (".bashrc", ".bash_profile", ".profile", "/etc/profile.d",
                "/etc/environment", "/etc/update-motd.d", "/etc/pam.d", "/lib/security",
                "/lib64/security", "/etc/ssh/sshd_config"))
        or (FileName =~ "systemctl" and ProcessCommandLine has_any ("enable", "daemon-reload")
            and not(ProcessCommandLine has_any ("auditd", "mdatp", "crond", "cron.service")))
        or ProcessCommandLine has "/etc/systemd/system/"
    | where not(ProcessCommandLine has "/etc/cron.d/mdatp")
    | where not(ProcessCommandLine has "run-parts")
    | project TimeGenerated, Signal = "🔧 Task/Service Persistence", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux persist: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX PERSISTENCE + LOG TAMPERING (file view)
// Catches redirects (echo ... >> file) and history/log deletion that the
// process view cannot see. Package managers and cloud agents are excluded;
// if this is noisy on a server, extend the InitiatingProcessFileName list.
// ============================================================
(
    DeviceFileEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed", "FileDeleted")
    | where InitiatingProcessFileName !in~ ("dpkg", "apt", "apt-get", "rpm", "dnf", "yum",
                                            "unattended-upgr", "mdatp", "wdavdaemon",
                                            "waagent", "cloud-init", "systemd", "systemctl")
        or ActionType == "FileDeleted"
    | extend IsPersistPath =
            FolderPath startswith "/etc/cron"
            or FolderPath startswith "/var/spool/cron"
            or FolderPath startswith "/etc/systemd/system"
            or FolderPath startswith "/etc/sudoers.d"
            or FolderPath startswith "/etc/profile.d"
            or FolderPath startswith "/etc/pam.d"
            or (FolderPath has ".ssh" and FileName =~ "authorized_keys")
            or FileName in~ ("rc.local", "ld.so.preload", "sudoers", "sshd_config",
                             ".bashrc", ".bash_profile", ".profile")
    | extend IsLogWipe = ActionType == "FileDeleted"
            and (FileName in~ (".bash_history", ".zsh_history", "auth.log", "secure",
                               "syslog", "messages", "wtmp", "btmp", "lastlog", "audit.log")
                 or FolderPath startswith "/var/log")
    // apt / unattended-upgrades / logrotate rotate and delete their own logs - not a wipe
    | extend IsLogWipe = IsLogWipe
            and not(InitiatingProcessCommandLine has_any ("unattended-upgrade", "logrotate")
                    or FolderPath startswith "/var/log/apt/"
                    or InitiatingProcessFileName in~ ("logrotate", "dpkg", "apt", "apt-get"))
    | where (IsPersistPath and ActionType != "FileDeleted") or IsLogWipe
    | where not(FileName == "mdatp" and FolderPath startswith "/etc/cron.d")
    | project TimeGenerated,
              Signal = iff(IsLogWipe, "🥷 Defense Evasion", "🔧 Task/Service Persistence"),
              DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = "",
              SHA256 = InitiatingProcessSHA256,
              Detail = strcat(iff(IsLogWipe, "Linux log/history wipe: ", "Linux persist file: "),
                             ActionType, " ", FolderPath)
),
// ============================================================
// LINUX DEFENSE EVASION -- T1562.001 / T1070 / T1222 / T1014 / T1547.006
// Note: "history -c" / "unset HISTFILE" are shell builtins and never appear here;
// the file view above catches the resulting deletion/truncation instead.
// Package maintainer scripts for mdatp are excluded (upgrades stop the service).
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where not(InitiatingProcessCommandLine has_any ("mdatp.prerm", "mdatp.postinst",
                                                      "mdatp.postrm", "mdatp.preinst"))
    | where ProcessCommandLine has_any (
            "HISTFILE=/dev/null", "HISTSIZE=0", "HISTFILESIZE=0", "history -c",
            "auditctl -e 0", "auditctl -D", "setenforce 0", "ufw disable",
            "iptables -F", "iptables --flush", "LD_PRELOAD=", "journalctl --vacuum",
            "real-time-protection --value disabled", "behavior-monitoring --value disabled",
            "passive-mode --value enabled", "mdatp exclusion")
        or (FileName in~ ("systemctl", "service")
            and ProcessCommandLine has_any ("stop", "disable", "mask")
            and ProcessCommandLine has_any ("auditd", "mdatp", "falcon-sensor", "rsyslog",
                "syslog-ng", "apparmor", "firewalld", "ufw", "fail2ban", "wdavdaemon", "osqueryd"))
        or (FileName in~ ("kill", "pkill", "killall")
            and ProcessCommandLine has_any ("mdatp", "wdavdaemon", "falcon-sensor", "falcond",
                "auditd", "rsyslogd", "syslog-ng", "osqueryd"))
        or (FileName in~ ("shred", "truncate", "rm", "ln")
            and ProcessCommandLine has_any (".bash_history", ".zsh_history", "/var/log/",
                                            "wtmp", "btmp", "lastlog"))
        or ProcessCommandLine matches regex @"chattr\s+[-+][a-zA-Z]*[ia]"
        or ProcessCommandLine matches regex @"touch\s+(-[a-zA-Z]*[rtd]\b|--(date|reference))"
        or FileName in~ ("insmod", "rmmod")
        or (FileName =~ "bpftool" and ProcessCommandLine has "prog")
    | project TimeGenerated, Signal = "🥷 Defense Evasion", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux evasion: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX PRIVILEGE ESCALATION -- T1548.001 / T1611 / T1068
// setuid, capabilities, container escape, GTFOBins shells, public exploits
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where (FileName =~ "chmod"
             and ProcessCommandLine matches regex @"chmod\s+(-[A-Za-z]+\s+)*([ugoa]*\+[rwxXt]*s|[46][0-7][0-7][0-7])(\s|$)")
        or FileName in~ ("setcap", "pkexec")
        or (FileName in~ ("nsenter", "unshare", "capsh", "debugfs")
            and InitiatingProcessFileName in~ ("bash", "sh", "zsh", "dash"))
        or (FileName =~ "docker"
            and (ProcessCommandLine has "--privileged" or ProcessCommandLine contains "-v /:"
                 or ProcessCommandLine has "docker.sock" or ProcessCommandLine has "--pid=host"))
        or ProcessCommandLine has_any ("chroot /host", "/var/run/docker.sock")
        or ProcessCommandLine has_any ("pwnkit", "dirtycow", "dirty_pipe", "CVE-2021-4034",
                                       "CVE-2022-0847", "CVE-2021-3156", "CVE-2016-5195")
        or ProcessCommandLine contains "-exec /bin/sh" or ProcessCommandLine contains "-exec /bin/bash"
        or ProcessCommandLine contains ":!/bin/"
        or (FileName in~ ("awk", "gawk", "mawk") and ProcessCommandLine has "BEGIN"
            and ProcessCommandLine has "system")
        or (ProcessCommandLine has "os.system" and ProcessCommandLine has_any ("/bin/sh", "/bin/bash"))
    | project TimeGenerated, Signal = "⬆️ Privilege Escalation", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux privesc: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX REVERSE SHELL / BACKDOOR -- T1059.004 / T1095 / T1505.003
// bash and nc one-liners, python/perl/php/ruby/awk sockets, web server children
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where ProcessCommandLine has_any ("/dev/tcp/", "/dev/udp/", "mkfifo", "pty.spawn")
        or (FileName in~ ("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd")
            and (ProcessCommandLine contains " -e " or ProcessCommandLine contains " -c "
                 or ProcessCommandLine has_any ("-lvp", "-nlvp", "-lp", "-l")))
        or (FileName =~ "socat" and ProcessCommandLine has_any ("exec", "EXEC", "pty"))
        or (ProcessCommandLine has "openssl" and ProcessCommandLine has "s_client"
            and ProcessCommandLine has_any ("/bin/sh", "/bin/bash", "mkfifo"))
        or (FileName startswith "python" and ProcessCommandLine has "socket"
            and ProcessCommandLine has "connect"
            and ProcessCommandLine has_any ("/bin/sh", "/bin/bash", "subprocess", "dup2"))
        or (FileName =~ "perl" and ProcessCommandLine has_any ("socket", "fsockopen")
            and ProcessCommandLine has_any ("exec", "/bin/sh", "/bin/bash", "STDIN"))
        or (FileName in~ ("php", "ruby", "lua", "node")
            and ProcessCommandLine has_any ("fsockopen", "TCPSocket", "socket.tcp", "net.Socket")
            and ProcessCommandLine has_any ("/bin/sh", "/bin/bash", "exec", "spawn"))
        or (FileName in~ ("awk", "gawk") and ProcessCommandLine has "inet" and ProcessCommandLine has "tcp")
        or (InitiatingProcessFileName in~ ("apache2", "httpd", "nginx", "lighttpd", "php-cgi")
                or InitiatingProcessFileName startswith "php-fpm")
            and FileName in~ ("sh", "bash", "dash", "zsh", "curl", "wget", "nc", "ncat",
                              "python", "python3", "perl", "id", "whoami", "uname", "cat", "ls")
    | project TimeGenerated, Signal = "🐚 Backdoor / Reverse Shell", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux shell: ", InitiatingProcessFileName, " -> ", FileName, " ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// LINUX DOWNLOAD & EXECUTE / OBFUSCATION -- T1105 / T1027 / T1204
// curl|sh one-liners, drops into /tmp, run-from-/tmp, decode-and-run, memfd
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where AccountName !~ "_apt" and not(ProcessCommandLine has "apt-key")
    | where ProcessCommandLine matches regex @"(curl|wget)\s[^|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"
        or ProcessCommandLine matches regex @"base64\s+(-d|--decode)[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh"
        or (ProcessCommandLine has "eval" and ProcessCommandLine has_any ("curl", "wget", "base64"))
        or (FileName startswith "python" and ProcessCommandLine has "base64"
            and ProcessCommandLine has_any ("exec", "eval", "b64decode"))
        or (FileName in~ ("curl", "wget")
            and ProcessCommandLine has_any ("/tmp/", "/dev/shm", "/var/tmp")
            and not(ProcessCommandLine matches regex @"\s-(F|T|d)\s|--upload-file|--data|--post-file"))
        or (FileName =~ "chmod" and ProcessCommandLine contains "+x"
            and ProcessCommandLine has_any ("/tmp/", "/dev/shm", "/var/tmp"))
        or FolderPath matches regex @"^/(tmp|dev/shm|var/tmp)/"
        or ((FileName in~ ("bash", "sh", "dash", "zsh", "perl", "ruby") or FileName startswith "python")
            and ProcessCommandLine matches regex @"\s/(tmp|dev/shm|var/tmp)/\S")
        or ProcessCommandLine has "memfd:" or FolderPath has "(deleted)"
    | project TimeGenerated, Signal = "⬇️ Download & Execute", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux dl/exec: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX OFFENSIVE TOOL DOWNLOAD / INSTALL -- T1588.002
// package installs, git clones and downloads of well-known attack tooling
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where FileName in~ ("apt", "apt-get", "dnf", "yum", "pip", "pip3", "git", "curl", "wget", "snap", "gem", "go")
    | where ProcessCommandLine has_any ("nmap", "hydra", "john", "hashcat", "metasploit",
            "msfvenom", "msfconsole", "sqlmap", "aircrack-ng", "ettercap", "bettercap", "nikto",
            "gobuster", "masscan", "responder", "impacket", "crackmapexec", "netexec", "evil-winrm",
            "linpeas", "PEASS", "LinEnum", "lazagne", "mimipenguin", "chisel", "ligolo", "sliver",
            "pwncat", "proxychains", "sshuttle", "pspy", "kali-linux")
    | project TimeGenerated, Signal = "🛠️ Offensive Tool Install", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux tool: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX TUNNELING / PIVOTING -- T1572 / T1090
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where FileName in~ ("ngrok", "chisel", "frpc", "frps", "cloudflared", "ligolo-agent",
                          "ligolo-proxy", "proxychains", "proxychains4", "sshuttle", "iodine",
                          "iodined", "dnscat", "dnscat2", "gost", "revsocks", "rpivot")
        or (FileName in~ ("ssh", "autossh")
            and ProcessCommandLine matches regex @"\s-[A-Za-z]*[RDL]\s*[A-Za-z0-9\[\]\.:*-]+")
    | project TimeGenerated, Signal = "🕳️ Tunneling Tool", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux tunnel: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// LINUX LATERAL MOVEMENT -- T1021 / T1550
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where FileName in~ ("sshpass", "ssh-keyscan", "smbclient", "rpcclient", "evil-winrm",
                          "xfreerdp", "xfreerdp3", "rdesktop", "psexec.py", "wmiexec.py",
                          "smbexec.py", "atexec.py", "dcomexec.py", "secretsdump.py",
                          "impacket-psexec", "impacket-wmiexec", "impacket-smbexec",
                          "impacket-secretsdump", "crackmapexec", "netexec", "nxc")
    | project TimeGenerated, Signal = "↔️ Lateral Movement", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux lateral: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// LINUX COLLECTION / EXFIL -- T1560 / T1048 / T1567
// staging archives in /tmp, upload via curl/wget/scp, raw disk reads, cloud drops
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where (FileName in~ ("tar", "zip", "7z", "7za", "7zr", "rar")
             and ProcessCommandLine has_any ("/tmp/", "/dev/shm", "/var/tmp")
             and ProcessCommandLine has_any ("/etc", "/home", "/root", ".ssh", "/var/www", "/var/lib/mysql"))
        or (FileName =~ "curl"
            and ProcessCommandLine matches regex @"(--upload-file|\s-T\s|--data-binary\s+@|\s-F\s+\S*@|\s-d\s+@)")
        or (FileName =~ "wget" and ProcessCommandLine has "--post-file")
        or (FileName in~ ("scp", "rsync", "sftp") and ProcessCommandLine contains "@"
            and ProcessCommandLine has_any ("/etc/", "/home/", "/root/", ".ssh", "/var/www"))
        or (FileName =~ "dd" and ProcessCommandLine matches regex @"if=/dev/(sd|nvme|vd|xvd|mem|kmem)")
        or FileName in~ ("rclone", "megacmd", "mega-put", "megatools")
        or (FileName in~ ("curl", "wget")
            and ProcessCommandLine has_any ("transfer.sh", "pastebin", "file.io", "anonfiles", "gofile",
                "0x0.st", "termbin", "webhook.site", "pipedream", "requestbin", "interact.sh", "oast",
                "discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org", "hooks.slack.com"))
    | project TimeGenerated, Signal = "📤 Exfil/Collection", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux exfil: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX CRYPTOMINER -- T1496
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ ("xmrig", "minerd", "cpuminer", "ethminer", "cgminer", "bfgminer",
                          "nbminer", "t-rex", "lolminer", "minergate-cli", "kdevtmpfsi", "kinsing")
        or ProcessCommandLine has_any ("stratum+tcp", "stratum+ssl", "stratum2+tcp", "--donate-level",
                "cryptonight", "randomx", "nicehash", "minexmr", "supportxmr", "nanopool",
                "moneroocean", "c3pool", "hashvault", "2miners")
    | project TimeGenerated, Signal = "⛏️ Cryptominer", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux miner: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// LINUX DESTRUCTIVE IMPACT / RANSOMWARE PREP -- T1485 / T1561 / T1529 / T1490
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | where ProcessCommandLine matches regex @"rm\s+(-[a-zA-Z]+\s+)*(--no-preserve-root|/\*|/\s*$)"
        or ProcessCommandLine has "--no-preserve-root"
        or ((FileName in~ ("mkfs", "wipefs") or FileName startswith "mkfs.")
            and ProcessCommandLine has "/dev/")
        or (FileName =~ "dd"
            and ProcessCommandLine matches regex @"if=/dev/(zero|urandom|random).*of=/dev/(sd|nvme|vd|xvd)")
        or (FileName =~ "shred" and ProcessCommandLine has "/dev/")
        or ProcessCommandLine has_any ("esxcli vm process kill", "vim-cmd vmsvc/power.off",
                                       "vim-cmd vmsvc/snapshot.removeall")
    | project TimeGenerated, Signal = "💥 Ransomware Prep", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Linux impact: ", FileName, " ",
                             substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// LINUX DISCOVERY -- T1046 / T1087.001 / T1082 / T1040 / T1552.005
// The red/orange/yellow prefix in Detail feeds the existing DiscoveryBoost scoring.
// The yellow tier only counts when an interactive shell or script is the parent, so
// cloud agents (waagent, cloud-init) do not flood the results.
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName !in~ ("sudo", "su")
    | extend ReconCategory = case(
        FileName in~ ("nmap", "masscan", "zmap", "rustscan", "nikto", "gobuster", "dirb", "ffuf",
                      "wfuzz", "wpscan", "nuclei", "whatweb", "sqlmap", "enum4linux", "enum4linux-ng",
                      "smbmap", "crackmapexec", "netexec", "nxc", "responder", "bloodhound-python",
                      "ldapdomaindump", "kerbrute", "hping3")
            or ProcessCommandLine has_any ("linpeas", "linenum", "pspy", "linux-exploit-suggester",
                                           "traitor", "unix-privesc-check"),
            "🔴 Scanner/Offensive Tool",
        (FileName =~ "find" and ProcessCommandLine has_any ("-perm", "-writable", "id_rsa", "authorized_keys", ".pem"))
            or (FileName =~ "getcap" and ProcessCommandLine has "-r")
            or (FileName in~ ("grep", "egrep") and ProcessCommandLine has_any ("-r", "-ri", "-R")
                and ProcessCommandLine has_any ("password", "passwd", "secret", "api_key", "token")),
            "🟠 Filesystem Secret/Perm Hunt",
        ProcessCommandLine has_any ("/etc/passwd", "/etc/group", "/etc/sudoers", "lastlog")
            or (FileName =~ "getent" and ProcessCommandLine has_any ("passwd", "group")),
            "🟠 Local Account Enum",
        FileName in~ ("tcpdump", "tshark", "ettercap", "bettercap", "dsniff"),
            "🟠 Packet Capture/Sniffing",
        FileName in~ ("arp-scan", "nbtscan", "fping", "showmount", "snmpwalk", "snmp-check", "ldapsearch")
            or (FileName in~ ("nc", "ncat", "netcat") and ProcessCommandLine matches regex @"\s-[a-zA-Z]*z")
            or (FileName =~ "dig" and ProcessCommandLine has "axfr"),
            "🟠 Network/Service Enum",
        FileName in~ ("curl", "wget")
            and ProcessCommandLine has_any ("169.254.169.254", "metadata.google.internal",
                                            "metadata/identity/oauth2", "meta-data", "api/token")
            and not(ProcessCommandLine has "no_proxy")
            and InitiatingProcessFileName in~ ("bash", "sh", "zsh", "dash"),
            "🟠 Cloud Metadata Query",
        FileName in~ ("uname", "whoami", "id", "ifconfig", "netstat", "ss", "arp", "ip", "ps",
                      "env", "printenv", "lsmod", "last", "lastb", "who", "w", "lsof",
                      "hostnamectl", "lsb_release")
            and InitiatingProcessCommandLine in~ ("bash", "-bash", "sh", "-sh", "zsh", "-zsh",
                                                  "dash", "-dash", "/bin/bash", "/bin/sh"),
            "🟡 Host/System Enum",
        "")
    | where isnotempty(ReconCategory)
    | project TimeGenerated, Signal = "🔍 Discovery/Recon", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat(ReconCategory, ": ", FileName, " ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// BEHAVIOR EVENTS -- logged by Defender without relying on command-line text
// accounts, tasks, services, WMI, PowerShell content, ASR, injection, LSASS access
// ============================================================
(
    DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("UserAccountCreated", "UserAccountAddedToLocalGroup",
                           "ScheduledTaskCreated", "ScheduledTaskUpdated", "ServiceInstalled",
                           "WmiBindEventFilterToConsumer", "PowerShellCommand",
                           "CreateRemoteThreadApiCall", "ProcessPrimaryTokenModified",
                           "OpenProcessApiCall")
        or ActionType endswith "RemoteApiCall"
    // ASR and Controlled Folder Access blocks are handled in the Defender Detection block
    | extend PsCommand = tostring(parse_json(AdditionalFields).Command)
    | where ActionType != "PowerShellCommand"
        or PsCommand has_any ("DownloadString", "DownloadFile", "Invoke-Expression", "FromBase64String",
            "Net.WebClient", "Invoke-WebRequest", "AmsiUtils", "amsiInitFailed", "Invoke-Mimikatz",
            "Add-MpPreference", "Set-MpPreference", "Reflection.Assembly", "VirtualAlloc",
            "Invoke-Shellcode", "Get-Keystrokes", "Invoke-Kerberoast")
    | where ActionType != "OpenProcessApiCall"
        or ((FileName =~ "lsass.exe" or tostring(AdditionalFields) has "lsass")
            and InitiatingProcessFileName !in~ (TrustedProcs))
    | where not(ActionType in ("CreateRemoteThreadApiCall", "ProcessPrimaryTokenModified")
                or ActionType endswith "RemoteApiCall")
        or InitiatingProcessFileName !in~ (TrustedProcs)
    | project TimeGenerated,
              Signal = case(
                  ActionType in ("UserAccountCreated", "UserAccountAddedToLocalGroup"),
                      "👤 Account Manipulation",
                  ActionType in ("ScheduledTaskCreated", "ScheduledTaskUpdated", "ServiceInstalled",
                                 "WmiBindEventFilterToConsumer"),
                      "🔧 Task/Service Persistence",
                  ActionType == "PowerShellCommand", "⚡ Malicious PowerShell",
                  ActionType == "OpenProcessApiCall", "🔑 Credential Access",
                  ActionType == "ProcessPrimaryTokenModified", "⬆️ Privilege Escalation",
                  ActionType == "CreateRemoteThreadApiCall" or ActionType endswith "RemoteApiCall",
                      "💉 Process Injection",
                  "🛡️ Defender Detection"),
              DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256 = InitiatingProcessSHA256,
              Detail = iff(ActionType == "PowerShellCommand",
                           strcat("PS content: ", substring(PsCommand, 0, 200)),
                           strcat(ActionType, " | ", substring(tostring(AdditionalFields), 0, 180)))
),
// ============================================================
// LOGONS -- brute force, success after failures (10 minute windows)
// ============================================================
(
    DeviceLogonEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("LogonSuccess", "LogonFailed")
    | summarize Fails = countif(ActionType == "LogonFailed"),
                Succ = countif(ActionType == "LogonSuccess"),
                Types = make_set(LogonType, 5),
                IpType = take_any(RemoteIPType),
                LastSeen = max(TimeGenerated)
                by DeviceName, AccountName, RemoteIP, Bin = bin(TimeGenerated, 10m)
    | where (Fails >= 5 and Succ >= 1) or Fails >= 10
    | project TimeGenerated = LastSeen,
              Signal = iff(Succ >= 1, "🔐 Logon After Failures", "🔐 Brute Force"),
              DeviceName,
              Account = AccountName,
              InitiatingProcess = "",
              InitiatingProcessCmd = "",
              ChildProcess = "",
              SHA256 = "",
              Detail = strcat(Fails, " failed / ", Succ, " ok from ", RemoteIP, " (", IpType, ") ",
                             tostring(Types))
),
// ============================================================
// LOGONS -- remote logons from public IPs, service accounts logging on
// ============================================================
(
    DeviceLogonEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "LogonSuccess"
    | where (RemoteIPType == "Public" and LogonType in ("RemoteInteractive", "Network"))
        or AccountName in~ (ServiceAccounts)
    | project TimeGenerated,
              Signal = iff(AccountName in~ (ServiceAccounts),
                           "🔐 Service Account Logon", "🔐 External Remote Logon"),
              DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = "",
              SHA256 = "",
              Detail = strcat(LogonType, " from ", RemoteIP, ":", tostring(RemotePort), " ",
                             RemoteDeviceName)
),
// ============================================================
// NETWORK -- new listeners, suspicious ports / TOR, shell or temp-path egress
// ============================================================
(
    DeviceNetworkEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend TempPath = InitiatingProcessFolderPath matches regex
        @"(?i)(^/tmp/|^/dev/shm/|^/var/tmp/|\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\)"
    | extend Kind = case(
        ActionType == "ListeningConnectionCreated"
            and (TempPath
                 or InitiatingProcessFileName in~ ("bash", "sh", "dash", "zsh", "nc", "ncat", "netcat",
                        "socat", "perl", "ruby", "php", "powershell.exe", "pwsh.exe", "cmd.exe",
                        "mshta.exe", "wscript.exe", "cscript.exe")
                 or InitiatingProcessFileName startswith "python"),
            "👂 New Listener",
        ActionType in ("ConnectionSuccess", "ConnectionAttempt", "ConnectionRequest") and RemoteIPType == "Public"
            and (RemotePort in (4444, 1337, 31337, 6667, 9001, 9030, 9050, 9051, 9150, 3333, 5555,
                                14444, 45700)
                 or RemoteUrl endswith ".onion"),
            "🌐 Suspicious Port Egress",
        ActionType in ("ConnectionSuccess", "ConnectionAttempt", "ConnectionRequest") and RemoteIPType == "Public"
            and RemoteIP !in ("168.63.129.16", "169.254.169.254")
            and (TempPath
                 or InitiatingProcessFileName in~ ("bash", "sh", "dash", "zsh", "nc", "ncat", "netcat",
                        "socat", "perl", "ruby", "php")),
            "🌐 Shell/Temp Egress",
        "")
    | where isnotempty(Kind)
    | project TimeGenerated,
              Signal = Kind,
              DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = "",
              SHA256 = InitiatingProcessSHA256,
              Detail = iff(Kind has "Listener",
                           strcat("Listening ", LocalIP, ":", tostring(LocalPort), " ",
                                  InitiatingProcessFileName),
                           strcat(InitiatingProcessFileName, " -> ",
                                  iff(isnotempty(RemoteUrl), strcat(RemoteUrl, " (", RemoteIP, ")"), RemoteIP),
                                  ":", tostring(RemotePort)))
),
// ============================================================
// NETWORK -- scanning: one process reaching many internal hosts or many ports
// ============================================================
(
    DeviceNetworkEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("ConnectionSuccess", "ConnectionFailed", "ConnectionAttempt", "ConnectionRequest")
    | where RemoteIPType in ("Private", "Loopback")
    | where InitiatingProcessFileName !in~ (TrustedProcs)
    | summarize Hosts = dcount(RemoteIP), Ports = dcount(RemotePort), Conns = count(),
                LastSeen = max(TimeGenerated),
                Cmd = take_any(InitiatingProcessCommandLine),
                Acct = take_any(InitiatingProcessAccountName),
                Hash = take_any(InitiatingProcessSHA256)
                by DeviceName, InitiatingProcessFileName, Bin = bin(TimeGenerated, 5m)
    | where Hosts >= 20 or Ports >= 30
    | project TimeGenerated = LastSeen,
              Signal = "🔭 Network Scan",
              DeviceName,
              Account = Acct,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = Cmd,
              ChildProcess = "",
              SHA256 = Hash,
              Detail = strcat(Hosts, " hosts / ", Ports, " ports / ", Conns, " connections")
),
// ============================================================
// v4.8 TA0001/TA0002 INITIAL ACCESS -- T1566/T1204 Office or script host spawning a shell/LOLBin
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe",
        "outlook.exe", "onenote.exe", "mspub.exe", "visio.exe", "msaccess.exe",
        "wscript.exe", "cscript.exe", "mshta.exe", "hh.exe")
    | where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
        "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
        "bitsadmin.exe", "msiexec.exe", "schtasks.exe", "wmic.exe")
    | where FileName !~ InitiatingProcessFileName
    | project TimeGenerated, Signal = "📧 Initial Access (Office/Script Spawn)", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat(InitiatingProcessFileName, " -> ", FileName, ": ",
                             substring(ProcessCommandLine, 0, 200))
),
// ============================================================
// v4.8 TA0005/TA0011 LOLBIN EXECUTION -- T1218 / T1105 proxy execution and downloads
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where (FileName =~ "certutil.exe"
            and ProcessCommandLine has_any ("-urlcache", "/urlcache", "-decode", "/decode", "-decodehex"))
        or (FileName =~ "bitsadmin.exe"
            and ProcessCommandLine has_any ("/transfer", "/addfile", "/SetNotifyCmdLine"))
        or (FileName =~ "mshta.exe"
            and ProcessCommandLine has_any ("http", "javascript:", "vbscript:"))
        or (FileName =~ "regsvr32.exe"
            and ProcessCommandLine has_any ("/i:http", "-i:http", "scrobj.dll"))
        or (FileName =~ "rundll32.exe"
            and ProcessCommandLine has_any ("javascript:", "http", "url.dll,", "RunHTMLApplication"))
        or (FileName =~ "msiexec.exe" and ProcessCommandLine has "http"
            and ProcessCommandLine has_any ("/q", "-q"))
        or (FileName =~ "installutil.exe" and ProcessCommandLine has_any ("/U", "/logfile="))
        or (FileName =~ "msbuild.exe"
            and (ProcessCommandLine contains "\\AppData\\" or ProcessCommandLine contains "\\Temp\\"
                 or ProcessCommandLine contains "\\Users\\Public\\"))
    | project TimeGenerated, Signal = "🧰 LOLBin Execution", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("LOLBin: ", FileName, " ", substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// v4.8 TA0006 CREDENTIAL ACCESS -- T1003.002/.003/.006, T1555 SAM/NTDS/DCSync/browser stores
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where (FileName =~ "reg.exe" and ProcessCommandLine has "save"
            and ProcessCommandLine has_any ("hklm\\sam", "hklm\\system", "hklm\\security",
                "hkey_local_machine\\sam", "hkey_local_machine\\system",
                "hkey_local_machine\\security"))
        or (FileName =~ "ntdsutil.exe" and ProcessCommandLine has_any ("ifm", "create full"))
        or ProcessCommandLine has_any ("ntds.dit", "lsadump::dcsync", "lsadump::sam",
            "kerberos::golden", "kerberos::ptt", "Invoke-DCSync", "secretsdump",
            "logins.json", "key4.db", "/listcreds")
        or ProcessCommandLine contains "Login Data"
    | project TimeGenerated, Signal = "🔑 Credential Access", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Cred store: ", FileName, " ", substring(ProcessCommandLine, 0, 220))
),
// ============================================================
// v4.8 TA0009/TA0010 WINDOWS EXFIL / COLLECTION -- T1560 / T1567 / T1048
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where (FileName in~ ("7z.exe", "7za.exe", "7zr.exe", "rar.exe", "winrar.exe")
            and (ProcessCommandLine contains " -p" or ProcessCommandLine contains " -hp"
                 or ProcessCommandLine contains "\\Users\\"))
        or FileName in~ ("rclone.exe", "megacmd.exe", "MEGAcmdShell.exe", "restic.exe")
        or (FileName =~ "curl.exe"
            and (ProcessCommandLine contains "-T " or ProcessCommandLine contains "--upload-file"
                 or ProcessCommandLine contains "-F " or ProcessCommandLine contains "--form"))
        or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Compress-Archive")
        or ProcessCommandLine has_any ("transfer.sh", "file.io", "gofile.io", "mega.nz",
            "temp.sh", "anonfiles", "pastebin.com")
    | project TimeGenerated, Signal = "📤 Exfil/Collection", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Exfil: ", FileName, " ", substring(ProcessCommandLine, 0, 220))
),
(
    DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "UsbDriveMounted"
    | project TimeGenerated, Signal = "📤 Exfil/Collection", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = "",
              SHA256 = InitiatingProcessSHA256,
              Detail = strcat("USB mounted | ", substring(tostring(AdditionalFields), 0, 180))
),
// ============================================================
// v4.8 TA0003 PERSISTENCE -- T1547.001 Startup folder drops
// ============================================================
(
    DeviceFileEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("FileCreated", "FileRenamed", "FileModified")
    | where FolderPath contains "\\Start Menu\\Programs\\Startup"
    | where not(FileName endswith ".ini")
    | project TimeGenerated, Signal = "🔧 Startup Persistence", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Startup drop: ", substring(FolderPath, 0, 200))
),
// ============================================================
// v4.8 TA0040 IMPACT -- T1486 mass file rename/modify by one process (encryption)
// ============================================================
(
    DeviceFileEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("FileRenamed", "FileModified")
    | where InitiatingProcessFileName !in~ (TrustedProcs)
    | where InitiatingProcessFileName !in~ ("explorer.exe", "OneDrive.exe", "ms-teams.exe",
        "Teams.exe", "msedge.exe", "chrome.exe", "SearchProtocolHost.exe", "TiWorker.exe",
        "msiexec.exe", "Dropbox.exe")
    | summarize Files = count(),
                NewExts = dcount(extract(@"\.([^.\\]+)$", 1, FileName)),
                LastSeen = max(TimeGenerated),
                Cmd = take_any(InitiatingProcessCommandLine),
                Acct = take_any(InitiatingProcessAccountName),
                Hash = take_any(InitiatingProcessSHA256)
                by DeviceName, InitiatingProcessFileName, Bin = bin(TimeGenerated, 5m)
    | where Files >= 200
    | project TimeGenerated = LastSeen, Signal = "💥 Ransomware Prep", DeviceName,
              Account = Acct,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = Cmd,
              ChildProcess = "",
              SHA256 = Hash,
              Detail = strcat("Mass file change: ", Files, " files / ", NewExts,
                             " extensions in 5 min")
),
// ============================================================
// v4.8 TA0040 IMPACT -- T1486 ransom notes dropped across many folders
// ============================================================
(
    DeviceFileEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "FileCreated"
    | where FileName matches regex @"(?i)(read_?me|decrypt|restore|recover|how_to|ransom).*\.(txt|hta|html?)$"
    | summarize Folders = dcount(FolderPath), LastSeen = max(TimeGenerated),
                Note = take_any(FileName),
                Proc = take_any(InitiatingProcessFileName),
                Cmd = take_any(InitiatingProcessCommandLine),
                Acct = take_any(InitiatingProcessAccountName),
                Hash = take_any(InitiatingProcessSHA256)
                by DeviceName, Bin = bin(TimeGenerated, 10m)
    | where Folders >= 10
    | project TimeGenerated = LastSeen, Signal = "💥 Ransomware Prep", DeviceName,
              Account = Acct,
              InitiatingProcess = Proc,
              InitiatingProcessCmd = Cmd,
              ChildProcess = Note,
              SHA256 = Hash,
              Detail = strcat("Ransom-note pattern '", Note, "' in ", Folders, " folders")
),
// ============================================================
// v4.8 TA0005 DEFENSE EVASION -- T1068 / T1562 BYOVD: drivers loaded from unusual paths
// ============================================================
(
    DeviceEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "DriverLoad"
    | where not(FolderPath contains "\\System32\\drivers\\"
                or FolderPath contains "\\DriverStore\\"
                or FolderPath contains "\\WinSxS\\")
    | project TimeGenerated, Signal = "🧩 Suspicious Driver Load", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Driver: ", substring(FolderPath, 0, 200))
),
// ============================================================
// INITIAL ACCESS -- ClickFix / fake CAPTCHA: command pasted into the Run dialog (RunMRU)
// ============================================================
(
    DeviceRegistryEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "RegistryValueSet"
    | where RegistryKey endswith @"\Explorer\RunMRU"
    | where RegistryValueName != "MRUList"
    | where RegistryValueData has_any (
        "powershell", "pwsh", "mshta", "curl", "wget", "bitsadmin", "certutil",
        "rundll32", "regsvr32", "msiexec", "wscript", "cscript", "conhost",
        "iex", "-enc", "FromBase64")
    | project TimeGenerated, Signal = "🖱️ Initial Access: ClickFix Paste", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = "",
              SHA256 = "",
              Detail = strcat("Run dialog: ", substring(RegistryValueData, 0, 250))
),
// ============================================================
// INITIAL ACCESS -- ClickFix / fake CAPTCHA: shell launched from Explorer with a lure comment
// ============================================================
(
    DeviceProcessEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where InitiatingProcessFileName =~ "explorer.exe"
    | where FileName in~ ("powershell.exe", "pwsh.exe", "mshta.exe", "cmd.exe", "conhost.exe", "curl.exe")
    | where ProcessCommandLine has_any ("captcha", "verification", "verify you", "not a robot", "Ray ID", "Cloudflare")
        or (ProcessCommandLine contains "#" and ProcessCommandLine has_any ("http", "iex", "-enc", "mshta"))
    | project TimeGenerated, Signal = "🖱️ Initial Access: ClickFix Paste", DeviceName,
              Account = AccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("Explorer launch: ", substring(ProcessCommandLine, 0, 250))
),
// ============================================================
// PRE-COMPROMISE -- risky files delivered from the internet or email (T1566, T1189)
// ============================================================
(
    DeviceFileEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("FileCreated", "FileRenamed")
    | where isnotempty(FileOriginUrl) or isnotempty(FileOriginReferrerUrl) or FolderPath has @"\Content.Outlook\"
    | where FileName matches regex @"(?i)\.(exe|dll|scr|msi|js|jse|vbs|vbe|wsf|hta|ps1|bat|cmd|lnk|iso|img|vhdx?|zip|rar|7z|one|xll|docm|xlsm|pptm)$"
    | project TimeGenerated, Signal = "📥 Risky File Delivered", DeviceName,
              Account = InitiatingProcessAccountName,
              InitiatingProcess = InitiatingProcessFileName,
              InitiatingProcessCmd = InitiatingProcessCommandLine,
              ChildProcess = FileName,
              SHA256,
              Detail = strcat("From: ", coalesce(FileOriginUrl, FileOriginReferrerUrl, "Outlook attachment"), " -> ", FolderPath)
),
// ============================================================
// PRE-COMPROMISE -- admin and database ports reached from the internet (T1133, T1190)
// ============================================================
(
    DeviceNetworkEvents
    | where TimeGenerated {TimeRange}
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "InboundConnectionAccepted"
    | where RemoteIPType == "Public"
    | where LocalPort in (22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986)
    | summarize Conns = count(), Sources = dcount(RemoteIP), SampleIPs = make_set(RemoteIP, 5),
                LastSeen = max(TimeGenerated),
                Proc = take_any(InitiatingProcessFileName), Cmd = take_any(InitiatingProcessCommandLine)
                by DeviceName, LocalPort, Bin = bin(TimeGenerated, 1h)
    | project TimeGenerated = LastSeen, Signal = "🚪 Inbound Exposure", DeviceName,
              Account = "",
              InitiatingProcess = Proc,
              InitiatingProcessCmd = Cmd,
              ChildProcess = "",
              SHA256 = "",
              Detail = strcat("Port ", LocalPort, " reached from ", Sources, " public IPs (", Conns,
                              " connections): ", strcat_array(SampleIPs, ", "))
),
// --- Schema pin keeps union column order and types stable ---
(
    datatable(TimeGenerated:datetime, Signal:string, DeviceName:string,
              Account:string, InitiatingProcess:string,
              InitiatingProcessCmd:string, ChildProcess:string,
              SHA256:string, ThreatName:string, Action:string, Detail:string)[]
)
// ============================================================
// NOISE SUPPRESSION - hard signals bypass this entirely
// ============================================================
| extend IsHardSignal = Signal has_any (HardSignalKeywords)
| extend IsBenignParent =
    InitiatingProcess in~ (BenignParents)
    or InitiatingProcessCmd contains
        "\\Microsoft Intune Management Extension\\Content\\DetectionScripts\\"
    or (InitiatingProcessCmd contains "-ExecutionPolicy AllSigned"
        and InitiatingProcessCmd contains "SessionState.LanguageMode")
    or InitiatingProcessCmd contains "--msedgewebview"
    or InitiatingProcessCmd contains "hpatchmonTask"
    or InitiatingProcessCmd contains "RunCommandExtension"
    or Account =~ "mdatp"
    or InitiatingProcessCmd contains "runuser -u mdatp"
    or InitiatingProcessCmd contains "/var/lib/dpkg/info/mdatp."
    or (InitiatingProcess =~ "svchost.exe"
        and (InitiatingProcessCmd contains "-s DPS"
             or InitiatingProcessCmd contains "-s SysMain"
             or InitiatingProcessCmd contains "-s DiagTrack"))
| where IsHardSignal or Signal has "Risky File Delivered" or not(IsBenignParent)
// ============================================================
// RISK SCORING - base weight per signal type + situational modifiers
// ============================================================
| extend BaseScore = case(
    Signal contains "Alert (High)", 8,
    Signal contains "Alert (Medium)", 6,
    Signal contains "Alert (Low)", 4,
    Signal contains "Alert (Info)", 3,
    Signal has "Initial Access", 8,
    Signal has "Inbound Exposure", 5,
    Signal has "Risky File Delivered", 4,
    Signal has "LOLBin Execution", 7,
    Signal has "Suspicious Driver", 7,
    Signal has "Startup Persistence", 6,
    Signal has "Privilege Escalation", 7,
    Signal has "Download & Execute", 7,
    Signal has "Cryptominer", 7,
    Signal has "Exfil", 6,
    Signal has "Offensive Tool", 5,
    Signal has "Logon After Failures", 8,
    Signal has "External Remote Logon", 7,
    Signal has "Brute Force", 6,
    Signal has "Service Account Logon", 6,
    Signal has "Process Injection", 6,
    Signal has "New Listener", 6,
    Signal has "Suspicious Port", 6,
    Signal has "Shell/Temp Egress", 6,
    Signal has "Network Scan", 6,
    Signal has "Credential Access", 9,
    Signal has "Ransomware Prep", 9,
    Signal has "Backdoor", 9,
    Signal has "Defense Evasion", 7,
    Signal has "Registry Modification", 7,
    Signal has "Lateral Movement", 7,
    Signal has "Tunneling Tool", 7,
    Signal has "Registry Persistence", 6,
    Signal has "Task/Service Persistence", 6,
    Signal has "Account Manipulation", 6,
    Signal has "Malicious PowerShell", 6,
    Signal has "LOLBin Network Egress", 6,
    Signal has "Defender Detection" and Detail startswith "AntivirusReport", 4,
    Signal has "Defender Detection", 6,
    Signal has "Unauthorized Remote Tool", 5,
    Signal has "Discovery/Recon", 4,
    3
)
| extend DiscoveryBoost = case(
    Signal has "Discovery/Recon" and Detail has "🔴", 3,
    Signal has "Discovery/Recon" and Detail has "🟠", 2,
    0
)
| extend RiskScore = min_of(BaseScore + DiscoveryBoost + iff(IsHardSignal, 2, 0), 10)
| extend Phase = case(
    Signal startswith "🚨 Alert", "🚨 Alert",
    Signal matches regex "Brute Force|Risky File Delivered|Inbound Exposure"
        or (Signal has "Defender Detection" and Action matches regex "(?i)block|quarantin|remov|prevent|clean"), "1️⃣ Pre-Compromise",
    Signal matches regex "Initial Access|Download & Execute|Malicious PowerShell|LOLBin Execution|Logon After Failures|External Remote Logon", "2️⃣ Initial Access",
    "3️⃣ Post-Compromise")
| extend Severity = case(RiskScore >= 9, "🔴 Critical",
                         RiskScore >= 7, "🟠 High",
                         RiskScore >= 5, "🟡 Medium", "⚪ Low")
// ============================================================
// IOC EXTRACTION - IPs and domains pulled from the full detail and parent
// command line (before truncation). Loopback and Azure platform IPs dropped.
// ============================================================
| extend IocText = strcat(Detail, " ", InitiatingProcessCmd)
| extend Cands = array_concat(
    extract_all(@"(\d\d?\d?\.\d\d?\d?\.\d\d?\d?\.\d\d?\d?)", IocText),
    extract_all(@"(?i)(?:https?|ftp)://([a-z0-9][a-z0-9.\-]*\.[a-z][a-z0-9\-]*)", IocText),
    extract_all(@"(?i)->\s([a-z0-9][a-z0-9.\-]*\.[a-z][a-z0-9\-]*)", IocText))
| mv-apply Ioc = Cands to typeof(string) on (
    where isnotempty(Ioc)
    | where not(Ioc startswith "127." or Ioc in ("0.0.0.0", "255.255.255.255",
                                                 "169.254.169.254", "168.63.129.16"))
    | where isnotnull(parse_ipv4(Ioc)) or Ioc matches regex @"(?i)[a-z]"
    | summarize IOCs = make_set(Ioc, 10)
)
| extend IOCs = strcat_array(IOCs, ", ")
| project-away IocText, Cands
| extend ThreatName = coalesce(ThreatName, ""), Action = coalesce(Action, "")
| extend InitiatingProcessCmd = substring(InitiatingProcessCmd, 0, 120)
| extend Detail = substring(Detail, 0, 150)
// ============================================================
// DEVICE GROUP - Defender device group and registry tag, so a hit on a
// pentest or admin box reads differently from one on a standard laptop
// ============================================================
| lookup kind=leftouter (
    DeviceInfo
    | where TimeGenerated > ago(14d)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, MachineGroup, RegistryDeviceTag) by DeviceName
    | project DeviceName,
              DeviceGroup = strcat(coalesce(MachineGroup, "Unassigned"),
                                   iff(isnotempty(RegistryDeviceTag), strcat(" [", RegistryDeviceTag, "]"), ""))
  ) on DeviceName
| extend DeviceGroup = coalesce(DeviceGroup, "")
| summarize LastSeen = max(TimeGenerated), Hits = count()
    by Severity, RiskScore, Phase, Signal, ThreatName, Action, DeviceName, DeviceGroup, Account, Detail, IOCs,
       InitiatingProcess, InitiatingProcessCmd, ChildProcess, SHA256,
       TimeBin = bin(TimeGenerated, 1m)
| project TimeGenerated = LastSeen, Severity, RiskScore, Phase, Hits, Signal, DeviceName, DeviceGroup, Account,
          Detail, IOCs, InitiatingProcess, InitiatingProcessCmd, ChildProcess, SHA256, ThreatName, Action
| sort by RiskScore desc, TimeGenerated desc
```

</details>

---

## 🧰 Device Context Panels

Four small panels that sit under the timeline. They use the same `{DeviceName}` and `{TimeRange}` parameters and only return data once a device is selected.

| Panel | Visualization | Shows |
|---|---|---|
| 🖥️ Device Info | Grid | Device profile: OS, last seen, IPs, MAC, internet exposure, group, tags, asset value, sensor health, isolation or containment, troubleshooting mode and last AV scans |
| ⚙️ Processes | Grid | Top 9 processes by run count, with everything else grouped as **Other** |
| 📋 Details | Grid | Every process and command line on the device, newest first |
| 🎯 IOC | Grid | Top 9 domains and public IPs by connection count, with the rest grouped as **Other** |

### 🖥️ Device Info

⏱️ **Time range:** Set in query. The query uses its own lookback, so the TimeRange picker would cut it short.

<details>
<summary>📜 Show KQL (81 lines)</summary>

```kql
// Time range: Set in query (uses its own lookback)
let TargetDevice = trim(" ", "{DeviceName}");
let Net = DeviceNetworkInfo
    | where TimeGenerated > ago(30d)
    | where isnotempty(TargetDevice) and DeviceName has TargetDevice
    | summarize arg_max(TimeGenerated, *) by DeviceId, NetworkAdapterName
    | mv-expand IP = IPAddresses
    | extend IPAddr = tostring(IP.IPAddress)
    | where isnotempty(IPAddr) and not(IPAddr startswith "127." or IPAddr startswith "fe80" or IPAddr == "::1")
    | summarize PrivateIPs = make_set(IPAddr, 5), MACs = make_set_if(MacAddress, isnotempty(MacAddress), 3) by DeviceId;
let AvEvents = DeviceEvents
    | where TimeGenerated > ago(30d)
    | where isnotempty(TargetDevice) and DeviceName has TargetDevice
    | where ActionType in ("AntivirusTroubleshootModeEvent", "AntivirusScanCompleted", "AntivirusScanCancelled", "AntivirusScanFailed")
    | extend AF = parse_json(AdditionalFields)
    | extend ScanType = case(tostring(AF.ScanParametersIndex) == "2" or tostring(AF) has "Full", "Full",
                             tostring(AF.ScanParametersIndex) == "1" or tostring(AF) has "Quick", "Quick", "Other");
let Trouble = AvEvents
    | where ActionType == "AntivirusTroubleshootModeEvent"
    | summarize arg_max(TimeGenerated, AF) by DeviceId
    | project DeviceId, TSTime = TimeGenerated, TSReason = tostring(AF.TroubleshootingStateChangeReason);
let LastScan = AvEvents
    | where ActionType == "AntivirusScanCompleted"
    | summarize arg_max(TimeGenerated, ScanType) by DeviceId
    | project DeviceId, LastScan = TimeGenerated, LastScanType = ScanType;
let ScanStats = AvEvents
    | where ActionType startswith "AntivirusScan"
    | summarize LastFull = maxif(TimeGenerated, ActionType == "AntivirusScanCompleted" and ScanType == "Full"),
                ScanIssues = countif(ActionType != "AntivirusScanCompleted"),
                LastIssue = maxif(TimeGenerated, ActionType != "AntivirusScanCompleted")
             by DeviceId;
DeviceInfo
| where TimeGenerated > ago(30d)
| where isnotempty(TargetDevice) and DeviceName has TargetDevice
| summarize arg_max(TimeGenerated, *) by DeviceId
| lookup kind=leftouter Net on DeviceId
| lookup kind=leftouter Trouble on DeviceId
| lookup kind=leftouter LastScan on DeviceId
| lookup kind=leftouter ScanStats on DeviceId
| extend Mitigation = tostring(column_ifexists("MitigationStatus", "__missing__"))
| extend Isolation = case(
    Mitigation == "__missing__", "❔ Unknown (check the device page)",
    Mitigation has "Isolated", "🔴 Isolated",
    Mitigation has "Contained", "🔴 Contained",
    isempty(Mitigation) or Mitigation in ("{}", "[]"), "🟢 Not isolated or contained",
    strcat("ℹ️ ", Mitigation))
| extend TroubleshootingMode = case(
    isnull(TSTime), "🟢 Off (not used in 30 days)",
    TSReason has "start" and TSTime > ago(4h), strcat("🟠 On since ", format_datetime(TSTime, "yyyy-MM-dd HH:mm")),
    strcat("🟢 Off (last used ", format_datetime(TSTime, "yyyy-MM-dd HH:mm"), ")"))
| extend LastAVScan = iff(isnull(LastScan), "🔴 None in 30 days",
                          strcat(iff(LastScan < ago(7d), "🟠 ", "🟢 "), format_datetime(LastScan, "yyyy-MM-dd HH:mm"), " (", LastScanType, ")")),
         LastFullScan = iff(isnull(LastFull), "None in 30 days", format_datetime(LastFull, "yyyy-MM-dd HH:mm")),
         ScanIssues30d = iff(coalesce(ScanIssues, 0) == 0, "0",
                             strcat("⚠️ ", ScanIssues, " failed or cancelled (last ", format_datetime(LastIssue, "yyyy-MM-dd HH:mm"), ")"))
| extend Tags = strcat_array(set_union(todynamic(column_ifexists("DeviceManualTags", "[]")),
                                       todynamic(column_ifexists("DeviceDynamicTags", "[]"))), ", ")
| extend Users = strcat_array(extract_all(@'"UserName":"([^"]+)"', tostring(LoggedOnUsers)), ", ")
| extend Rows = pack_array(
    bag_pack("Field", "Device", "Value", DeviceName),
    bag_pack("Field", "OS", "Value", strcat(OSPlatform, " ", column_ifexists("OSDistribution", ""), " ", OSVersion)),
    bag_pack("Field", "LastSeen", "Value", format_datetime(TimeGenerated, "yyyy-MM-dd HH:mm")),
    bag_pack("Field", "PrivateIP", "Value", strcat_array(PrivateIPs, ", ")),
    bag_pack("Field", "MAC", "Value", strcat_array(MACs, ", ")),
    bag_pack("Field", "PublicIP", "Value", PublicIP),
    bag_pack("Field", "InternetFacing", "Value", iff(isnull(column_ifexists("IsInternetFacing", bool(null))), "Unknown", tostring(column_ifexists("IsInternetFacing", bool(null))))),
    bag_pack("Field", "DeviceGroup", "Value", MachineGroup),
    bag_pack("Field", "Tags", "Value", Tags),
    bag_pack("Field", "AssetValue", "Value", tostring(column_ifexists("AssetValue", ""))),
    bag_pack("Field", "ExposureLevel", "Value", tostring(column_ifexists("ExposureLevel", ""))),
    bag_pack("Field", "Onboarding", "Value", OnboardingStatus),
    bag_pack("Field", "SensorHealth", "Value", SensorHealthState),
    bag_pack("Field", "Isolation", "Value", Isolation),
    bag_pack("Field", "TroubleshootingMode", "Value", TroubleshootingMode),
    bag_pack("Field", "LastAVScan", "Value", LastAVScan),
    bag_pack("Field", "LastFullScan", "Value", LastFullScan),
    bag_pack("Field", "AVScanIssues30d", "Value", ScanIssues30d),
    bag_pack("Field", "JoinType", "Value", tostring(column_ifexists("JoinType", ""))),
    bag_pack("Field", "LoggedOnUsers", "Value", Users))
| mv-expand Row = Rows
| project Field = tostring(Row.Field), Value = tostring(Row.Value)
```

</details>

**Isolation** reads `MitigationStatus` from `DeviceInfo`. If it shows ❔ Unknown, your workspace doesn't have that column; check the device page or Action center. **TroubleshootingMode** counts as on when it started in the last 4 hours, since it turns itself off after 4 hours.

### ⚙️ Processes

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (8 lines)</summary>

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceProcessEvents
| where TimeGenerated {TimeRange}
| where isnotempty(TargetDevice) and DeviceName has TargetDevice
| top-nested 9 of FileName with others = "Other" by Runs = count()
| project Process = FileName, Runs
| sort by Runs desc
```

</details>

### 📋 Details

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (9 lines)</summary>

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
DeviceProcessEvents
| where TimeGenerated {TimeRange}
| where isnotempty(TargetDevice) and DeviceName has TargetDevice
| summarize Runs = count(), LastSeen = max(TimeGenerated)
         by Process = FileName, Command = substring(ProcessCommandLine, 0, 300), Account = AccountName
| sort by LastSeen desc
| project Process, Command, Account, Runs, LastSeen
```

</details>

### 🎯 IOC

⏱️ **Time range:** TimeRange parameter.

<details>
<summary>📜 Show KQL (12 lines)</summary>

```kql
// Time range: TimeRange parameter
let TargetDevice = trim(" ", "{DeviceName}");
let PlatformIPs = dynamic(["168.63.129.16", "169.254.169.254"]);   // Azure host and metadata endpoints
DeviceNetworkEvents
| where TimeGenerated {TimeRange}
| where isnotempty(TargetDevice) and DeviceName has TargetDevice
| where ActionType in ("ConnectionSuccess", "ConnectionRequest", "ConnectionAttempt")   // Linux logs outbound as ConnectionRequest
| where RemoteIPType == "Public" or isnotempty(RemoteUrl)
| where RemoteIP !in (PlatformIPs)
| extend IOC = coalesce(extract(@"^(?:[a-z]+://)?([^/:]+)", 1, tolower(RemoteUrl)), RemoteIP)
| top-nested 9 of IOC with others = "Other" by Connections = count()
| sort by Connections desc
```

</details>

**💡 Tips**

- Device Info looks back 30 days regardless of the time range, so it still shows the device profile when the investigation window is short.
- **PrivateIP** and **MAC** come from `DeviceNetworkInfo`, not `DeviceInfo`. If they're empty on a Linux device, its sensor isn't sending network adapter data.

---

## 📝 About Panel

Shown as a text panel at the top of this dashboard in the workbook.

<details>
<summary>📝 Show About panel text</summary>

```markdown
## 🎯 Why this exists

Working a suspect device normally means opening a dozen separate queries across process, registry, file, network, and logon telemetry, then lining up timestamps by hand and deciding which hits matter. During an active incident, that setup work is the bottleneck, not the analysis.

This workbook collapses all of it into a single view:

- **Catches the noisier activity that may go undetected.** Many of these signals never reach the bar for an alert on their own: recon commands, LOLBin use, account changes, downloads to temp folders. Here they show up together, so the pattern becomes obvious.
- **One view instead of many alerts.** Rather than clicking through separate alerts and log tables, you get one chronological, risk-ranked table that is easier to read and faster to act on.
- **Export-ready.** Results can be exported (CSV or Excel) straight from the workbook, so the timeline drops directly into an IR report or ticket.

Use it when a device surfaces in an alert, appears on the endpoint dashboard, belongs to a user under investigation, or was targeted and you need to know whether the attack got in.

## 🔗 Quick links (Microsoft Defender)

- 📁 [Cases](https://security.microsoft.com/cases) - case queue for ongoing investigations
- 🚨 [Incidents](https://security.microsoft.com/incidents) - correlated incidents to triage
- ⚠️ [Alerts](https://security.microsoft.com/alerts) - individual alerts across Defender and Sentinel
- 💻 [Devices](https://security.microsoft.com/machines) - device inventory to isolate, scan, or collect an investigation package
- ⚙️ [Action center](https://security.microsoft.com/action-center) - pending and completed remediation actions (AIR)

> ⚠️ **Disclaimer:** This doesn't replace alert triage. Investigate alerts and incidents through the normal IR process, and use this workbook alongside it for extra context.
```

</details>
