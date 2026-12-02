# 🤖 AI Autonomous Threats Hunts (Standalone KQL)

The queries behind the **AI Autonomous Threats Hunts** dashboard, with the workbook parameters replaced so they run as-is in **Microsoft Sentinel Logs** or **Advanced Hunting** in the Defender portal.

- ⏱️ `LookbackWindow` at the top of a query sets the lookback (default 7 days). Queries without it use their own fixed lookback.
- 🎯 Filters such as `TargetDevice` or `TargetUser` start empty, which means everything. Fill them in to narrow down.

> ⚠️ **Disclaimer:** These queries don't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

## 📊 Overview Tiles

<details>
<summary>📜 Show KQL (46 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let LLMDomains = dynamic([
    "api.anthropic.com", "api.openai.com", "openai.azure.com",
    "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
    "api.mistral.ai", "api.groq.com", "openrouter.ai", "api.together.xyz",
    "api.deepseek.com", "api.x.ai", "api.cohere.com", "api.cohere.ai",
    "api.perplexity.ai", "bedrock-runtime",
    "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.moonshot.cn", "api.moonshot.ai",
    "api.kimi.com", "open.bigmodel.cn", "api.z.ai", "api.siliconflow.cn", "api.siliconflow.com",
    "api.minimax.io", "api.minimaxi.com", "ark.cn-beijing.volces.com", "api.stepfun.com",
    "qianfan.baidubce.com", "api.novita.ai"]);
let SanctionedProcs = dynamic([
    "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "msedgewebview2.exe",
    "claude.exe", "chatgpt.exe", "code.exe", "ms-teams.exe", "teams.exe"]);
let Tools = dynamic([
    "httpx", "subfinder", "katana", "ffuf", "nuclei", "naabu", "amass",
    "gobuster", "dnsx", "httprobe", "nmap", "masscan", "sqlmap"]);
let LLM = DeviceNetworkEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("ConnectionSuccess", "ConnectionRequest")   // Linux logs outbound as ConnectionRequest
    | where RemoteUrl has_any (LLMDomains) or ipv4_is_in_range(RemoteIP, "160.79.104.0/23")
    | extend IsSanctioned = InitiatingProcessFileName in~ (SanctionedProcs);
let ToolRuns = DeviceProcessEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ (Tools)
        or (FileName startswith "python" and ProcessCommandLine has "sqlmap");
let SensitivePaths = @"(?i)(/\.env|/\.git(/|$)|/\.aws/|/\.ssh/|/\.svn/|/\.hg/|/\.ds_store|/\.htpasswd|/\.htaccess|/\.npmrc|/\.dockercfg|/\.docker/|/\.vscode/|/\.idea/|/\.kube/|wp-config\.php|/config\.(php|json|ya?ml|ini)|/web\.config|/appsettings(\.\w+)?\.json|/phpinfo|/server-status|/actuator|/docker-compose\.ya?ml|id_rsa|\.(sql|bak|old|backup|swp|tar|tgz|zip)$|/backup)";
union isfuzzy=true
    (LLM | summarize Value = tolong(count()) | extend Metric = "🤖 LLM API Calls", Order = 1),
    (LLM | summarize Value = tolong(dcount(DeviceName)) | extend Metric = "💻 Devices Using LLMs", Order = 2),
    (LLM | where not(IsSanctioned) | summarize Value = tolong(dcount(InitiatingProcessFileName)) | extend Metric = "⚠️ Unsanctioned Callers", Order = 3),
    (ToolRuns | summarize Value = tolong(count()) | extend Metric = "🔎 Offensive Tool Runs", Order = 4),
    (LLM | where not(IsSanctioned) | distinct DeviceId
        | join kind=inner (ToolRuns | distinct DeviceId) on DeviceId
        | summarize Value = tolong(count()) | extend Metric = "🚨 Agent Hosts", Order = 5),
    (W3CIISLog
        | where TimeGenerated > ago(LookbackWindow)
        | where isempty(TargetDevice) or Computer has TargetDevice
        | where csUriStem matches regex SensitivePaths
        | where scStatus startswith "2"
        | summarize Value = tolong(count()) | extend Metric = "🔓 Sensitive Files Served", Order = 6)
| sort by Order asc
| project Metric, Value
```

</details>

---

## 📈 LLM API Calls Over Time

<details>
<summary>📜 Show KQL (33 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let LLMDomains = dynamic([
    "api.anthropic.com", "api.openai.com", "openai.azure.com",
    "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
    "api.mistral.ai", "api.groq.com", "openrouter.ai", "api.together.xyz",
    "api.deepseek.com", "api.x.ai", "api.cohere.com", "api.cohere.ai",
    "api.perplexity.ai", "bedrock-runtime",
    "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.moonshot.cn", "api.moonshot.ai",
    "api.kimi.com", "open.bigmodel.cn", "api.z.ai", "api.siliconflow.cn", "api.siliconflow.com",
    "api.minimax.io", "api.minimaxi.com", "ark.cn-beijing.volces.com", "api.stepfun.com",
    "qianfan.baidubce.com", "api.novita.ai"]);
DeviceNetworkEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType in ("ConnectionSuccess", "ConnectionRequest")   // Linux logs outbound as ConnectionRequest
| where RemoteUrl has_any (LLMDomains) or ipv4_is_in_range(RemoteIP, "160.79.104.0/23")
| extend Provider = case(
    RemoteUrl has "anthropic" or ipv4_is_in_range(RemoteIP, "160.79.104.0/23"), "Anthropic",
    RemoteUrl has "openai.azure.com", "Azure OpenAI",
    RemoteUrl has "openai", "OpenAI",
    RemoteUrl has "googleapis", "Google",
    RemoteUrl has "mistral", "Mistral",
    RemoteUrl has "groq", "Groq",
    RemoteUrl has "openrouter", "OpenRouter",
    RemoteUrl has "together", "Together",
    RemoteUrl has "deepseek", "DeepSeek",
    RemoteUrl contains "api.x.ai", "xAI",
    RemoteUrl has "cohere", "Cohere",
    RemoteUrl has "perplexity", "Perplexity",
    RemoteUrl has "bedrock", "AWS Bedrock",
    "Other")
| summarize Calls = count() by Provider, bin(TimeGenerated, 1h)
```

</details>

---

## ⚠️ Unsanctioned LLM Activity

<details>
<summary>📜 Show KQL (37 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let LLMDomains = dynamic([
    "api.anthropic.com", "api.openai.com", "openai.azure.com",
    "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
    "api.mistral.ai", "api.groq.com", "openrouter.ai", "api.together.xyz",
    "api.deepseek.com", "api.x.ai", "api.cohere.com", "api.cohere.ai",
    "api.perplexity.ai", "bedrock-runtime",
    "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.moonshot.cn", "api.moonshot.ai",
    "api.kimi.com", "open.bigmodel.cn", "api.z.ai", "api.siliconflow.cn", "api.siliconflow.com",
    "api.minimax.io", "api.minimaxi.com", "ark.cn-beijing.volces.com", "api.stepfun.com",
    "qianfan.baidubce.com", "api.novita.ai"]);
let SanctionedProcs = dynamic([
    "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "msedgewebview2.exe",
    "claude.exe", "chatgpt.exe", "code.exe", "ms-teams.exe", "teams.exe"]);
let ScriptRuntimes = dynamic([
    "python", "python3", "python.exe", "pythonw.exe", "node", "node.exe",
    "go", "curl", "curl.exe", "wget", "powershell.exe", "pwsh", "pwsh.exe",
    "bash", "sh", "docker", "containerd-shim"]);
DeviceNetworkEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType in ("ConnectionSuccess", "ConnectionRequest")   // Linux logs outbound as ConnectionRequest
| where RemoteUrl has_any (LLMDomains) or ipv4_is_in_range(RemoteIP, "160.79.104.0/23")
| where InitiatingProcessFileName !in~ (SanctionedProcs)
| summarize Calls = count(),
            Destinations = make_set(coalesce(RemoteUrl, RemoteIP), 5),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by DeviceName,
            Account = InitiatingProcessAccountName,
            Process = InitiatingProcessFileName,
            CommandLine = InitiatingProcessCommandLine
| extend SevRank = iff(Process in~ (ScriptRuntimes), 2, 3)
| extend Severity = iff(SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, Calls desc
| project FirstSeen, Severity, Calls, DeviceName, Account, Process, Destinations, CommandLine, LastSeen
```

</details>

---

## 🤖 LLM-Driven Offensive Agent

<details>
<summary>📜 Show KQL (47 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let LLMDomains = dynamic([
    "api.anthropic.com", "api.openai.com", "openai.azure.com",
    "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
    "api.mistral.ai", "api.groq.com", "openrouter.ai", "api.together.xyz",
    "api.deepseek.com", "api.x.ai", "api.cohere.com", "api.cohere.ai",
    "api.perplexity.ai", "bedrock-runtime",
    "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.moonshot.cn", "api.moonshot.ai",
    "api.kimi.com", "open.bigmodel.cn", "api.z.ai", "api.siliconflow.cn", "api.siliconflow.com",
    "api.minimax.io", "api.minimaxi.com", "ark.cn-beijing.volces.com", "api.stepfun.com",
    "qianfan.baidubce.com", "api.novita.ai"]);
let SanctionedProcs = dynamic([
    "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "msedgewebview2.exe",
    "claude.exe", "chatgpt.exe", "code.exe", "ms-teams.exe", "teams.exe"]);
let Tools = dynamic([
    "httpx", "subfinder", "katana", "ffuf", "nuclei", "naabu", "amass",
    "gobuster", "dnsx", "httprobe", "nmap", "masscan", "sqlmap"]);
let LLMHosts = DeviceNetworkEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType in ("ConnectionSuccess", "ConnectionRequest")   // Linux logs outbound as ConnectionRequest
    | where RemoteUrl has_any (LLMDomains) or ipv4_is_in_range(RemoteIP, "160.79.104.0/23")
    | where InitiatingProcessFileName !in~ (SanctionedProcs)
    | summarize LLMCalls = count(),
                LLMProcesses = make_set(InitiatingProcessFileName, 10),
                LLMFirstSeen = min(TimeGenerated),
                LLMLastSeen = max(TimeGenerated)
             by DeviceId, DeviceName;
let ToolHosts = DeviceProcessEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ (Tools)
        or (FileName startswith "python" and ProcessCommandLine has "sqlmap")
    | summarize ToolRuns = count(),
                ToolsSeen = make_set(FileName, 20),
                SampleCmds = make_set(ProcessCommandLine, 8),
                ToolLastSeen = max(TimeGenerated)
             by DeviceId;
LLMHosts
| join kind=inner ToolHosts on DeviceId
| extend SevRank = iff(array_length(ToolsSeen) >= 3, 1, 2)
| extend Severity = iff(SevRank == 1, "🔴 Critical", "🟠 High")
| extend Signal = "🤖 LLM-Driven Offensive Agent"
| sort by SevRank asc, ToolRuns desc
| project LLMFirstSeen, Severity, Signal, DeviceName, LLMCalls, LLMProcesses,
          ToolRuns, ToolsSeen, SampleCmds, LLMLastSeen, ToolLastSeen
```

</details>

---

## 🔎 Recon Toolchain Burst

<details>
<summary>📜 Show KQL (25 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let Tools = dynamic([
    "httpx", "subfinder", "katana", "ffuf", "nuclei", "naabu", "amass",
    "gobuster", "dnsx", "httprobe", "nmap", "masscan", "sqlmap"]);
DeviceProcessEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where FileName in~ (Tools)
    or (FileName startswith "python" and ProcessCommandLine has "sqlmap")
| summarize DistinctTools = dcount(FileName),
            ToolsSeen = make_set(FileName, 20),
            Runs = count(),
            SampleCmds = make_set(ProcessCommandLine, 8),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by DeviceName,
            Account = AccountName,
            Parent = InitiatingProcessFileName,
            Window = bin(TimeGenerated, 1h)
| where DistinctTools >= 3
| extend SevRank = iff(DistinctTools >= 5, 1, 2)
| extend Severity = iff(SevRank == 1, "🔴 Critical", "🟠 High")
| sort by SevRank asc, DistinctTools desc, Runs desc
| project FirstSeen, Severity, DistinctTools, ToolsSeen, Runs, DeviceName, Account, Parent, SampleCmds, LastSeen
```

</details>

---

## 🧩 AI Agent Framework Activity

<details>
<summary>📜 Show KQL (27 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let OffensiveAI = dynamic([
    "artex", "antifox", "scopeweaver", "pentestgpt", "pentagi", "hackingbuddygpt", "hexstrike", "villager",
    "cyberstrikeai", "strix-agent", "usestrix", "cairn-worker"]);
let AgentFrameworks = dynamic([
    "langchain", "langgraph", "autogen", "crewai", "open-interpreter",
    "browser-use", "litellm", "anthropic", "openai", "ollama", "agent-zero", "agent0ai"]);
let InstallVerbs = dynamic([
    "pip install", "pip3 install", "uv add", "uv pip", "npm install", "npm i ",
    "git clone", "docker pull", "docker run", "go install", "go get"]);
DeviceProcessEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ProcessCommandLine has_any (InstallVerbs)
| where ProcessCommandLine has_any (OffensiveAI) or ProcessCommandLine has_any (AgentFrameworks)
| extend SevRank = iff(ProcessCommandLine has_any (OffensiveAI), 1, 4)
| extend Severity = iff(SevRank == 1, "🔴 Critical", "🔵 Low")
| extend Signal = iff(SevRank == 1, "☠️ Offensive AI Tool", "🧩 Agent Framework")
| summarize Hits = count(),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by Severity, SevRank, Signal, DeviceName, Account = AccountName,
            FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by SevRank asc, LastSeen desc
| project FirstSeen, Severity, Signal, Hits, DeviceName, Account, FileName,
          ProcessCommandLine, InitiatingProcessFileName, LastSeen
```

</details>

---

## 🌐 Inbound Scan & Sweep Bursts

<details>
<summary>📜 Show KQL (51 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let BurstWindow = 5m;
let MinPorts = 10;
let MinTargets = 5;
let Allowlist = dynamic([]);   // approved scanner IPs, e.g. "10.0.0.50"
union
    (DeviceNetworkEvents
        | where TimeGenerated > ago(LookbackWindow)
        | where ActionType == "InboundConnectionAccepted"
        | project TimeGenerated, DeviceName, RemoteIP, LocalPort, Outcome = "Accepted"),
    (DeviceEvents
        | where TimeGenerated > ago(LookbackWindow)
        | where ActionType == "FirewallInboundConnectionBlocked"
        | project TimeGenerated, DeviceName, RemoteIP, LocalPort, Outcome = "Blocked")
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where isnotempty(RemoteIP) and RemoteIP !in (Allowlist)
| where RemoteIP !in ("127.0.0.1", "::1")
| summarize Connections = count(),
            Ports = dcount(LocalPort),
            Targets = dcount(DeviceName),
            Blocked = countif(Outcome == "Blocked"),
            SamplePorts = make_set(LocalPort, 15),
            Devices = make_set(DeviceName, 10)
         by RemoteIP, Bucket = bin(TimeGenerated, BurstWindow)
| where Ports >= MinPorts or Targets >= MinTargets or Connections >= 200
| summarize Bursts = count(),
            MaxPorts = max(Ports),
            MaxTargets = max(Targets),
            Connections = sum(Connections),
            Blocked = sum(Blocked),
            SamplePorts = make_set(SamplePorts, 20),
            Devices = make_set(Devices, 10),
            FirstSeen = min(Bucket),
            LastSeen = max(Bucket)
         by RemoteIP
| extend Source = iff(ipv4_is_private(RemoteIP), "🏠 Internal", "🌍 External")
| extend Pattern = case(
    MaxTargets >= MinTargets and MaxPorts >= MinPorts, "🎯 Sweep + Port Scan",
    MaxTargets >= MinTargets, "🌐 Host Sweep",
    MaxPorts >= MinPorts, "🔎 Port Scan",
    "⚡ High Volume")
| extend SevRank = case(
    MaxPorts >= 50 or MaxTargets >= 20, 1,
    MaxPorts >= MinPorts and MaxTargets >= MinTargets, 2,
    Source == "🏠 Internal", 2,
    3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, Connections desc
| project FirstSeen, Severity, Pattern, Source, RemoteIP, Bursts, MaxPorts, MaxTargets,
          Connections, Blocked, SamplePorts, Devices, LastSeen
```

</details>

---

## 🔨 Machine-Speed Logon Failures

<details>
<summary>📜 Show KQL (44 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let BurstWindow = 5m;
let MinFailures = 20;
let MinAccounts = 5;
let Allowlist = dynamic([]);
let Successes = DeviceLogonEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where ActionType == "LogonSuccess" and isnotempty(RemoteIP)
    | summarize LastSuccess = max(TimeGenerated),
                SuccessAccounts = make_set(AccountName, 5)
             by RemoteIP;
DeviceLogonEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType == "LogonFailed" and isnotempty(RemoteIP)
| where RemoteIP !in (Allowlist) and RemoteIP !in ("127.0.0.1", "::1")
| summarize Failures = count(),
            Accounts = dcount(AccountName),
            SampleAccounts = make_set(AccountName, 10),
            Devices = make_set(DeviceName, 10),
            LogonTypes = make_set(LogonType, 5)
         by RemoteIP, Bucket = bin(TimeGenerated, BurstWindow)
| where Failures >= MinFailures or Accounts >= MinAccounts
| summarize Bursts = count(),
            Failures = sum(Failures),
            MaxAccounts = max(Accounts),
            SampleAccounts = make_set(SampleAccounts, 15),
            Devices = make_set(Devices, 10),
            LogonTypes = make_set(LogonTypes, 5),
            FirstSeen = min(Bucket),
            LastSeen = max(Bucket)
         by RemoteIP
| join kind=leftouter Successes on RemoteIP
| extend Succeeded = isnotempty(LastSuccess) and LastSuccess >= FirstSeen
| extend Pattern = iff(MaxAccounts >= MinAccounts, "🧪 Password Spray", "🔨 Brute Force")
| extend Source = iff(ipv4_is_private(RemoteIP), "🏠 Internal", "🌍 External")
| extend SevRank = case(Succeeded, 1, Failures >= 100 or MaxAccounts >= 20, 2, 3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| extend SuccessAccounts = iff(Succeeded, SuccessAccounts, dynamic([]))
| sort by SevRank asc, Failures desc
| project FirstSeen, Severity, Pattern, Source, RemoteIP, Succeeded, SuccessAccounts,
          Failures, MaxAccounts, SampleAccounts, Devices, LogonTypes, Bursts, LastSeen
```

</details>

---

## 🛡️ WAF Request Bursts

<details>
<summary>📜 Show KQL (33 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let BurstWindow = 5m;
let MinMatches = 50;
let MinRules = 5;
let Allowlist = dynamic([]);
AzureDiagnostics
| where TimeGenerated > ago(LookbackWindow)
| where Category == "ApplicationGatewayFirewallLog"
| where isnotempty(clientIp_s) and clientIp_s !in (Allowlist)
| summarize Matches = count(),
            Rules = dcount(ruleId_s),
            Blocked = countif(action_s == "Blocked"),
            SampleRules = make_set(strcat(ruleId_s, " ", Message), 10),
            SampleUris = make_set(requestUri_s, 10),
            Hosts = make_set(hostname_s, 5)
         by clientIp_s, Bucket = bin(TimeGenerated, BurstWindow)
| where Matches >= MinMatches or Rules >= MinRules
| summarize Bursts = count(),
            Matches = sum(Matches),
            MaxRules = max(Rules),
            Blocked = sum(Blocked),
            SampleRules = make_set(SampleRules, 15),
            SampleUris = make_set(SampleUris, 15),
            Hosts = make_set(Hosts, 5),
            FirstSeen = min(Bucket),
            LastSeen = max(Bucket)
         by SourceIP = clientIp_s
| extend SevRank = case(MaxRules >= 15, 1, MaxRules >= MinRules, 2, 3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| extend Pattern = iff(MaxRules >= MinRules, "🧨 Automated Probing", "⚡ High Volume")
| sort by SevRank asc, Matches desc
| project FirstSeen, Severity, Pattern, SourceIP, Matches, MaxRules, Blocked,
          SampleRules, SampleUris, Hosts, Bursts, LastSeen
```

</details>

---

## ⚡ Machine-Speed Discovery

<details>
<summary>📜 Show KQL (58 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let MinDistinct = 8;
let DiscoveryBins = dynamic([
    // Windows
    "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe", "systeminfo.exe",
    "hostname.exe", "tasklist.exe", "quser.exe", "qwinsta.exe", "query.exe", "arp.exe",
    "route.exe", "netstat.exe", "nslookup.exe", "dsquery.exe", "klist.exe", "gpresult.exe",
    "cmdkey.exe", "getmac.exe", "driverquery.exe", "wmic.exe",
    // Linux
    "whoami", "id", "uname", "hostname", "hostnamectl", "ifconfig", "ip", "netstat", "ss",
    "ps", "w", "who", "last", "groups", "env", "printenv", "lsb_release", "arp", "route"]);
let ScriptParents = dynamic([
    "python", "python3", "python.exe", "pythonw.exe", "node", "node.exe", "go",
    "powershell.exe", "pwsh", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "w3wp.exe", "sqlservr.exe", "java", "java.exe", "php", "php-cgi", "httpd", "nginx", "apache2"]);
let ExcludedParents = dynamic([
    "MsSense.exe", "SenseIR.exe", "SenseCncProxy.exe", "SenseNdr.exe", "MsMpEng.exe",
    "WaAppAgent.exe", "WindowsAzureGuestAgent.exe", "CollectGuestLogs.exe",
    "IntuneManagementExtension.exe", "AgentExecutor.exe", "CcmExec.exe",
    "mdatp", "wdavdaemon", "waagent", "omsagent", "azuremonitoragent", "telegraf"]);
let Discovery = DeviceProcessEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | where FileName in~ (DiscoveryBins)
    | where InitiatingProcessFileName !in~ (ExcludedParents)
    | extend Cmd = trim_end(@"\.exe", tolower(FileName))
    | extend Cmd = iff(Cmd == "net1", "net", Cmd)
    | extend Action = iff(Cmd == "net",
        strcat("net ", tolower(extract(@"(?i)net1?(\.exe)?\s+(\w+)", 2, ProcessCommandLine))),
        Cmd)
    | extend ParentKey = strcat(DeviceId, "|", InitiatingProcessId, "|", tostring(InitiatingProcessCreationTime))
    | project TimeGenerated, DeviceName, Account = AccountName, Action, ProcessCommandLine,
              ParentKey, Parent = InitiatingProcessFileName, ParentCmd = InitiatingProcessCommandLine,
              GrandParent = InitiatingProcessParentFileName;
union
    (Discovery | extend Bucket = bin(TimeGenerated, 1m)),
    (Discovery | extend Bucket = bin(TimeGenerated + 30s, 1m))
| summarize DistinctCmds = dcount(Action),
            Actions = make_set(Action, 30),
            Execs = count(),
            SampleCmds = make_set(ProcessCommandLine, 15),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by ParentKey, DeviceName, Account, Parent, ParentCmd, GrandParent, Bucket
| where DistinctCmds >= MinDistinct
| summarize arg_max(DistinctCmds, *) by ParentKey
| extend SpanSec = datetime_diff("second", LastSeen, FirstSeen)
| extend IsScriptParent = Parent in~ (ScriptParents) or GrandParent in~ (ScriptParents)
| extend SevRank = case(
    DistinctCmds >= 15 or (DistinctCmds >= 10 and IsScriptParent), 1,
    DistinctCmds >= 10 or IsScriptParent, 2,
    3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| extend Signal = "⚡ Machine-Speed Discovery"
| sort by SevRank asc, DistinctCmds desc
| project FirstSeen, Severity, Signal, DistinctCmds, Execs, SpanSec, DeviceName, Account,
          Parent, GrandParent, Actions, ParentCmd, SampleCmds, LastSeen
```

</details>

---

## ☁️ Cloud Sign-In Bursts

<details>
<summary>📜 Show KQL (58 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let BurstWindow = 5m;
let MinFailures = 20;
let MinUsers = 5;
let Allowlist = dynamic([]);   // corporate egress IPs, VPN gateways
let FailCodes = dynamic(["50126", "50053", "50034", "50055", "50056", "50057", "50064"]);
let ValidPwCodes = dynamic(["50072", "50074", "50076", "50079", "50158", "53003"]);
let Signins = union
    (SigninLogs
        | where TimeGenerated > ago(LookbackWindow)
        | project TimeGenerated, UserPrincipalName, IPAddress, ResultType = tostring(ResultType),
                  AppDisplayName, UserAgent, ASN = tostring(AutonomousSystemNumber), Location = tostring(Location)),
    (AADNonInteractiveUserSignInLogs
        | where TimeGenerated > ago(LookbackWindow)
        | project TimeGenerated, UserPrincipalName, IPAddress, ResultType = tostring(ResultType),
                  AppDisplayName, UserAgent, ASN = tostring(AutonomousSystemNumber), Location = tostring(Location))
    | extend UserPrincipalName = tolower(UserPrincipalName)
    | where isnotempty(IPAddress) and IPAddress !in (Allowlist);
let Successes = Signins
    | where ResultType == "0"
    | summarize LastSuccess = max(TimeGenerated),
                SuccessUsers = make_set(UserPrincipalName, 5)
             by IPAddress;
Signins
| where ResultType in (FailCodes) or ResultType in (ValidPwCodes)
| summarize Failures = countif(ResultType in (FailCodes)),
            ValidPw = countif(ResultType in (ValidPwCodes)),
            Users = dcount(UserPrincipalName),
            SampleUsers = make_set(UserPrincipalName, 10),
            ValidPwUsers = make_set_if(UserPrincipalName, ResultType in (ValidPwCodes), 10),
            Apps = make_set(AppDisplayName, 5),
            UserAgents = make_set(UserAgent, 5),
            Location = take_any(Location),
            ASN = take_any(ASN)
         by IPAddress, Bucket = bin(TimeGenerated, BurstWindow)
| where Failures >= MinFailures or Users >= MinUsers
| summarize Bursts = count(),
            Failures = sum(Failures),
            ValidPw = sum(ValidPw),
            MaxUsers = max(Users),
            SampleUsers = make_set(SampleUsers, 15),
            ValidPwUsers = make_set(ValidPwUsers, 10),
            Apps = make_set(Apps, 5),
            UserAgents = make_set(UserAgents, 5),
            Location = take_any(Location),
            ASN = take_any(ASN),
            FirstSeen = min(Bucket),
            LastSeen = max(Bucket)
         by IPAddress
| join kind=leftouter Successes on IPAddress
| extend Succeeded = isnotempty(LastSuccess) and LastSuccess >= FirstSeen
| extend SuccessUsers = iff(Succeeded, SuccessUsers, dynamic([]))
| extend Pattern = iff(MaxUsers >= MinUsers, "🧪 Password Spray", "🔨 Brute Force")
| extend SevRank = case(Succeeded, 1, ValidPw > 0, 2, Failures >= 100 or MaxUsers >= 20, 2, 3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, Failures desc
| project FirstSeen, Severity, Pattern, IPAddress, Location, ASN, Succeeded, SuccessUsers,
          ValidPwUsers, Failures, MaxUsers, SampleUsers, Apps, UserAgents, Bursts, LastSeen
```

</details>

---

## 🔓 Sensitive Path Probes

<details>
<summary>📜 Show KQL (44 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let MinPaths = 10;          // distinct sensitive paths for a machine-speed sweep
let SweepMinutes = 10;
let Allowlist = dynamic([]);   // approved vulnerability scanners
let SensitivePaths = @"(?i)(/\.env|/\.git(/|$)|/\.aws/|/\.ssh/|/\.svn/|/\.hg/|/\.ds_store|/\.htpasswd|/\.htaccess|/\.npmrc|/\.dockercfg|/\.docker/|/\.vscode/|/\.idea/|/\.kube/|wp-config\.php|/config\.(php|json|ya?ml|ini)|/web\.config|/appsettings(\.\w+)?\.json|/phpinfo|/server-status|/actuator|/docker-compose\.ya?ml|id_rsa|\.(sql|bak|old|backup|swp|tar|tgz|zip)$|/backup)";
W3CIISLog
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or Computer has TargetDevice
| where isnotempty(cIP) and cIP !in (Allowlist)
| where csUriStem matches regex SensitivePaths
| extend Status = tostring(scStatus)
| extend Category = case(
    csUriStem matches regex @"(?i)/\.(env|aws|ssh|npmrc|docker|dockercfg|kube)|id_rsa|\.htpasswd", "🔑 Secrets",
    csUriStem matches regex @"(?i)/\.(git|svn|hg)", "🧬 Source Control",
    csUriStem matches regex @"(?i)\.(sql|bak|old|backup|swp|tar|tgz|zip)$|/backup", "💾 Backups",
    csUriStem matches regex @"(?i)phpinfo|server-status|actuator", "🩺 Debug/Admin",
    "⚙️ Config")
| summarize Requests = count(),
            DistinctPaths = dcount(csUriStem),
            Served = countif(Status startswith "2"),
            ServedPaths = make_set_if(csUriStem, Status startswith "2", 20),
            Categories = make_set(Category),
            SamplePaths = make_set(csUriStem, 20),
            UserAgents = make_set(csUserAgent, 5),
            Sites = make_set(Computer, 5),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by SourceIP = cIP
| extend DurationMin = datetime_diff("minute", LastSeen, FirstSeen)
| extend Pattern = case(
    Served > 0, "🔓 File Served",
    DistinctPaths >= MinPaths and DurationMin <= SweepMinutes, "⚡ Machine-Speed Sweep",
    DistinctPaths >= 5, "🔍 Targeted Probe",
    "👀 Single Probe")
| extend SevRank = case(
    Served > 0, 1,
    DistinctPaths >= MinPaths and DurationMin <= SweepMinutes, 2,
    DistinctPaths >= 5, 3,
    4)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", SevRank == 3, "🟡 Medium", "🔵 Low")
| sort by SevRank asc, DistinctPaths desc
| project FirstSeen, Severity, Pattern, SourceIP, Served, ServedPaths, DistinctPaths, Requests,
          DurationMin, Categories, SamplePaths, UserAgents, Sites, LastSeen
```

</details>

---

## 🔗 Recon to Sign-In

<details>
<summary>📜 Show KQL (41 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let Allowlist = dynamic([]);   // corporate egress IPs, approved scanners
let ValidPwCodes = dynamic(["50072", "50074", "50076", "50079", "50158", "53003"]);
let SensitivePaths = @"(?i)(/\.env|/\.git(/|$)|/\.aws/|/\.ssh/|/\.svn/|/\.hg/|/\.ds_store|/\.htpasswd|/\.htaccess|/\.npmrc|/\.dockercfg|/\.docker/|/\.vscode/|/\.idea/|/\.kube/|wp-config\.php|/config\.(php|json|ya?ml|ini)|/web\.config|/appsettings(\.\w+)?\.json|/phpinfo|/server-status|/actuator|/docker-compose\.ya?ml|id_rsa|\.(sql|bak|old|backup|swp|tar|tgz|zip)$|/backup)";
let Probers = W3CIISLog
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or Computer has TargetDevice
    | where isnotempty(cIP) and cIP !in (Allowlist)
    | where csUriStem matches regex SensitivePaths
    | summarize FirstProbe = min(TimeGenerated),
                ProbedPaths = dcount(csUriStem),
                Served = countif(tostring(scStatus) startswith "2"),
                SamplePaths = make_set(csUriStem, 15),
                Sites = make_set(Computer, 5)
             by IPAddress = cIP;
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(LookbackWindow)
| where IPAddress in ((Probers | project IPAddress))
| lookup kind=inner (Probers | project IPAddress, FirstProbe) on IPAddress
| where TimeGenerated >= FirstProbe
| summarize SignIns = count(),
            Successes = countif(ResultType == "0"),
            ValidPw = countif(ResultType in (ValidPwCodes)),
            Users = make_set(UserPrincipalName, 20),
            SuccessUsers = make_set_if(UserPrincipalName, ResultType == "0", 10),
            Apps = make_set(AppDisplayName, 10),
            FirstSignIn = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by IPAddress
| lookup kind=inner Probers on IPAddress
| extend MinutesToSignIn = datetime_diff("minute", FirstSignIn, FirstProbe)
| extend Pattern = case(
    Successes > 0, "🔓 Probe → Successful Sign-In",
    ValidPw > 0, "🔑 Probe → Valid Password",
    "🔁 Probe → Failed Sign-In")
| extend SevRank = case(Successes > 0, 1, ValidPw > 0 or Served > 0, 2, 3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, MinutesToSignIn asc
| project FirstProbe, Severity, Pattern, IPAddress, MinutesToSignIn, Served, ProbedPaths,
          SamplePaths, SignIns, Successes, SuccessUsers, ValidPw, Users, Apps, Sites, FirstSignIn, LastSeen
```

</details>

---

## 🔌 MCP Server Config Changes

<details>
<summary>📜 Show KQL (27 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let McpFiles = dynamic(["claude_desktop_config.json", "mcp.json", ".mcp.json", "mcp_config.json"]);
let McpFolders = @"(?i)[\\/](Claude|\.claude|\.cursor|\.vscode|Code|windsurf|\.codeium)[\\/]";
let AppProcs = dynamic([
    "claude.exe", "claude", "cursor.exe", "cursor", "code.exe", "code", "windsurf.exe", "windsurf",
    "explorer.exe", "notepad.exe", "notepad++.exe", "vim", "nano", "gedit"]);
let ScriptProcs = dynamic([
    "powershell.exe", "pwsh.exe", "pwsh", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "python.exe", "python3", "python", "node.exe", "node", "bash", "sh", "zsh", "curl", "wget"]);
DeviceFileEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FileName =~ ".mcp.json"                                    // Claude Code project-level config, any folder
    or (FileName in~ (McpFiles) and FolderPath matches regex McpFolders)
| extend Writer = tolower(InitiatingProcessFileName)
| extend WriterType = case(
    Writer in~ (ScriptProcs), "🐚 Shell / Script",
    Writer in~ (AppProcs), "🧩 AI App / Editor",
    "❓ Other Process")
| extend SevRank = case(WriterType has "Shell", 2, WriterType has "Other", 3, 4)
| extend Severity = case(SevRank == 2, "🟠 High", SevRank == 3, "🟡 Medium", "🔵 Low")
| sort by SevRank asc, TimeGenerated desc
| project TimeGenerated, Severity, WriterType, DeviceName, ActionType, FolderPath,
          InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessParentFileName, SHA256
```

</details>

---

## 🔑 LLM API Key Harvesting

<details>
<summary>📜 Show KQL (33 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let KeyPrefixes = @"sk-(ant|proj|or)-";
let KeyNames = dynamic([
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
    "GOOGLE_API_KEY", "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_KEY", "OPENROUTER_API_KEY",
    "DEEPSEEK_API_KEY", "XAI_API_KEY", "GROQ_API_KEY", "MISTRAL_API_KEY", "COHERE_API_KEY"]);
let SearchTools = dynamic(["grep", "egrep", "rg", "ag", "ack", "findstr.exe", "strings", "awk"]);
let SecretScanners = dynamic(["trufflehog", "trufflehog.exe", "gitleaks", "gitleaks.exe", "noseyparker", "detect-secrets"]);
let AiCredFiles = @"(?i)\.claude[\\/]\.credentials\.json|\.codex[\\/]auth\.json|github-copilot[\\/](hosts|apps)\.json";
let ReadTools = dynamic(["cat", "cp", "scp", "tar", "zip", "base64", "curl", "wget", "xxd",
    "type", "copy", "xcopy", "robocopy", "certutil.exe", "powershell.exe", "pwsh.exe", "pwsh"]);
let ExcludedAccounts = dynamic([]);   // approved secret-scanning service accounts
DeviceProcessEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where AccountName !in~ (ExcludedAccounts)
| extend Cmd = ProcessCommandLine, Proc = tolower(FileName)
| extend HasKey = Cmd has_any (KeyNames) or Cmd matches regex KeyPrefixes
| extend Pattern = case(
    Proc in~ (SearchTools) and HasKey, "🔍 Key Search",
    Proc in~ ("powershell.exe", "pwsh.exe", "pwsh") and Cmd has "Select-String" and HasKey, "🔍 Key Search",
    Proc in~ ("find", "fd") and Cmd matches regex @"-name\s+['""]?\*?\.env\b", "🗂️ Env File Sweep",
    Cmd has_any ("Get-ChildItem", "gci") and Cmd has "Recurse" and Cmd contains ".env", "🗂️ Env File Sweep",
    Proc in~ (ReadTools) and Cmd matches regex AiCredFiles, "🪪 AI Credential File Access",
    Proc in~ (SecretScanners), "🧪 Secret Scanner",
    "")
| where isnotempty(Pattern)
| extend SevRank = case(Pattern has "Credential", 1, Pattern has_any ("Key Search", "Env File"), 2, 3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, TimeGenerated desc
| project TimeGenerated, Severity, Pattern, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine, FolderPath
```

</details>

---

## 🐳 Offensive Containers

<details>
<summary>📜 Show KQL (35 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let ContainerCli = dynamic(["docker", "docker.exe", "podman", "podman.exe", "nerdctl", "docker-compose", "docker-compose.exe"]);
let AgentImages = @"artex|antifox|scopeweaver|scopesentry|pentestgpt|hexstrike|cairn-worker|vxcontrol/(pentagi|kali-linux)|strix-sandbox|cyberstrike";
let C2Images = @"sliver|bcsecurity|mythic|havoc|covenant|metasploit";
let ReconImages = @"kalilinux/kali|kali-rolling|parrotsec/|blackarchlinux|projectdiscovery/|instrumentisto/nmap|sqlmapproject|frapsoft/nikto|trickest/|zaproxy";
let LLMDomains = dynamic([
    "api.anthropic.com", "api.openai.com", "openai.azure.com", "generativelanguage.googleapis.com",
    "api.mistral.ai", "api.groq.com", "openrouter.ai", "api.deepseek.com", "api.x.ai",
    "dashscope.aliyuncs.com", "api.moonshot.cn", "open.bigmodel.cn", "api.z.ai", "api.siliconflow.cn"]);
let SanctionedProcs = dynamic(["msedge.exe", "chrome.exe", "firefox.exe", "claude.exe", "chatgpt.exe", "code.exe"]);
let LLMHosts = DeviceNetworkEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where ActionType in ("ConnectionSuccess", "ConnectionRequest")   // Linux logs outbound as ConnectionRequest
    | where RemoteUrl has_any (LLMDomains) or ipv4_is_in_range(RemoteIP, "160.79.104.0/23")
    | where InitiatingProcessFileName !in~ (SanctionedProcs)
    | distinct DeviceId;
DeviceProcessEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where FileName in~ (ContainerCli)
| where ProcessCommandLine has_any ("pull", "run", "create", "compose", "up", "build")
| extend Cmd = tolower(ProcessCommandLine)
| extend Category = case(
    Cmd matches regex AgentImages, "🤖 Offensive AI Agent",
    Cmd matches regex C2Images, "📡 C2 Framework",
    Cmd matches regex ReconImages, "🔎 Recon Toolkit",
    "")
| where isnotempty(Category)
| extend LLMHost = DeviceId in (LLMHosts)
| extend SevRank = case(LLMHost, 1, Category has_any ("Agent", "C2"), 2, 3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, TimeGenerated desc
| project TimeGenerated, Severity, Category, LLMHost, DeviceName, AccountName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine, FolderPath
```

</details>

---

## 🎯 ARTEX Indicator Hits

<details>
<summary>📜 Show KQL (62 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let UAHigh   = @"(?i)artex|scopeweaver|spa-api-recon";
let UAMedium = @"(?i)hexstrike|cyberstrikeai|reconprobe/1\.0|norma/0\.4|azure-toolkit/1\.0";
let WebMarkers = @"(?i)zzz-nonexistent-xyz123|zzz_nonexistent_abc\.txt|notexist-xyz|artex[_-]?probe|artex_write_probe|artx_persist_ok|artex_control_marker_zz9q|%artex_probe_unset%|callback\?code=aaaa&state=notvalidb64|eyjhbgcioijub25lin0\.";
let HostPaths = @"(?i)artex-probe-|\\programdata\\artx5v\\|zzartx0000\.php|[\\/](cl1217|f1219a|z1219)\.jsp$|graphics-hook-filter64\.dll|graphics-hook_config\.bin";
let CmdMarkers = @"(?i)artex-probe-|artexprobe|\\programdata\\artx5v|art18-|artex_write_probe|artx_persist_ok|artex_control_marker_zz9q|tomicdd/artex|congdonglinux/artex|microsoftedgeupdatetaskmachine(ua|core)\{(cec15d9b|4c33ce3f)|microsoft_updates";
let Hashes = dynamic([
    "49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068",
    "3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4",
    "364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab",
    "3f64b0146b323c5716043360e84384a5a197a897f46088df93a910470a29e1a0",
    "2a23e10bfc097e98295cbff8124bd403c4cb677e709b48ccc53d6aca216c3061",
    "da4128aa5d006e05c58f0d240c2d8e5fb02774b6acf314f1230059c7a3498724",
    "d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573"]);
let Domains = dynamic(["nginxmysql.com", "sqlserver-sqlite.com", "ddduuuppp.com",
    "vietnam852.com", "zhzy999.net", "jiancai008.com"]);
union isfuzzy=true
    (W3CIISLog
        | where TimeGenerated > ago(LookbackWindow)
        | where isempty(TargetDevice) or Computer has TargetDevice
        | extend Request = strcat(csUriStem, "?", csUriQuery)
        | where csUserAgent matches regex UAHigh or csUserAgent matches regex UAMedium or Request matches regex WebMarkers
        | project TimeGenerated, Source = "🌐 IIS", Entity = cIP, Host = Computer,
                  Indicator = iff(Request matches regex WebMarkers, "Web probe marker", "User agent"),
                  Detail = iff(Request matches regex WebMarkers, Request, csUserAgent), Rank = iff(csUserAgent matches regex UAMedium and not(Request matches regex WebMarkers), 3, 2)),
    (AzureDiagnostics
        | where TimeGenerated > ago(LookbackWindow)
        | where Category == "ApplicationGatewayAccessLog"
        | where userAgent_s matches regex UAHigh or userAgent_s matches regex UAMedium or requestUri_s matches regex WebMarkers
        | project TimeGenerated, Source = "🛡️ App Gateway", Entity = clientIP_s, Host = host_s,
                  Indicator = iff(requestUri_s matches regex WebMarkers, "Web probe marker", "User agent"),
                  Detail = iff(requestUri_s matches regex WebMarkers, requestUri_s, userAgent_s), Rank = 2),
    (union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
        | where TimeGenerated > ago(LookbackWindow)
        | where UserAgent matches regex UAHigh or UserAgent matches regex UAMedium
        | project TimeGenerated, Source = "🔐 Entra Sign-in", Entity = IPAddress, Host = UserPrincipalName,
                  Indicator = "User agent", Detail = UserAgent, Rank = 2),
    (DeviceFileEvents
        | where TimeGenerated > ago(LookbackWindow)
        | where isempty(TargetDevice) or DeviceName has TargetDevice
        | where FolderPath matches regex HostPaths or SHA256 in (Hashes)
        | project TimeGenerated, Source = "💻 File", Entity = InitiatingProcessAccountName, Host = DeviceName,
                  Indicator = iff(SHA256 in (Hashes), "File hash", "Host artifact"), Detail = FolderPath, Rank = 1),
    (DeviceProcessEvents
        | where TimeGenerated > ago(LookbackWindow)
        | where isempty(TargetDevice) or DeviceName has TargetDevice
        | where ProcessCommandLine matches regex CmdMarkers or SHA256 in (Hashes) or FolderPath endswith "/app/artex"
        | project TimeGenerated, Source = "⚙️ Process", Entity = AccountName, Host = DeviceName,
                  Indicator = iff(SHA256 in (Hashes), "File hash", "Command marker"), Detail = ProcessCommandLine, Rank = 1),
    (DeviceNetworkEvents
        | where TimeGenerated > ago(LookbackWindow)
        | where isempty(TargetDevice) or DeviceName has TargetDevice
        | where RemoteUrl has_any (Domains)
        | project TimeGenerated, Source = "📡 Network", Entity = RemoteIP, Host = DeviceName,
                  Indicator = "Toolkit / C2 domain", Detail = strcat(RemoteUrl, " <- ", InitiatingProcessFileName), Rank = 1)
| extend Severity = case(Rank == 1, "🔴 Critical", Rank == 2, "🟠 High", "🟡 Medium")
| summarize Hits = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Samples = make_set(Detail, 5)
         by Severity, Rank, Source, Indicator, Entity, Host
| sort by Rank asc, LastSeen desc
| project FirstSeen, Severity, Source, Indicator, Entity, Host, Hits, Samples, LastSeen
```

</details>

---

## 🐚 Web & Database Services Spawning Shells

<details>
<summary>📜 Show KQL (24 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let WebParents = dynamic(["w3wp.exe", "iisexpress.exe", "httpd.exe", "httpd", "apache2", "nginx.exe", "nginx",
    "php-cgi.exe", "php-fpm", "tomcat.exe", "tomcat9.exe", "java.exe", "java"]);
let DbParents = dynamic(["sqlservr.exe", "mysqld.exe", "mysqld", "postgres.exe", "postgres", "oracle.exe", "mongod.exe", "mongod"]);
let Shells = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "wscript.exe", "cscript.exe", "mshta.exe",
    "bash", "sh", "dash", "zsh"]);
let Tools = dynamic(["certutil.exe", "bitsadmin.exe", "curl.exe", "curl", "wget", "whoami.exe", "whoami", "net.exe", "net1.exe",
    "nltest.exe", "systeminfo.exe", "tasklist.exe", "schtasks.exe", "rundll32.exe", "regsvr32.exe",
    "nc", "ncat", "netcat", "python", "python3", "perl"]);
let ExcludedCmds = dynamic([]);   // known-good command fragments, e.g. a monitoring script
DeviceProcessEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where InitiatingProcessFileName in~ (WebParents) or InitiatingProcessFileName in~ (DbParents)
| where FileName in~ (Shells) or FileName in~ (Tools)
| where not(ProcessCommandLine has_any (ExcludedCmds))
| extend Service = iff(InitiatingProcessFileName in~ (DbParents), "🗄️ Database", "🌐 Web")
| extend Child = iff(FileName in~ (Tools), "🧰 Download / Recon Tool", "🐚 Shell")
| extend SevRank = case(Service has "Database", 1, Child has "Tool", 1, InitiatingProcessFileName in~ ("java.exe", "java"), 3, 2)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, TimeGenerated desc
| project TimeGenerated, Severity, Service, Child, DeviceName, InitiatingProcessFileName, FileName,
          ProcessCommandLine, AccountName, InitiatingProcessCommandLine
```

</details>

---

## 🪪 App & Service Principal Abuse

<details>
<summary>📜 Show KQL (44 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let MinSecretFailures = 5;
let RoleOps = dynamic(["Add app role assignment to service principal", "Add member to role", "Add eligible member to role"]);
let SecretFailCodes = dynamic(["7000215", "7000222"]);   // invalid / expired client secret
union isfuzzy=true
    (AuditLogs
        | where TimeGenerated > ago(LookbackWindow)
        | where OperationName in (RoleOps)
            or OperationName has "Certificates and secrets management"
            or OperationName == "Add service principal credentials"
        | extend InitiatorSpId = tostring(InitiatedBy.app.servicePrincipalId),
                 InitiatorApp = tostring(InitiatedBy.app.displayName),
                 InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
                 TargetName = tostring(TargetResources[0].displayName)
        | extend ByApp = isnotempty(InitiatorSpId)
        | extend Self = ByApp and (tostring(TargetResources) has InitiatorSpId or TargetName == InitiatorApp)
        | extend IsRole = OperationName in (RoleOps)
        | extend Pattern = case(
            IsRole and Self, "👑 App Assigned Itself a Role",
            not(IsRole) and Self, "🔑 App Added Its Own Credential",
            IsRole and ByApp, "🧩 App Granted a Role",
            ByApp, "🔑 App Added a Credential",
            "👤 User Added an App Credential")
        | extend SevRank = case(Pattern has "Itself", 1, Pattern has "Its Own", 2, ByApp, 3, 4)
        | project TimeGenerated, SevRank, Pattern, ServicePrincipal = coalesce(InitiatorApp, TargetName),
                  Actor = coalesce(InitiatorApp, InitiatorUser), Target = TargetName, IPAddress = "",
                  Detail = OperationName, Count = 1),
    (AADServicePrincipalSignInLogs
        | where TimeGenerated > ago(LookbackWindow)
        | summarize Failures = countif(ResultType in (SecretFailCodes)),
                    Successes = countif(ResultType == "0"),
                    FirstFailure = minif(TimeGenerated, ResultType in (SecretFailCodes)),
                    LastSuccess = maxif(TimeGenerated, ResultType == "0"),
                    Resources = make_set(ResourceDisplayName, 10)
                 by ServicePrincipalName, ServicePrincipalId, IPAddress
        | where Failures >= MinSecretFailures
        | extend Cracked = Successes > 0 and LastSuccess > FirstFailure
        | extend Pattern = iff(Cracked, "🔓 Secret Guessing Then Success", "🎲 Secret Guessing")
        | project TimeGenerated = FirstFailure, SevRank = iff(Cracked, 1, 3), Pattern,
                  ServicePrincipal = ServicePrincipalName, Actor = IPAddress, Target = strcat_array(Resources, ", "),
                  IPAddress, Detail = strcat(Failures, " bad secrets, ", Successes, " successes"), Count = Failures)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", SevRank == 3, "🟡 Medium", "🔵 Low")
| sort by SevRank asc, TimeGenerated desc
| project TimeGenerated, Severity, Pattern, ServicePrincipal, Actor, Target, IPAddress, Detail, Count
```

</details>

---

## ⏱️ Fixed-Rhythm Password Spray

<details>
<summary>📜 Show KQL (27 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let MinAttempts = 20;
let MinUsers = 5;
let Allowlist = dynamic([]);   // corporate egress IPs
let FailCodes = dynamic(["50126", "50053", "50055", "50057"]);
SigninLogs
| where TimeGenerated > ago(LookbackWindow)
| where ResultType in (FailCodes)
| where isnotempty(IPAddress) and IPAddress !in (Allowlist)
| extend Window = bin(TimeGenerated, 1h)
| project TimeGenerated, Window, IPAddress, UserPrincipalName, UserAgent, AppDisplayName
| sort by IPAddress asc, Window asc, TimeGenerated asc
| extend GapSec = iff(prev(IPAddress) == IPAddress and prev(Window) == Window,
                      datetime_diff("millisecond", TimeGenerated, prev(TimeGenerated)) / 1000.0, real(null))
| summarize Attempts = count(), Users = dcount(UserPrincipalName),
            AvgGapSec = round(avg(GapSec), 2), GapStdev = round(stdev(GapSec), 2),
            SampleUsers = make_set(UserPrincipalName, 15), UserAgents = make_set(UserAgent, 5),
            Apps = make_set(AppDisplayName, 5), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
         by IPAddress, Window
| where Attempts >= MinAttempts and Users >= MinUsers
| extend Rhythm = iff(AvgGapSec > 0, round(GapStdev / AvgGapSec, 2), real(null))
| extend Pattern = case(Rhythm <= 0.2, "⏱️ Machine Rhythm", Rhythm <= 0.5, "🔁 Scripted", "👤 Irregular")
| extend SevRank = case(Pattern has "Machine", 2, Pattern has "Scripted", 3, 4)
| extend Severity = case(SevRank == 2, "🟠 High", SevRank == 3, "🟡 Medium", "🔵 Low")
| sort by SevRank asc, Attempts desc
| project FirstSeen, Severity, Pattern, IPAddress, Attempts, Users, AvgGapSec, Rhythm,
          SampleUsers, UserAgents, Apps, LastSeen
```

</details>

---

## 📞 Callbacks to Webhook, OAST & Tunnel Services

<details>
<summary>📜 Show KQL (37 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let Oast = dynamic(["interact.sh", "oast.fun", "oast.live", "oast.me", "oast.online", "oast.pro", "oast.site",
    "oastify.com", "burpcollaborator.net", "dnslog.cn", "ceye.io", "requestrepo.com"]);
let Webhooks = dynamic(["webhook.site", "requestbin.net", "pipedream.net"]);
let Tunnels = dynamic(["ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net",
    "localhost.run", "loca.lt", "bore.pub"]);
let Servers = DeviceInfo
    | where TimeGenerated > ago(7d)
    | summarize arg_max(TimeGenerated, DeviceType, OSPlatform) by DeviceId
    | where DeviceType == "Server" or OSPlatform startswith "WindowsServer"
    | distinct DeviceId;
union isfuzzy=true
    (DeviceNetworkEvents
        | where TimeGenerated > ago(LookbackWindow)
        | where isempty(TargetDevice) or DeviceName has TargetDevice
        | where RemoteUrl has_any (Oast) or RemoteUrl has_any (Webhooks) or RemoteUrl has_any (Tunnels)
        | extend Category = case(RemoteUrl has_any (Oast), "🛰️ OAST / DNS Log",
                                 RemoteUrl has_any (Tunnels), "🚇 Tunnel", "🪝 Webhook Bin")
        | project TimeGenerated, DeviceId, DeviceName, Category, Destination = RemoteUrl,
                  Process = InitiatingProcessFileName, CommandLine = InitiatingProcessCommandLine,
                  Account = InitiatingProcessAccountName),
    (DeviceProcessEvents
        | where TimeGenerated > ago(LookbackWindow)
        | where isempty(TargetDevice) or DeviceName has TargetDevice
        | where (FileName in~ ("ngrok", "ngrok.exe"))
            or (FileName in~ ("cloudflared", "cloudflared.exe") and ProcessCommandLine has "tunnel")
        | project TimeGenerated, DeviceId, DeviceName, Category = "🚇 Tunnel", Destination = "(tunnel client)",
                  Process = FileName, CommandLine = ProcessCommandLine, Account = AccountName)
| extend IsServer = DeviceId in (Servers)
| summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Destinations = make_set(Destination, 10), CommandLines = make_set(CommandLine, 3)
         by DeviceName, IsServer, Category, Process, Account
| extend SevRank = case(IsServer, 2, Category has "Tunnel", 3, 4)
| extend Severity = case(SevRank == 2, "🟠 High", SevRank == 3, "🟡 Medium", "🔵 Low")
| sort by SevRank asc, LastSeen desc
| project FirstSeen, Severity, Category, DeviceName, IsServer, Process, Account, Events, Destinations, CommandLines, LastSeen
```

</details>

---

## 🌀 Rotating Proxy Probing

<details>
<summary>📜 Show KQL (33 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let MinSources = 50;       // distinct addresses sending attack-looking requests to one site in 40 minutes
let MaxPerSource = 10;     // median requests per address (low = rotating proxies)
let Allowlist = dynamic([]);   // approved scanners, monitoring, CDN and load balancer IPs
let Attack = @"(?i)(union(\s|\+|%20)+select|sleep\(|extractvalue|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|\$\{|\{\{|/\.git/|/\.env|wp-config|phpinfo|/(login|signin|admin|wp-admin|wp-login|api/auth|user/login|upload))";
union isfuzzy=true
    (W3CIISLog
        | where TimeGenerated > ago(LookbackWindow)
        | project TimeGenerated, Src = cIP, Site = Computer, Url = strcat(csUriStem, "?", csUriQuery), UA = csUserAgent),
    (AzureDiagnostics
        | where TimeGenerated > ago(LookbackWindow)
        | where Category == "ApplicationGatewayAccessLog"
        | project TimeGenerated, Src = clientIP_s, Site = host_s, Url = requestUri_s, UA = userAgent_s)
| where isempty(TargetDevice) or Site has TargetDevice
| where isnotempty(Src) and not(coalesce(ipv4_is_private(Src), false)) and Src !in (Allowlist)
| extend IsAttack = Url matches regex Attack
| summarize PerSource = count(), AttackReqs = countif(IsAttack), UA = take_any(UA), AttackUrl = take_anyif(Url, IsAttack)
         by Site, Window = bin(TimeGenerated, 40m), Src
| summarize Sources = dcount(Src),
            AttackSources = dcountif(Src, AttackReqs > 0),
            Requests = sum(PerSource),
            AttackRequests = sum(AttackReqs),
            MedianPerSource = percentile(PerSource, 50),
            UserAgents = dcount(UA),
            SampleUAs = make_set(UA, 10),
            SampleURLs = make_set_if(AttackUrl, isnotempty(AttackUrl), 10)
         by Site, Window
| where AttackSources >= MinSources and MedianPerSource <= MaxPerSource
| extend SevRank = iff(AttackSources >= 2 * MinSources, 2, 3)
| extend Severity = iff(SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, AttackSources desc
| project Window, Severity, Site, AttackSources, Sources, AttackRequests, Requests, MedianPerSource, UserAgents, SampleUAs, SampleURLs
```

</details>

---

## 🔁 Callbacks to Probing Addresses

<details>
<summary>📜 Show KQL (38 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let Allowlist = dynamic([]);   // vulnerability scanners, monitoring, CDN and load balancer IPs
let Attack = @"(?i)(union(\s|\+|%20)+select|sleep\(|extractvalue|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|\$\{|\{\{|/\.git|/\.env|/\.aws/|wp-config|phpinfo|web\.config|appsettings|\.(bak|sql|old|zip)$)";
let Probers = union isfuzzy=true
    (W3CIISLog
        | where TimeGenerated > ago(LookbackWindow)
        | project TimeGenerated, Prober = cIP, Url = strcat(csUriStem, "?", csUriQuery), Status = tostring(scStatus)),
    (AzureDiagnostics
        | where TimeGenerated > ago(LookbackWindow)
        | where Category == "ApplicationGatewayAccessLog"
        | project TimeGenerated, Prober = clientIP_s, Url = requestUri_s, Status = tostring(httpStatus_d))
    | where isnotempty(Prober) and not(coalesce(ipv4_is_private(Prober), false)) and Prober !in (Allowlist)
    | summarize ProbeRequests = count(), AttackRequests = countif(Url matches regex Attack),
                Errors = countif(Status startswith "4"), FirstProbe = min(TimeGenerated)
             by Prober
    | where AttackRequests > 0 or Errors >= 50;
DeviceNetworkEvents
| where TimeGenerated > ago(LookbackWindow)
| where isempty(TargetDevice) or DeviceName has TargetDevice
| where ActionType in ("ConnectionSuccess", "ConnectionRequest", "ConnectionAttempt")   // Linux logs outbound as ConnectionRequest
| where RemoteIPType == "Public"
| join kind=inner Probers on $left.RemoteIP == $right.Prober
| where TimeGenerated >= FirstProbe
| summarize Connections = count(),
            Ports = make_set(RemotePort, 10),
            PentagiPortHits = countif(RemotePort between (28000 .. 29999)),
            Processes = make_set(InitiatingProcessFileName, 10),
            Commands = make_set(InitiatingProcessCommandLine, 5),
            FirstCallback = min(TimeGenerated)
         by DeviceName, RemoteIP, ProbeRequests, AttackRequests, FirstProbe
| extend MinutesToCallback = datetime_diff("minute", FirstCallback, FirstProbe)
| extend SevRank = iff(PentagiPortHits > 0, 1, 2)
| extend Severity = iff(SevRank == 1, "🔴 Critical", "🟠 High")
| extend Signal = iff(SevRank == 1, "🎯 PentAGI Listener Port", "🔁 Callback to Prober")
| sort by SevRank asc, FirstCallback desc
| project FirstCallback, Severity, Signal, DeviceName, RemoteIP, MinutesToCallback, Connections, Ports, Processes, Commands,
          ProbeRequests, AttackRequests, FirstProbe
```

</details>

---

## 🎫 Kerberos Enumeration & Logon Fan-Out

<details>
<summary>📜 Show KQL (37 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let Allowlist = dynamic([]);   // management, backup, monitoring and vulnerability-scanner hosts
let MinAccounts = 25;
let MinHosts = 10;
let Kerberos = SecurityEvent
    | where TimeGenerated > ago(LookbackWindow)
    | where EventID in (4768, 4771)
    | extend Src = trim_start(@"::ffff:", IpAddress), Code = tostring(Status)
    | where isnotempty(Src) and Src !in ("-", "::1", "127.0.0.1") and Src !in (Allowlist)
    | summarize Events = count(), Targets = dcount(TargetUserName),
                UnknownUsers = countif(EventID == 4768 and Code =~ "0x6"),
                BadPasswords = countif(EventID == 4771 and Code =~ "0x18"),
                Sample = make_set(TargetUserName, 15), FirstSeen = min(TimeGenerated)
             by Src, bin(TimeGenerated, 10m)
    | where Targets >= MinAccounts and (UnknownUsers >= 10 or BadPasswords >= 10)
    | extend Signal = iff(BadPasswords > UnknownUsers, "🔑 Kerberos Spray", "👥 Kerberos User Enumeration");
let FanOut = SecurityEvent
    | where TimeGenerated > ago(LookbackWindow)
    | where EventID == 4624 and LogonType == 3 and AuthenticationPackageName in ("NTLM", "Kerberos")
    | where isempty(TargetDevice) or Computer has TargetDevice
    | extend Src = trim_start(@"::ffff:", IpAddress)
    | where isnotempty(Src) and Src !in ("-", "::1", "127.0.0.1") and Src !in (Allowlist)
    | summarize Events = count(), Targets = dcount(Computer), Sample = make_set(Computer, 15), FirstSeen = min(TimeGenerated)
             by Src, bin(TimeGenerated, 10m)
    | where Targets >= MinHosts
    | extend Signal = "🕸️ Logon Fan-Out";
let Hits = union Kerberos, FanOut;
let Both = Hits
    | summarize Kinds = dcount(iff(Signal has "Kerberos", "kerberos", "fanout")) by Src
    | where Kinds == 2
    | project Src;
Hits
| extend SevRank = iff(Src in (Both), 1, 2)
| extend Severity = iff(SevRank == 1, "🔴 Critical", "🟠 High")
| sort by SevRank asc, FirstSeen desc
| project FirstSeen, Severity, Signal, SourceIP = Src, Events, Targets, Sample
```

</details>

---

## 🧠 AI Agent CLI Running Attack Tools

<details>
<summary>📜 Show KQL (44 lines)</summary>

```kql
let LookbackWindow = 7d;   // lookback, change as needed
let TargetDevice = "";   // device name, or leave empty for all devices
let AttackTools = dynamic(["nmap", "naabu", "masscan", "nuclei", "katana", "dalfox", "ffuf", "gobuster", "feroxbuster",
    "dirsearch", "nikto", "sqlmap", "wpscan", "hydra", "medusa", "kerbrute", "netexec", "nxc", "crackmapexec",
    "bloodyad", "coercer", "enum4linux-ng", "chisel", "pwncat", "pwncat-cs", "evil-winrm", "responder",
    "cloudfox", "msfconsole", "searchsploit", "hashcat"]);
let AgentBinaries = dynamic(["claude", "codex", "qwen", "kimi", "opencode", "hermes"]);
let AgentCmdLine = @'(?i)(@anthropic-ai[/\\]claude-code|@qwen-code[/\\]|@openai[/\\]codex|kimi[-_]cli|opencode-ai|(^"?|[/\\])(claude|codex|qwen|kimi|opencode)(\.exe|\.cmd|\.js)?"?(\s|$))';
let AutoApprove = @"(--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\s--yolo\b|\s--auto-approve\b|--approval-mode[\s=]+yolo)";
let Tools = DeviceProcessEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where isempty(TargetDevice) or DeviceName has TargetDevice
    | extend Tool = replace_string(tolower(FileName), ".exe", "")
    | where Tool in (AttackTools) or ProcessCommandLine has_any ("impacket-", "ysoserial", "jwt_tool");
let ByTree = Tools
    | extend Via = case(
        InitiatingProcessCommandLine has "shell-snapshots" or InitiatingProcessCommandLine has "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT", "Claude Code shell",
        replace_string(tolower(InitiatingProcessFileName), ".exe", "") in (AgentBinaries), strcat(InitiatingProcessFileName, " (parent)"),
        replace_string(tolower(InitiatingProcessParentFileName), ".exe", "") in (AgentBinaries), strcat(InitiatingProcessParentFileName, " (grandparent)"),
        "")
    | where isnotempty(Via)
    | extend AgentCmd = InitiatingProcessCommandLine;
let Agents = DeviceProcessEvents
    | where TimeGenerated > ago(LookbackWindow)
    | where ProcessCommandLine matches regex AgentCmdLine
    | project DeviceId, AgentPid = ProcessId, AgentTime = TimeGenerated, AgentCmd = ProcessCommandLine;
let ByAgentProcess = Tools
    | join kind=inner Agents on DeviceId
    | where TimeGenerated between (AgentTime .. (AgentTime + 7d))
    | where InitiatingProcessParentId == AgentPid or InitiatingProcessId == AgentPid
    | extend Via = "Agent command line";
union ByTree, ByAgentProcess
| summarize Tools = make_set(FileName, 20),
            Commands = make_set(substring(ProcessCommandLine, 0, 200), 15),
            Via = make_set(Via, 5),
            AgentCmds = make_set(substring(AgentCmd, 0, 300), 5),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
         by DeviceName, AccountName
| extend AutoApproveFlag = tostring(AgentCmds) matches regex AutoApprove
| extend SevRank = case(AutoApproveFlag, 1, array_length(Tools) >= 3, 2, 3)
| extend Severity = case(SevRank == 1, "🔴 Critical", SevRank == 2, "🟠 High", "🟡 Medium")
| sort by SevRank asc, LastSeen desc
| project FirstSeen, Severity, DeviceName, AccountName, AutoApproveFlag, Via, Tools, Commands, AgentCmds, LastSeen
```

</details>
