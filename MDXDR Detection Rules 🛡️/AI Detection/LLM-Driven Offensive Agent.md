# 🤖 LLM-Driven Offensive Agent

**Rule 1 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Sentinel · **Severity:** High / Medium

> **Catches:** A host making unsanctioned LLM API calls and running offensive tools

---

The main signature of an autonomous attack tool like ARTEX running on one of your hosts: a non-browser process calls an LLM API, and the same host runs offensive tooling.

<details>
<summary>📜 Show KQL (47 lines)</summary>

```kql
let Window = 3h;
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
let ExcludedDevices = dynamic([]);   // approved pentest / red team hosts
let LLMHosts = DeviceNetworkEvents
    | where TimeGenerated > ago(Window)
    | where ActionType in ("ConnectionSuccess", "ConnectionRequest")   // Linux logs outbound as ConnectionRequest
    | where RemoteUrl has_any (LLMDomains) or ipv4_is_in_range(RemoteIP, "160.79.104.0/23")
    | where InitiatingProcessFileName !in~ (SanctionedProcs)
    | summarize LLMCalls = count(),
                LLMProcesses = make_set(InitiatingProcessFileName, 10),
                LLMDestinations = make_set(coalesce(RemoteUrl, RemoteIP), 10),
                LLMFirstSeen = min(TimeGenerated),
                LLMLastSeen = max(TimeGenerated)
             by DeviceId, DeviceName;
let ToolHosts = DeviceProcessEvents
    | where TimeGenerated > ago(Window)
    | where FileName in~ (Tools)
        or (FileName startswith "python" and ProcessCommandLine has "sqlmap")
    | summarize ToolRuns = count(),
                ToolsSeen = make_set(FileName, 20),
                SampleCmds = make_set(ProcessCommandLine, 5),
                Account = take_any(AccountName),
                ToolLastSeen = max(TimeGenerated)
             by DeviceId;
LLMHosts
| where DeviceName !in~ (ExcludedDevices)
| join kind=inner ToolHosts on DeviceId
| where max_of(LLMLastSeen, ToolLastSeen) > ago(1h)
| extend DistinctTools = array_length(ToolsSeen)
| extend Severity = iff(DistinctTools >= 3, "High", "Medium")
| project LLMFirstSeen, Severity, DeviceName, Account, LLMCalls, LLMProcesses, LLMDestinations,
          ToolRuns, DistinctTools, ToolsSeen, SampleCmds, LLMLastSeen, ToolLastSeen
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - LLM-Driven Offensive Agent |
| 🔴 Severity | High (overridden by the `Severity` column) |
| ⏱️ Run every / Lookup data from | 1 hour / 3 hours |
| 🎯 Alert threshold | Number of results > 0 |
| 🧾 Event grouping | Trigger an alert for each event |
| 🧩 Entities | Host: `HostName` = `DeviceName` · Account: `Name` = `Account` |
| 📋 Custom details | `LLMProcesses`, `LLMDestinations`, `ToolsSeen`, `ToolRuns`, `SampleCmds` |
| 🏷️ Alert name format | `LLM-driven offensive agent on {{DeviceName}}` |
| 🎚️ Severity column | `Severity` |
| 🗂️ Alert grouping | Group into one incident when **Host** matches, within 24 hours |

**🛠️ Tuning**
- Add approved pentest hosts to `ExcludedDevices`.
- Add your sanctioned AI apps to `SanctionedProcs`.
- On Linux, `RemoteUrl` is often empty, so only Anthropic's IP range (`160.79.104.0/23`) matches. Add other providers' IP ranges if you need them on Linux.
- Two tools trigger Medium; three or more trigger High.

---

## 🧪 Lab Testing

On Kali: `curl -s https://api.anthropic.com/v1/models -o /dev/null`, then run three of the fake tool binaries (`nuclei`, `httpx`, `ffuf`) within the same hour.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
