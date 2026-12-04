# 🔑 LLM API Key Harvesting

**Rule 8 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** High

> **Catches:** Searches for LLM API keys, `.env` sweeps, or AI credential files read or copied

---

From panel 15. Searching for LLM API keys, sweeping a disk for `.env` files, or reading, copying or uploading Claude, Codex or Copilot credential files.

<details>
<summary>📜 Show KQL (25 lines)</summary>

```kql
let KeyPrefixes = @"sk-(ant|proj|or)-";
let KeyNames = dynamic([
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "AZURE_OPENAI_API_KEY",
    "AZURE_OPENAI_KEY", "OPENROUTER_API_KEY", "DEEPSEEK_API_KEY", "XAI_API_KEY", "GROQ_API_KEY",
    "MISTRAL_API_KEY", "COHERE_API_KEY"]);
let SearchTools = dynamic(["grep", "egrep", "rg", "ag", "ack", "findstr.exe", "strings", "awk"]);
let AiCredFiles = @"(?i)\.claude[\\/]\.credentials\.json|\.codex[\\/]auth\.json|github-copilot[\\/](hosts|apps)\.json";
let ReadTools = dynamic(["cat", "cp", "scp", "tar", "zip", "base64", "curl", "wget", "xxd",
    "type", "copy", "xcopy", "robocopy", "certutil.exe", "powershell.exe", "pwsh.exe", "pwsh"]);
let ExcludedAccounts = dynamic([]);   // approved secret-scanning service accounts
DeviceProcessEvents
| where Timestamp > ago(1h)
| where AccountName !in~ (ExcludedAccounts)
| extend Cmd = ProcessCommandLine, Proc = tolower(FileName)
| extend HasKey = Cmd has_any (KeyNames) or Cmd matches regex KeyPrefixes
| extend Pattern = case(
    Proc in~ (ReadTools) and Cmd matches regex AiCredFiles, "AI credential file access",
    Proc in~ (SearchTools) and HasKey, "Key search",
    Proc in~ ("powershell.exe", "pwsh.exe", "pwsh") and Cmd has "Select-String" and HasKey, "Key search",
    Proc in~ ("find", "fd") and Cmd matches regex @"-name\s+['""]?\*?\.env\b", "Env file sweep",
    Cmd has_any ("Get-ChildItem", "gci") and Cmd has "Recurse" and Cmd contains ".env", "Env file sweep",
    "")
| where isnotempty(Pattern)
| project Timestamp, DeviceId, DeviceName, ReportId, Pattern, AccountName, AccountUpn = InitiatingProcessAccountUpn,
          FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - LLM API Key Harvesting |
| 🔴 Severity | High |
| 🏷️ Category | Credential access |
| ⏱️ Frequency | Every hour (the query uses `extend` and `case`, which near-real-time rules may not support) |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | Optional: collect investigation package |

**📋 Response:** rotate every LLM API key and AI tool login on the device, check the provider's usage dashboard for spend or requests you don't recognize, and look for outbound connections from the same process.

> Secret scanners (trufflehog, gitleaks) are left out of this rule because security teams run them routinely. They still show in panel 15.

---

## 🧪 Lab Testing

On Kali: `grep -r "ANTHROPIC_API_KEY" ~ 2>/dev/null` and `find / -name "*.env" 2>/dev/null`. Neither needs a real key.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
