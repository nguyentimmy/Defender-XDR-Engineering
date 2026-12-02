# 🧠 AI Agent CLI Running Attack Tools

**Rule 17 of 17** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** Medium

> **Catches:** Scanners and exploit tools started by Claude Code, Codex, Qwen Code, Kimi or opencode

---

From panel 25. A scanner, Kerberos or SMB attack tool or exploit kit started by an AI agent CLI: Claude Code (through its `shell-snapshots` shell), Codex, Qwen Code, Kimi CLI, opencode or Hermes. Rule 1 needs LLM network traffic in the same hour; this rule finds the agent from the process tree, so it still fires when `RemoteUrl` is empty.

<details>
<summary>📜 Show KQL (24 lines)</summary>

```kql
let AttackTools = dynamic(["nmap", "naabu", "masscan", "nuclei", "katana", "dalfox", "ffuf", "gobuster", "feroxbuster",
    "dirsearch", "nikto", "sqlmap", "wpscan", "hydra", "medusa", "kerbrute", "netexec", "nxc", "crackmapexec",
    "bloodyad", "coercer", "enum4linux-ng", "chisel", "pwncat", "pwncat-cs", "evil-winrm", "responder",
    "cloudfox", "msfconsole", "searchsploit", "hashcat"]);
let AgentBinaries = dynamic(["claude", "codex", "qwen", "kimi", "opencode", "hermes"]);
let AgentCmd = @"(?i)(@anthropic-ai[/\\]claude-code|@qwen-code[/\\]|@openai[/\\]codex|kimi[-_]cli|opencode-ai)";
let AutoApprove = @"(--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\s--yolo\b|\s--auto-approve\b|--approval-mode[\s=]+yolo)";
let ExcludedDevices = dynamic([]);   // approved pentest / red team hosts
DeviceProcessEvents
| where Timestamp > ago(1h)
| extend Tool = replace_string(tolower(FileName), ".exe", "")
| where Tool in (AttackTools) or ProcessCommandLine has_any ("impacket-", "ysoserial", "jwt_tool")
| extend Parent = replace_string(tolower(InitiatingProcessFileName), ".exe", ""),
         Grandparent = replace_string(tolower(InitiatingProcessParentFileName), ".exe", "")
| extend Agent = case(
    InitiatingProcessCommandLine has "shell-snapshots" or InitiatingProcessCommandLine has "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT", "Claude Code shell",
    Parent in (AgentBinaries) or InitiatingProcessCommandLine matches regex AgentCmd, strcat(InitiatingProcessFileName, " (parent)"),
    Grandparent in (AgentBinaries), strcat(InitiatingProcessParentFileName, " (grandparent)"),
    "")
| where isnotempty(Agent)
| where DeviceName !in~ (ExcludedDevices)
| extend AutoApproveFlag = InitiatingProcessCommandLine matches regex AutoApprove
| project Timestamp, DeviceId, DeviceName, ReportId, AccountName, AccountUpn = InitiatingProcessAccountUpn,
          Agent, AutoApproveFlag, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | AI - Agent CLI Running Attack Tools |
| 🟡 Severity | Medium |
| 🏷️ Category | Execution |
| ⏱️ Frequency | Every hour |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | None until tuned |

**🛠️ Tuning**

- Security staff using Claude Code or Codex for authorized testing will match. Add their hosts to `ExcludedDevices`.
- npm-installed agents (Qwen Code, some Claude Code installs) run as `node`, so the grandparent check can miss them. Panel 25 also finds the agent by its command line and catches those.

---

## 🧪 Lab Testing

On Kali: `mkdir -p ~/.claude/shell-snapshots && touch ~/.claude/shell-snapshots/test.sh && zsh -c 'source ~/.claude/shell-snapshots/test.sh; nmap -sn 127.0.0.1'`. That mimics how Claude Code launches commands.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
