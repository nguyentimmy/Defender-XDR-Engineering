# 🚨 AI Agent & ARTEX Detection Rules

Twenty-two detection rules for autonomous AI attack agents like ARTEX, its forks (ScopeWeaver, AntiFox, Guanlan SEC and others), other agentic frameworks (Cairn, CyberStrikeAI, PentAGI, Hermes, HexStrike, Strix) and the steps their operators take. Ten run as Microsoft Sentinel scheduled analytic rules and twelve as Defender custom detections. They pair with the **AI & Autonomous Threats** workbook.

| # | Rule | Platform | Severity | Catches |
|---|------|----------|----------|---------|
| 1 | [🤖 LLM-Driven Offensive Agent](LLM-Driven%20Offensive%20Agent.md) | Sentinel | High / Medium | A host making unsanctioned LLM API calls and running offensive tools |
| 2 | [🔗 Recon to Sign-In](Recon%20to%20Sign-In.md) | Sentinel | High / Medium | An IP that probed sensitive web paths, then signed in to Entra ID |
| 3 | [🔓 Sensitive File Served](Sensitive%20File%20Served.md) | Sentinel | High | A web server returning `.env`, `.git`, keys or configs with a 2xx |
| 4 | [🎯 ARTEX Indicator Hit](ARTEX%20Indicator%20Hit.md) | Sentinel | High | ARTEX user agents, probe markers, host artifacts, hashes and toolkit domains |
| 5 | [👑 App Granted Itself Access](App%20Granted%20Itself%20Access.md) | Sentinel | High | An app assigning itself a role or adding its own credential |
| 6 | [🗝️ Service Principal Secret Guessed](Service%20Principal%20Secret%20Guessed.md) | Sentinel | High | Repeated bad client secrets, then a successful sign-in from the same IP |
| 7 | [🔌 MCP Config Written by a Script](MCP%20Config%20Written%20by%20a%20Script.md) | Defender | Medium | An AI app's MCP config changed by a shell or script |
| 8 | [🔑 LLM API Key Harvesting](LLM%20API%20Key%20Harvesting.md) | Defender | High | Searches for LLM API keys, `.env` sweeps, or AI credential files read or copied |
| 9 | [🐳 Offensive AI or C2 Container](Offensive%20AI%20or%20C2%20Container.md) | Defender | High | Docker pulling or running an offensive AI agent or C2 framework |
| 10 | [🐚 Web or Database Service Spawned a Shell](Web%20or%20Database%20Service%20Spawned%20a%20Shell.md) | Defender | High | IIS, Apache, nginx, Tomcat or SQL Server starting a shell or download tool |
| 11 | [📞 Server Callback to OAST or Tunnel Service](Server%20Callback%20to%20OAST%20or%20Tunnel%20Service.md) | Defender | Medium | A server reaching interactsh, webhook bins, DNS loggers, ngrok or Cloudflare tunnels |
| 12 | [🖥️ ARTEX Console Listening](ARTEX%20Console%20Listening.md) | Defender | High | A process listening on ARTEX console ports, or the backdoored console binary |
| 13 | [📦 ARTEX Install or Setup](ARTEX%20Install%20or%20Setup.md) | Defender | High | Cloning, installing or bringing up ARTEX or a renamed fork |
| 14 | [🔁 Server Calls Back to Its Prober](Server%20Calls%20Back%20to%20Its%20Prober.md) | Sentinel | High | A server connecting out to the IP that was probing your web apps |
| 15 | [🎫 Kerberos Enumeration or Logon Fan-Out](Kerberos%20Enumeration%20or%20Logon%20Fan-Out.md) | Sentinel | High / Medium | kerbrute enumeration or spraying, and network logons to many hosts from one IP |
| 16 | [🌐 AI Framework IOC Hit](AI%20Framework%20IOC%20Hit.md) | Sentinel | High / Medium | IPs, domains, hashes and user agents for seven agentic attack frameworks |
| 17 | [🧠 AI Agent CLI Running Attack Tools](AI%20Agent%20CLI%20Running%20Attack%20Tools.md) | Defender | Medium | Scanners and exploit tools started by Claude Code, Codex, Qwen Code, Kimi or opencode |
| 18 | [🛰️ ARTEX Running on a Host](ARTEX%20Running%20on%20a%20Host.md) | Defender | High | ARTEX's command shim, recording proxy login, skill scripts or slow-scan flags on a host |
| 19 | [⏱️ Fixed-Rhythm Password Spray](Fixed-Rhythm%20Password%20Spray.md) | Sentinel | High / Medium | One IP failing sign-ins for many users at a steady, machine-timed pace |
| 20 | [🧬 ARTEX SerDia Supply Chain Payload](ARTEX%20SerDia%20Supply%20Chain%20Payload.md) | Defender | High | Payloads, Startup scripts, key-recovery DLLs and hashes from the ARTEX-linked SerDia updater attack |
| 21 | [🪝 Agent Settings or Hooks Tampering](Agent%20Settings%20or%20Hooks%20Tampering.md) | Defender | Medium | Claude Code, Gemini CLI, Cursor, VS Code or MCP settings written by another process |
| 22 | [🪱 AI Hulud Worm Activity](AI%20Hulud%20Worm%20Activity.md) | Defender | High | AI Hulud's `.github/setup.js` loader, `~/.cheopis` cache or infrastructure |

Each rule has its own file with the query, rule settings, tuning and lab testing steps.

---

## ☁️ Sentinel Scheduled Rules

Rules 1 to 6, 14 to 16 and 19 run as Microsoft Sentinel scheduled analytic rules.

---

## 🛡️ Defender Custom Detections

Rules 7 to 13, 17, 18 and 20 to 22 return one row per event, so they run as Defender custom detections: they alert faster than scheduled rules and can act on the device.

---

## 🧬 Cross-Framework Behavior Rules

Rules 14 to 17 and 19 catch behaviors shared by agentic attack frameworks (ARTEX, Cairn, CyberStrikeAI, PentAGI, Hermes, HexStrike, Strix), not just one tool. Rules 14 to 16 and 19 run as Sentinel scheduled rules and rule 17 as a Defender custom detection. They're adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections).

---

## 🛠️ Creating the Rules

**Sentinel rules (1 to 6, 14 to 16 and 19):** go to **Microsoft Sentinel > Analytics > Create > Scheduled query rule** (in the Defender portal: **Microsoft Sentinel > Configuration > Analytics**). Enter the name and severity from the rule's settings, paste the query, map entities, add custom details, the alert name format and (for rules 1, 2, 15, 16 and 19) the severity column, set the schedule and threshold, turn on incident creation and alert grouping, then **Review + create**.

**Defender custom detections (7 to 13, 17, 18 and 20 to 22):** in the Defender portal, go to **Hunting > Advanced hunting**, run the query, and select **Create detection rule**. Enter the name, severity, category and frequency, map the impacted entities, add any actions, set the scope (exclude pentest device groups), then **Submit**. If Defender won't accept **Continuous (NRT)** for a query, choose **Every hour**.
