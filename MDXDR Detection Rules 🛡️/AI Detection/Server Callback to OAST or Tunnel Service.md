# 📞 Server Callback to OAST or Tunnel Service

**Rule 11 of 19** in the AI Detection set ([all rules](README.md)) · **Platform:** Defender · **Severity:** Medium

> **Catches:** A server reaching interactsh, webhook bins, DNS loggers, ngrok or Cloudflare tunnels

---

A server reached an out-of-band testing service (interactsh, Burp Collaborator, DNS loggers, webhook bins) or ran a tunnel client (ngrok, Cloudflare quick tunnels). Agents use callbacks to confirm an exploit worked, and tunnels to expose a console or C2.

<details>
<summary>📜 Show KQL (22 lines)</summary>

```kql
let Destinations = dynamic(["interact.sh", "oast.fun", "oast.live", "oast.me", "oast.online", "oast.pro", "oast.site",
    "oastify.com", "burpcollaborator.net", "dnslog.cn", "ceye.io", "requestrepo.com", "webhook.site", "requestbin.net", "pipedream.net",
    "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net", "localhost.run", "loca.lt", "bore.pub"]);
let Servers = DeviceInfo
    | where Timestamp > ago(7d)
    | summarize arg_max(Timestamp, DeviceType, OSPlatform) by DeviceId
    | where DeviceType == "Server" or OSPlatform startswith "WindowsServer"
    | distinct DeviceId;
union
    (DeviceNetworkEvents
        | where Timestamp > ago(1h)
        | where RemoteUrl has_any (Destinations)
        | project Timestamp, DeviceId, DeviceName, ReportId, Destination = RemoteUrl,
                  Process = InitiatingProcessFileName, CommandLine = InitiatingProcessCommandLine,
                  AccountUpn = InitiatingProcessAccountUpn),
    (DeviceProcessEvents
        | where Timestamp > ago(1h)
        | where FileName in~ ("ngrok", "ngrok.exe")
            or (FileName in~ ("cloudflared", "cloudflared.exe") and ProcessCommandLine has "tunnel")
        | project Timestamp, DeviceId, DeviceName, ReportId, Destination = "(tunnel client)",
                  Process = FileName, CommandLine = ProcessCommandLine, AccountUpn = InitiatingProcessAccountUpn)
| where DeviceId in (Servers)
```

</details>

| Setting | Value |
|---------|-------|
| 📛 Name | ARTEX - Server Callback to OAST or Tunnel Service |
| 🟡 Severity | Medium |
| 🏷️ Category | Command and control |
| ⏱️ Frequency | Every hour |
| 🧩 Impacted entities | Device: `DeviceId` · User: `AccountUpn` |
| ⚙️ Actions | None until tuned |

**🛠️ Tuning**

- Servers only. Developers use these services from workstations, so workstation hits stay in panel 21.
- If your organization uses Cloudflare Tunnel on purpose, the rule only catches quick tunnels and `cloudflared tunnel` launches. Exclude your managed tunnel servers by name.
- On Linux without network protection, `RemoteUrl` is often empty, so the network half may miss Linux servers. The tunnel-process half still works.

---

## 🧪 Lab Testing

Run `curl https://webhook.site/<any-id>`. The rule only fires on servers, so on your Windows 11 VM or Kali the hit shows in panel 21 but not as an alert. To test the alert, use a Windows Server VM or add the device to the `Servers` list.

Events take up to about 15 minutes to arrive. Run each query by hand first, then wait for the next scheduled run.

---

See **Creating the Rules** in the [folder README](README.md) for how to add it in Sentinel or Defender.
