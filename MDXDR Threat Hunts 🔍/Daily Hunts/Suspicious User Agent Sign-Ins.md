# 🕵️ Suspicious User Agent Sign-Ins

**Finds sign-in attempts from scripted HTTP clients and other unusual user agents, the way password sprays and credential-stuffing tools hit Outlook Web, Office Home and other Microsoft 365 apps.**

---

## 🎯 Purpose

Real users sign in from browsers, Office apps and mobile apps. Spray and stuffing tools sign in from code: `Go-http-client`, `python-requests`, `axios`, `okhttp`, `curl`, legacy ROPC (`BAV2ROPC`) and tools like AzureHound or ROADtools. They usually target apps that accept a username and password directly, such as **Outlook Web App**, **OfficeHome** and **Exchange Online**.

This hunt pulls every sign-in (interactive and non-interactive) made with one of those clients, an empty user agent, or a non-browser user agent almost nobody in the tenant uses. It groups them by **source IP and user agent** and answers the question that decides severity: **did any attempt get past the password?**

---

## 🚨 The key signals

| Outcome | Meaning |
| --- | --- |
| ✅ Success | 🔴 The attacker is signed in. Revoke sessions and reset the password now |
| 🔐 Password valid, stopped by MFA or Conditional Access | 🟠 The password is known. Reset it even though the sign-in was blocked |
| 👥 5+ users from one IP | 🟠 Password spray across the tenant |
| ❌ Failures only | 🟡 Attempted. Block the IP and watch the targeted users |

Password-valid result codes: `50074`, `50076`, `50079`, `50072` (MFA required) and `53000` to `53003` (blocked by Conditional Access). Entra only returns these after the password checked out.

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | Union `SigninLogs` and `AADNonInteractiveUserSignInLogs` |
| 2️⃣ | Classify the user agent: **Scripted client** (known HTTP libraries and attack tools), **Empty**, or **Rare** (not a browser, Office or mobile app, and used by 3 or fewer users in 14 days) |
| 3️⃣ | Drop allowlisted IPs and user agents |
| 4️⃣ | Group by source IP and user agent |
| 5️⃣ | Count successes, password-valid results, lockouts and bad passwords, and list the targeted users and apps |
| 6️⃣ | Flag Tor exit nodes and legacy authentication |
| 7️⃣ | Score and rank |

Tunable: `Lookback` (1 day), `RareUserCount` (3), `AllowedIPs`, `AllowedAgents`.

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (77 lines)</summary>

```kql
let Lookback = 1d;
let RareUserCount = 3;
let AllowedIPs = dynamic([]);      // corporate egress, known automation and scanner IPs
let AllowedAgents = dynamic([]);   // approved automation user agents (exact or partial match)
let ScriptedAgents = dynamic([
    "go-http-client", "python-requests", "python-urllib", "python/", "aiohttp", "httpx", "curl/", "wget",
    "axios", "node-fetch", "undici", "okhttp", "java/", "apache-httpclient", "libwww-perl", "ruby", "fasthttp",
    "colly", "scrapy", "postmanruntime", "insomnia", "httpie", "dart:io", "winhttp", "powershell",
    "bav2ropc", "azurehound", "roadtools", "aadinternals", "msspray", "trevorspray", "o365spray", "zgrab", "nuclei"]);
let KnownGood = dynamic(["mozilla/5.0 (", "microsoft office", "microsoft outlook", "outlook-", "onedrive", "teams",
    "windows-azuread-authentication-provider", "msal", "microsoft authentication library", "dalvik/", "cfnetwork",
    "microsoft.", "mail/", "ios/", "android/"]);
let PasswordValid = dynamic(["50074", "50076", "50079", "50072", "53000", "53001", "53002", "53003"]);
let TorExits = materialize(
    externaldata(Indicator:string) [@"https://check.torproject.org/torbulkexitlist"] with (format="txt")
    | where Indicator matches regex @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
    | distinct Indicator);
let Signins = materialize(union isfuzzy=true
    (SigninLogs
        | where TimeGenerated > ago(14d)
        | extend Country = tostring(LocationDetails.countryOrRegion), City = tostring(LocationDetails.city),
                 SignInType = "Interactive"),
    (AADNonInteractiveUserSignInLogs
        | where TimeGenerated > ago(14d)
        | extend Loc = parse_json(LocationDetails)
        | extend Country = tostring(Loc.countryOrRegion), City = tostring(Loc.city), SignInType = "Non-interactive")
    | project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, AppDisplayName, ResourceDisplayName,
              ResultType = tostring(ResultType), ResultDescription, ClientAppUsed, Country, City,
              ASN = tostring(AutonomousSystemNumber), Risk = tostring(RiskLevelDuringSignIn), SignInType);
let RareAgents = Signins
    | summarize AgentUsers = dcount(UserPrincipalName) by UserAgent
    | where AgentUsers <= RareUserCount;
Signins
| where TimeGenerated > ago(Lookback)
| where IPAddress !in (AllowedIPs)
| where not(UserAgent has_any (AllowedAgents))
| extend Agent = tolower(UserAgent)
| join kind=leftouter (RareAgents) on UserAgent
| extend AgentType = case(
    isempty(UserAgent), "Empty user agent",
    Agent has_any (ScriptedAgents), "Scripted client",
    isnotnull(AgentUsers) and not(Agent has_any (KnownGood)), "Rare user agent",
    "")
| where isnotempty(AgentType)
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Attempts = count(),
            Users = dcount(UserPrincipalName), TargetedUsers = make_set(UserPrincipalName, 25),
            Successes = countif(ResultType == "0"),
            SignedInUsers = make_set_if(UserPrincipalName, ResultType == "0", 10),
            PasswordValidHits = countif(ResultType in (PasswordValid)),
            PasswordValidUsers = make_set_if(UserPrincipalName, ResultType in (PasswordValid), 10),
            BadPassword = countif(ResultType == "50126"), Lockouts = countif(ResultType == "50053"),
            Apps = make_set(AppDisplayName, 10), Resources = make_set(ResourceDisplayName, 10),
            FailureReasons = make_set_if(ResultDescription, ResultType != "0", 5),
            ClientApps = make_set(ClientAppUsed, 5), SignInTypes = make_set(SignInType, 2),
            Countries = make_set(Country, 5), Cities = make_set(City, 5), ASN = take_any(ASN),
            HighRisk = countif(Risk in ("high", "medium"))
         by IPAddress, UserAgent, AgentType
| extend IsTor = IPAddress in (TorExits),
         LegacyAuth = array_length(set_difference(ClientApps, dynamic(["Browser", "Mobile Apps and Desktop clients", ""]))) > 0
| extend RiskScore = 3
                   + iff(Successes > 0, 6, 0)
                   + iff(PasswordValidHits > 0, 4, 0)
                   + iff(Users >= 5, 3, 0)
                   + iff(IsTor, 3, 0)
                   + iff(LegacyAuth, 2, 0)
                   + iff(HighRisk > 0, 2, 0)
                   + iff(Lockouts > 0, 1, 0)
| extend Severity = case(
    Successes > 0, "🔴 Critical - Signed in",
    PasswordValidHits > 0, "🟠 High - Password valid, stopped by MFA or CA",
    Users >= 5, "🟠 High - Spray across 5+ users",
    IsTor, "🟠 High - Tor exit node",
    "🟡 Medium - Failed attempts")
| sort by RiskScore desc, Users desc, Attempts desc
| project FirstSeen, LastSeen, Severity, RiskScore, IPAddress, ASN, Countries, Cities, IsTor,
          UserAgent, AgentType, Attempts, Users, Successes, SignedInUsers, PasswordValidHits, PasswordValidUsers,
          BadPassword, Lockouts, TargetedUsers, Apps, Resources, ClientApps, LegacyAuth, SignInTypes, FailureReasons
```

</details>

---

## 📋 What the columns tell you

| Column | Use it for |
| --- | --- |
| `IPAddress`, `ASN`, `Countries`, `Cities` | Blocking and attribution. Hosting ASNs (DigitalOcean, OVH, Hetzner, AWS, Azure) and residential proxy ranges are typical for sprays |
| `UserAgent`, `AgentType` | Which tool. `Go-http-client` and `BAV2ROPC` are the classic spray signatures |
| `SignedInUsers` | Accounts to contain first: revoke sessions, reset password, check MFA methods and inbox rules |
| `PasswordValidUsers` | Passwords the attacker already has. Reset them even though the sign-in was blocked |
| `TargetedUsers`, `Users` | Scope of the spray. Several IPs hitting the same list means one campaign |
| `Apps`, `Resources` | What they went after: Outlook Web App, OfficeHome, Exchange Online, Azure PowerShell |
| `LegacyAuth`, `ClientApps` | Legacy protocols (IMAP, POP, SMTP, Exchange ActiveSync, Other clients) skip MFA. Block them with Conditional Access |

---

## 🛠️ Tuning

- Add your corporate egress and known automation IPs to `AllowedIPs`, and approved service user agents (backup tools, monitoring, Graph scripts) to `AllowedAgents`.
- `powershell` catches admins using Exchange Online or Graph PowerShell interactively. If that's noisy, move it out of `ScriptedAgents` and rely on the rare-agent check.
- Raise `Lookback` to `7d` for a weekly sweep. The rare-agent baseline always uses 14 days.
- If the Tor feed can't be reached from your workspace, the `IsTor` column is just `false`.

---

## 🚑 Response

1. **🔴 Signed in:** revoke sessions (`Revoke-MgUserSignInSession`), reset the password, review MFA methods, inbox rules and OAuth app consents, then check the user in the **User Investigation** dashboard.
2. **🟠 Password valid:** reset the password and confirm the user has phishing-resistant MFA.
3. **Spray IPs:** add them to a named location blocked by Conditional Access, or to your firewall or WAF.
4. **Legacy auth hits:** block legacy authentication tenant-wide with Conditional Access if it isn't already.

> ⚠️ This hunt doesn't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.
