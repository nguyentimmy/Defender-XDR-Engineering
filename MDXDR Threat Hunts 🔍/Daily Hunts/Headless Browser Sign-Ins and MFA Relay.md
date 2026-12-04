# 🎭 Headless Browser Sign-Ins and MFA Relay

**Finds sign-ins from headless browsers, and the tell-tale pause when an AI agent hands an MFA prompt to a person and waits for the code.**

---

## 🎯 Purpose

AI attack agents like ARTEX sign in to web apps by driving a headless browser (Playwright with headless Chromium), whose user agent says `HeadlessChrome` unless the operator changes it. When the agent hits a captcha, email code or MFA prompt, it pauses and asks its operator, who types the answer in. In Entra ID that reads as an **MFA challenge from a headless or scripted client, a silence of 1 to 15 minutes, then a successful sign-in from the same address**.

**Suspicious User Agent Sign-Ins** already covers scripted HTTP clients like `python-requests` and `Go-http-client`. This hunt adds headless browsers and the relay pause, which still shows up even if the operator sets a normal browser user agent for the final sign-in.

---

## 🚨 The key signals

| Signal | Meaning |
| --- | --- |
| 🔐 MFA relayed after a pause | 🔴 An MFA prompt from a headless or scripted client, then success from the same IP 1 to 15 minutes later. Someone passed the MFA step for the agent |
| 🤖 Headless browser signed in | 🟠 A headless browser got in. Check whether it's your own automation |
| 🤖 Headless browser attempts only | 🟡 Tried and failed |

---

## 🔍 Detection logic

| Step | Logic |
| --- | --- |
| 1️⃣ | Union `SigninLogs` and `AADNonInteractiveUserSignInLogs` |
| 2️⃣ | **Part 1:** every sign-in from a headless browser (`HeadlessChrome`, Playwright, Puppeteer, PhantomJS, Selenium) grouped by user, IP and user agent |
| 3️⃣ | **Part 2:** MFA interrupts (`50074`, `50076`, `50079`, `500121`) from a headless or scripted client, joined to a success for the same user and IP |
| 4️⃣ | Keep pairs where the success came 1 to 15 minutes after the interrupt |
| 5️⃣ | Score and rank |

Tunable: `LookbackTime` (7 days), `AllowedIPs`, `MinPauseMin` (1), `MaxPauseMin` (15).

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (50 lines)</summary>

```kql
let LookbackTime = 7d;
let MinPauseMin = 1;
let MaxPauseMin = 15;
let AllowedIPs = dynamic([]);   // corporate egress, approved automation and testing IPs
let HeadlessAgents = dynamic(["headlesschrome", "playwright", "puppeteer", "phantomjs", "selenium"]);
let ScriptedAgents = dynamic(["go-http-client", "python-requests", "python-httpx", "aiohttp", "curl", "node-fetch", "axios", "spa-api-recon", "norma"]);
let MfaInterrupt = dynamic(["50074", "50076", "50079", "500121"]);
let SignIns = materialize(union isfuzzy=true
    (SigninLogs
        | where TimeGenerated > ago(LookbackTime)
        | extend Country = tostring(LocationDetails.countryOrRegion)),
    (AADNonInteractiveUserSignInLogs
        | where TimeGenerated > ago(LookbackTime)
        | extend Country = tostring(parse_json(LocationDetails).countryOrRegion))
    | where IPAddress !in (AllowedIPs)
    | extend Agent = tolower(UserAgent), ResultType = tostring(ResultType)
    | project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, Agent, ResultType, AppDisplayName, Country);
// Part 1: headless browsers signing in
let Headless = SignIns
    | where Agent has_any (HeadlessAgents)
    | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Attempts = count(),
                Successes = countif(ResultType == "0"), Results = make_set(ResultType, 10),
                Apps = make_set(AppDisplayName, 10), Countries = make_set(Country, 5)
             by UserPrincipalName, IPAddress, UserAgent
    | extend Signal = iff(Successes > 0, "🤖 Headless browser signed in", "🤖 Headless browser attempts only"),
             ShortestPauseMin = long(null);
// Part 2: MFA interrupt from a headless or scripted client, then success from the same user and IP after a pause
let Interrupts = SignIns
    | where ResultType in (MfaInterrupt)
    | where Agent has_any (HeadlessAgents) or Agent has_any (ScriptedAgents)
    | project InterruptTime = TimeGenerated, UserPrincipalName, IPAddress, InterruptUA = UserAgent;
let Relay = Interrupts
    | join kind=inner (SignIns
        | where ResultType == "0"
        | project SuccessTime = TimeGenerated, UserPrincipalName, IPAddress, SuccessApp = AppDisplayName, Country)
        on UserPrincipalName, IPAddress
    | extend PauseMin = datetime_diff("minute", SuccessTime, InterruptTime)
    | where PauseMin between (MinPauseMin .. MaxPauseMin)
    | summarize FirstSeen = min(InterruptTime), LastSeen = max(SuccessTime), Attempts = count(),
                Successes = dcount(SuccessTime), Results = make_set(strcat("paused ", PauseMin, " min"), 10),
                Apps = make_set(SuccessApp, 10), Countries = make_set(Country, 5), ShortestPauseMin = min(PauseMin)
             by UserPrincipalName, IPAddress, UserAgent = InterruptUA
    | extend Signal = "🔐 MFA relayed after a pause";
union Headless, Relay
| extend RiskScore = case(Signal has "relayed", 10, Signal has "signed in", 7, 4)
                   + iff(array_length(Countries) > 1, 1, 0)
| extend Severity = case(RiskScore >= 10, "🔴 Critical", RiskScore >= 7, "🟠 High", "🟡 Medium")
| sort by RiskScore desc, LastSeen desc
| project FirstSeen, LastSeen, Severity, RiskScore, Signal, UserPrincipalName, IPAddress, UserAgent,
          Attempts, Successes, ShortestPauseMin, Results, Apps, Countries
```

</details>

---

## 📋 What the columns tell you

| Column | Use it for |
| --- | --- |
| `Signal` | Which part found it: the relay pause or a headless browser |
| `UserPrincipalName`, `IPAddress` | The account to contain and the address to block |
| `ShortestPauseMin` | How long the agent waited for the MFA answer. ARTEX's approval gate waits up to 5 minutes |
| `Results` | Result codes for headless attempts, or each pause length for relays |
| `Apps` | What the agent signed in to |

---

## 🛠️ Tuning

- Your own UI tests, monitoring probes or RPA bots may run headless browsers against Entra ID. Add their IPs to `AllowedIPs`.
- A real user whose scripted tool hit MFA, then signed in from a browser on the same machine a few minutes later, will match Part 2. Ask the user. If it's routine, allowlist the IP.
- `curl` and `axios` are broad. If Part 2 is noisy, remove them from `ScriptedAgents` and keep the rest.

---

## 🚑 Response

1. **🔴 MFA relayed:** treat the account as compromised. Revoke sessions (`Revoke-MgUserSignInSession`), reset the password, review MFA methods, then open the user in the **User Investigation** dashboard.
2. **🟠 Headless sign-in:** confirm it's your automation. If not, contain the account the same way.
3. Block the IP with a Conditional Access named location.

> ⚠️ This hunt doesn't replace alert triage. Alerts and incidents should still be investigated for deeper analysis.

---

Adapted from [ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT).
