# 🪝 AWS Cognito Sign-Up Abuse

**Finds automated sign-ups against Cognito user pools and the discovery sweep a Cognito-issued identity runs afterwards.**

---

## 🎯 Purpose

Apps that allow self sign-up through Amazon Cognito hand out AWS credentials (through identity pools) to anyone who registers. Agents abuse this to get a foothold without stealing anything: script the sign-up, take the temporary credentials, then try every discovery call to see what the authenticated role can reach.

ARTEX sessions Datadog reviewed also opened with unauthenticated S3 reads. Those show up in S3 data events with an identity type of `AWSAccount` and an account ID of `anonymous`.

Only relevant if you use Cognito user pools or identity pools.

---

## 🔍 Detection logic

| Signal | Logic |
| --- | --- |
| 🧾 Sign-up burst | 30+ `SignUp`, `InitiateAuth`, `ForgotPassword`, `ResendConfirmationCode` or `RespondToAuthChallenge` calls from one address in an hour |
| 🔭 Denied discovery | A `CognitoIdentityCredentials` session getting denied on 8+ different actions in an hour |

---

## 🔍 KQL

<details>
<summary>📜 Show KQL (23 lines)</summary>

```kql
let Lookback = 30d;
union isfuzzy=true
    (AWSCloudTrail
        | where TimeGenerated > ago(Lookback)
        | where EventSource == "cognito-idp.amazonaws.com"
        | where EventName in ("SignUp", "InitiateAuth", "ForgotPassword", "ResendConfirmationCode", "RespondToAuthChallenge")
        | summarize Calls = count(), Errors = countif(isnotempty(ErrorCode)), Events = make_set(EventName),
                    Agents = make_set(UserAgent, 10), Start = min(TimeGenerated)
                 by SourceIpAddress, Hour = bin(TimeGenerated, 1h)
        | where Calls >= 30
        | project Start, Signal = "🧾 Sign-up burst", SourceIpAddress, Identity = "", Calls, Errors,
                  Detail = Events, Agents),
    (AWSCloudTrail
        | where TimeGenerated > ago(Lookback)
        | where UserIdentityArn has "CognitoIdentityCredentials"
        | where ErrorCode has "AccessDenied" or ErrorCode has "Unauthorized"
        | summarize Calls = count(), Actions = dcount(EventName), Detail = make_set(EventName, 25),
                    Agents = make_set(UserAgent, 5), Start = min(TimeGenerated)
                 by UserIdentityArn, SourceIpAddress, Hour = bin(TimeGenerated, 1h)
        | where Actions >= 8
        | project Start, Signal = "🔭 Denied discovery", SourceIpAddress, Identity = UserIdentityArn, Calls,
                  Errors = Calls, Detail, Agents)
| sort by Start desc
```

</details>

---

## 🛠️ Tuning

- Marketing launches and load tests produce sign-up bursts. Check `Agents`: browsers and your mobile app look different from Python or Go HTTP clients.
- A sign-up burst and a denied-discovery sweep from the same address is the strong combination. Filter `SourceIpAddress` to one value to see both.
- To catch the anonymous S3 reads, enable S3 data events on buckets with public or website access and look for `UserIdentityType == "AWSAccount"` with `UserIdentityAccountId == "anonymous"`.
