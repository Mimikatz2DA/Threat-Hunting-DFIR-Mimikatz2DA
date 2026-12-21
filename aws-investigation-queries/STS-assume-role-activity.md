# STS Assumed Role Activity

**Author:** Dominic Dal Cerro 
**Last Updated:** 2026-12-20 
**Platform:** AWS

---

## Description
Detects the use of AWS STS AssumeRole (and related) API calls. Useful for identifying privilege escalation, lateral movement, and the use of temporary credentials.

## MITRE ATT&CK Mapping
- Tactic: Privilege Escalation / Lateral Movement
- Technique: Valid Accounts: Cloud Accounts
- Technique ID: T1078.004

## Data Source
- Primary table(s): AWSCloudTrail
- Required logs: AWS Cloud Trail API Logs

## Query

```kql
// ============================================================
// AWS STS ASSUMED ROLE ACTIVITY
// Configurable Targets | OR-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let TargetRoles = dynamic([]);               // Optional: filter by role ARN

// VALIDATE WHETHER SCOPE FILTERING IS ENABLED
let HasTargets =
    array_length(TargetIPs) > 0
    or array_length(TargetAccounts) > 0
    or array_length(TargetUsers) > 0
    or array_length(TargetIdentityArns) > 0
    or array_length(TargetAccessKeys) > 0
    or array_length(TargetRoles) > 0;

// STS ASSUME ROLE INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "sts.amazonaws.com"
| where EventName in (
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity"
)
| extend
    SourceIP          = tostring(SourceIpAddress),
    AWSAccountId      = tostring(RecipientAccountId),
    Username          = tostring(UserIdentityUserName),
    UserArn           = tostring(UserIdentityArn),
    AccessKey         = tostring(UserIdentityAccessKeyId),
    RequestedRole     = tostring(parse_json(RequestParameters).roleArn),
    RoleSessionName   = tostring(parse_json(RequestParameters).roleSessionName)
| where HasTargets == false or
    (
        (array_length(TargetIPs) > 0 and SourceIP in (TargetIPs))
        or (array_length(TargetAccounts) > 0 and AWSAccountId in (TargetAccounts))
        or (array_length(TargetUsers) > 0 and Username in~ (TargetUsers))
        or (array_length(TargetIdentityArns) > 0 and UserArn in~ (TargetIdentityArns))
        or (array_length(TargetAccessKeys) > 0 and AccessKey in (TargetAccessKeys))
        or (array_length(TargetRoles) > 0 and RequestedRole in~ (TargetRoles))
    )
| extend TimeGenerated = strcat(
    format_datetime(TimeGenerated, "yyyy-MM-dd"),
    "T",
    format_datetime(TimeGenerated, "HH:mm:ss.fffffff"),
    "Z"
)
| project
    TimeGenerated,
    EventName,
    UserArn,
    Username,
    AccessKey,
    RequestedRole,
    RoleSessionName,
    SourceIP,
    UserAgent,
    AWSAccountId,
    ErrorCode,
    AwsEventId
| order by TimeGenerated desc
```
