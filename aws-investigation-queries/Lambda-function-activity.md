# Lambda Function Activity

**Author:** Dominic Dal Cerro 
**Last Updated:** 2026-12-20 
**Platform:** AWS

---

## Description
Detects creation, modification, deletion, and permission changes of AWS Lambda functions. This query is useful for identifying potential persistence mechanisms, unauthorized code updates, or the deployment of malicious serverless functions.

## MITRE ATT&CK Mapping
- Tactic: Persistence; Defense Evasion / Persistence
- Technique: Serverless; Execution / Implant Internal Image
- Technique ID: T1648; T1525

## Data Source
- Primary table(s): AWSCloudTrail
- Required logs: AWS Cloud Trail API Logs

## Query

```kql
// ============================================================
// AWS LAMBDA FUNCTION ACTIVITY
// Configurable Targets | OR-Based Matching
// ============================================================
// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let TargetFunctionNames = dynamic([]);     // Optional: filter by function name
// LAMBDA INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "lambda.amazonaws.com"
| where EventName in (
    "CreateFunction",
    "UpdateFunctionCode",
    "UpdateFunctionConfiguration",
    "DeleteFunction",
    "PublishVersion",
    "AddPermission",
    "RemovePermission",
    "TagResource",
    "UntagResource"
)
| extend
    SourceIP         = tostring(SourceIpAddress),
    AWSAccountId     = tostring(RecipientAccountId),
    Username         = tostring(UserIdentityUserName),
    UserArn          = tostring(UserIdentityArn),
    AccessKey        = tostring(UserIdentityAccessKeyId),
    FunctionName     = tostring(parse_json(RequestParameters).functionName),
    Runtime          = tostring(parse_json(RequestParameters).runtime),
    Role             = tostring(parse_json(RequestParameters).role),
    Handler          = tostring(parse_json(RequestParameters).handler)
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetAccounts) == 0 or AWSAccountId in (TargetAccounts))
    and (array_length(TargetUsers) == 0 or Username in~ (TargetUsers))
    and (array_length(TargetIdentityArns) == 0 or UserArn in~ (TargetIdentityArns))
    and (array_length(TargetAccessKeys) == 0 or AccessKey in (TargetAccessKeys))
    and (array_length(TargetFunctionNames) == 0 or FunctionName in~ (TargetFunctionNames))
| extend TimeGenerated = strcat(
    format_datetime(TimeGenerated, "yyyy-MM-dd"),
    "T",
    format_datetime(TimeGenerated, "HH:mm:ss.fffffff"),
    "Z"
)
| project
    TimeGenerated,
    EventName,
    FunctionName,
    Runtime,
    Role,
    Handler,
    UserArn,
    Username,
    AccessKey,
    SourceIP,
    UserAgent,
    AWSAccountId,
    ErrorCode,
    AwsEventId
| order by TimeGenerated desc
```
