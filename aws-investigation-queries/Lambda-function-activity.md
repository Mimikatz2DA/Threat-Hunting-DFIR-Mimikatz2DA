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
// AWS LAMBDA FUNCTION MODIFICATION AND PERSISTENCE ACTIVITY
// Configurable Targets | OR-Based Matching
// API Version Independent | Startswith Matching
// ============================================================
// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
// LAMBDA FUNCTION AND CONFIGURATION INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "lambda.amazonaws.com"
// API VERSION-INDEPENDENT EVENT MATCHING
| where
    EventName startswith "CreateFunction"
    or EventName startswith "UpdateFunctionCode"
    or EventName startswith "UpdateFunctionConfiguration"
    or EventName startswith "DeleteFunction"
    or EventName startswith "PublishVersion"
    or EventName startswith "AddPermission"
    or EventName startswith "RemovePermission"
    or EventName startswith "TagResource"
    or EventName startswith "UntagResource"
    or EventName startswith "CreateEventSourceMapping"
    or EventName startswith "UpdateEventSourceMapping"
    or EventName startswith "PutFunctionEventInvokeConfig"
    or EventName startswith "PutFunctionConcurrency"
    or EventName startswith "CreateAlias"
    or EventName startswith "UpdateAlias"
// Parse JSON fields once
| extend
    Request = parse_json(RequestParameters),
    Response = parse_json(ResponseElements)
// Normalize investigation fields
| extend
    SourceIP = tostring(SourceIpAddress),
    AWSAccountId = tostring(RecipientAccountId),
    Username = tostring(UserIdentityUserName),
    UserArn = tostring(UserIdentityArn),
    AccessKey = tostring(UserIdentityAccessKeyId)
// OR-BASED TARGET MATCHING
| where
    (array_length(TargetIPs) > 0
        and SourceIP in (TargetIPs))
    or
    (array_length(TargetAccounts) > 0
        and AWSAccountId in (TargetAccounts))
    or
    (array_length(TargetUsers) > 0
        and Username in~ (TargetUsers))
    or
    (array_length(TargetIdentityArns) > 0
        and UserArn in~ (TargetIdentityArns))
    or
    (array_length(TargetAccessKeys) > 0
        and AccessKey in (TargetAccessKeys))
// Extract Lambda resource information
| extend
    FunctionName = coalesce(
        tostring(Request.functionName),
        tostring(Response.functionName)
    ),
    FunctionArn = coalesce(
        tostring(Response.functionArn),
        tostring(Response.functionConfiguration.functionArn)
    ),
    ExecutionRole = coalesce(
        tostring(Request.role),
        tostring(Response.role),
        tostring(Response.functionConfiguration.role)
    ),
    Runtime = coalesce(
        tostring(Request.runtime),
        tostring(Response.runtime)
    ),
    Handler = tostring(Request.handler),
    S3Bucket = tostring(Request.s3Bucket),
    S3Key = tostring(Request.s3Key),
    ImageUri = tostring(Request.imageUri),
    EventSourceArn = tostring(Request.eventSourceArn),
    StatementId = tostring(Request.statementId),
    Principal = tostring(Request.principal),
    SourceArn = tostring(Request.sourceArn),
    AliasName = tostring(Request.name),
    FunctionVersion = tostring(Request.functionVersion),
    ResourceArn = tostring(Request.resource),
    Tags = tostring(Request.tags),
    TagKeys = tostring(Request.tagKeys)
// Categorize Lambda activity
| extend
    ActivityCategory = case(
        EventName startswith "CreateFunction",
            "Function Creation",
        EventName startswith "UpdateFunctionCode",
            "Function Code Modification",
        EventName startswith "UpdateFunctionConfiguration",
            "Function Configuration Modification",
        EventName startswith "DeleteFunction",
            "Function Deletion",
        EventName startswith "PublishVersion",
            "Function Version Publication",
        EventName startswith "AddPermission",
            "Function Permission Addition",
        EventName startswith "RemovePermission",
            "Function Permission Removal",
        EventName startswith "TagResource",
            "Resource Tagging",
        EventName startswith "UntagResource",
            "Resource Tag Removal",
        EventName startswith "CreateEventSourceMapping",
            "Event Source Mapping Creation",
        EventName startswith "UpdateEventSourceMapping",
            "Event Source Mapping Modification",
        EventName startswith "PutFunctionEventInvokeConfig",
            "Asynchronous Invocation Configuration",
        EventName startswith "PutFunctionConcurrency",
            "Concurrency Configuration",
        EventName startswith "CreateAlias",
            "Function Alias Creation",
        EventName startswith "UpdateAlias",
            "Function Alias Modification",
        "Other Lambda Activity"
    )
// Record API outcome without assuming successful execution
| extend
    Outcome = iff(
        isempty(ErrorCode),
        "NoErrorRecorded",
        "ErrorRecorded"
    )
// INVESTIGATION OUTPUT
| project
    TimeGenerated,
    EventName,
    ActivityCategory,
    FunctionName,
    FunctionArn,
    ExecutionRole,
    Runtime,
    Handler,
    S3Bucket,
    S3Key,
    ImageUri,
    EventSourceArn,
    StatementId,
    Principal,
    SourceArn,
    AliasName,
    FunctionVersion,
    ResourceArn,
    Tags,
    TagKeys,
    UserArn,
    Username,
    AccessKey,
    SourceIP,
    UserAgent,
    AWSAccountId,
    UserIdentityAccountId,
    AwsEventId,
    ErrorCode,
    Outcome
| order by TimeGenerated desc
```
