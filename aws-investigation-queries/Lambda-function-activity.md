# AWS Lambda Function Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-20  
**Platform:** AWS  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects AWS Lambda function creation, code and configuration changes, deletion, permissions updates, event-source mapping changes, and related administrative activity. These events can support investigations into unauthorized serverless deployments, persistence, and unexpected code execution.

The query identifies:

- Function creation, deletion, code updates, and configuration changes
- Version publication and alias changes
- Resource-based permission additions and removals
- Event source mappings and asynchronous invocation settings
- Concurrency changes and tagging activity
- Associated callers, source IPs, execution roles, and deployment details

An administrative API event alone does not prove malicious execution or persistence.

## MITRE ATT&CK

- **Tactic:** Execution (with possible persistence implications)
- **Technique:** Serverless Execution
- **Technique ID:** T1648
- **Related Technique:** Implant Internal Image (T1525), when a malicious image is actually introduced

> T1648 is the direct mapping for potential abuse of Lambda execution. T1525 should be used only when evidence supports image implantation, not for every Lambda change.

## Data Source

- **Cloud Platform:** Amazon Web Services (AWS)
- **Log Source:** AWS CloudTrail API logs
- **Primary Table:** `AWSCloudTrail`
- **Query Language:** Kusto Query Language (KQL)

## KQL Query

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

// LAMBDA API EVENT PREFIXES TO MONITOR
// Prefix matching preserves support for version-suffixed event names.
let LambdaEventPrefixes = dynamic([
    "CreateFunction",
    "UpdateFunctionCode",
    "UpdateFunctionConfiguration",
    "DeleteFunction",
    "PublishVersion",
    "AddPermission",
    "RemovePermission",
    "TagResource",
    "UntagResource",
    "CreateEventSourceMapping",
    "UpdateEventSourceMapping",
    "PutFunctionEventInvokeConfig",
    "PutFunctionConcurrency",
    "CreateAlias",
    "UpdateAlias"
]);

// LAMBDA FUNCTION AND CONFIGURATION INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "lambda.amazonaws.com"

// API VERSION-INDEPENDENT EVENT MATCHING
// Keep only rows matching at least one configured prefix.
| mv-apply EventPrefix = LambdaEventPrefixes to typeof(string) on (
    where EventName startswith EventPrefix
    | take 1
)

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

### Investigation Target Behavior

- `LambdaEventPrefixes` centralizes the monitored API prefixes at the top of the query.
- `mv-apply` checks each event against the prefixes and retains at most one match per original event, preserving prefix matching without duplicate results.
- Populated target arrays use **OR logic**: matching any configured target category is sufficient.
- Empty target arrays are ignored. If **all** arrays are empty, the query returns **no results**.
- `8.8.8.8` is an example investigation target, not an indicator of compromise.
- To run an unrestricted hunt, remove the target-matching `where` block or explicitly add an all-empty-target bypass.

## Investigation Notes

### Function Lifecycle and Code Changes

| API Prefix | Description |
|---|---|
| `CreateFunction` | Creates a Lambda function. |
| `UpdateFunctionCode` | Updates deployed function code or image. |
| `UpdateFunctionConfiguration` | Modifies function configuration. |
| `DeleteFunction` | Deletes a function or version. |
| `PublishVersion` | Publishes a function version. |
| `CreateAlias` / `UpdateAlias` | Creates or changes an alias pointing to a version. |

### Permissions, Triggers, and Execution Settings

| API Prefix | Description |
|---|---|
| `AddPermission` / `RemovePermission` | Changes resource-based invocation permissions. |
| `CreateEventSourceMapping` / `UpdateEventSourceMapping` | Creates or changes an event source mapping. |
| `PutFunctionEventInvokeConfig` | Changes asynchronous invocation configuration. |
| `PutFunctionConcurrency` | Changes function concurrency configuration. |
| `TagResource` / `UntagResource` | Adds or removes resource tags. |

### Function and Identity Context

| Field | Investigation Value |
|---|---|
| `FunctionName` / `FunctionArn` | Function being created or modified, when present. |
| `ExecutionRole` | Role associated with function execution. |
| `Runtime` / `Handler` | Runtime and handler configuration. |
| `S3Bucket` / `S3Key` / `ImageUri` | Potential deployment artifact references, when present. |
| `EventSourceArn` | Source configured to trigger a function. |
| `Principal` / `SourceArn` / `StatementId` | Permission-change context. |
| `AliasName` / `FunctionVersion` | Version and alias context. |
| `UserArn` / `Username` / `AccessKey` | Calling identity. |
| `SourceIP` / `UserAgent` | Request origin and client. |
| `ErrorCode` / `Outcome` | Recorded API errors, not proof of final execution state. |

> Deployment artifact fields can appear under nested request objects (such as `code`) in raw CloudTrail records. Blank extracted values should not be interpreted as proof that no artifact was supplied.

## Suspicious Activity Indicators

1. New functions created by unexpected principals.
2. Code updates outside approved release workflows.
3. Changes to execution roles or sensitive configuration.
4. Permission additions granting invocation access to unexpected principals.
5. New or modified event-source mappings that could trigger repeated execution.
6. Alias changes that redirect traffic to unexpected function versions.
7. Unfamiliar container images or S3 deployment artifacts.
8. Unexpected changes to asynchronous destinations or concurrency.
9. Function changes following suspicious IAM or STS activity.
10. Multiple failed administrative attempts followed by successful changes.

## Recommended Investigation Steps

1. **Identify the caller:** Review `UserArn`, `Username`, `AccessKey`, and account information.
2. **Review the source:** Compare `SourceIP` and `UserAgent` with approved tooling.
3. **Identify the function:** Examine `FunctionName`, `FunctionArn`, and the owning account.
4. **Inspect code changes:** Review deployment artifacts, image references, and version history.
5. **Inspect permissions:** Check the current resource-based policy and execution role.
6. **Review triggers:** Examine event-source mappings, aliases, and invocation configuration.
7. **Check outcomes:** Review `ErrorCode` and corroborate changes with current resource state.
8. **Correlate activity:** Investigate related IAM changes, STS role assumptions, and function invocations.
9. **Validate authorization:** Confirm the activity with application owners and deployment records.

## False Positives

Legitimate activity may originate from:

- CI/CD pipelines and release automation
- AWS SAM, CDK, CloudFormation, or Terraform deployments
- Authorized developers and administrators
- Runtime upgrades and routine maintenance
- Event-trigger and permission configuration updates
- Version publication and alias promotion
- Tagging and resource inventory automation
- Incident response and security assessments

## References

- [AWS Lambda: CreateFunction API](https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunction.html)
- [AWS Lambda: UpdateFunctionCode examples](https://docs.aws.amazon.com/lambda/latest/dg/example_lambda_UpdateFunctionCode_section.html)
- [Microsoft Learn: mv-apply operator](https://learn.microsoft.com/en-us/kusto/query/mv-apply-operator)
- [MITRE ATT&CK T1648: Serverless Execution](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1525: Implant Internal Image](https://attack.mitre.org/techniques/T1525/)
