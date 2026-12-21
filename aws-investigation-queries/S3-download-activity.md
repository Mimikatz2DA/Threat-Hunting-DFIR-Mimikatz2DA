# S3 Download Actvity

**Author:** Dominic Dal Cerro 
**Last Updated:** 2026-12-20 
**Platform:** AWS

---

## Description
Detects object download events in Amazon S3, primarily GetObject (and related data access events). This query is useful for identifying potential data collection or exfiltration activity from S3 buckets, especially when combined with unusual users, IPs, or high volume downloads.

## MITRE ATT&CK Mapping
- Tactic: Collection; Exfiltration
- Technique: Data from Cloud Storage Object; Exfiltration to Cloud Storage
- Technique ID: T1530; T1567.002

## Data Source
- Primary table(s): AWSCloudTrail
- Required logs: AWS Cloud Trail API Logs

## Query

```kql
// ============================================================
// AWS S3 FILE DOWNLOAD ACTIVITY
// Configurable Targets | OR-Based Matching
// ============================================================
// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
// S3 DOWNLOAD INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "s3.amazonaws.com"
| where EventName in (
    "GetObject",
    "GetObjectVersion",
    "SelectObjectContent"
)
// Parse JSON fields once
| extend
    Request = parse_json(RequestParameters),
    Additional = parse_json(AdditionalEventData)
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

// Extract S3 object information
| extend
    BucketName = tostring(Request.bucketName),
    ObjectKey = tostring(Request.key),
    BytesTransferredOut = tolong(Additional.bytesTransferredOut)
// INVESTIGATION OUTPUT
| project
    TimeGenerated,
    EventName,
    BucketName,
    ObjectKey,
    UserArn,
    Username,
    AccessKey,
    SourceIP,
    UserAgent,
    AWSAccountId,
    UserIdentityAccountId,
    AwsEventId,
    ErrorCode,
    BytesTransferredOut

| order by TimeGenerated desc
```
