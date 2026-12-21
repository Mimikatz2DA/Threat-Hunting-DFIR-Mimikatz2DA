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
| extend
    SourceIP       = tostring(SourceIpAddress),
    AWSAccountId   = tostring(RecipientAccountId),
    Username       = tostring(UserIdentityUserName),
    UserArn        = tostring(UserIdentityArn),
    AccessKey      = tostring(UserIdentityAccessKeyId)
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetAccounts) == 0 or AWSAccountId in (TargetAccounts))
    and (array_length(TargetUsers) == 0 or Username in~ (TargetUsers))
    and (array_length(TargetIdentityArns) == 0 or UserArn in~ (TargetIdentityArns))
    and (array_length(TargetAccessKeys) == 0 or AccessKey in (TargetAccessKeys))
| extend TimeGenerated = strcat(
    format_datetime(TimeGenerated, "yyyy-MM-dd"),
    "T",
    format_datetime(TimeGenerated, "HH:mm:ss.fffffff"),
    "Z"
)
| extend
    BucketName = tostring(parse_json(RequestParameters).bucketName),
    ObjectKey  = tostring(parse_json(RequestParameters).key),
    UserAgent  = tostring(UserAgent),
    ErrorCode  = tostring(ErrorCode),
    BytesTransferredOut = tolong(parse_json(AdditionalEventData).bytesTransferredOut)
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
    AwsEventId,
    ErrorCode,
    BytesTransferredOut
| order by TimeGenerated desc
```
