# S3 Upload Actvity

**Author:** Dominic Dal Cerro 
**Last Updated:** 2026-12-20 
**Platform:** AWS

---

## Description
Detects object upload events in Amazon S3, including PutObject, UploadPart, CreateMultipartUpload, and CompleteMultipartUpload. This query helps identify data being written to S3 buckets and is useful for detecting potential data staging, unauthorized uploads, or exfiltration to cloud storage.

## MITRE ATT&CK Mapping
- Tactic: Exfiltration
- Technique: Exfiltration to Cloud Storage
- Technique ID: T1567.002

## Data Source
- Primary table(s): AWSCloudTrail
- Required logs: AWS Cloud Trail API Logs

## Query

```kql
// ============================================================
// AWS S3 FILE UPLOAD ACTIVITY
// Configurable Targets | OR-Based Matching
// ============================================================
// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
// S3 UPLOAD INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "s3.amazonaws.com"
| where EventName in (
    "PutObject",
    "UploadPart",
    "CompleteMultipartUpload",
    "CreateMultipartUpload"
)
// Parse JSON once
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
// Extract S3 upload details
| extend
    BucketName = tostring(Request.bucketName),
    ObjectKey = tostring(Request.key),
    UploadId = tostring(Request.uploadId),
    BytesTransferredIn = tolong(Additional.bytesTransferredIn)
// Classify upload activity
| extend UploadStage = case(
    EventName == "PutObject", "Single-part upload",
    EventName == "CreateMultipartUpload", "Multipart initiated",
    EventName == "UploadPart", "Multipart part uploaded",
    EventName == "CompleteMultipartUpload", "Multipart completed",
    "Other"
)
// INVESTIGATION OUTPUT
| project
    TimeGenerated,
    EventName,
    UploadStage,
    BucketName,
    ObjectKey,
    UploadId,
    BytesTransferredIn,
    UserArn,
    Username,
    AccessKey,
    SourceIP,
    UserAgent,
    AWSAccountId,
    UserIdentityAccountId,
    AWSRegion,
    AwsEventId,
    ErrorCode
| order by TimeGenerated desc
```
