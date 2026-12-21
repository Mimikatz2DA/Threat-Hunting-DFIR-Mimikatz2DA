# [Query Title]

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
AWSCloudTrail
| where TimeGenerated > ago(7d)
| where EventSource == "s3.amazonaws.com"
| where EventName in ("PutObject", "UploadPart", "CompleteMultipartUpload", "CreateMultipartUpload")
| extend DateTimeUTC = strcat(
    format_datetime(Timestamp, "yyyy-MM-dd"),
    "T",
    format_datetime(Timestamp, "HH"),
    ":",
    format_datetime(Timestamp, "mm"),
    ":",
    format_datetime(Timestamp, "ss"),
    "Z"
| extend 
    BucketName = tostring(parse_json(RequestParameters).bucketName),
    ObjectKey  = tostring(parse_json(RequestParameters).key),
    SourceIP   = SourceIpAddress,
    UserArn    = UserIdentityArn,
    AccessKey  = UserIdentityAccessKeyId,
    UserAgent  = UserAgent
| project 
    DateTimeUTC,
    EventName,
    BucketName,
    ObjectKey,
    UserArn,
    AccessKey,
    SourceIP,
    UserAgent,
    RecipientAccountId,
    AwsEventId
| order by TimeGenerated desc
```
