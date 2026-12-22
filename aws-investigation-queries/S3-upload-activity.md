# AWS S3 Upload Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-20  
**Platform:** AWS  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects Amazon S3 object-upload API activity, including single-part uploads and stages of multipart uploads. This query supports investigation of unauthorized uploads, data staging, and possible exfiltration into cloud storage. An upload event alone does not prove exfiltration.

This query identifies:

- Single-part object uploads
- Multipart upload initiation, part transfer, and completion
- Source IPs, principals, accounts, and access keys associated with upload requests
- Target bucket names, object keys, and upload IDs when present in CloudTrail
- Transfer-size metadata when recorded

## MITRE ATT&CK

- **Tactic:** Exfiltration
- **Technique:** Exfiltration Over Web Service: Exfiltration to Cloud Storage
- **Technique ID:** T1567.002

## Data Source

- **Cloud Platform:** Amazon Web Services (AWS)
- **Log Source:** AWS CloudTrail S3 object-level data events
- **Primary Table:** `AWSCloudTrail`
- **Query Language:** Kusto Query Language (KQL)

> **Prerequisite:** S3 object-level CloudTrail data-event logging must be enabled for the relevant buckets. These events are not logged by default, and CloudTrail Event History does not include data events.

## KQL Query

```kql
// ============================================================
// AWS S3 FILE UPLOAD ACTIVITY
// Configurable Events and Targets | OR-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);

// S3 UPLOAD API EVENTS TO MONITOR
let S3UploadEvents = dynamic([
    "PutObject",
    "UploadPart",
    "CompleteMultipartUpload",
    "CreateMultipartUpload"
]);

// S3 UPLOAD INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "s3.amazonaws.com"
| where EventName in~ (S3UploadEvents)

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

### Investigation Target Behavior

- The event list is controlled by `S3UploadEvents` at the top of the query.
- Populated target arrays use **OR logic**: matching any configured target is sufficient.
- Empty target arrays are ignored; if **all** arrays are empty, the query returns **no results**.
- The default IP `8.8.8.8` is an example filter and should be replaced with an investigation target.
- To run an unrestricted hunt, remove the target-matching `where` block, or deliberately add an all-targets-empty bypass.

## Investigation Notes

### S3 Upload API Operations

| API Operation | Description |
|---|---|
| `PutObject` | Writes an object to a bucket. |
| `CreateMultipartUpload` | Initiates a multipart upload. |
| `UploadPart` | Uploads an individual multipart part. |
| `CompleteMultipartUpload` | Completes the multipart upload. |

### Upload Context

| Field | Investigation Value |
|---|---|
| `BucketName` | Destination bucket extracted from request parameters. |
| `ObjectKey` | Object path or name, when present. |
| `UploadId` | Identifier useful for correlating multipart stages. |
| `BytesTransferredIn` | Transfer metadata if present; not a guaranteed object-size measure. |
| `UserArn` / `Username` | Identity associated with the API request. |
| `AccessKey` | Calling access key when available. |
| `SourceIP` / `UserAgent` | Source and client context. |
| `AWSAccountId` / `UserIdentityAccountId` | Recipient and calling account context. |
| `ErrorCode` | Helps distinguish unsuccessful requests. |

### Multipart Upload Investigation

Correlate `CreateMultipartUpload`, `UploadPart`, and `CompleteMultipartUpload` using bucket, object key, upload ID, principal, and timestamps. Do not count every multipart event as a separate completed object upload. Validate successful completion before concluding an object was written.

## Suspicious Activity Indicators

1. Uploads to unfamiliar or newly created buckets.
2. Uploads by unexpected identities or access keys.
3. Upload activity from unusual source IP addresses or user agents.
4. Large or unusually frequent upload activity relative to normal behavior.
5. Multipart uploads that do not match approved application workflows.
6. Sensitive-looking object names or unusual destination prefixes.
7. Upload activity following suspicious identity or permission changes.
8. Unexpected cross-account S3 write activity.
9. Repeated failed upload requests followed by successful activity.
10. Uploads occurring outside approved deployment or backup windows.

## Recommended Investigation Steps

1. **Identify the principal:** Review `UserArn`, `Username`, and `AccessKey`.
2. **Inspect the destination:** Examine `BucketName`, `ObjectKey`, and bucket ownership.
3. **Review the source:** Compare `SourceIP` and `UserAgent` with approved workloads.
4. **Confirm the outcome:** Check `ErrorCode` and original CloudTrail event details.
5. **Correlate multipart stages:** Use `UploadId` and object metadata to reconstruct the sequence.
6. **Assess transfer volume:** Treat `BytesTransferredIn` as contextual telemetry, not a definitive total.
7. **Check related activity:** Review preceding S3 reads, IAM changes, and role assumptions.
8. **Validate business purpose:** Compare the upload with expected application, deployment, and backup operations.

## False Positives

Legitimate upload activity may originate from:

- Application writes and user uploads
- Backups and disaster-recovery jobs
- CI/CD pipelines and deployment systems
- Log and telemetry delivery
- ETL and data-processing workflows
- Cross-account replication or transfer workflows
- Authorized administrative uploads
- Security testing and inventory processes

## References

- [AWS: Amazon S3 CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [AWS: Enable CloudTrail logging for S3 buckets and objects](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-cloudtrail-logging-for-s3.html)
- [AWS: Logging Amazon S3 API calls using CloudTrail](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html)
- [MITRE ATT&CK T1567.002: Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/)
