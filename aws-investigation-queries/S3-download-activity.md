# AWS S3 Download Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-20  
**Platform:** AWS  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects Amazon S3 object read and download activity, primarily `GetObject` and `SelectObjectContent`, to help investigate unauthorized data access, collection, and possible exfiltration. An object-read event alone does not prove that data was exfiltrated.

This query identifies:

- S3 object retrieval requests
- S3 Select content-access requests
- Access from configured source IPs, accounts, users, identity ARNs, or access keys
- Affected bucket and object names when recorded
- Outbound transfer metadata when available

## MITRE ATT&CK

- **Tactics:** Collection; Exfiltration (potential downstream activity)
- **Technique:** Data from Cloud Storage (`T1530`)
- **Related Technique:** Exfiltration Over Web Service: Exfiltration to Cloud Storage (`T1567.002`)

> `T1530` is the more direct mapping for S3 object reads. Download activity does not independently establish exfiltration to another cloud storage service.

## Data Source

- **Cloud Platform:** Amazon Web Services (AWS)
- **Log Source:** AWS CloudTrail S3 object-level data events
- **Primary Table:** `AWSCloudTrail`
- **Query Language:** Kusto Query Language (KQL)

> **Prerequisite:** Enable CloudTrail S3 object-level data events for relevant buckets. These data events are not logged by default and are not included in CloudTrail Event History.

## KQL Query

```kql
// ============================================================
// AWS S3 FILE DOWNLOAD ACTIVITY
// Configurable Events and Targets | OR-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);

// S3 DOWNLOAD API EVENTS TO MONITOR
let S3DownloadEvents = dynamic([
    "GetObject",
    "GetObjectVersion",
    "SelectObjectContent"
]);

// S3 DOWNLOAD INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "s3.amazonaws.com"
| where EventName in~ (S3DownloadEvents)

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

### Investigation Target Behavior

- `S3DownloadEvents` defines the monitored API event names in one place.
- Configured target arrays use **OR logic**: matching any populated target category is sufficient.
- Empty target arrays are ignored. If **all** target arrays are empty, the query returns **no results**.
- The default IP `8.8.8.8` is an example investigation target, not a detection indicator.
- To run an unrestricted hunt, remove the target-matching `where` block or explicitly add an all-targets-empty bypass.

## Investigation Notes

### S3 Object Access Operations

| API Operation | Description |
|---|---|
| `GetObject` | Retrieves object data, including a requested version when a version ID is supplied. |
| `SelectObjectContent` | Retrieves matching records from an object using an S3 Select expression. |
| `GetObjectVersion` | Retained from the original query for compatibility with existing custom event naming; it is not listed as a separate standard S3 CloudTrail object API operation in AWS documentation. |

### Object and Identity Context

| Field | Investigation Value |
|---|---|
| `BucketName` | Bucket targeted by the request. |
| `ObjectKey` | Object name or path, when present. |
| `BytesTransferredOut` | Outbound byte metadata if recorded; may be null or incomplete. |
| `UserArn` / `Username` | Requesting identity, when available. |
| `AccessKey` | Calling access key when available. |
| `SourceIP` / `UserAgent` | Origin and client context. |
| `AWSAccountId` / `UserIdentityAccountId` | Recipient and calling account context. |
| `AwsEventId` | Event identifier for investigation and correlation. |
| `ErrorCode` | Error information useful for identifying failed requests. |

### Download Volume Investigation

Review download counts, unique objects, time windows, and available transfer-byte information together. Repeated reads of the same object, range requests, or selective content retrieval can complicate estimates of total data accessed. Validate results against the original CloudTrail events and other available telemetry.

## Suspicious Activity Indicators

1. Object reads by unexpected identities or access keys.
2. Downloads originating from unfamiliar source IP addresses.
3. High-frequency retrieval of many distinct objects.
4. Access to sensitive buckets or unusual object prefixes.
5. Reads outside expected operational or business hours.
6. Download activity shortly after suspicious role assumptions or IAM changes.
7. Unusual cross-account access to S3 objects.
8. Failed access attempts followed by successful retrievals.
9. Unexpected user agents or automation clients.
10. Object reads followed by suspicious uploads to other storage destinations.

## Recommended Investigation Steps

1. **Identify the caller:** Examine `UserArn`, `Username`, and `AccessKey`.
2. **Review the source:** Validate `SourceIP` and `UserAgent` against approved clients.
3. **Inspect the data accessed:** Review `BucketName`, `ObjectKey`, and object sensitivity.
4. **Confirm the outcome:** Check `ErrorCode` and original CloudTrail details.
5. **Assess volume:** Review event frequency, unique object counts, and available `BytesTransferredOut` data.
6. **Correlate identity activity:** Look for recent role assumptions, permission changes, or access-key usage anomalies.
7. **Check related transfers:** Investigate subsequent uploads or other outbound data movement.
8. **Validate authorization:** Confirm expected application, user, or administrative access with the resource owner.

## False Positives

Legitimate activity may originate from:

- Application reads and customer downloads
- Data analytics and ETL jobs
- Backup restoration and disaster-recovery workflows
- CI/CD pipelines and build systems
- Monitoring and security scanning
- Authorized cross-account data processing
- Scheduled reports and exports
- Administrative troubleshooting

## References

- [AWS: Amazon S3 CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [AWS: Enable CloudTrail logging for S3 buckets and objects](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-cloudtrail-logging-for-s3.html)
- [AWS: SelectObjectContent API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_SelectObjectContent.html)
- [MITRE ATT&CK T1530: Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1567.002: Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/)
