# AWS RDS Snapshot and Export Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-21  
**Platform:** AWS

---

## Description
Detects Amazon Relational Database Service (RDS) snapshot creation, copying, sharing, deletion, and export activity. This query is useful for identifying potential data exfiltration, unauthorized database snapshot sharing, suspicious backup operations, and attempts to export sensitive database information to Amazon S3.

The query monitors RDS snapshot and export API operations, including modifications to snapshot permissions that could expose database backups to unauthorized AWS accounts. It also captures snapshot export initiation and cancellation, providing visibility into potentially suspicious data movement involving RDS databases and Aurora clusters.

## MITRE ATT&CK Mapping
- **Tactic:** Exfiltration
- **Technique:** Transfer Data to Cloud Account
- **Technique ID:** T1537

## Data Source
- Primary table(s): AWSCloudTrail
- Required logs: AWS CloudTrail Logs

## Query

```kql
// ============================================================
// AWS RDS SNAPSHOT AND EXPORT ACTIVITY
// Configurable Targets | OR-Based Matching
// ============================================================
// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
// RDS SNAPSHOT AND EXPORT OPERATIONS
let RDSOperations = dynamic([
    "CreateDBSnapshot",
    "CreateDBClusterSnapshot",
    "CopyDBSnapshot",
    "CopyDBClusterSnapshot",
    "ModifyDBSnapshotAttribute",
    "ModifyDBClusterSnapshotAttribute",
    "StartExportTask",
    "CancelExportTask",
    "DeleteDBSnapshot",
    "DeleteDBClusterSnapshot"
]);
// RDS SNAPSHOT AND EXPORT INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "rds.amazonaws.com"
| where EventName in~ (RDSOperations)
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
// Extract RDS resource information
| extend
    DBInstanceIdentifier = tostring(Request.dBInstanceIdentifier),
    DBClusterIdentifier = tostring(Request.dBClusterIdentifier),
    DBSnapshotIdentifier = coalesce(
        tostring(Request.dBSnapshotIdentifier),
        tostring(Response.dBSnapshot.dBSnapshotIdentifier)
    ),
    DBClusterSnapshotIdentifier = coalesce(
        tostring(Request.dBClusterSnapshotIdentifier),
        tostring(Response.dBClusterSnapshot.dBClusterSnapshotIdentifier)
    ),
    SourceSnapshotIdentifier = coalesce(
        tostring(Request.sourceDBSnapshotIdentifier),
        tostring(Request.sourceDBClusterSnapshotIdentifier)
    ),
    TargetSnapshotIdentifier = coalesce(
        tostring(Request.targetDBSnapshotIdentifier),
        tostring(Request.targetDBClusterSnapshotIdentifier)
    ),
    ExportTaskIdentifier = tostring(Request.exportTaskIdentifier),
    ExportBucket = tostring(Request.s3BucketName),
    ExportPrefix = tostring(Request.s3Prefix),
    KMSKeyId = tostring(Request.kmsKeyId),
    SnapshotAttributeName = tostring(Request.attributeName),
    SnapshotAttributeValuesToAdd = tostring(Request.valuesToAdd),
    SnapshotAttributeValuesToRemove = tostring(Request.valuesToRemove)
// Categorize RDS activity
| extend
    ActivityCategory = case(
        EventName in~ (
            "CreateDBSnapshot",
            "CreateDBClusterSnapshot"
        ), "Snapshot Creation",
        EventName in~ (
            "CopyDBSnapshot",
            "CopyDBClusterSnapshot"
        ), "Snapshot Copy",
        EventName in~ (
            "ModifyDBSnapshotAttribute",
            "ModifyDBClusterSnapshotAttribute"
        ), "Snapshot Sharing or Attribute Modification",
        EventName == "StartExportTask",
            "Snapshot Export Initiated",
        EventName == "CancelExportTask",
            "Snapshot Export Cancellation",
        EventName in~ (
            "DeleteDBSnapshot",
            "DeleteDBClusterSnapshot"
        ), "Snapshot Deletion",
        "Other RDS Activity"
    )
// Record API outcome without assuming completed operations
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
    DBInstanceIdentifier,
    DBClusterIdentifier,
    DBSnapshotIdentifier,
    DBClusterSnapshotIdentifier,
    SourceSnapshotIdentifier,
    TargetSnapshotIdentifier,
    ExportTaskIdentifier,
    ExportBucket,
    ExportPrefix,
    KMSKeyId,
    SnapshotAttributeName,
    SnapshotAttributeValuesToAdd,
    SnapshotAttributeValuesToRemove,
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
