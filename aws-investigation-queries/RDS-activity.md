# AWS RDS Snapshot and Export Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-21  
**Platform:** AWS  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects Amazon Relational Database Service (RDS) and Aurora snapshot creation, copying, sharing or attribute modification, deletion, and export-task activity. This hunt supports investigations into unauthorized backup access, snapshot sharing with external AWS accounts, and potential data movement into Amazon S3.

The query identifies:

- DB instance and DB cluster snapshot creation
- Snapshot copying
- Snapshot permission and sharing changes
- Snapshot export-task initiation and cancellation
- Snapshot deletion
- Relevant identities, source IPs, account IDs, snapshot identifiers, export destinations, and KMS keys

An API request alone does not prove that a snapshot was shared externally or that an export completed.

## MITRE ATT&CK

- **Tactic:** Exfiltration
- **Technique:** Transfer Data to Cloud Account
- **Technique ID:** T1537

> T1537 is particularly relevant when snapshots or backup data are made available to another cloud account. Routine snapshot creation or deletion alone does not establish exfiltration.

## Data Source

- **Cloud Platform:** Amazon Web Services (AWS)
- **Log Source:** AWS CloudTrail API logs
- **Primary Table:** `AWSCloudTrail`
- **Query Language:** Kusto Query Language (KQL)

## KQL Query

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

### Investigation Target Behavior

- `RDSOperations` defines the monitored API event names at the beginning of the query.
- Configured target arrays use **OR logic**: matching any populated target category is sufficient.
- Empty target arrays are ignored. If **all** target arrays are empty, the query returns **no results**.
- `8.8.8.8` is an example investigation IP, not an indicator of compromise.
- To run an unrestricted hunt, remove the target-matching `where` block or explicitly implement an all-empty-target bypass.

## Investigation Notes

### Snapshot Creation and Copying

| API Operation | Description |
|---|---|
| `CreateDBSnapshot` | Creates a DB instance snapshot. |
| `CreateDBClusterSnapshot` | Creates a DB cluster snapshot. |
| `CopyDBSnapshot` | Copies a DB snapshot. |
| `CopyDBClusterSnapshot` | Copies a DB cluster snapshot. |

### Snapshot Sharing and Attribute Changes

| API Operation | Description |
|---|---|
| `ModifyDBSnapshotAttribute` | Changes attributes, including restore permissions, on a DB snapshot. |
| `ModifyDBClusterSnapshotAttribute` | Changes attributes, including restore permissions, on a DB cluster snapshot. |

Investigate `SnapshotAttributeName`, `SnapshotAttributeValuesToAdd`, and `SnapshotAttributeValuesToRemove`. Changes to the `restore` attribute can grant other AWS accounts permission to copy or restore a manual snapshot. The value `all` can make eligible unencrypted manual snapshots public. Confirm the final sharing configuration rather than inferring it from a single API request.

### Export and Deletion Operations

| API Operation | Description |
|---|---|
| `StartExportTask` | Starts an export of supported RDS snapshot or cluster data to S3. |
| `CancelExportTask` | Requests cancellation of an export task. |
| `DeleteDBSnapshot` | Deletes a DB snapshot. |
| `DeleteDBClusterSnapshot` | Deletes a DB cluster snapshot. |

Review `ExportTaskIdentifier`, `ExportBucket`, `ExportPrefix`, and `KMSKeyId`. A `StartExportTask` request is not confirmation that data was fully exported. Check the export task's subsequent status.

### Resource and Identity Fields

| Field | Investigation Value |
|---|---|
| `DBInstanceIdentifier` / `DBClusterIdentifier` | Database resource context. |
| `DBSnapshotIdentifier` / `DBClusterSnapshotIdentifier` | Snapshot involved in an operation. |
| `SourceSnapshotIdentifier` / `TargetSnapshotIdentifier` | Copy source and destination identifiers. |
| `ExportBucket` / `ExportPrefix` | Requested S3 export destination. |
| `KMSKeyId` | Requested encryption key identifier. |
| `UserArn` / `Username` / `AccessKey` | Calling identity context. |
| `SourceIP` / `UserAgent` | Request origin and client information. |
| `AwsEventId` | CloudTrail event correlation identifier. |
| `ErrorCode` / `Outcome` | API error presence, not confirmation of final workflow status. |

## Suspicious Activity Indicators

1. Snapshots created by unexpected identities.
2. Snapshot restore permissions added for unfamiliar AWS account IDs.
3. Attempts to make snapshots publicly restorable.
4. Snapshot copying outside normal backup workflows.
5. Export tasks targeting unfamiliar S3 buckets or prefixes.
6. Unusual KMS keys associated with export tasks.
7. Snapshot sharing shortly after suspicious IAM or STS activity.
8. Snapshot deletion following unexpected copying or export initiation.
9. Repeated failed snapshot-sharing or export attempts.
10. Snapshot activity originating from unfamiliar source IPs or user agents.

## Recommended Investigation Steps

1. **Identify the principal:** Review `UserArn`, `Username`, `AccessKey`, and account identifiers.
2. **Inspect the source:** Compare `SourceIP` and `UserAgent` with expected administrative and automation activity.
3. **Identify affected databases:** Review the instance, cluster, and snapshot identifiers.
4. **Review sharing changes:** Inspect restore-attribute changes and confirm current snapshot permissions.
5. **Inspect export destinations:** Validate `ExportBucket`, `ExportPrefix`, and bucket ownership.
6. **Verify task status:** Check whether export tasks actually completed or were cancelled.
7. **Correlate activity:** Review related snapshot copies, IAM changes, STS role assumptions, and S3 events.
8. **Validate authorization:** Confirm the actions with the database or backup owner and escalate anomalies.

## False Positives

Legitimate activity may originate from:

- Scheduled backup and retention workflows
- Disaster recovery and restoration testing
- Cross-account backup administration
- Database migration projects
- Approved analytics exports to S3
- Infrastructure-as-Code automation
- Authorized database administrators
- Backup cleanup and lifecycle operations
- Security assessments and audit activity

## References

- [AWS RDS: ModifyDBClusterSnapshotAttribute](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBClusterSnapshotAttribute.html)
- [AWS RDS: StartExportTask](https://docs.aws.amazon.com/cli/latest/reference/rds/start-export-task.html)
- [AWS RDS: Exporting snapshot data to Amazon S3](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ExportSnapshot.html)
- [MITRE ATT&CK T1537: Transfer Data to Cloud Account](https://attack.mitre.org/techniques/T1537/)
