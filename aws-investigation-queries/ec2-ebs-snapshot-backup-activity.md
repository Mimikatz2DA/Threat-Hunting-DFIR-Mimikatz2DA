# AWS EC2/EBS Snapshot & Backup Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-21  
**Platform:** AWS  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects Amazon EC2 and EBS snapshot activity alongside AWS Backup operations, including snapshot creation, copying, permission changes, discovery, restoration, deletion, and backup vault policy modifications.

This hunt helps investigate potential unauthorized snapshot sharing, cross-account backup movement, unexpected restoration, destructive activity, and suspicious access to recovery points.

The query identifies:

- EBS snapshot and AMI creation or copying
- Snapshot and image permission changes
- Snapshot discovery and metadata access
- Backup, copy, and restore job initiation
- Recovery point enumeration and deletion
- Backup vault access policy changes
- Snapshot lock and storage tier modifications

> An API event alone does not prove that a backup was copied, restored, or shared successfully. Correlate with job status and resource configuration.

## MITRE ATT&CK

- **Tactic:** Exfiltration
- **Technique:** Transfer Data to Cloud Account
- **Technique ID:** T1537

> T1537 is particularly applicable to snapshots or recovery points shared or transferred to another AWS account. Routine backups, restoration, and snapshot discovery do not independently indicate exfiltration.

## Data Source

- **Cloud Platform:** Amazon Web Services (AWS)
- **Log Source:** AWS CloudTrail API logs
- **Primary Table:** `AWSCloudTrail`
- **Query Language:** Kusto Query Language (KQL)
- **AWS Services:** Amazon EC2, Amazon EBS, AWS Backup

## KQL Query

```kql
// ============================================================
// AWS EC2/EBS SNAPSHOT & BACKUP ACTIVITY
// Configurable Targets | AND-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let TargetSnapshots = dynamic([]);
let TargetResources = dynamic([]);
let TargetOperations = dynamic([]);

// AWS EC2/EBS SNAPSHOT & BACKUP API EVENTS
let EC2Events = dynamic([
    "CreateSnapshot",
    "CreateSnapshots",
    "CopySnapshot",
    "ModifySnapshotAttribute",
    "ResetSnapshotAttribute",
    "DescribeSnapshots",
    "DescribeSnapshotAttribute",
    "DeleteSnapshot",
    "CreateImage",
    "CopyImage",
    "ModifyImageAttribute",
    "DescribeImages",
    "DeregisterImage",
    "CreateVolume",
    "LockSnapshot",
    "UnlockSnapshot",
    "ModifySnapshotTier",
    "RestoreSnapshotTier"
]);
let BackupEvents = dynamic([
    "StartBackupJob",
    "StartCopyJob",
    "StartRestoreJob",
    "DescribeBackupJob",
    "DescribeCopyJob",
    "DescribeRestoreJob",
    "ListRecoveryPointsByBackupVault",
    "ListRecoveryPointsByResource",
    "GetRecoveryPointRestoreMetadata",
    "PutBackupVaultAccessPolicy",
    "DeleteBackupVaultAccessPolicy",
    "DeleteRecoveryPoint"
]);

// AWS SNAPSHOT & BACKUP INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where
    (EventSource == "ec2.amazonaws.com" and EventName in~ (EC2Events))
    or (EventSource == "backup.amazonaws.com" and EventName in~ (BackupEvents))
| extend
    SourceIP = tostring(SourceIpAddress),
    AWSAccountId = tostring(RecipientAccountId),
    Username = tostring(UserIdentityUserName),
    UserArn = tostring(UserIdentityArn),
    AccessKey = tostring(UserIdentityAccessKeyId),
    IdentityType = tostring(UserIdentityType),
    RequestJson = parse_json(RequestParameters),
    ResponseJson = parse_json(ResponseElements)
| extend
    SnapshotId = coalesce(
        tostring(RequestJson.snapshotId),
        tostring(RequestJson.sourceSnapshotId),
        tostring(ResponseJson.snapshotId),
        tostring(ResponseJson.snapshotSet.items[0].snapshotId)
    ),
    SourceResource = coalesce(
        tostring(RequestJson.volumeId),
        tostring(RequestJson.instanceId),
        tostring(RequestJson.sourceImageId),
        tostring(RequestJson.sourceSnapshotId),
        tostring(RequestJson.resourceArn),
        tostring(RequestJson.recoveryPointArn)
    ),
    DestinationResource = coalesce(
        tostring(RequestJson.destinationSnapshotId),
        tostring(RequestJson.destinationBackupVaultArn),
        tostring(RequestJson.backupVaultName),
        tostring(ResponseJson.imageId),
        tostring(ResponseJson.volumeId)
    ),
    ImageId = coalesce(
        tostring(RequestJson.imageId),
        tostring(ResponseJson.imageId)
    ),
    BackupJobId = coalesce(
        tostring(RequestJson.backupJobId),
        tostring(ResponseJson.backupJobId)
    ),
    RecoveryPointArn = coalesce(
        tostring(RequestJson.recoveryPointArn),
        tostring(ResponseJson.recoveryPointArn)
    )
| extend
    ActivityType = case(
        EventName in~ (
            "CreateSnapshot", "CreateSnapshots", "CreateImage"
        ), "SnapshotCreation",
        EventName in~ (
            "CopySnapshot", "CopyImage", "StartCopyJob"
        ), "SnapshotOrBackupCopy",
        EventName in~ (
            "ModifySnapshotAttribute", "ResetSnapshotAttribute",
            "ModifyImageAttribute", "PutBackupVaultAccessPolicy",
            "DeleteBackupVaultAccessPolicy"
        ), "PermissionsChange",
        EventName in~ ("StartBackupJob"), "BackupCreation",
        EventName in~ (
            "StartRestoreJob", "CreateVolume", "RestoreSnapshotTier"
        ), "RestoreOrVolumeCreation",
        EventName in~ (
            "DeleteSnapshot", "DeregisterImage", "DeleteRecoveryPoint"
        ), "Deletion",
        EventName in~ (
            "LockSnapshot", "UnlockSnapshot", "ModifySnapshotTier"
        ), "SnapshotConfigurationChange",
        "DiscoveryOrMetadata"
    )
| extend
    Actor = case(
        IdentityType == "AssumedRole"
            and isnotempty(tostring(column_ifexists("SessionIssuerUserName", ""))),
            strcat("role:", tostring(column_ifexists("SessionIssuerUserName", ""))),
        isnotempty(Username), Username,
        isnotempty(UserArn), UserArn,
        strcat(IdentityType, ":", tostring(column_ifexists("UserIdentityInvokedBy", "")))
    ),
    Outcome = iff(isempty(ErrorCode), "NoErrorRecorded", tostring(ErrorCode))
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetAccounts) == 0 or AWSAccountId in (TargetAccounts))
    and (array_length(TargetUsers) == 0 or Username in~ (TargetUsers))
    and (array_length(TargetIdentityArns) == 0 or UserArn in~ (TargetIdentityArns))
    and (array_length(TargetAccessKeys) == 0 or AccessKey in (TargetAccessKeys))
    and (array_length(TargetSnapshots) == 0 or SnapshotId in~ (TargetSnapshots))
    and (array_length(TargetResources) == 0
        or SourceResource in~ (TargetResources)
        or DestinationResource in~ (TargetResources)
        or ImageId in~ (TargetResources)
        or RecoveryPointArn in~ (TargetResources))
    and (array_length(TargetOperations) == 0 or EventName in~ (TargetOperations))
| extend TimeGenerated = strcat(
    format_datetime(TimeGenerated, "yyyy-MM-dd"),
    "T",
    format_datetime(TimeGenerated, "HH:mm:ss.fffffff"),
    "Z"
)
| project
    TimeGenerated,
    EventName,
    ActivityType,
    Actor,
    UserArn,
    Username,
    IdentityType,
    AccessKey,
    SnapshotId,
    ImageId,
    SourceResource,
    DestinationResource,
    BackupJobId,
    RecoveryPointArn,
    SourceIP,
    UserAgent,
    AWSAccountId,
    EventSource,
    Outcome,
    ErrorCode,
    AwsEventId,
    RequestParameters,
    ResponseElements
| order by TimeGenerated desc
```

### Investigation Target Behavior

- `EC2Events` and `BackupEvents` centrally define the monitored API events.
- Populated target arrays use **AND logic**. Every populated target category must match.
- Empty arrays disable their corresponding filters. With all arrays empty, all matching EC2/EBS and AWS Backup API events are included.
- The default IP `8.8.8.8` is an example filter and should be replaced or cleared.
- `TargetSnapshots` checks the extracted `SnapshotId`. Some multi-snapshot responses and other resource types may not populate that field.
- `TargetResources` matches the extracted source, destination, image, or recovery point identifier, not every identifier present in the raw event.
- `TargetOperations` further narrows the configured API event lists; it does not add new operations.
- The query uses `column_ifexists()` for optional identity columns so missing columns do not prevent compilation.

## Investigation Notes

### Snapshot and AMI Lifecycle

| API Operation | Description |
|---|---|
| `CreateSnapshot` / `CreateSnapshots` | Initiates EBS snapshot creation. |
| `CopySnapshot` | Requests an EBS snapshot copy. |
| `CreateImage` / `CopyImage` | Creates or copies an Amazon Machine Image (AMI). |
| `DeleteSnapshot` / `DeregisterImage` | Deletes a snapshot or deregisters an AMI. |
| `CreateVolume` | Creates an EBS volume, potentially from a snapshot. |

### Snapshot and Image Permissions

| API Operation | Description |
|---|---|
| `ModifySnapshotAttribute` | Changes snapshot sharing or create-volume permissions. |
| `ResetSnapshotAttribute` | Resets snapshot attribute permissions. |
| `ModifyImageAttribute` | Modifies AMI attributes, including launch permissions. |
| `DescribeSnapshotAttribute` | Inspects snapshot attributes. |

Changes to EBS snapshot permissions can allow another AWS account to create a volume from the shared snapshot. Review the raw request for account IDs, `createVolumePermission`, and public-sharing settings. Confirm current permissions rather than inferring exposure solely from an API call.

### AWS Backup Operations

| API Operation | Description |
|---|---|
| `StartBackupJob` | Starts a backup job. |
| `StartCopyJob` | Starts a recovery point copy job. |
| `StartRestoreJob` | Starts a restore job. |
| `DescribeBackupJob` / `DescribeCopyJob` / `DescribeRestoreJob` | Retrieves job status and metadata. |
| `ListRecoveryPointsByBackupVault` / `ListRecoveryPointsByResource` | Enumerates recovery points. |
| `GetRecoveryPointRestoreMetadata` | Retrieves restore metadata. |
| `PutBackupVaultAccessPolicy` / `DeleteBackupVaultAccessPolicy` | Changes backup vault access policy. |
| `DeleteRecoveryPoint` | Deletes a recovery point. |

### Snapshot Configuration and Discovery

| API Operation | Description |
|---|---|
| `DescribeSnapshots` / `DescribeImages` | Enumerates snapshot or image metadata. |
| `LockSnapshot` / `UnlockSnapshot` | Changes snapshot lock state. |
| `ModifySnapshotTier` / `RestoreSnapshotTier` | Changes or restores snapshot storage tier. |

### Investigation Fields

| Field | Investigation Value |
|---|---|
| `ActivityType` | High-level category assigned by the query. |
| `Actor` / `UserArn` / `IdentityType` | Caller and identity context. |
| `SnapshotId` / `ImageId` | Snapshot and AMI identifiers when extracted. |
| `SourceResource` / `DestinationResource` | Source and destination information when available. |
| `BackupJobId` / `RecoveryPointArn` | AWS Backup correlation identifiers. |
| `SourceIP` / `UserAgent` | Request origin and client information. |
| `Outcome` / `ErrorCode` | Presence of an API error, not confirmation of a completed workflow. |
| `AwsEventId` | CloudTrail event identifier. |
| `RequestParameters` / `ResponseElements` | Raw event context for deeper analysis. |

## Suspicious Activity Indicators

1. Snapshots created or copied by unfamiliar identities.
2. Snapshot sharing permissions added for untrusted AWS accounts.
3. Attempts to make eligible snapshots public.
4. Backup copy jobs targeting unexpected vaults or accounts.
5. Recovery point deletion outside approved retention workflows.
6. AMI launch permission changes or unexpected image copying.
7. Snapshot unlock or tier changes inconsistent with policy.
8. Snapshot activity following unusual STS role assumption or IAM changes.
9. Repeated discovery of snapshots and recovery points before copying or restoring.
10. Backup vault access policy changes preceding unexpected data movement.

## Recommended Investigation Steps

1. **Identify the caller:** Review `Actor`, `UserArn`, `AccessKey`, and `SourceIP`.
2. **Inspect the resource:** Identify snapshots, AMIs, volumes, and recovery points involved.
3. **Review permissions:** Examine snapshot, image, and backup vault access policies.
4. **Validate destinations:** Check copy destination accounts, Regions, and backup vault ARNs in the raw request.
5. **Verify job completion:** Correlate start events with AWS Backup job status and resulting resources.
6. **Investigate destructive activity:** Review snapshot, image, and recovery point deletion against retention policy.
7. **Correlate identity activity:** Look for recent IAM permission changes, role assumptions, or unfamiliar access keys.
8. **Confirm authorization:** Compare actions with approved backup, migration, and recovery operations.

## False Positives

Legitimate activity may originate from:

- Scheduled backup and retention policies
- Disaster recovery and restoration testing
- Cross-Region or cross-account backup replication
- AMI creation and deployment pipelines
- Database and infrastructure migration
- Authorized EBS volume provisioning
- Backup vault policy administration
- Security assessments and inventory automation

## References

- [AWS EC2: ModifySnapshotAttribute](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySnapshotAttribute.html)
- [AWS EBS: Share snapshots with other AWS accounts](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)
- [AWS Backup: StartCopyJob](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_StartCopyJob.html)
- [AWS Backup: Supported API operations](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_Operations.html)
- [MITRE ATT&CK T1537: Transfer Data to Cloud Account](https://attack.mitre.org/techniques/T1537/)
