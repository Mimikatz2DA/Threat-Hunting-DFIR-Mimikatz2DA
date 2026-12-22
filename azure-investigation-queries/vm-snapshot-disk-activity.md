# Azure VM Snapshot & Disk Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-21  
**Platform:** Azure  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects Azure managed disk and snapshot management activity, including creation, modification, deletion, metadata access, and temporary access grants or revocations. This hunt supports investigation of unauthorized disk access, suspicious snapshot handling, potential data transfer, and unexpected resource changes.

The query identifies:

- Snapshot creation, modification, and deletion
- Managed disk creation and modification
- Snapshot and disk metadata reads
- Snapshot and disk access-grant requests
- Access revocation operations
- Calling identities, IP addresses, resource groups, subscriptions, and operation status

An access-grant request is not proof that snapshot or disk contents were downloaded. Correlate with relevant access and transfer telemetry.

## MITRE ATT&CK

- **Tactic:** Exfiltration (potential activity)
- **Technique:** Transfer Data to Cloud Account
- **Technique ID:** T1537

> T1537 is relevant when snapshot or disk data is transferred or made accessible to another cloud account. Routine creation, metadata reads, or access management alone do not prove exfiltration.

## Data Source

- **Cloud Platform:** Microsoft Azure
- **Log Source:** Azure Activity Logs
- **Primary Table:** `AzureActivity`
- **Query Language:** Kusto Query Language (KQL)

## KQL Query

```kql
// ============================================================
// AZURE VM SNAPSHOT & DISK ACTIVITY
// Configurable Targets | AND-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetSubscriptions = dynamic([]);
let TargetCallers = dynamic([]);
let TargetResources = dynamic([]);
let TargetResourceGroups = dynamic([]);
let TargetSnapshots = dynamic([]);
let TargetOperations = dynamic([]);

// AZURE SNAPSHOT & DISK OPERATIONS TO MONITOR
let SnapshotOperations = dynamic([
    "Microsoft.Compute/snapshots/write",
    "Microsoft.Compute/snapshots/delete",
    "Microsoft.Compute/snapshots/read",
    "Microsoft.Compute/snapshots/beginGetAccess/action",
    "Microsoft.Compute/snapshots/endGetAccess/action",
    "Microsoft.Compute/disks/write",
    "Microsoft.Compute/disks/read",
    "Microsoft.Compute/disks/beginGetAccess/action",
    "Microsoft.Compute/disks/endGetAccess/action"
]);

// AZURE SNAPSHOT & DISK INVESTIGATION
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where OperationNameValue in~ (SnapshotOperations)
| extend
    SourceIP = tostring(CallerIpAddress),
    Subscription = tostring(SubscriptionId),
    CallerIdentity = tostring(Caller),
    Resource = tostring(ResourceId),
    ResourceGroupName = tostring(ResourceGroup),
    Operation = tostring(OperationNameValue),
    ActivityStatus = tostring(ActivityStatusValue),
    ActivitySubstatus = tostring(ActivitySubstatusValue),
    Correlation = tostring(CorrelationId),
    AuthorizationDetails = tostring(Authorization),
    PropertiesJson = parse_json(Properties)
| extend
    SnapshotName = extract(@"(?i)/snapshots/([^/]+)", 1, Resource),
    DiskName = extract(@"(?i)/disks/([^/]+)", 1, Resource)
| extend
    ResourceType = case(
        isnotempty(SnapshotName), "Snapshot",
        isnotempty(DiskName), "ManagedDisk",
        "Other"
    ),
    ActivityType = case(
        Operation =~ "Microsoft.Compute/snapshots/write",
            "SnapshotCreationOrModification",
        Operation =~ "Microsoft.Compute/snapshots/delete",
            "SnapshotDeletion",
        Operation =~ "Microsoft.Compute/snapshots/beginGetAccess/action",
            "SnapshotAccessGranted",
        Operation =~ "Microsoft.Compute/snapshots/endGetAccess/action",
            "SnapshotAccessRevoked",
        Operation =~ "Microsoft.Compute/disks/write",
            "DiskCreationOrModification",
        Operation =~ "Microsoft.Compute/disks/beginGetAccess/action",
            "DiskAccessGranted",
        Operation =~ "Microsoft.Compute/disks/endGetAccess/action",
            "DiskAccessRevoked",
        Operation in~ (
            "Microsoft.Compute/snapshots/read",
            "Microsoft.Compute/disks/read"
        ), "DiscoveryOrMetadata",
        "Other"
    )
| extend
    Outcome = iff(
        isempty(ActivityStatus),
        "Unknown",
        ActivityStatus
    )
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetSubscriptions) == 0 or Subscription in~ (TargetSubscriptions))
    and (array_length(TargetCallers) == 0 or CallerIdentity in~ (TargetCallers))
    and (array_length(TargetResources) == 0 or Resource in~ (TargetResources) or DiskName in~ (TargetResources) or SnapshotName in~ (TargetResources))
    and (array_length(TargetResourceGroups) == 0 or ResourceGroupName in~ (TargetResourceGroups))
    and (array_length(TargetSnapshots) == 0 or SnapshotName in~ (TargetSnapshots))
    and (array_length(TargetOperations) == 0 or Operation in~ (TargetOperations))
| extend TimeGenerated = strcat(
    format_datetime(TimeGenerated, "yyyy-MM-dd"),
    "T",
    format_datetime(TimeGenerated, "HH:mm:ss.fffffff"),
    "Z"
)
| project
    TimeGenerated,
    Operation,
    ActivityType,
    CallerIdentity,
    SourceIP,
    Subscription,
    ResourceGroupName,
    ResourceType,
    SnapshotName,
    DiskName,
    Resource,
    Outcome,
    ActivityStatus,
    ActivitySubstatus,
    Correlation,
    AuthorizationDetails,
    PropertiesJson
| order by TimeGenerated desc
```

### Investigation Target Behavior

- `SnapshotOperations` defines the monitored operations in one configurable list.
- Populated target arrays use **AND logic**: each populated target category must match.
- Empty arrays disable their corresponding filters. If **all** are empty, the query returns all matching snapshot and disk operations.
- `TargetResources` matches a full resource ID, disk name, or snapshot name.
- `TargetSnapshots` filters only events with an extracted snapshot name. Populating it can exclude disk-only events.
- `TargetOperations` further restricts the predefined `SnapshotOperations` list; it does not add new operations.
- The default IP `8.8.8.8` is an example investigation target, not an indicator of compromise.

## Investigation Notes

### Snapshot Lifecycle and Discovery

| Operation | Description |
|---|---|
| `Microsoft.Compute/snapshots/write` | Creates or updates a snapshot. |
| `Microsoft.Compute/snapshots/delete` | Deletes a snapshot. |
| `Microsoft.Compute/snapshots/read` | Reads snapshot metadata. |

### Managed Disk Lifecycle and Discovery

| Operation | Description |
|---|---|
| `Microsoft.Compute/disks/write` | Creates or updates a managed disk. |
| `Microsoft.Compute/disks/read` | Reads managed disk metadata. |

### Snapshot and Disk Access Operations

| Operation | Description |
|---|---|
| `Microsoft.Compute/snapshots/beginGetAccess/action` | Requests temporary snapshot access. |
| `Microsoft.Compute/snapshots/endGetAccess/action` | Revokes snapshot access. |
| `Microsoft.Compute/disks/beginGetAccess/action` | Requests temporary managed disk access. |
| `Microsoft.Compute/disks/endGetAccess/action` | Revokes managed disk access. |

Access-grant operations can provide time-limited SAS access to disk or snapshot data. Review the requested access level and duration in available audit details, and corroborate whether the resulting access was used. Do not treat an access grant as a confirmed download.

### Resource and Identity Context

| Field | Investigation Value |
|---|---|
| `SnapshotName` / `DiskName` | Resource name extracted from the resource ID. |
| `ResourceType` | Snapshot, managed disk, or other. |
| `ActivityType` | Query-assigned operation category. |
| `CallerIdentity` / `SourceIP` | Caller and request origin. |
| `Subscription` / `ResourceGroupName` | Resource scope. |
| `Resource` | Full resource identifier. |
| `Outcome` / `ActivityStatus` | Recorded management operation status, not transfer confirmation. |
| `ActivitySubstatus` | Additional operation status context. |
| `Correlation` | Identifier to associate related events. |
| `AuthorizationDetails` / `PropertiesJson` | Additional authorization and event properties. |

## Suspicious Activity Indicators

1. Unexpected snapshot creation or modification.
2. Temporary access granted to sensitive disks or snapshots by unfamiliar identities.
3. Access grants outside approved maintenance or migration windows.
4. Unusual access durations or repeated grant requests.
5. Snapshot deletion following unexpected access grants.
6. Disk modifications shortly after suspicious identity or role activity.
7. Repeated metadata reads across many snapshots or disks.
8. Snapshot or disk access from unfamiliar source IP addresses.
9. Cross-subscription activity inconsistent with normal administration.
10. Access grants followed by evidence of unexpected data movement.

## Recommended Investigation Steps

1. **Identify the caller:** Review `CallerIdentity`, `SourceIP`, and `AuthorizationDetails`.
2. **Identify the resource:** Examine `SnapshotName`, `DiskName`, `Resource`, and subscription context.
3. **Classify the operation:** Review `Operation` and `ActivityType`.
4. **Confirm the management outcome:** Check `ActivityStatus`, `ActivitySubstatus`, and `Correlation`.
5. **Inspect access grants:** Review available SAS access level and duration information without exposing sensitive URLs.
6. **Check related changes:** Correlate snapshot creation, disk modification, access grants, revocation, and deletion.
7. **Validate data movement:** Look for supporting access and transfer evidence before concluding exfiltration.
8. **Confirm authorization:** Compare with approved backup, migration, recovery, or administrative workflows.

## False Positives

Legitimate activity may originate from:

- Scheduled VM backup and recovery workflows
- Disk migration or replication operations
- Disaster recovery testing
- Approved disk export or import processes
- Infrastructure-as-Code deployments
- Authorized VM administration
- Troubleshooting and support operations
- Security assessments and inventory activity

## References

- [Microsoft Learn: Managed disk grant access API](https://learn.microsoft.com/en-us/rest/api/compute/disks/grant-access?view=rest-compute-2026-04-01)
- [Microsoft Learn: Azure managed disk CLI commands](https://learn.microsoft.com/en-us/cli/azure/disk?view=azure-cli-latest)
- [Microsoft Learn: AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [MITRE ATT&CK T1537: Transfer Data to Cloud Account](https://attack.mitre.org/techniques/T1537/)
