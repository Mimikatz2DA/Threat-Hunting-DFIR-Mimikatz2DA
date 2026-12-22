# Azure VM Run Command Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-21  
**Platform:** Azure  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects Azure VM Run Command and Azure Arc-enabled machine Run Command management activity. This hunt supports investigation of unexpected remote script execution requests, managed Run Command resource changes, and potential abuse of cloud administration capabilities.

The query identifies:

- Action-based Run Command requests against Azure virtual machines
- Managed Run Command creation, updates, and deletion on Azure VMs
- Managed Run Command changes on Azure Arc-enabled machines
- Initiating callers, source IPs, subscriptions, resource groups, and target machines
- Recorded operation status, authorization details, and related activity identifiers

An Azure Activity event records a management operation; it does not by itself confirm that a script ran successfully inside the guest operating system.

## MITRE ATT&CK

- **Tactic:** Execution
- **Technique:** Cloud Administration Command
- **Technique ID:** T1651

> T1651 directly covers potential abuse of cloud management services, including Azure Run Command, to execute commands on virtual machines.

## Data Source

- **Cloud Platform:** Microsoft Azure
- **Log Source:** Azure Activity Logs
- **Primary Table:** `AzureActivity`
- **Query Language:** Kusto Query Language (KQL)

## KQL Query

```kql
// ============================================================
// AZURE VM RUN COMMAND ACTIVITY
// Configurable Targets | AND-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetSubscriptions = dynamic([]);
let TargetCallers = dynamic([]);
let TargetResources = dynamic([]);
let TargetResourceGroups = dynamic([]);
let TargetOperations = dynamic([]);

// AZURE RUN COMMAND OPERATIONS TO MONITOR
let RunCommandOperations = dynamic([
    "Microsoft.Compute/virtualMachines/runCommand/action",
    "Microsoft.Compute/virtualMachines/runCommands/write",
    "Microsoft.Compute/virtualMachines/runCommands/delete",
    "Microsoft.HybridCompute/machines/runCommands/write",
    "Microsoft.HybridCompute/machines/runCommands/delete"
]);

// AZURE RUN COMMAND INVESTIGATION
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where OperationNameValue in~ (RunCommandOperations)
| extend
    SourceIP = tostring(CallerIpAddress),
    Subscription = tostring(SubscriptionId),
    CallerIdentity = tostring(Caller),
    Resource = tostring(ResourceId),
    ResourceGroup = tostring(ResourceGroup),
    Operation = tostring(OperationNameValue),
    ActivityStatus = tostring(ActivityStatusValue),
    ActivitySubstatus = tostring(ActivitySubstatusValue),
    Correlation = tostring(CorrelationId),
    AuthorizationDetails = tostring(Authorization),
    PropertiesJson = parse_json(Properties)
| extend
    TargetVM = extract(@"(?i)/virtualMachines/([^/]+)", 1, Resource),
    ArcMachine = extract(@"(?i)/machines/([^/]+)", 1, Resource),
    RunCommandName = extract(@"(?i)/runCommands/([^/]+)", 1, Resource)
| extend
    TargetMachine = coalesce(TargetVM, ArcMachine)
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetSubscriptions) == 0 or Subscription in~ (TargetSubscriptions))
    and (array_length(TargetCallers) == 0 or CallerIdentity in~ (TargetCallers))
    and (array_length(TargetResources) == 0 or Resource in~ (TargetResources) or TargetMachine in~ (TargetResources))
    and (array_length(TargetResourceGroups) == 0 or ResourceGroup in~ (TargetResourceGroups))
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
    CallerIdentity,
    SourceIP,
    Subscription,
    ResourceGroup,
    TargetMachine,
    RunCommandName,
    Resource,
    ActivityStatus,
    ActivitySubstatus,
    Correlation,
    AuthorizationDetails,
    PropertiesJson
| order by TimeGenerated desc
```

### Investigation Target Behavior

- `RunCommandOperations` centralizes the monitored Azure operation names at the top of the query.
- Populated investigation target arrays use **AND logic**: each populated category must match.
- Empty target arrays disable their corresponding filters. If **all** are empty, all matching Run Command operations are included.
- `TargetResources` accepts either an exact resource ID or an exact extracted machine name.
- `TargetOperations` is an optional additional filter within the predefined `RunCommandOperations` list; it does not expand that list.
- The default IP `8.8.8.8` is an example investigation target and should be replaced or cleared.

## Investigation Notes

### Azure VM Run Command Operations

| Operation | Description |
|---|---|
| `Microsoft.Compute/virtualMachines/runCommand/action` | Action-based Run Command request on an Azure VM. |
| `Microsoft.Compute/virtualMachines/runCommands/write` | Creates or updates a managed Run Command resource on an Azure VM. |
| `Microsoft.Compute/virtualMachines/runCommands/delete` | Deletes a managed Run Command resource on an Azure VM. |

### Azure Arc-Enabled Machine Operations

| Operation | Description |
|---|---|
| `Microsoft.HybridCompute/machines/runCommands/write` | Creates or updates a managed Run Command resource on an Arc-enabled machine. |
| `Microsoft.HybridCompute/machines/runCommands/delete` | Deletes a managed Run Command resource on an Arc-enabled machine. |

### Resource and Identity Context

| Field | Investigation Value |
|---|---|
| `TargetMachine` | Azure VM or Arc-enabled machine name extracted from the resource ID. |
| `RunCommandName` | Managed Run Command child-resource name, when present. |
| `Resource` | Full resource ID associated with the event. |
| `CallerIdentity` | Identity initiating the management operation. |
| `SourceIP` | Caller IP address recorded in Azure Activity. |
| `Subscription` / `ResourceGroup` | Azure resource scope. |
| `ActivityStatus` / `ActivitySubstatus` | Recorded status and substatus of the management operation. |
| `Correlation` | Identifier for related management events. |
| `AuthorizationDetails` | Authorization information associated with the request. |
| `PropertiesJson` | Additional activity properties, which may contain sensitive operational details. |

### Action-Based Versus Managed Run Command

Action-based Run Command is an operation invoked against a VM. Managed Run Command uses child resources that can be created, updated, and deleted. Azure Arc-enabled machines also support managed Run Command operations. Review the operation type before concluding whether a one-time action occurred or a persistent command resource changed.

### Execution Verification

Use guest OS logs, Azure VM agent information, Run Command results, and other available telemetry to verify whether a script actually ran. Azure Activity operation success should not automatically be treated as confirmation of successful script execution.

> **Sensitive data:** `PropertiesJson` may expose operational parameters. Review it in a restricted investigation environment and avoid publishing raw sensitive values in tickets or GitHub repositories.

## Suspicious Activity Indicators

1. Run Command operations initiated by unexpected identities.
2. Commands targeting sensitive production VMs or Arc-enabled machines.
3. Activity originating from unfamiliar source IP addresses.
4. Managed Run Command resources created or changed outside approved maintenance windows.
5. Run Command activity shortly after suspicious role assignments or sign-ins.
6. Unusual cross-subscription administrative activity.
7. Repeated failed Run Command operations followed by successful ones.
8. Unexpected deletion of managed Run Command resources.
9. Run Command changes followed by unusual host processes or network connections.
10. Remote execution requests against previously unmanaged or rarely accessed machines.

## Recommended Investigation Steps

1. **Identify the caller:** Review `CallerIdentity`, `SourceIP`, and `AuthorizationDetails`.
2. **Identify the target:** Inspect `TargetMachine`, `Resource`, `Subscription`, and `ResourceGroup`.
3. **Determine the operation type:** Distinguish action-based execution from managed resource changes using `Operation`.
4. **Review the outcome:** Examine `ActivityStatus` and `ActivitySubstatus`.
5. **Correlate activity:** Use `Correlation` and surrounding Azure Activity events.
6. **Inspect command details:** Review `PropertiesJson` carefully for relevant metadata without exposing secrets.
7. **Verify host execution:** Correlate with guest OS and agent logs where available.
8. **Validate authorization:** Compare with approved change records and confirm with the system owner.

## False Positives

Legitimate activity may originate from:

- Authorized VM administration and troubleshooting
- Approved patching and maintenance
- Incident response and recovery operations
- Infrastructure automation and deployments
- Configuration management workflows
- Azure Arc fleet administration
- Scheduled diagnostic scripts
- Security assessments and compliance checks

## References

- [Microsoft Learn: Run scripts in an Azure VM using Run Command](https://learn.microsoft.com/en-us/azure/virtual-machines/run-command-overview)
- [Microsoft Learn: Run Command on Azure Arc-enabled servers](https://learn.microsoft.com/en-us/azure/azure-arc/servers/run-command)
- [Microsoft Learn: AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [MITRE ATT&CK T1651: Cloud Administration Command](https://attack.mitre.org/techniques/T1651/)
