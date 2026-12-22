# Azure Functions Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-20  
**Platform:** Azure  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects Azure Functions and verified Function App management activity, including function creation or deletion, key changes, configuration updates, publishing credential access, runtime administration, deployment slot changes, and extension modifications.

This hunt helps investigate unauthorized serverless deployments, credential exposure, and possible persistence. It separates function-specific operations from broader App Service management operations to reduce unrelated matches.

The query identifies:

- Function lifecycle and function/host key operations
- Verified Function App lifecycle and configuration changes
- Publishing credential access and runtime administration
- Deployment slot and extension modifications
- Caller, source IP, resource group, subscription, and operation status

## MITRE ATT&CK

- **Tactic:** Execution (with possible persistence implications)
- **Technique:** Serverless Execution
- **Technique ID:** T1648

> T1648 describes abuse of serverless execution. An administrative change by itself is not evidence that malicious code executed.

## Data Source

- **Cloud Platform:** Microsoft Azure
- **Log Source:** Azure Activity Logs
- **Primary Table:** `AzureActivity`
- **Query Language:** Kusto Query Language (KQL)

> This query examines management-plane events. For function execution and application behavior, correlate with Function App and Application Insights telemetry where configured.

## KQL Query

```kql
// ============================================================
// AZURE FUNCTIONS ACTIVITY
// Function-Specific Operations | Verified Function Apps
// Configurable Targets | OR-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetUsers = dynamic([]);
let TargetResourceGroups = dynamic([]);
let TargetFunctionApps = dynamic([]);

// VERIFIED FUNCTION APP INVENTORY
// Populate with known Azure Function App names or resource IDs.
// General Microsoft.Web/sites operations are only included
// when the application matches this verified inventory.
let VerifiedFunctionApps = dynamic([]);
let VerifiedFunctionAppResourceIds = dynamic([]);

// FUNCTION-SPECIFIC OPERATIONS
let FunctionOperations = dynamic([
    "Microsoft.Web/sites/functions/write",
    "Microsoft.Web/sites/functions/delete",
    "Microsoft.Web/sites/functions/listkeys/action",
    "Microsoft.Web/sites/functions/keys/write",
    "Microsoft.Web/sites/functions/keys/delete"
]);

// FUNCTION APP MANAGEMENT OPERATIONS
let FunctionAppOperations = dynamic([
    "Microsoft.Web/sites/write",
    "Microsoft.Web/sites/delete",
    "Microsoft.Web/sites/config/write",
    "Microsoft.Web/sites/config/delete",
    "Microsoft.Web/sites/config/list/action",
    "Microsoft.Web/sites/host/listkeys/action",
    "Microsoft.Web/sites/config/publishingcredentials/list/action",
    "Microsoft.Web/sites/publishxml/action",
    "Microsoft.Web/sites/hostruntime/admin/action",
    "Microsoft.Web/sites/slots/write",
    "Microsoft.Web/sites/slots/delete",
    "Microsoft.Web/sites/slots/slotsswap/action",
    "Microsoft.Web/sites/slots/config/write",
    "Microsoft.Web/sites/slots/config/delete",
    "Microsoft.Web/sites/extensions/write",
    "Microsoft.Web/sites/slots/extensions/write"
]);

// AZURE FUNCTIONS INVESTIGATION
AzureActivity
| where TimeGenerated >= ago(Lookback)

// Normalize investigation fields
| extend
    SourceIP = tostring(CallerIpAddress),
    Username = tostring(Caller),
    ResourceGroupName = tostring(ResourceGroup),
    ResourceId = tostring(_ResourceId),
    Operation = tostring(OperationNameValue)

// Extract Function App name and parent resource ID
| extend
    FunctionAppName = extract(
        @"(?i)/providers/Microsoft\.Web/sites/([^/]+)",
        1,
        ResourceId
    ),
    FunctionAppResourceId = extract(
        @"(?i)^(.*/providers/Microsoft\.Web/sites/[^/]+)",
        1,
        ResourceId
    )

// Determine verified Function App membership
| extend
    VerifiedFunctionApp =
        (
            array_length(VerifiedFunctionApps) > 0
            and FunctionAppName in~ (VerifiedFunctionApps)
        )
        or
        (
            array_length(VerifiedFunctionAppResourceIds) > 0
            and FunctionAppResourceId in~ (VerifiedFunctionAppResourceIds)
        )

// STRICT AZURE FUNCTIONS OPERATION MATCHING
| where
    Operation in~ (FunctionOperations)
    or
    (
        Operation in~ (FunctionAppOperations)
        and VerifiedFunctionApp
    )

// OR-BASED TARGET MATCHING
| where
    (array_length(TargetIPs) > 0
        and SourceIP in (TargetIPs))
    or
    (array_length(TargetUsers) > 0
        and Username in~ (TargetUsers))
    or
    (array_length(TargetResourceGroups) > 0
        and ResourceGroupName in~ (TargetResourceGroups))
    or
    (array_length(TargetFunctionApps) > 0
        and FunctionAppName in~ (TargetFunctionApps))

// Categorize Azure Functions activity
| extend
    ActivityCategory = case(
        Operation in~ (
            "Microsoft.Web/sites/functions/write",
            "Microsoft.Web/sites/functions/delete"
        ), "Function Lifecycle",
        Operation in~ (
            "Microsoft.Web/sites/write",
            "Microsoft.Web/sites/delete"
        ), "Function App Lifecycle",
        Operation in~ (
            "Microsoft.Web/sites/config/write",
            "Microsoft.Web/sites/config/delete",
            "Microsoft.Web/sites/config/list/action"
        ), "Function App Configuration",
        Operation in~ (
            "Microsoft.Web/sites/functions/listkeys/action",
            "Microsoft.Web/sites/functions/keys/write",
            "Microsoft.Web/sites/functions/keys/delete",
            "Microsoft.Web/sites/host/listkeys/action"
        ), "Function or Host Key Activity",
        Operation in~ (
            "Microsoft.Web/sites/config/publishingcredentials/list/action",
            "Microsoft.Web/sites/publishxml/action"
        ), "Publishing Credential Access",
        Operation in~ (
            "Microsoft.Web/sites/hostruntime/admin/action"
        ), "Function Runtime Administration",
        Operation in~ (
            "Microsoft.Web/sites/slots/write",
            "Microsoft.Web/sites/slots/delete",
            "Microsoft.Web/sites/slots/slotsswap/action",
            "Microsoft.Web/sites/slots/config/write",
            "Microsoft.Web/sites/slots/config/delete"
        ), "Function App Deployment Slot Activity",
        Operation in~ (
            "Microsoft.Web/sites/extensions/write",
            "Microsoft.Web/sites/slots/extensions/write"
        ), "Function App Extension Modification",
        "Other Azure Functions Activity"
    )

// INVESTIGATION OUTPUT
| project
    TimeGenerated,
    Operation,
    ActivityCategory,
    FunctionAppName,
    FunctionAppResourceId,
    VerifiedFunctionApp,
    ResourceGroup = ResourceGroupName,
    Username,
    SourceIP,
    SubscriptionId,
    ActivityStatusValue,
    ActivitySubstatusValue,
    CorrelationId,
    OperationId,
    EventDataId,
    ResourceId,
    Authorization,
    Properties
| order by TimeGenerated desc
```

### Investigation Target Behavior

- `FunctionOperations` and `FunctionAppOperations` centralize the monitored operations at the top of the query.
- Function-specific operations are eligible regardless of the verified inventory.
- Broader `Microsoft.Web/sites` management operations are included **only** for Function Apps matching `VerifiedFunctionApps` or `VerifiedFunctionAppResourceIds`.
- `TargetIPs`, `TargetUsers`, `TargetResourceGroups`, and `TargetFunctionApps` use **OR logic**: matching any populated target category is sufficient.
- Empty target arrays are ignored. If **all** target arrays are empty, the query returns **no results**.
- The example IP `8.8.8.8` should be replaced with an investigation target.
- To run an unrestricted hunt, remove the target-matching `where` block or deliberately add an all-empty-target bypass. This does **not** remove the separate verified-inventory requirement for general App Service operations.

## Investigation Notes

### Function-Specific Operations

| Operation | Description |
|---|---|
| `Microsoft.Web/sites/functions/write` | Function write or update operation. |
| `Microsoft.Web/sites/functions/delete` | Function deletion operation. |
| `Microsoft.Web/sites/functions/listkeys/action` | Function key listing operation. |
| `Microsoft.Web/sites/functions/keys/write` | Function key write operation. |
| `Microsoft.Web/sites/functions/keys/delete` | Function key deletion operation. |

### Function App Lifecycle and Configuration

| Operation | Description |
|---|---|
| `Microsoft.Web/sites/write` / `delete` | App resource creation, modification, or deletion. |
| `Microsoft.Web/sites/config/write` / `delete` | App configuration changes. |
| `Microsoft.Web/sites/config/list/action` | App configuration access. |
| `Microsoft.Web/sites/host/listkeys/action` | Host key listing. |

### Publishing, Runtime, and Deployment

| Operation | Description |
|---|---|
| `Microsoft.Web/sites/config/publishingcredentials/list/action` | Publishing credential access. |
| `Microsoft.Web/sites/publishxml/action` | Publishing profile-related operation. |
| `Microsoft.Web/sites/hostruntime/admin/action` | Host runtime administration. |
| `Microsoft.Web/sites/slots/write` / `delete` | Deployment slot lifecycle changes. |
| `Microsoft.Web/sites/slots/slotsswap/action` | Slot swap operation. |
| `Microsoft.Web/sites/slots/config/write` / `delete` | Slot configuration changes. |
| `Microsoft.Web/sites/extensions/write` | App extension modification. |
| `Microsoft.Web/sites/slots/extensions/write` | Slot extension modification. |

### Resource and Identity Context

| Field | Investigation Value |
|---|---|
| `FunctionAppName` | App name extracted from the resource ID. |
| `FunctionAppResourceId` | Parent app resource ID. |
| `VerifiedFunctionApp` | Whether the app matches the configured inventory. |
| `Username` / `SourceIP` | Caller and request origin. |
| `ResourceGroup` / `SubscriptionId` | Azure resource scope. |
| `ActivityStatusValue` / `ActivitySubstatusValue` | Recorded operation status. |
| `CorrelationId` / `OperationId` / `EventDataId` | Identifiers for correlation. |
| `Authorization` / `Properties` | Additional operation and authorization context. |

### Verified Function App Inventory

The verified inventory prevents general App Service events from being labeled as Azure Functions activity solely because they use the `Microsoft.Web/sites` provider. Keep the inventory current. An empty verified inventory excludes the broader Function App management operations, but function-specific operations can still match.

## Suspicious Activity Indicators

1. Unexpected function or Function App modifications.
2. Function or host key access by unfamiliar callers.
3. Publishing credential access outside approved release processes.
4. Configuration changes involving sensitive settings.
5. Host runtime administrative activity from unexpected identities.
6. Deployment slot swaps or configuration changes outside release windows.
7. Unapproved extension modifications.
8. Function changes shortly after suspicious identity or role activity.
9. Repeated failed management operations followed by successful changes.
10. Changes affecting production Function Apps from unusual source IPs.

## Recommended Investigation Steps

1. **Identify the caller:** Review `Username`, `SourceIP`, and `Authorization`.
2. **Verify the resource:** Check `FunctionAppName`, `FunctionAppResourceId`, and `VerifiedFunctionApp`.
3. **Inspect the operation:** Review `Operation` and `ActivityCategory`.
4. **Confirm the outcome:** Examine `ActivityStatusValue`, `ActivitySubstatusValue`, and the original event.
5. **Review sensitive changes:** Investigate key access, publishing credentials, configuration changes, and deployment slot activity.
6. **Correlate events:** Use `CorrelationId`, `OperationId`, and `EventDataId`.
7. **Check related telemetry:** Review Function App logs, deployment records, and identity activity where available.
8. **Validate authorization:** Confirm changes with the resource owner and deployment team.

## False Positives

Legitimate activity may originate from:

- Azure DevOps and GitHub Actions pipelines
- ARM, Bicep, or Terraform deployments
- Authorized developers and administrators
- Scheduled configuration maintenance
- Key rotation and credential management
- Deployment slot promotions and swaps
- Extension upgrades
- Security assessments and inventory activity

## References

- [Microsoft Learn: AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [Microsoft Learn: Monitor Azure Functions](https://learn.microsoft.com/en-us/azure/azure-functions/monitor-functions)
- [Microsoft Learn: FunctionAppLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/functionapplogs)
- [MITRE ATT&CK T1648: Serverless Execution](https://attack.mitre.org/techniques/T1648/)
