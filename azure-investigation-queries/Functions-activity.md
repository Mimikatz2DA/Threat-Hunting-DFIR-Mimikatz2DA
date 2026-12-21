# Azure Functions Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-20  
**Platform:** Azure

---

## Description
Detects creation, modification, deletion, and configuration changes of Azure Functions. This query is useful for identifying potential persistence mechanisms, unauthorized code deployment, or suspicious changes to serverless workloads.

## MITRE ATT&CK Mapping
- **Tactic:** Persistence
- **Technique:** Serverless Execution
- **Technique ID:** T1648

## Data Source
- Primary table(s): AzureActivity
- Required logs: Azure Activity Logs

## Query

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
