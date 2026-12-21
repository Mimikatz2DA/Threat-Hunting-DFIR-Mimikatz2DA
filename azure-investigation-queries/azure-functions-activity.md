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
// Configurable Targets | OR-Based Matching
// ============================================================
// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetUsers = dynamic([]);
let TargetResourceGroups = dynamic([]);
let TargetFunctionApps = dynamic([]);
// AZURE FUNCTIONS INVESTIGATION
AzureActivity
| where TimeGenerated >= ago(Lookback)
// Relevant Azure Functions and App Service operations
| where OperationNameValue in~ (
    "Microsoft.Web/sites/functions/write",
    "Microsoft.Web/sites/functions/delete",
    "Microsoft.Web/sites/write",
    "Microsoft.Web/sites/delete",
    "Microsoft.Web/sites/config/write",
    "Microsoft.Web/sites/config/delete",
    "Microsoft.Web/sites/publishxml/action",
    "Microsoft.Web/sites/hostruntime",
    "Microsoft.Web/sites/hostruntime/admin/action",
    "Microsoft.Web/sites/slots/write",
    "Microsoft.Web/sites/slots/delete"
)
// Normalize investigation fields
| extend
    SourceIP = tostring(CallerIpAddress),
    Username = tostring(Caller),
    ResourceGroupName = tostring(ResourceGroup),
    ResourceId = tostring(_ResourceId),
    Operation = tostring(OperationNameValue)
// Extract function app name from resource ID
| extend
    FunctionAppName = extract(
        @"(?i)/providers/Microsoft\.Web/sites/([^/]+)",
        1,
        ResourceId
    )
// OR-BASED TARGET MATCHING
| where
    (
        array_length(TargetIPs) > 0
        and SourceIP in (TargetIPs)
    )
    or
    (
        array_length(TargetUsers) > 0
        and Username in~ (TargetUsers)
    )
    or
    (
        array_length(TargetResourceGroups) > 0
        and ResourceGroupName in~ (TargetResourceGroups)
    )
    or
    (
        array_length(TargetFunctionApps) > 0
        and FunctionAppName in~ (TargetFunctionApps)
    )
// INVESTIGATION OUTPUT
| project
    TimeGenerated,
    Operation,
    FunctionAppName,
    ResourceGroup = ResourceGroupName,
    Username,
    SourceIP,
    SubscriptionId,
    ActivityStatusValue,
    CorrelationId,
    ResourceId
| order by TimeGenerated desc
```
