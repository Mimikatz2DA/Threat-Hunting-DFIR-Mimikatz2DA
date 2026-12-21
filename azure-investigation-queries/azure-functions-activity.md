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
let TargetUserPrincipals = dynamic([]);
let TargetResourceGroups = dynamic([]);
let TargetFunctionApps = dynamic([]);
// AZURE FUNCTIONS INVESTIGATION
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where OperationNameValue has_any (
    "Microsoft.Web/sites/functions/write",
    "Microsoft.Web/sites/functions/delete",
    "Microsoft.Web/sites/write",
    "Microsoft.Web/sites/config/write",
    "Microsoft.Web/sites/publishxml/action",
    "Microsoft.Web/sites/hostruntime"
)
| extend
    SourceIP          = tostring(CallerIpAddress),
    Username          = tostring(Caller),
    UserPrincipalName = tostring(parse_json(Identity).claims.upn),
    ResourceGroup     = tostring(ResourceGroup),
    FunctionAppName   = tostring(Resource),
    Operation         = tostring(OperationNameValue)
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetUsers) == 0 or Username in~ (TargetUsers))
    and (array_length(TargetUserPrincipals) == 0 or UserPrincipalName in~ (TargetUserPrincipals))
    and (array_length(TargetResourceGroups) == 0 or ResourceGroup in~ (TargetResourceGroups))
    and (array_length(TargetFunctionApps) == 0 or FunctionAppName in~ (TargetFunctionApps))
| extend TimeGenerated = strcat(
    format_datetime(TimeGenerated, "yyyy-MM-dd"),
    "T",
    format_datetime(TimeGenerated, "HH:mm:ss.fffffff"),
    "Z"
)
| project
    TimeGenerated,
    Operation,
    FunctionAppName,
    ResourceGroup,
    Username,
    UserPrincipalName,
    SourceIP,
    SubscriptionId,
    ActivityStatusValue,
    CorrelationId
| order by TimeGenerated desc
