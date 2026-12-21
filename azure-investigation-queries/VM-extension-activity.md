// ============================================================
// AZURE VM EXTENSION ACTIVITY
// Configurable Targets | OR-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetUsers = dynamic([]);
let TargetSubscriptions = dynamic([]);
let TargetResourceGroups = dynamic([]);
let TargetVMs = dynamic([]);
let TargetExtensions = dynamic([]);

// AZURE VM EXTENSION INVESTIGATION
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where OperationNameValue in~ (
    "Microsoft.Compute/virtualMachines/extensions/write",
    "Microsoft.Compute/virtualMachines/extensions/delete"
)

// NORMALIZE FIELDS
| extend
    SourceIP = tostring(CallerIpAddress),
    Username = tostring(Caller),
    Subscription = tostring(SubscriptionId),
    ResourceGroupName = tostring(ResourceGroup),
    ResourceId = tostring(_ResourceId),
    Operation = tostring(OperationNameValue)

// EXTRACT VM AND EXTENSION NAMES
| extend
    VMName = extract(
        @"(?i)/virtualMachines/([^/]+)",
        1,
        ResourceId
    ),
    ExtensionName = extract(
        @"(?i)/extensions/([^/]+)",
        1,
        ResourceId
    )

// OR-BASED TARGET MATCHING
| where
    (array_length(TargetIPs) > 0
        and SourceIP in (TargetIPs))
    or
    (array_length(TargetUsers) > 0
        and Username in~ (TargetUsers))
    or
    (array_length(TargetSubscriptions) > 0
        and Subscription in (TargetSubscriptions))
    or
    (array_length(TargetResourceGroups) > 0
        and ResourceGroupName in~ (TargetResourceGroups))
    or
    (array_length(TargetVMs) > 0
        and VMName in~ (TargetVMs))
    or
    (array_length(TargetExtensions) > 0
        and ExtensionName in~ (TargetExtensions))

// CLASSIFY ACTIVITY
| extend ActivityType = case(
    Operation endswith "/write",
        "Extension Installation/Modification",
    Operation endswith "/delete",
        "Extension Deletion",
    "Other"
)

// INVESTIGATION OUTPUT
| project
    TimeGenerated,
    ActivityType,
    Operation,
    VMName,
    ExtensionName,
    ResourceGroupName,
    Subscription,
    Username,
    SourceIP,
    ActivityStatusValue,
    CorrelationId,
    ResourceId

| order by TimeGenerated desc
