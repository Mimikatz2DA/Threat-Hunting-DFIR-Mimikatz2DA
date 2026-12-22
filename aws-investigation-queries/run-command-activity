# AWS Systems Manager Run Command Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-22
**Platform:** AWS  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects AWS Systems Manager (SSM) Run Command activity involving remote command submission, cancellation, enumeration, and execution-status retrieval. This hunt can help identify unexpected administrative command execution on EC2 instances and other Systems Manager managed nodes.

The query identifies:

- Remote command requests through `SendCommand`
- Cancellation requests through `CancelCommand`
- Command history and invocation enumeration
- Requests for individual command invocation details
- Calling identities, source IPs, account IDs, document names, command IDs, and target instances

An API event does not, by itself, prove that a command executed successfully on a managed node.

## MITRE ATT&CK

- **Tactic:** Execution
- **Technique:** Cloud Administration Command
- **Technique ID:** T1651
- **Related Technique:** Command and Scripting Interpreter: Cloud API (T1059.009)

> T1651 is the most direct mapping for potential misuse of SSM Run Command. API discovery and status checks alone are not proof of malicious execution.

## Data Source

- **Cloud Platform:** Amazon Web Services (AWS)
- **Log Source:** AWS CloudTrail API logs
- **Primary Table:** `AWSCloudTrail`
- **Query Language:** Kusto Query Language (KQL)

## KQL Query

```kql
// ============================================================
// AWS SYSTEMS MANAGER RUN COMMAND ACTIVITY
// Configurable Targets | AND-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let TargetInstances = dynamic([]);
let TargetDocuments = dynamic([]);
let TargetCommands = dynamic([]);

// AWS SSM RUN COMMAND API EVENTS TO MONITOR
let SSMEvents = dynamic([
    "SendCommand",
    "CancelCommand",
    "ListCommands",
    "ListCommandInvocations",
    "GetCommandInvocation"
]);

// AWS SSM RUN COMMAND INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "ssm.amazonaws.com"
| where EventName in~ (SSMEvents)
| extend
    SourceIP = tostring(SourceIpAddress),
    AWSAccountId = tostring(RecipientAccountId),
    Username = tostring(UserIdentityUserName),
    UserArn = tostring(UserIdentityArn),
    AccessKey = tostring(UserIdentityAccessKeyId),
    RequestJson = parse_json(RequestParameters),
    ResponseJson = parse_json(ResponseElements)
| extend
    DocumentName = tostring(RequestJson.documentName),
    RequestedInstances = tostring(RequestJson.instanceIds),
    RequestedTargets = tostring(RequestJson.targets),
    CommandParameters = tostring(RequestJson.parameters),
    RequestedCommandId = tostring(RequestJson.commandId),
    ResponseCommandId = tostring(ResponseJson.command.commandId),
    ResponseStatus = tostring(ResponseJson.command.status),
    ResponseDocumentName = tostring(ResponseJson.command.documentName),
    ResponseInstanceIds = tostring(ResponseJson.command.instanceIds),
    ResponseTargets = tostring(ResponseJson.command.targets)
| extend
    CommandId = coalesce(
        RequestedCommandId,
        ResponseCommandId
    ),
    SSMDocument = coalesce(
        DocumentName,
        ResponseDocumentName
    ),
    TargetInstanceIds = coalesce(
        RequestedInstances,
        ResponseInstanceIds
    ),
    TargetSelectors = coalesce(
        RequestedTargets,
        ResponseTargets
    )
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetAccounts) == 0 or AWSAccountId in (TargetAccounts))
    and (array_length(TargetUsers) == 0 or Username in~ (TargetUsers))
    and (array_length(TargetIdentityArns) == 0 or UserArn in~ (TargetIdentityArns))
    and (array_length(TargetAccessKeys) == 0 or AccessKey in (TargetAccessKeys))
    and (array_length(TargetInstances) == 0 or TargetInstanceIds has_any (TargetInstances))
    and (array_length(TargetDocuments) == 0 or SSMDocument in~ (TargetDocuments))
    and (array_length(TargetCommands) == 0 or CommandId in~ (TargetCommands))
| extend TimeGenerated = strcat(
    format_datetime(TimeGenerated, "yyyy-MM-dd"),
    "T",
    format_datetime(TimeGenerated, "HH:mm:ss.fffffff"),
    "Z"
)
| project
    TimeGenerated,
    EventName,
    UserArn,
    Username,
    AccessKey,
    CommandId,
    SSMDocument,
    TargetInstanceIds,
    TargetSelectors,
    CommandParameters,
    ResponseStatus,
    SourceIP,
    UserAgent,
    AWSAccountId,
    ErrorCode,
    AwsEventId
| order by TimeGenerated desc
```

### Investigation Target Behavior

- `SSMEvents` centralizes the monitored API event names at the top of the query.
- Populated target arrays use **AND logic**: an event must satisfy every populated target category.
- Empty arrays disable their corresponding filters. If **all** target arrays are empty, the query includes all matching SSM API events.
- The default `TargetIPs` value, `8.8.8.8`, is an example investigation filter and should be replaced or cleared.
- `TargetInstances` uses `has_any` against a stringified instance-ID array; validate results against the original request, especially when targeting via tags or resource groups.
- `TargetCommands` filters by SSM **command ID**, not by command text. `CommandParameters` is displayed for review but is not searched by `TargetCommands`.

## Investigation Notes

### SSM Run Command API Operations

| API Operation | Description |
|---|---|
| `SendCommand` | Requests execution of an SSM document on selected managed nodes. |
| `CancelCommand` | Requests cancellation of an existing command. |
| `ListCommands` | Lists command history and status information. |
| `ListCommandInvocations` | Lists command invocations for managed nodes. |
| `GetCommandInvocation` | Retrieves details for a command invocation or document plugin. |

### Command and Target Context

| Field | Investigation Value |
|---|---|
| `CommandId` | Identifier for correlating command activity. |
| `SSMDocument` | SSM document used for the command, when available. |
| `TargetInstanceIds` | Explicitly requested managed-node IDs, when present. |
| `TargetSelectors` | Target selectors such as tags, when present. |
| `CommandParameters` | Submitted document parameters, which may contain sensitive content. |
| `ResponseStatus` | Status included in the response, if populated. |
| `UserArn` / `Username` / `AccessKey` | Calling identity context. |
| `SourceIP` / `UserAgent` | Request origin and client information. |
| `AWSAccountId` | Recipient account ID in the CloudTrail event. |
| `ErrorCode` / `AwsEventId` | API error and event correlation fields. |

### Execution Status and Scope

`SendCommand` records a command submission, not proof of successful execution on every targeted node. Confirm command and per-node invocation status using available SSM execution records and host telemetry. `GetCommandInvocation` returns plugin-level details, while `ListCommandInvocations` and `ListCommands` provide other execution-status views.

> **Sensitive data:** `CommandParameters` can contain scripts, credentials, or other secrets. Restrict access to query results and avoid copying raw parameters into tickets, repositories, or public reports.

## Suspicious Activity Indicators

1. `SendCommand` calls by identities that do not normally administer managed nodes.
2. Commands targeting sensitive production instances or unusually large groups of nodes.
3. Unexpected SSM documents or command parameters.
4. Command submission from unfamiliar IP addresses or user agents.
5. Run Command activity shortly after suspicious IAM or STS activity.
6. Repeated command submissions or cancellations outside maintenance windows.
7. Enumeration of command history by unexpected identities.
8. Command execution requests followed by unusual host processes or network connections.
9. Use of broad tag selectors to reach many managed nodes.
10. Multiple failed API requests followed by a successful command submission.

## Recommended Investigation Steps

1. **Identify the caller:** Review `UserArn`, `Username`, `AccessKey`, and `AWSAccountId`.
2. **Review the source:** Validate `SourceIP` and `UserAgent` against known administration systems.
3. **Inspect the command:** Examine `SSMDocument` and carefully review `CommandParameters` in a restricted environment.
4. **Identify targets:** Review `TargetInstanceIds` and `TargetSelectors` to determine the intended managed nodes.
5. **Correlate command events:** Use `CommandId` and `AwsEventId` to connect submission, cancellation, and status requests.
6. **Verify execution:** Review per-node invocation status, command output, and host logs where available.
7. **Check related activity:** Investigate preceding role assumptions, permission changes, and subsequent host behavior.
8. **Validate authorization:** Confirm the activity with the system owner or change record.

## False Positives

Legitimate activity may originate from:

- Systems Manager maintenance and patching
- Approved incident response or troubleshooting
- Configuration management and bootstrap automation
- CI/CD deployment pipelines
- Software installation and update workflows
- Fleet-wide administrative operations
- Scheduled operational scripts
- Security assessments and compliance checks

## References

- [AWS Systems Manager: Run Command](https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command.html)
- [AWS Systems Manager: Running commands on managed nodes](https://docs.aws.amazon.com/systems-manager/latest/userguide/running-commands.html)
- [AWS Systems Manager: GetCommandInvocation](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetCommandInvocation.html)
- [MITRE ATT&CK T1651: Cloud Administration Command](https://attack.mitre.org/techniques/T1651/)
- [MITRE ATT&CK T1059.009: Command and Scripting Interpreter, Cloud API](https://attack.mitre.org/techniques/T1059/009/)
