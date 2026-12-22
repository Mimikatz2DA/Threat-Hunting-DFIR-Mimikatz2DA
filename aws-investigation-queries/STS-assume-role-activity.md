# STS Assumed Role Activity

**Author:** Dominic Dal Cerro  
**Last Updated:** 2026-12-20  
**Platform:** AWS  
**Category:** Cloud Security / Threat Hunting

---

## Description

Detects AWS Security Token Service (STS) role-assumption requests, including standard IAM role assumption and federated role assumption through SAML or web identity providers.

Role assumption is a legitimate way to obtain temporary AWS credentials, but unexpected use may indicate compromised identities, unauthorized cross-account access, privilege escalation, or lateral movement.

This query identifies AWS CloudTrail events associated with:

- IAM role assumption through `AssumeRole`
- SAML federation through `AssumeRoleWithSAML`
- Web identity federation through `AssumeRoleWithWebIdentity`
- Attempts to assume sensitive or unexpected roles
- Role-assumption requests from specified source IP addresses or identities
- Failed role-assumption attempts and related access errors

The query supports configurable investigation targets for source IP addresses, AWS accounts, users, identity ARNs, access keys, and requested roles.

## MITRE ATT&CK

- **Tactic:** Privilege Escalation / Lateral Movement (investigation context)
- **Technique:** Valid Accounts: Cloud Accounts
- **Technique ID:** T1078.004

> The mapped ATT&CK technique describes abuse of valid cloud accounts. An STS role-assumption event alone does not establish malicious activity or privilege escalation.

## Data Source

- **Cloud Platform:** Amazon Web Services (AWS)
- **Log Source:** AWS CloudTrail API Logs
- **Primary Table:** `AWSCloudTrail`
- **Query Language:** Kusto Query Language (KQL)

## KQL Query

```kql
// ============================================================
// AWS STS ASSUMED ROLE ACTIVITY
// Configurable Targets | AND-Based Matching
// ============================================================

// INVESTIGATION CONFIGURATION
let Lookback = 7d;
let TargetIPs = dynamic(["8.8.8.8"]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let TargetRoles = dynamic([]);

// STS API EVENTS TO MONITOR
let STSEvents = dynamic([
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity"
]);

// STS ASSUME ROLE INVESTIGATION
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where EventSource == "sts.amazonaws.com"
| where EventName in~ (STSEvents)
| extend
    SourceIP = tostring(SourceIpAddress),
    AWSAccountId = tostring(RecipientAccountId),
    Username = tostring(UserIdentityUserName),
    UserArn = tostring(UserIdentityArn),
    AccessKey = tostring(UserIdentityAccessKeyId),
    RequestedRole = tostring(parse_json(RequestParameters).roleArn),
    RoleSessionName = tostring(parse_json(RequestParameters).roleSessionName)
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    and (array_length(TargetAccounts) == 0 or AWSAccountId in (TargetAccounts))
    and (array_length(TargetUsers) == 0 or Username in~ (TargetUsers))
    and (array_length(TargetIdentityArns) == 0 or UserArn in~ (TargetIdentityArns))
    and (array_length(TargetAccessKeys) == 0 or AccessKey in (TargetAccessKeys))
    and (array_length(TargetRoles) == 0 or RequestedRole in~ (TargetRoles))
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
    RequestedRole,
    RoleSessionName,
    SourceIP,
    UserAgent,
    AWSAccountId,
    ErrorCode,
    AwsEventId
| order by TimeGenerated desc
```

### Investigation Target Behavior

- Empty target arrays disable their corresponding filters.
- Populated target arrays are combined with **AND** logic: events must match every populated target category.
- The default `TargetIPs` value is `8.8.8.8`, so the query initially searches only for requests from that address.
- To search all matching STS activity, set `TargetIPs = dynamic([])` and leave the other target arrays empty.
- To search for an event matching **any** configured target category instead, the filtering expression must be changed to OR-based logic.

## Investigation Notes

### STS Role-Assumption Operations

| API Operation | Description |
|---|---|
| `AssumeRole` | Requests temporary credentials for an IAM role. |
| `AssumeRoleWithSAML` | Requests temporary credentials using SAML federation. |
| `AssumeRoleWithWebIdentity` | Requests temporary credentials using a web identity token. |

### Identity and Session Fields

| Field | Investigation Value |
|---|---|
| `UserArn` | ARN of the identity initiating the request, when populated. |
| `Username` | IAM username, when available. May be empty for some identity types. |
| `AccessKey` | Access key associated with the calling identity, when available. |
| `RequestedRole` | ARN of the role requested in the STS call. |
| `RoleSessionName` | Session name supplied for the requested role. |
| `AWSAccountId` | Recipient account ID recorded in CloudTrail. |
| `SourceIP` | Source IP address recorded for the API request. |
| `UserAgent` | Client or SDK associated with the request. |
| `ErrorCode` | Error information that can help distinguish failed attempts. |
| `AwsEventId` | CloudTrail event identifier for correlation. |

### Role-Assumption Investigation

Review whether the requested role is expected for the initiating identity and whether the role's permissions and trust relationships align with approved access patterns. Correlate successful role assumption with subsequent API activity performed using the resulting session, where logs permit.

## Suspicious Activity Indicators

Potential indicators include:

1. Role-assumption attempts from unfamiliar source IP addresses.
2. Attempts to assume privileged or rarely used IAM roles.
3. Unexpected cross-account role-assumption requests.
4. Multiple failed role-assumption attempts followed by a successful request.
5. Role assumption by an identity that does not normally use STS.
6. Unusual role session names or user agents.
7. Repeated requests across multiple roles in a short interval.
8. Role assumption followed by unexpected IAM or resource-management actions.
9. Federation-based role assumption outside approved identity-provider workflows.
10. Assumed-role sessions associated with anomalous activity elsewhere in CloudTrail.

## Recommended Investigation Steps

1. **Identify the caller:** Review `UserArn`, `Username`, and `AccessKey` to establish the initiating principal.
2. **Inspect the requested role:** Examine `RequestedRole` and determine its permissions and trust policy.
3. **Review the source:** Check `SourceIP` and `UserAgent` against known administration and automation patterns.
4. **Assess the session:** Examine `RoleSessionName` and available source-identity or session-context fields in the underlying CloudTrail event.
5. **Check the result:** Review `ErrorCode` and the original event to determine whether the request succeeded.
6. **Correlate activity:** Use `AwsEventId`, timestamps, principal details, and available session identifiers to investigate related events.
7. **Validate authorization:** Confirm the activity with the identity or application owner.
8. **Escalate anomalies:** Investigate unexpected privilege changes, cross-account access, or follow-on resource activity.

## False Positives

Legitimate activity may originate from:

- AWS IAM role switching by authorized administrators
- AWS IAM Identity Center or federated sign-in workflows
- CI/CD pipelines and deployment automation
- AWS Lambda and other AWS workloads using roles
- Kubernetes workloads using web identity federation
- Cross-account operational and security monitoring
- Scheduled automation and infrastructure management
- Incident response or security assessment activity

## References

- [AWS: Logging IAM and STS API calls with CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [AWS: Monitor actions taken with assumed roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html)
- [AWS: CloudTrail userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- [MITRE ATT&CK: Valid Accounts, Cloud Accounts (T1078.004)](https://attack.mitre.org/techniques/T1078/004/)
