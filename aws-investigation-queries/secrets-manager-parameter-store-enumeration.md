# AWS Secrets Manager & SSM Parameter Store Enumeration

## Description

Detects potential enumeration and access activity involving AWS Secrets Manager
and AWS Systems Manager (SSM) Parameter Store.

Attackers may enumerate secrets and parameters to identify stored credentials,
API keys, authentication tokens, and other sensitive configuration information.

This query identifies AWS CloudTrail events associated with:

- Secrets Manager enumeration
- Secrets Manager metadata discovery
- Secret value retrieval
- SSM Parameter Store enumeration
- SSM parameter retrieval
- Parameter history discovery
- Bulk secret and parameter access

## MITRE ATT&CK

- **T1552.001** - Unsecured Credentials: Credentials In Files
- **T1552.004** - Unsecured Credentials: Private Keys
- **T1526** - Cloud Service Discovery

## Data Source

- AWS CloudTrail
- Microsoft Sentinel
- Table: `AWSCloudTrail`

## KQL Query

```kql
// AWS Secrets Manager and SSM Parameter Store Enumeration
// Microsoft Sentinel - AWSCloudTrail

let lookback = 7d;

// Investigation targets
// Leave empty to include all activity.
// Multiple values are evaluated using OR logic.

let TargetIPs = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetUsers = dynamic([]);
let TargetRoles = dynamic([]);
let TargetRegions = dynamic([]);

// AWS Secrets Manager API operations
let SecretsManagerEvents = dynamic([
    "ListSecrets",
    "DescribeSecret",
    "ListSecretVersionIds",
    "GetSecretValue",
    "BatchGetSecretValue",
    "GetResourcePolicy"
]);

// AWS SSM Parameter Store API operations
let SSMParameterEvents = dynamic([
    "DescribeParameters",
    "GetParameter",
    "GetParameters",
    "GetParametersByPath",
    "GetParameterHistory"
]);

AWSCloudTrail
| where TimeGenerated >= ago(lookback)
| where EventSource in~ (
    "secretsmanager.amazonaws.com",
    "ssm.amazonaws.com"
)
| where EventName in~ (SecretsManagerEvents)
    or EventName in~ (SSMParameterEvents)
| extend
    SourceIP = tostring(SourceIpAddress),
    AWSAccount = tostring(RecipientAccountId),
    AWSRegion = tostring(AWSRegion),
    IdentityArn = tostring(UserIdentityArn),
    IdentityType = tostring(UserIdentityType),
    IdentityName = tostring(UserIdentityUserName),
    UserAgentString = tostring(UserAgent),
    RequestDetails = tostring(RequestParameters),
    ResponseDetails = tostring(ResponseElements),
    Error = tostring(ErrorCode)
| where
    (array_length(TargetIPs) == 0 or SourceIP in (TargetIPs))
    or (array_length(TargetAccounts) > 0 and AWSAccount in (TargetAccounts))
    or (array_length(TargetUsers) > 0 and IdentityName in~ (TargetUsers))
    or (array_length(TargetRoles) > 0 and IdentityArn has_any (TargetRoles))
    or (array_length(TargetRegions) > 0 and AWSRegion in~ (TargetRegions))
| extend ActivityCategory = case(
    EventName in~ ("ListSecrets", "DescribeSecret", "ListSecretVersionIds"),
        "Secrets Manager Enumeration",
    EventName in~ ("GetSecretValue", "BatchGetSecretValue"),
        "Secrets Manager Secret Access",
    EventName == "GetResourcePolicy",
        "Secrets Manager Policy Discovery",
    EventName in~ ("DescribeParameters"),
        "SSM Parameter Enumeration",
    EventName in~ ("GetParameter", "GetParameters", "GetParametersByPath"),
        "SSM Parameter Access",
    EventName == "GetParameterHistory",
        "SSM Parameter History Discovery",
    "Other"
)
| project
    TimeGenerated,
    AWSAccount,
    AWSRegion,
    SourceIP,
    IdentityArn,
    IdentityName,
    IdentityType,
    EventSource,
    EventName,
    ActivityCategory,
    UserAgentString,
    RequestDetails,
    ResponseDetails,
    Error
| order by TimeGenerated desc
```

## Investigation Notes

### Secrets Manager Enumeration

Monitor the following API operations:

| API Operation | Description |
|---|---|
| ListSecrets | Enumerates available secrets |
| DescribeSecret | Retrieves secret metadata |
| ListSecretVersionIds | Enumerates secret versions |
| GetSecretValue | Retrieves a secret value |
| BatchGetSecretValue | Retrieves multiple secret values |
| GetResourcePolicy | Retrieves a secret resource policy |

### SSM Parameter Store Enumeration

| API Operation | Description |
|---|---|
| DescribeParameters | Enumerates parameter metadata |
| GetParameter | Retrieves an individual parameter |
| GetParameters | Retrieves multiple parameters |
| GetParametersByPath | Retrieves parameters by hierarchy |
| GetParameterHistory | Retrieves parameter version history |

## Suspicious Activity Indicators

Potential indicators include:

1. High volumes of `ListSecrets` or `DescribeParameters` calls.
2. Enumeration followed by `GetSecretValue` activity.
3. Multiple `GetParameter` requests from an unusual identity.
4. Parameter enumeration across multiple AWS regions.
5. Unexpected use of `GetParametersByPath`.
6. Secret retrieval from unfamiliar source IP addresses.
7. Enumeration using unexpected IAM roles or assumed-role sessions.
8. Repeated access-denied errors during secret discovery.

## Recommended Investigation Steps

1. Identify the IAM principal performing the operations.
2. Review the source IP address and user agent.
3. Determine whether the activity is expected for the principal.
4. Identify the AWS accounts and regions involved.
5. Review the sequence of enumeration and retrieval events.
6. Examine IAM permissions associated with the identity.
7. Correlate with other suspicious AWS CloudTrail activity.
8. Determine whether sensitive secrets or parameters were accessed.

## False Positives

Legitimate activity may originate from:

- AWS Lambda functions
- AWS Systems Manager automation
- Infrastructure-as-Code deployments
- CI/CD pipelines
- Configuration management systems
- Security inventory tools
- Authorized administrative activity

## References

- AWS Secrets Manager documentation
- AWS Systems Manager Parameter Store documentation
- AWS CloudTrail documentation
- MITRE ATT&CK Cloud Service Discovery
