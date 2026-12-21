# [Query Title]

**Author:** Your Name  
**Last Updated:** YYYY-MM-DD  
**Platform:** AWS / Azure / Multi-cloud

---

## Description
Brief explanation of what this hunt detects and why it is valuable during threat hunting or incident response.

## MITRE ATT&CK Mapping
- Tactic: Exfiltration
- Technique: Exfiltration to Cloud Storage
- Technique ID: T1567.002

## Data Source
- Primary table(s): 
- Required logs: 

## Query

```kql
AWSCloudTrail
| where TimeGenerated > ago(7d)
| where EventSource == "s3.amazonaws.com"
| where EventName in ("PutObject", "UploadPart", "CompleteMultipartUpload", "CreateMultipartUpload")
| extend 
    BucketName = tostring(parse_json(RequestParameters).bucketName),
    ObjectKey  = tostring(parse_json(RequestParameters).key),
    SourceIP   = SourceIPAddress,
    UserArn    = UserIdentityArn,
    AccessKey  = UserIdentityAccessKeyId,
    UserAgent  = UserAgent
| project 
    TimeGenerated,
    EventName,
    BucketName,
    ObjectKey,
    UserArn,
    AccessKey,
    SourceIP,
    UserAgent,
    RecipientAccountId,
    EventID
| order by TimeGenerated desc
```
