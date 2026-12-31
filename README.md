# SOC Portfolio

I build security operations labs to answer practical questions. Can an analyst trace an alert to its source? Can separate teams share a platform without seeing one another's cases? Can a reviewer tell what a proposed change will do before it runs?

## [Covain SOC Lab — From Alert to Remediation](projects/covain-soc-capstone/)

A coordinated incident response exercise for a fictional managed security service provider. I ran three different web applications on three AWS instances and connected identity, monitoring, vulnerability reports, investigation and remediation.

| Engineering decision | Evidence |
|---|---|
| Route activity by the service that handled it | [Nine sign-ins traced from Wazuh to IRIS](projects/covain-soc-capstone/docs/07-evidence.md) |
| Separate three student teams while retaining reviewer oversight | [Authentication gateways and automated onboarding](projects/covain-soc-capstone/access/README.md) |
| Require evidence and approval before changes | [Three case investigations and seven baseline findings](projects/covain-soc-capstone/docs/08-investigation.md) |
| Trace an incident from endpoint to case | [Covain Endpoint Security, 12 IRIS tasks and six cross-group access tests](projects/covain-soc-capstone/docs/endpoint-security.md) |
| Validate cloud evidence before a recovery decision | [Prowler, nine case tasks and an offline export check](projects/covain-soc-capstone/docs/prowler.md) |
| Run the lab within a constrained cloud budget | [Terraform, schedules and cost model](projects/covain-soc-capstone/docs/01-aws.md) |

**[Read the project](projects/covain-soc-capstone/README.md)** · **[Start the build](projects/covain-soc-capstone/docs/01-aws.md)** · **[Inspect the code](projects/covain-soc-capstone/integration/bridge.py)** · **[Run the offline tests](projects/covain-soc-capstone/tests/test_lab.py)**

The published work uses fictional client names, sanitized deployment examples and selected historical record numbers. Credentials, participant records, live endpoints and original evidence stay outside this repository.
