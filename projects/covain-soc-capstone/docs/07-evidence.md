[Project](../README.md) / 07 of 09

# What the lab proved

The figures below come from the original Covain exercise in December 2026. They describe different checkpoints. A fresh build creates new references. This repository contains selected record numbers for traceability, with raw alerts, scan exports and participant identifiers held privately.

## Nine desk logins traced through two systems

A temporary student in each group opened each of the three desks. Wazuh rule **110503** matched the login, then the corresponding IRIS alert was found by the same application event identifier. The grid contains IRIS alert numbers.

| Student membership | Managed Detection · G1 | Incident Response · G2 | Exposure Management · G3 |
|---|---:|---:|---:|
| G1 | #842 | #844 | #846 |
| G2 | #859 | #862 | #863 |
| G3 | #872 | #873 | #877 |

For example, the G2 visitor's Incident Response sign-in produced Wazuh record `1798445715.186464` and IRIS alert **#862**. A login shows that the identity reached the desk. Separate ticket events establish what the person changed.

## Final IRIS scope check

| Role | Number of people | Cases under Following | Visible alerts at checkpoint |
|---|---:|---|---:|
| G1 | 5 | #5, #8 | 123 |
| G2 | 5 | #6, #9 | 118 |
| G3 | 4 | #7, #10 | 114 |
| Reviewers | 3 | #5 through #10 | 956 each |
| Instructor | 1 | #5 through #10 | 956 |

**Reconciliation.** 123 + 118 + 114 = 355 service alerts. Another 601 belonged to the central scope. The total was 956. Each reviewer saw the same population. Adding reviewer counts would overstate the number of alerts.

Three temporary users were provisioned for the final enrollment test. Each saw seven tiles, two expected case links under Following and no demo case. Checks covered the central board and each group board. Three student contexts denied 21 out-of-scope record reads plus nine demo-case, task and note requests. The temporary logins were removed. A final permissions regression covered 14 students, three persistent group test identities, three reviewers and one administrator. The browser walkthrough used temporary accounts. The 21-account regression used each user's actual authorization context.

## The issue that changed the design

The common analyst group originally conferred access to a demo investigation. Limiting a dashboard filter left that underlying grant in place. Removing the group grant and checking **effective** case access before activation fixed the issue. The Home page also needed an explicit follow for each assigned case. Verifying the two links directly caught a false negative from matching shortened titles in the activity feed.

## Endpoint evidence after the initial cohort check

I added [Velociraptor](velociraptor.md) later. Three completed inventories produced three informational IRIS alerts. The six cases retained their original 46 alert links. I read back nine new tasks, verified 5, 5 and 4 student assignees per task in the respective groups and checked the four reviewers’ case access. Each case retained its prior state. These checks cover evidence delivery and assignment. Student investigation outcomes remain open.

I then changed the portal entry to [Covain Endpoint Security](endpoint-security.md). In three fresh group sessions, each test account saw one host, two assigned cases, thirteen investigation alerts and its saved collection. All six requests for a different group's records returned HTTP 403. I updated twelve existing IRIS tasks in place and compared all 34 tasks with their prior state. All case associations, titles, assignees and statuses were preserved.

## Prowler evidence and team isolation

I checked three dashboard views against their authorised resources. The [offline checker](../cloud/verify_export.py) accepted all three matching reports and rejected the six cross-group combinations. In a separate browser test, each team exported its own four rows through Authentik. Repeating the collectors refreshed the views and retained ten unique alert references.

I assigned three [cloud investigation tasks](prowler.md) per team, then read them back in IRIS. The 14 students received 42 task assignments. All nine tasks remained open. The six case states, 25 prior tasks, 46 existing alert links and reviewer permissions stayed intact.

## Independent validation checklist

| Check | Procedure | Acceptance |
|---|---|---|
| Identity | Use a new browser profile per test user, sign in once and open each tile | Correct named user, no shared session, only assigned privileges |
| Application | Create and advance a ticket on each desk | Two separate event references for the same ticket |
| Wazuh | Compare each desk log with rule ID, agent and time | Service, event ID and actor agree |
| IRIS | Look up the corresponding alert by source reference | Correct customer, status and original event ID |
| Reports | Open an assigned completed report and compare its ID to IRIS | Same result ID, score and source. Replay adds zero |
| Cases | Check Following, the customer board and direct permissions | Two expected cases, demo and other teams denied |
| Reviewers | Compare all customer counts to the complete queue | Counts reconcile and all six investigation cases open |
| Automation | Run one approved check-mode template per group | Correct host, no changed permissions, result recorded |
| Offboarding | Remove the test entitlement and end active sessions | Access revoked after synchronization, audit retained |

### Repository checks versus live evidence

The published Terraform was formatted, validated and tested using two mock-provider plans. A separate read-only full plan from empty state reported **51 additions, 0 changes, 0 deletions**. No Terraform apply was run. This number describes initial provisioning across both stages, not the second stage alone. The [nine original tests](../tests/test_lab.py) cover the inventory, costs, XML/YAML structure, authorization examples, Flask tickets, event routing, identity scope, report parsing and retry behavior.

The [gateway and onboarding tests](../tests/test_access.py) exercise inactive staging, access rejection, changed assignments, replay, managed grant revocation, browser session isolation, fixed template routing and private gateway rendering. The mock fixtures have no connection to the live application data.

The tests do not provision EC2, build Tomcat or Apache images, enroll users, run a live report or apply remediation. Repeat the checklist against a new deployment before opening it to students.

[Next · Work the cases and review changes](08-investigation.md)
