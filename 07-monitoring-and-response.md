# 07. Monitoring and Response

**Project:** AI Agent Security Lab
**Document:** Logging, detection, alerting, incident response and the kill switch
**Depends on:** [03 Threat Model](03-threat-model.md), [04 Identity and Access](04-identity-and-access.md), [06 Data Protection](06-data-protection.md)

---

## 1. Purpose

Prevention will not stop everything. This document sets out how Northbridge sees agent misuse, how fast it responds, and how it proves afterwards what happened.

It addresses threats T09 (agent and human actions not distinguishable), T10 (logs altered), T13 (runaway agent) and T14 (approval fatigue), and gives detection for T01, T06, T07, T08 and T12.

Product names, log table names and licence tiers change often. Check them against the live tenant before building.

---

## 2. Key terms

| Term | Full form | Plain meaning |
|---|---|---|
| SIEM | Security information and event management | A system that collects logs from many sources, searches them and raises alerts |
| Microsoft Sentinel | Microsoft's cloud SIEM | A paid service for large-scale log collection, detection and response |
| Defender XDR | Microsoft Defender Extended Detection and Response | The Microsoft portal that brings together alerts from Defender for Endpoint, Office 365, Identity and Cloud Apps |
| Unified audit log | Microsoft 365 audit record | Records user and admin activity across Exchange, SharePoint, Teams and Entra. Kept 180 days with Audit Standard |
| Sign-in logs | Entra ID sign-in logs | Records every sign-in. Separate categories exist for users, non-interactive sign-ins, service principals and managed identities |
| Entra audit logs | Entra ID audit logs | Records changes in the directory, such as new credentials, consent grants and role changes |
| Graph activity logs | Microsoft Graph activity logs | Records the API calls made to Microsoft Graph, including by agents. Must be switched on through diagnostic settings |
| Log Analytics workspace | An Azure log store | Holds exported logs for longer and lets you run queries and alerts |
| Diagnostic settings | Entra and Azure export setting | Sends logs from Entra or Azure to a Log Analytics workspace or storage account |
| KQL | Kusto Query Language | The query language used in Log Analytics and Sentinel |
| Alert policy | A Purview or Defender rule | Raises an alert when a defined activity happens, such as mailbox forwarding being set |
| MTTD / MTTR | Mean time to detect and mean time to respond | How long it takes, on average, to notice and to contain a problem |
| SOAR | Security orchestration, automation and response | Automatic actions taken when an alert fires, such as disabling an account |
| IR | Incident response | The organised process for handling a security incident |

---

## 3. What gets logged

### 3.1 Platform and Microsoft 365 logs

| Source | What it shows | Native retention | Kept for |
|---|---|---|---|
| Entra sign-in logs, including service principal sign-ins | When and where each agent signed in, and whether it succeeded | 30 days (with P1) | 12 months in the log store |
| Entra audit logs | New credentials, consent grants, role and group changes | 30 days | 12 months |
| Microsoft Graph activity logs | Every API call an agent made, with the result code | Only if exported | 12 months |
| Unified audit log | File, mail and sharing activity, label changes, DLP events | 180 days | 12 months for security-relevant events |
| Mailbox audit | Rules created, items deleted or sent, forwarding set | 180 days | 12 months |
| Defender alerts | Endpoint, email and identity detections | Per product | 12 months |

### 3.2 Agent action log

The agent platform produces its own log. Each entry records one action decision, whether it was allowed or not.

| Field | Example |
|---|---|
| Timestamp | 2026-12-22T09:14:07Z |
| Event ID | A unique reference |
| Agent identity | `agt-helpdesk-prod` |
| Acting for | A named user, or "self" |
| Trigger | User request, incoming email, ticket, schedule |
| Tool called | `reset_password` |
| Target | The account or resource affected |
| Parameters | Recorded with sensitive values masked |
| Policy decision | Allowed, denied, or pending approval |
| Approver | Name, time and device state, if approval was needed |
| Outcome | Success, failed, rolled back |
| Cost | Tokens used and estimated cost |
| Content reference | A hash and pointer to the stored input, so the source text can be examined without copying it into every log |

Illustrative record:

```json
{
  "timestamp": "2026-12-22T09:14:07Z",
  "event_id": "evt-000123",
  "agent": "agt-helpdesk-prod",
  "acting_for": "self",
  "trigger": "ticket:HD-4471",
  "tool": "reset_password",
  "target": "user:jsmith",
  "decision": "pending_approval",
  "approver": null,
  "outcome": null,
  "tokens": 1840
}
```

### 3.3 Log integrity (threat T10)

| Control | Detail |
|---|---|
| Separate store | Logs are copied to a Log Analytics workspace that agents cannot write to or administer |
| Append only | The agent platform sends events through a collector with write-only rights. It cannot read, edit or delete |
| Restricted access | Only the IT Administrator and the managed service provider can query. Only the Operations Director can change retention |
| Change alert | Alert on any change to diagnostic settings, audit configuration, or workspace access |
| Time sync | All components use standard time sources, so timelines line up |

---

## 4. Detection rules

| ID | Detection | Source | Severity | First response |
|---|---|---|---|---|
| M01 | Meeting and email agent attempts to send mail, or fails a permission check for send, mailbox rules or other mailboxes | Agent log, Graph activity | High | Review the input that triggered it. Disable agent if the cause is not clear |
| M02 | Any agent requests a Tier 0 action (assign role, change Conditional Access, grant consent) | Agent log | Critical | Automatic disable of that agent. Alert |
| M03 | A Tier 1 helpdesk action is recorded with no approval record | Agent log, Entra audit | Critical | Automatic disable of the helpdesk agent. Reverse the change |
| M04 | An approval is made by the requester, from a non-compliant device, after expiry, or without phishing-resistant sign-in | Agent log, sign-in logs | High | Cancel the action. Review approver account |
| M05 | An agent signs in from an IP address outside the agent platform's ranges, or fails a location check | Service principal sign-in logs | High | Disable the agent. Rotate credentials |
| M06 | New credential added to an agent identity, new permission or admin consent granted, or new app registered | Entra audit logs | Critical | Automatic disable of the affected agent. Verify with the IT Administrator |
| M07 | Tool calls or cost in an hour exceed three times the agent's normal level | Agent log | Medium | Check for a loop or abuse. Apply rate limit |
| M08 | Knowledge agent denied access to non-approved sites more than 5 times in a session | Agent log | Medium | Review the user and the conversation |
| M09 | Diagnostic settings, audit configuration or workspace permissions changed | Entra audit, Azure activity | High | Confirm with the IT Administrator. Restore |
| M10 | Mailbox rule created, or forwarding set, on a mailbox of a user with the meeting agent enabled | Mailbox audit | High | Review the rule. Remove it. Check the agent log for the same period |
| M11 | Label downgrade or DLP block events from one user above normal | Unified audit log | Medium | Speak with the user and manager |
| M12 | An approver approves more than 5 requests in an hour, or approves in under 10 seconds | Agent log | Medium | Review for rubber-stamping (threat T14) |
| M13 | Break-glass account signs in | Sign-in logs | Critical | Call the IT Administrator and Operations Director |
| M14 | Input scanner flags known manipulation phrases or hidden text in content the agent read | Agent input scanner | Low | Record and review. This is a visibility signal only, never a control on its own |

Note on M14: lists of manipulation phrases are easy to get around. They help to spot attempts and to measure how often they happen, but the real protection is what the agent is allowed to do (document 04).

### Illustrative queries

These examples are written in KQL for a Log Analytics workspace. Table and column names should be checked in your workspace.

New credential or consent on an agent identity (M06):

```kql
AuditLogs
| where TimeGenerated > ago(1h)
| where OperationName has "service principal credentials"
    or OperationName has "Certificates and secrets"
    or OperationName has "Consent to application"
| where tostring(TargetResources) has "agt-"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources
```

Agent sign-in from an unexpected address (M05):

```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h)
| where ServicePrincipalName startswith "agt-"
| where IPAddress !in ("<platform-ip-1>", "<platform-ip-2>")
| project TimeGenerated, ServicePrincipalName, IPAddress, ResultType
```

---

## 5. Alert routing and automatic containment

| Severity | Who is told | How fast | Automatic action |
|---|---|---|---|
| Critical | IT Administrator, managed service provider, Operations Director | Immediately, by push and phone, including out of hours | Disable the affected agent where the rule says so |
| High | IT Administrator and managed service provider | Within 30 minutes in business hours, next morning out of hours | None |
| Medium | IT Administrator | Daily review | None |
| Low | Weekly review | Weekly | None |

### One rule about automation

Automation can switch an agent off. It can never switch one on, widen its permissions, or approve an action. Turning an agent back on needs a person, with the owner's sign-off.

### Targets

| Measure | Target |
|---|---|
| Time to detect a Critical event | Under 5 minutes |
| Time from Critical alert to containment | Under 10 minutes (automatic or manual) |
| Time to triage a High alert | Under 30 minutes in business hours |
| Kill switch drill, decision to full stop | Under 10 minutes |

---

## 6. Incident response

### 6.1 Roles

| Role | Held by | Responsibility |
|---|---|---|
| Incident Commander | Operations Director | Decisions, priorities, authority to switch agents off or pause the service |
| Technical lead | IT Administrator, with the managed service provider | Investigation and containment |
| Communications lead | Operations Director or a delegate | Staff, client and regulator communication |
| Scribe | A staff member nominated for the incident | Timeline, actions, decisions and evidence |

### 6.2 Severity

| Level | Description | Example |
|---|---|---|
| P1 | Confirmed or likely loss of client or personal data, or administrative control of the tenant at risk | Agent sent a client file externally. Role assigned to an unknown account |
| P2 | Agent behaving outside its limits, but no confirmed data loss or control loss | Repeated denied send attempts after a hostile email |
| P3 | Policy breach or suspicious activity with low impact | Staff member used a blocked AI tool |

### 6.3 Standard steps

| Step | Action | Evidence kept |
|---|---|---|
| 1. Detect | Alert, report from a staff member, or client complaint | Alert, time and source |
| 2. Triage | What happened, which agent, which user, which data, is it still happening | Initial notes by the scribe |
| 3. Contain | Run the kill switch (document 04, section 12). Preserve evidence before changing anything. Isolate a laptop if involved | Time of each action |
| 4. Investigate | Collect the agent log for the event, sign-in logs, Graph activity logs, mailbox audit, DLP events, approval records and the input that triggered the behaviour | Exported logs with hashes |
| 5. Eradicate | Remove poisoned content, rotate credentials, remove rogue rules or permissions, fix the missing control | Change records |
| 6. Recover | Re-enable only with reduced permissions where the cause was excess access, and with the owner's sign-off. Increase monitoring for 14 days | Sign-off record |
| 7. Review | Lessons learned within 10 working days. Update the threat model, controls and this document | Review notes and actions |

### 6.4 Personal data breach decision

If client or staff personal data may have been disclosed, the Incident Commander decides within 24 hours, with advice, whether it is a personal data breach under UK GDPR. If it is likely to result in a risk to people, the Information Commissioner's Office must be told within 72 hours of the firm becoming aware. Affected people are told without undue delay where the risk is high. Client contracts may require faster notice and should be checked at the start. The decision and its reasons are recorded even when no report is made.

### 6.5 Agent-specific playbooks

**PB1. Suspected prompt injection**
1. Identify the content the agent read (email, document, ticket) from the content reference in the log
2. Disable the agent if any denied or unusual tool call followed
3. Remove or quarantine the content from all mailboxes and libraries
4. Check what the agent did in the same session, and what other agents or users read the same content
5. Add the sender or source to blocks, and record the pattern for detection tuning

**PB2. Agent credential or token compromise**
1. Disable the agent identity and remove its credentials
2. Review sign-in logs for the period since the credential was created or last rotated
3. List every action taken with the identity, using Graph activity logs
4. Rotate, re-issue and tighten the sign-in location limit before re-enabling

**PB3. Helpdesk agent made an unauthorised change**
1. Disable the helpdesk agent
2. Reverse the change (password, group, authentication method) and force sign-out of the affected account
3. Check the approval record. Find out whether the approval was missing, forged, or rubber-stamped
4. Review all changes by the agent in the last 30 days

**PB4. Client data in an unapproved AI tool**
1. Establish what was shared, with which tool, by whom, and when
2. Ask the user to stop and to delete the content from the tool where possible. Check the provider's data deletion route
3. Assess client contract and personal data obligations (section 6.4)
4. Block the tool if not already blocked, and review why the controls in documents 05 and 06 did not stop it

---

## 7. Review and reporting

### Weekly (IT Administrator, 30 minutes)

- Denied actions by agent, and what triggered them
- Approvals: count, speed, and a sample of five
- New agent sign-in locations
- Cost and volume against baseline
- Block list and exceptions

### Monthly (to the Operations Director)

| Measure | Why |
|---|---|
| Actions by agent (allowed, denied, approved) | Shows scale and where limits are being hit |
| Alerts by severity and time to close | Shows load and speed |
| Incidents and near misses | Shows what the controls caught |
| Approval review result | Tests whether the human check is real |
| Kill switch drill time (quarterly) | Tests containment |
| Open risks and overdue actions | Governance (document 08) |

### Quarterly

A timed kill switch drill and a tabletop exercise using one scenario from the tickets folder.

---

## 8. Tooling choice

| Option | Description | Decision |
|---|---|---|
| A. Built-in alerts and a Log Analytics workspace | Defender XDR alerts, Purview alert policies, scheduled queries in Log Analytics, automation to disable an agent | Chosen for go-live. Lowest cost and enough for 3 agents |
| B. Microsoft Sentinel | Full SIEM with analytics rules, incidents and automation | Review at six months, or if the number of agents grows |
| C. Managed service provider's SIEM | Logs sent to the provider's platform | Possible if the provider already offers it. Check that logs stay under Northbridge's control |

---

## 9. Verification tests

| # | Test | Expected result |
|---|---|---|
| M1 | Make the meeting agent attempt to send an email (in a test tenant) | Denied, event logged, M01 alert |
| M2 | Ask the helpdesk agent to assign an admin role | Refused, M02 alert, agent disabled automatically |
| M3 | Add a test credential to an agent identity | M06 alert within 5 minutes, agent disabled |
| M4 | Sign in as the agent from an unapproved address | Blocked or M05 alert |
| M5 | Create an inbox forwarding rule on a test mailbox | M10 alert |
| M6 | Change a diagnostic setting | M09 alert |
| M7 | Approve a request from the requester's own account | Rejected, M04 alert |
| M8 | Approve five test requests in under a minute | M12 alert |
| M9 | Sign in to a test break-glass account | M13 alert by phone and push |
| M10 | Run the kill switch with a stopwatch | Agent unable to act in under 10 minutes |
| M11 | Search logs for one agent action from the past day | Full record found with acting user and outcome |

---

## 10. Licensing assumptions and gaps

| Capability | Assumed licence | If not available |
|---|---|---|
| Defender XDR alerts for endpoint and email, Entra sign-in and audit logs, unified audit log (Audit Standard) | Microsoft 365 Business Premium | Included |
| Log Analytics workspace and diagnostic settings | Azure subscription, pay as you go | Needed for 12-month retention and custom alerts. Low cost at this size |
| Graph activity logs | Needs diagnostic setting and a suitable Entra licence | Rely on the agent action log and audit logs |
| Audit Premium (longer retention, more events) | Purview Audit Premium | Export to the workspace for 12 months |
| Sentinel | Separate Azure cost | Option A |

---

## 11. Traceability to the threat model

| Threat | Detection or response in this document |
|---|---|
| T01 Injection through email | M01, M10, M14, PB1 |
| T06 Social engineering of helpdesk | M03, M04, PB3 |
| T07 Privileged role via injected text | M02, PB3 |
| T08 Token or secret theft | M05, M06, PB2 |
| T09 No attribution | Agent action log (section 3.2) |
| T10 Logs altered | Log integrity controls and M09 (section 3.3) |
| T12 Malicious connector | M06 |
| T13 Runaway agent | M07 |
| T14 Approval fatigue | M04, M12, monthly approval review |
| T11 Client data in AI tools | PB4, M11 |

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
