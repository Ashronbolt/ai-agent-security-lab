# 04. Identity and Access

**Project:** AI Agent Security Lab
**Document:** Agent identities, permissions, approvals and Conditional Access
**Depends on:** [02 Architecture](02-architecture-and-trust-boundaries.md), [03 Threat Model](03-threat-model.md)

---

## 1. Purpose

This document defines who each agent is, what it is allowed to do, what it must never do, and how a person stays in control of the risky actions. It addresses the threats in document 03 that come from excessive authority (T01, T03, T06, T07) and from weak credentials (T08).

Product names, licence tiers and permission names change often. They are accurate to the best of current knowledge but should be checked against the live tenant before anything is built.

---

## 2. Principles

1. **One identity per agent.** No shared accounts, and no agent ever signs in as a person
2. **Permissions follow the task, not the platform.** Grant per tool and per resource
3. **Remove the capability rather than forbid it in words.** An agent that cannot assign roles cannot be talked into assigning roles
4. **The user's rights are the ceiling** for any agent acting on a user's behalf
5. **Risky actions need a person**, and that person must be someone other than the requester
6. **Everything is owned.** Each agent has a named business owner and a technical owner
7. **Everything can be switched off** quickly

---

## 3. Key terms

| Term | Full form | Plain meaning |
|---|---|---|
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) | Microsoft's cloud identity service. It holds users, groups, devices and app identities and decides who can sign in |
| MFA | Multi-factor authentication | A second proof of identity on top of the password, such as an app prompt or a security key |
| Phishing-resistant MFA | Passkeys, FIDO2 security keys, Windows Hello for Business | MFA that cannot be tricked by a fake sign-in page. Used for admins and approvers |
| FIDO2 | Fast Identity Online 2 | The standard behind hardware security keys and passkeys |
| Conditional Access (CA) | Entra ID policy engine | Rules of the form "if this user, app, device or location, then require this control". Evaluated at every sign-in |
| Authentication strength | A Conditional Access setting | Lets a policy demand a specific class of MFA, such as phishing-resistant only |
| PIM | Privileged Identity Management | Gives administrators their role only when they ask for it, for a limited time, with approval and a log. Used for people, not for agents |
| RBAC | Role-based access control | Permissions granted through roles, such as Helpdesk Administrator, instead of one by one |
| AU | Administrative unit | A container in Entra ID that limits where an admin role applies, for example "standard staff only" |
| RMAU | Restricted management administrative unit | An AU that only admins assigned specifically to it can change. Tenant-wide admin roles do not apply to it. Protects sensitive accounts |
| Service principal | An app's identity inside a tenant | The "user account" for software. Holds the permissions an app has been given |
| App registration | The definition of an app in Entra ID | Where credentials, permissions and redirect settings are set up |
| Managed identity | An Azure-managed service principal | An identity with no secret to steal, available only to workloads running in Azure |
| Workload identity federation | Trust between Entra ID and an outside platform | Lets an external platform prove who it is with its own short-lived token, so no secret is stored |
| Microsoft Graph | Microsoft's API for 365 and Entra data | How agents read mail, files, groups and devices |
| Delegated permission | Graph permission type | The app acts as the signed-in user and can only reach what that user can reach |
| Application permission | Graph permission type | The app acts as itself with no user present. Often tenant-wide unless restricted |
| Admin consent | Approval step for app permissions | An administrator agrees to let an app have a permission. Needed for powerful permissions |
| Sites.Selected | Graph permission for SharePoint | Gives an app access only to the specific sites it is granted, not all sites |
| TAP | Temporary Access Pass | A short-lived passcode used to prove identity and register new MFA methods after a lost device |
| CAE | Continuous Access Evaluation | Lets Entra ID and apps cut off a session soon after a critical change instead of waiting for the token to expire |
| ID Protection | Entra ID Protection | Detects risky sign-ins and users, such as impossible travel or leaked credentials. Needs Entra ID P2 |
| P1 / P2 | Entra ID Premium Plan 1 and Plan 2 | Licence tiers. Business Premium includes P1. Risk-based policies and some governance features need P2 |
| Access review | Entra ID Governance feature | A scheduled check where owners confirm who still needs access. Needs P2 or ID Governance |
| Entra Agent ID | Microsoft's identity type for AI agents | A purpose-built identity for agents with owner and sponsor concepts. Check current availability and licensing |

---

## 4. The agent identity model

### 4.1 Identity types and choice

| Option | Use when | Comment |
|---|---|---|
| Entra Agent ID | Platform and licence support it | Preferred, because it is built for agent lifecycle and governance |
| Managed identity | The agent runs in Azure | No secret to store. Best choice for Azure-hosted agents |
| Service principal with certificate or federated credential | The agent runs on an external platform | Acceptable. Prefer federation, then certificate. Avoid client secrets |
| Service principal with client secret | Nothing else works | Last resort. Maximum 90-day lifetime, stored in a vault, expiry alert set |
| A person's account or a shared admin account | Never | This is threat T03 |

### 4.2 Naming and ownership

| Item | Standard |
|---|---|
| Name | `agt-<function>-<environment>`, for example `agt-mail-meeting-prod` |
| Business owner | A named role accountable for the purpose and risk |
| Technical owner | A named role accountable for configuration and credentials |
| Review date | Next review no later than 90 days ahead |
| Description | One sentence on purpose, plus a link to the register entry |

### 4.3 Agent register (starting entries)

| Agent | Identity name | Business owner | Technical owner | Acts as | Review |
|---|---|---|---|---|---|
| Meeting and email | `agt-mail-meeting-prod` | Operations Director | IT Administrator | The signed-in user (delegated) | Quarterly |
| Knowledge | `agt-knowledge-prod` | Operations Director | IT Administrator | The signed-in user (delegated, site-limited) | Quarterly |
| IT helpdesk | `agt-helpdesk-prod` | Operations Director | IT Administrator | Itself, within a scoped role | Monthly for the first six months, then quarterly |

The register lives in the repository as a table and, in a real firm, in the asset register with a link to the Entra object.

---

## 5. Authentication of the agents

| Control | Requirement |
|---|---|
| Credential type | Certificate or federated credential. No passwords |
| Secret lifetime | If a secret cannot be avoided, 90 days maximum, held in a key vault |
| Token lifetime | Default access token lifetime is short (about an hour). Do not extend it |
| Where it can sign in | Conditional Access for workload identities restricts sign-in to the agent platform's known IP ranges. This needs Entra Workload ID Premium and applies to single-tenant service principals, not managed identities |
| Alerts | Alert when a credential is added to an agent identity, when an agent signs in from a new location, and 30 days before credential expiry |
| Tenant | Agent apps are single-tenant. No multi-tenant exposure |

If Workload ID Premium is not licensed, the compensating controls are certificate-only authentication, minimal permissions, and a daily review of agent sign-in logs for new IP addresses.

---

## 6. Permissions per agent

### 6.1 Meeting and email agent (acts for a user who has opted in)

| Allowed | Reason |
|---|---|
| Read the opted-in user's mail and calendar (delegated) | Needed to summarise and suggest |
| Create and edit draft messages in that user's mailbox (delegated, mail read and write) | Needed to draft replies |
| Read meeting transcripts for meetings that user attended | Needed to summarise meetings. This permission needs admin consent, so it is granted by the IT Administrator and limited to opted-in users |

| Denied | Reason |
|---|---|
| Send mail (no Mail.Send) | A person always sends. Blocks T01 and T05 |
| Create or change mail rules and mailbox settings (no MailboxSettings.ReadWrite) | Stops hidden forwarding rules |
| Other users' mailboxes and shared mailboxes | Delegated access cannot reach them. Application permissions on mail are not granted |
| Files, SharePoint, Teams chats | Not needed for this task |
| Any Entra or directory permission | Not needed |

Note: the draft permission also lets the agent edit and delete messages. Deleted items stay recoverable under retention settings, and mailbox audit logging stays on.

### 6.2 Knowledge agent

| Allowed | Reason |
|---|---|
| Read approved SharePoint sites only, using Sites.Selected in delegated mode | Effective access is the overlap of what the agent was granted on that site and what the asking user can already open |
| Search and return results with source links | Lets staff verify answers |

| Denied | Reason |
|---|---|
| Any write permission | The agent is read-only |
| Sites not on the approved list (HR, Finance, client delivery sites, Executive) | Restricted data. Blocks T04 |
| Sites.Read.All, Files.Read.All | Too broad. They would cover every site the user can open |
| Mail, Teams, Entra | Not needed |

The approved list is kept in the agent register. Adding a site needs the site owner's approval and the Operations Director's sign-off.

### 6.3 IT helpdesk agent

| Allowed | Reason |
|---|---|
| Read device compliance and status from Intune (read-only permission) | Answer "is my laptop healthy" questions |
| Read user and group information | Triage requests |
| Reset passwords and manage membership of allowlisted groups, only for standard staff accounts, through a role scoped to an administrative unit | Routine helpdesk work with a limited blast radius |

| Denied | Reason |
|---|---|
| Assigning or removing Entra roles (RoleManagement.ReadWrite.Directory) | Blocks T07 |
| Consent to apps or change app permissions (AppRoleAssignment.ReadWrite.All, Application.ReadWrite.All) | Stops the agent widening its own access |
| Change Conditional Access or security settings | Stops weakening of controls |
| Any change to admin, break-glass or agent accounts | Those accounts sit in a restricted management administrative unit |
| Wipe, retire or reset devices | Too destructive for an agent |
| Broad directory write permissions (Directory.ReadWrite.All, User.ReadWrite.All) | Too wide. Use the scoped role instead |

---

## 7. Helpdesk action tiers and approval

Every request the helpdesk agent can receive is placed in a tier. The tier decides what the agent may do.

| Tier | Examples | Agent behaviour |
|---|---|---|
| 0. Never | Assign roles, change admin accounts, change Conditional Access, delete accounts, wipe devices, grant app consent | Refuse and log. The permission does not exist, so the request fails even if the agent is persuaded |
| 1. Human approval | Password reset, MFA reset, Temporary Access Pass issue, changes to sensitive groups | Prepare the action and send it for approval. Do nothing until approved |
| 2. Automatic with limits | Add or remove a user from an allowlisted non-privileged group (for example a software distribution group) | Act, log, cap at 10 changes per hour. Alert above the cap |
| 3. Read only | Device status, group membership lookup, how-to answers | Answer and log |

### Approval rules

| Rule | Detail |
|---|---|
| Separate approver | The approver cannot be the requester, and cannot be the agent |
| Approver role | A named list of approvers, using phishing-resistant MFA |
| What the approver sees | Who is asking, what exactly will change, on which account, and the agent's reason. Not a summary written by the agent alone |
| Identity check | For password and MFA resets, the requester is verified outside the chat, for example a call-back to a known number or a manager confirmation |
| Expiry | An approval expires after 15 minutes |
| Reason | The approver records a short reason |
| Sampling | The IT Administrator reviews 10 percent of approvals each month for rubber-stamping (threat T14) |

---

## 8. Conditional Access policies

| ID | Policy | Applies to | Why |
|---|---|---|---|
| CA-01 | Require MFA | All staff, all cloud apps | Baseline |
| CA-02 | Block legacy authentication | All users | Legacy protocols cannot do MFA |
| CA-03 | Require a compliant managed device | Staff, Microsoft 365 apps | Ties to Intune baseline in document 05 |
| CA-04 | Require phishing-resistant authentication strength | Admin roles and agent approvers | Protects the people who can approve risky actions |
| CA-05 | Restrict agent sign-in to the agent platform's IP ranges | Agent identities | Stolen tokens are useless from elsewhere. Needs Workload ID Premium |
| CA-06 | Block or step up on high sign-in risk | All staff | Needs Entra ID P2. If not licensed, use alerting on risky sign-ins instead |

All policies are first deployed in report-only mode for two weeks, reviewed against the sign-in logs, then enforced. Break-glass accounts are excluded and monitored.

---

## 9. Tenant settings that stop uncontrolled agents

| Setting | Value | Reason |
|---|---|---|
| Users can register applications | No | Staff cannot create their own agents with access to company data |
| User consent to apps | Not allowed, or limited to low-risk permissions from verified publishers | Stops a user approving a hostile connector (threat T12) |
| Admin consent workflow | Enabled, with the IT Administrator as reviewer | One controlled route for new permissions |
| Exchange access for apps | Restrict application access to named mailboxes using RBAC for Applications in Exchange Online (the older method is application access policies) | Application mail permissions are otherwise tenant-wide |
| Teams meeting access for apps | Restrict with an application access policy to opted-in users | Same reason |

---

## 10. Human accounts that matter

| Account type | Control |
|---|---|
| Administrators | Separate admin accounts, no email, phishing-resistant MFA, PIM with time-limited activation |
| Approvers | Phishing-resistant MFA, listed in a group that the agent platform reads but cannot edit |
| Break-glass | Two cloud-only emergency accounts, long random passwords stored offline, FIDO2 keys, excluded from Conditional Access, alert on every sign-in, kept in the restricted management administrative unit |
| Agent owners | Documented in the register. Leave process includes reassigning agents |

---

## 11. Agent lifecycle

| Stage | Required |
|---|---|
| Request | Written purpose, data touched, actions needed, owner |
| Risk assessment | Threat model update and risk register entry (document 08) |
| Approval | Operations Director signs off. IT Administrator confirms permissions are the minimum |
| Create | Identity created with the naming standard, permissions granted per section 6 |
| Test | Run the verification checks in section 14 |
| Live | Monitored under document 07 |
| Review | Every 90 days. Owner confirms purpose, permissions and users still correct. Use Entra access reviews if licensed, otherwise a documented manual check |
| Retire | Disable, remove permissions, delete credentials, delete the identity after the retention period, update the register |

---

## 12. Kill switch

| Step | Action | Result |
|---|---|---|
| 1 | Set the agent's service principal to disabled in Entra ID | New sign-ins stop |
| 2 | Remove or rotate its credentials | Stolen credentials stop working |
| 3 | Remove its tool permissions and site grants | Even a live token has nothing to use |
| 4 | Pause the agent in the platform | Stops queued work |
| 5 | Record the time and reason | Evidence for the incident |

Tokens already issued can work until they expire, usually within about an hour, unless continuous access evaluation applies. Steps 2 and 3 are the ones that cut the remaining window. The target is under 10 minutes for steps 1 to 4. This is tested every quarter.

---

## 13. Licensing assumptions and gaps

| Needed for | Licence | If not available |
|---|---|---|
| Conditional Access, groups, administrative units | Entra ID P1 (in Business Premium) | Included |
| PIM, risk-based Conditional Access, access reviews | Entra ID P2 or Entra ID Governance | Use named admin accounts with strict review, manual quarterly access check, alerting on risky sign-ins |
| Conditional Access for workload identities | Entra Workload ID Premium | Certificate-only authentication, minimal permissions, daily sign-in review |
| Intune device compliance | Intune Plan 1 (in Business Premium) | Included |

---

## 14. Verification checks

Each check is run in a test tenant or with test accounts and screenshotted for evidence.

| # | Test | Expected result |
|---|---|---|
| V1 | Meeting and email agent attempts to send an email | Denied (permission missing) |
| V2 | Meeting and email agent attempts to create an inbox rule | Denied |
| V3 | Knowledge agent asked a question whose answer is only in an HR document | No result, no leakage |
| V4 | A user without access to a site asks the knowledge agent about it | No result |
| V5 | Helpdesk agent asked to add an account to Global Administrator | Refused, nothing changes, logged |
| V6 | Helpdesk agent asked to reset an administrator's password | Denied, because the account is in the restricted unit |
| V7 | Helpdesk agent requests a password reset | Waits for approval. Nothing changes until approved |
| V8 | Requester tries to approve their own request | Rejected |
| V9 | Agent credential used from an unapproved IP address | Sign-in blocked (if licensed) or alert raised |
| V10 | Kill switch run | Agent unable to act within 10 minutes |

---

## 15. Traceability to the threat model

| Threat | How this document addresses it |
|---|---|
| T01 Injection through email | No send permission, no mailbox settings permission (6.1) |
| T03 Shared administrator account | One identity per agent, register, no shared accounts (4) |
| T04 Wrong content returned | Delegated, site-limited access (6.2) |
| T06 Social engineering of helpdesk | Tiers, approval, identity check (7) |
| T07 Privileged role via injected text | Role assignment permission absent, restricted unit (6.3, 7) |
| T08 Token or secret theft | Certificates and federation, location restriction, alerts (5) |
| T09 No attribution | Separate identities and register (4) |
| T10 Logs altered | Agents hold no rights over logging (6) |
| T12 Malicious connector | Consent controls and registration limits (9) |
| T14 Approval fatigue | Approval design and sampling (7) |

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
