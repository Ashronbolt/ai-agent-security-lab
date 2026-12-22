# 01. Scenario and Scope

**Project:** AI Agent Security Lab
**Document:** Scenario, scope and security objectives
**Status:** Draft for review

---

## 1. Purpose of this document

This document sets out the fictional company, the AI agents it plans to deploy, and the security work needed before those agents go live. Every other document in this repository builds on the scope defined here.

All names, numbers and events are fictional. They are modelled on a realistic small professional services firm so the controls can be designed and tested against a concrete case.

---

## 2. Company profile

| Item | Detail |
|---|---|
| Company | Northbridge Advisory (fictional) |
| Sector | Management and risk consultancy |
| Location | London, UK, with hybrid working |
| Staff | 25 employees |
| Devices | 25 laptops (20 Windows, 5 MacBook), all managed through Microsoft Intune |
| Identity | Microsoft Entra ID, with MFA enabled for all staff |
| Collaboration | Microsoft 365: Exchange Online, SharePoint, Teams, OneDrive |
| IT support | One part-time IT administrator plus an outsourced managed service provider |
| Security function | No dedicated security team. The Operations Director holds the security responsibility |

### Data held

Northbridge holds client contracts, audit and assessment reports, and some personal data about client staff (names, work email addresses, job titles, occasionally interview notes). The firm also holds its own HR and finance records.

Client confidentiality is the main commercial risk. A single leak of one client's report would damage the firm's reputation more than most technical outages.

---

## 3. The AI agents

Leadership has approved three AI agents. They are planned to go live in four weeks.

| Agent | Purpose | Access it asks for |
|---|---|---|
| Meeting and email agent | Summarises meetings, drafts email replies, suggests follow-up tasks | Staff mailbox, calendar, Teams meeting transcripts |
| Knowledge agent | Answers staff questions using internal policies, templates and past project material | SharePoint document libraries (read only) |
| IT helpdesk agent | Handles routine requests: password resets, group membership changes, device status checks | Entra ID user and group management, Intune device information |

### Why these three

They were chosen because they represent three different risk profiles:

- The meeting and email agent handles **untrusted external content** (incoming email) and acts on behalf of an individual.
- The knowledge agent handles **large volumes of sensitive internal data** and answers many users.
- The IT helpdesk agent holds **administrative capability** and can change identity and access settings.

Between them they cover the main questions in AI agent security: who the agent acts as, what it can reach, what content it trusts, and what it is allowed to change.

---

## 4. Current state

The firm wants the agents live in four weeks. At the start of this project:

- No decision has been made on what identity each agent runs under
- The vendor's setup guide suggests connecting the agents with a shared administrator account, because that is the quickest route
- Nobody has assessed what happens if a malicious email or document contains instructions aimed at the agent
- There is no audit trail that would show whether an action was taken by a person or by an agent
- There is no agreed way to switch an agent off quickly if it misbehaves
- Some staff already paste client material into public AI tools on their laptops, and the firm has no control over this
- The firm has no AI policy and no record of AI use in its risk register

---

## 5. Security objectives

The project aims to make the agent rollout safe enough to approve. Specifically:

1. **Identity:** each agent has its own identity, separate from any human account, with a named owner
2. **Least privilege:** each agent can reach only the data and actions its task needs, and nothing more
3. **Resistance to manipulation:** content the agent reads (emails, documents, web pages) cannot silently change what the agent does
4. **Human oversight:** high-impact actions need a person to approve them before they happen
5. **Data protection:** client data does not leave approved boundaries through agent outputs or through unsanctioned AI tools
6. **Visibility:** every agent action is logged in a way that separates agent activity from human activity
7. **Containment:** any agent can be disabled within minutes, and the effect of that is understood
8. **Governance:** the firm has an AI policy, a risk register entry for each agent, and a clear owner for each decision

---

## 6. Scope

### In scope

- The three agents described above
- The 25 managed laptops and the controls applied through Intune
- Entra ID identities, groups, roles and Conditional Access policies related to the agents
- SharePoint, Exchange Online and Teams data the agents can reach
- Microsoft Purview controls (sensitivity labels, DLP) where they affect agent access
- Logging and alerting for agent activity
- AI governance aligned to ISO/IEC 42001 and the NIST AI Risk Management Framework
- A small working demo that shows the key control patterns in code

### Out of scope

- Training or fine-tuning of AI models
- Security of the underlying AI model provider's infrastructure (treated as a supplier risk, not a control we operate)
- Client-side networks and systems at client sites
- Personal devices (the firm does not allow personal devices to access company data)
- Physical security of the office

---

## 7. Assumptions

- The firm uses Microsoft 365 Business Premium or an equivalent licence that includes Entra ID P1, Intune and Defender for Business
- The agents run as managed cloud services or small hosted applications and are not installed on laptops
- The agent platform supports separate service identities, tool-level permissions and logging
- The IT administrator has the authority to change tenant configuration
- No agent is allowed to send email externally without a human approving it, unless this document is later revised

---

## 8. Data in scope and classification

| Classification | Examples at Northbridge | Can any agent read it? |
|---|---|---|
| Public | Marketing material, published articles | Yes |
| Internal | Policies, templates, internal procedures | Yes, via the knowledge agent |
| Confidential | Client reports, contracts, project plans | Only in the project the user already works on, never in bulk |
| Restricted | HR records, finance data, interview notes with personal data, credentials | No agent access |

This classification drives the SharePoint permissions and the sensitivity labels covered in document 06.

---

## 9. Success criteria

The project is complete when:

1. Each agent has a documented identity, owner, permission set and approval rule
2. A threat model covers all three agents and every high risk has a named control
3. The controls are mapped to the relevant standards (ISO/IEC 42001, NIST AI RMF, OWASP Top 10 for LLM Applications)
4. Three incident scenarios are written up, showing how the controls respond to realistic failures
5. The demo agent shows a blocked prompt injection attempt, an approval gate on a high-risk action, and a complete audit log
6. A leadership decision pack states which agents are approved to go live, with conditions

---

## 10. How to read the rest of this repository

| Document | Question it answers |
|---|---|
| 02 Architecture and trust boundaries | What are the components and where does trust change? |
| 03 Threat model | What can go wrong, and how bad is it? |
| 04 Identity and access | Who is each agent, and what can it do? |
| 05 Endpoint controls | How do we protect the laptops and stop shadow AI? |
| 06 Data protection | How do we keep client data inside its boundaries? |
| 07 Monitoring and response | How do we see problems and stop them quickly? |
| 08 Governance | How do we show this is managed and auditable? |
| Tickets | How do the controls work in realistic incidents? |
| Demo | What does a safe agent look like in code? |

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
