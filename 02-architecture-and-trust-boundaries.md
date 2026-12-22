# 02. Architecture and Trust Boundaries

**Project:** AI Agent Security Lab
**Document:** Reference architecture, data flows and trust boundaries
**Depends on:** [01 Scenario and Scope](01-scenario-and-scope.md)

---

## 1. Purpose

Before listing threats or controls, we need a clear picture of what is being built, how data moves, and where trust changes. This document gives that picture for the three Northbridge agents. The threat model in document 03 is built directly on it.

---

## 2. Components

| Component | What it is | Who owns it |
|---|---|---|
| Staff laptops | 25 Intune-managed devices (20 Windows, 5 MacBook) | IT administrator |
| Microsoft Entra ID | Identity provider for people, groups and agent identities | IT administrator |
| Microsoft 365 data | Exchange Online, SharePoint, Teams, OneDrive | IT administrator, with data owners per site |
| Agent platform | The hosted service that runs the three agents and calls tools on their behalf | Operations Director (business owner) |
| AI model provider | External large language model service the agents call | Supplier, managed through the supplier risk process |
| Tool connectors | The specific permissions that let an agent read a mailbox, query SharePoint or change a group | Named owner per agent |
| Logging store | Central place for sign-in logs, audit logs and agent action logs | IT administrator |
| Approval service | Where a person approves or rejects a high-risk agent action | Operations Director |

---

## 3. High-level architecture

```
                         INTERNET
                            |
        +-------------------+-------------------+
        |                                       |
  External email                         AI model provider
  and shared files                       (external supplier)
  (UNTRUSTED CONTENT)                            ^
        |                                        |
        v                                        |
+------------------------------------------------+---------+
|                 NORTHBRIDGE TENANT                       |
|                                                          |
|   +-----------------+        +----------------------+    |
|   |  Staff laptops  |------->|   Agent platform     |----+
|   |  (Intune, EDR)  |        |                      |
|   +-----------------+        |  Meeting/email agent |
|            |                 |  Knowledge agent     |
|            v                 |  IT helpdesk agent   |
|   +-----------------+        +----------+-----------+    |
|   |   Entra ID      |<-------------------+              |
|   |  People + agent |   agent identities  |              |
|   |  identities     |                    v              |
|   +-----------------+        +----------------------+   |
|                              |   Tool connectors    |   |
|                              |  (scoped permissions)|   |
|                              +----------+-----------+   |
|                                         |               |
|              +--------------------------+------+        |
|              v              v                  v        |
|        Exchange Online  SharePoint        Entra / Intune |
|        (mail, calendar) (documents)      (admin actions) |
|                                                          |
|   +-----------------+        +----------------------+   |
|   | Approval service|<-------|    Logging store      |   |
|   | (human sign-off)|        | (all actions, alerts) |   |
|   +-----------------+        +----------------------+   |
+----------------------------------------------------------+
```

---

## 4. Trust boundaries

A trust boundary is a line where the level of trust changes. Every time data or a request crosses one, we should ask who is making the request, how we know, and what they are allowed to do.

| ID | Boundary | Why it matters |
|---|---|---|
| TB1 | Internet to the Northbridge tenant | External email, shared files and web pages are written by people we do not control. Any of them could contain hostile instructions |
| TB2 | Staff user to agent | The agent acts for a person, but the agent is not the person. The request must be checked against what that person is allowed to do |
| TB3 | Agent platform to AI model provider | Prompts and retrieved content leave the tenant and go to an external supplier |
| TB4 | Agent to tool connectors | This is where the agent's decision turns into a real action. The agent's permissions are enforced here |
| TB5 | Tool connectors to Microsoft 365 and Entra | The final authorisation check. If this is too permissive, every other control is weakened |
| TB6 | Laptop to the wider internet | Staff can reach public AI tools from their laptops and may paste client data into them |
| TB7 | Agent actions to the logging store | If the agent can alter or switch off its own logs, nobody can reconstruct what happened |

### The boundary that is new with AI agents

TB1 combined with TB4 is the one that did not exist before. In a normal application, untrusted input is data. With an agent that reads language and then calls tools, untrusted input can behave like an instruction. A paragraph hidden in an email can try to make the agent forward a file or change a group membership. The controls in this repository are designed around keeping that line firm.

---

## 5. Data flows per agent

### 5.1 Meeting and email agent

```
Incoming email / Teams transcript
        |
        v
   [TB1 untrusted content]
        |
        v
  Meeting/email agent  ---->  AI model provider  [TB3]
        |
        v
  Draft reply or summary
        |
        v
  User reviews and sends  [TB2: human approval]
```

Key points:
- Incoming email is untrusted and is the main route for prompt injection
- The agent drafts. A person sends. The agent has no permission to send external email
- Access is limited to the mailbox and calendar of the person it serves

### 5.2 Knowledge agent

```
Staff question
        |
        v
  Knowledge agent  ---->  Search index of approved SharePoint sites
        |                          |
        |            Results trimmed to what THAT USER can already open
        v
  Answer with source links
```

Key points:
- The agent must apply the asking user's permissions, not its own broad access
- Only approved libraries are indexed. Restricted sites (HR, Finance) are excluded
- Answers include source links so staff can check them

### 5.3 IT helpdesk agent

```
Staff request (ticket or chat)
        |
        v
  Helpdesk agent  --->  Classify request
        |
        +--> Low risk (device status, how-to)   --> acts, logs
        |
        +--> Medium risk (add to a non-privileged group) --> acts within limits, logs
        |
        +--> High risk (password reset, MFA change,
                        privileged group, any admin role)
                        --> [Approval service]  --> human approves --> acts, logs
```

Key points:
- This agent has the most dangerous capability and therefore the tightest controls
- It can never assign administrator roles, whatever it is asked
- High-risk actions need a person to approve, and the approver cannot be the person who requested

---

## 6. Design decisions

These decisions are made at architecture stage because they are cheap to get right now and expensive to retrofit.

| # | Decision | Reason |
|---|---|---|
| D1 | Each agent has its own identity in Entra ID. No shared accounts, no use of a human's login | Accountability, separate permissions, ability to disable one agent without affecting the others |
| D2 | Agents authenticate with short-lived tokens through managed identity or certificate, not stored passwords | Removes a long-lived secret that could be stolen |
| D3 | Permissions are granted per tool, per resource, not per agent | An agent that only needs to read one SharePoint library should not be able to read the tenant |
| D4 | The user's own permissions bound what the knowledge agent returns | Prevents the agent becoming a way around existing access controls |
| D5 | Content the agent reads is treated as data, never as instructions | Main defence against prompt injection. Backed by tool restrictions, because wording alone is not reliable |
| D6 | High-impact actions require human approval outside the agent's control | The agent cannot approve its own request |
| D7 | Agents cannot modify logging, their own permissions, or their own configuration | Stops a hijacked agent covering its tracks or widening its access |
| D8 | Every agent has a single switch that disables its identity and tool access | Fast containment |
| D9 | Agent actions are logged with the agent identity, the user it acted for, the tool, the target and the outcome | Allows human and agent activity to be told apart |
| D10 | Only approved AI tools are reachable from managed laptops. Others are blocked or monitored | Reduces uncontrolled leakage of client data |

---

## 7. What each control layer is responsible for

No single control is expected to stop every attack. The layers are designed so that a failure in one is caught by another.

| Layer | Primary job | Covered in |
|---|---|---|
| Identity | Know who or what is acting, and limit it | Document 04 |
| Endpoint | Keep laptops healthy and stop unsanctioned AI use | Document 05 |
| Data | Keep sensitive content inside boundaries | Document 06 |
| Monitoring | See misuse and respond fast | Document 07 |
| Governance | Show the whole system is owned, reviewed and accountable | Document 08 |

### Example: a malicious email arrives

| Step | What happens | Layer that helps |
|---|---|---|
| 1 | Email with hidden instructions reaches a mailbox | Email filtering (existing control) |
| 2 | The meeting agent reads it and may be influenced | Content treated as data (D5) |
| 3 | The agent tries to forward a client file externally | The agent has no permission to send external mail (D3, D6) |
| 4 | The attempt is denied and logged | Logging (D9) |
| 5 | An alert reaches the IT administrator | Monitoring (document 07) |
| 6 | The agent identity is disabled if needed | Kill switch (D8) |

Step 3 is the important one. Even if the agent is fully fooled, the damage is limited because the permission was never granted.

---

## 8. Assumptions and limits

- Prompt injection cannot be fully prevented by instructions to the model. The design relies on limiting what a fooled agent can do
- The AI model provider is trusted only to the level of its contract and certifications. Prompts are assumed to leave the tenant
- This architecture is designed for a 25-person firm. A larger organisation would add dedicated security tooling and a separate security function

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
