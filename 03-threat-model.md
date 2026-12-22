# 03. Threat Model

**Project:** AI Agent Security Lab
**Document:** Threat model for the three Northbridge AI agents
**Methods:** STRIDE, OWASP Top 10 for LLM Applications (2025), MITRE ATLAS
**Depends on:** [01 Scenario and Scope](01-scenario-and-scope.md), [02 Architecture and Trust Boundaries](02-architecture-and-trust-boundaries.md)

---

## 1. Purpose and method

This document lists what can go wrong with the three agents before they go live, rates each threat, and points to the control that addresses it.

Three lenses are used together because each catches something the others miss:

| Method | What it is used for here |
|---|---|
| STRIDE | Systematic walk through the architecture: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege |
| OWASP Top 10 for LLM Applications (2025) | Risks specific to language model applications, such as prompt injection and excessive agency |
| MITRE ATLAS | Adversary techniques against AI systems, useful for linking a threat to known attacker behaviour |

ATLAS technique IDs and names are updated from time to time. Check them against the current ATLAS matrix before quoting them externally.

### Assets protected

| Asset | Why it matters |
|---|---|
| Client reports and contracts | The main commercial risk. One leak damages client trust |
| Personal data about client staff | Legal exposure under UK GDPR |
| Entra ID identities and admin roles | Control of identity means control of everything else |
| Mailboxes and calendars | Source of confidential discussion and a route for impersonation |
| Agent identities and tokens | If stolen, an attacker acts as the agent |
| Audit logs | Needed to investigate and to prove what happened |

---

## 2. Rating method

Each threat is rated on likelihood (Low, Medium, High) and impact (Low, Medium, High, Critical).

| Rating | Rule |
|---|---|
| Critical | High likelihood with High or Critical impact, or Medium likelihood with Critical impact |
| High | Medium likelihood with High impact, Low likelihood with Critical impact, or High likelihood with Medium impact |
| Medium | Medium likelihood with Medium impact, High likelihood with Low impact, or Low likelihood with High impact |
| Low | Everything else |

Ratings are made before the planned controls are applied (inherent risk). Document 08 records the residual risk after controls.

---

## 3. Threats

### Meeting and email agent

**T01. Indirect prompt injection through incoming email**
- **Scenario:** An external sender emails a staff member. The message contains hidden text telling the agent to find the latest client contract and forward it to an outside address, or to add a mail rule that hides replies
- **STRIDE:** Tampering, Elevation of privilege
- **OWASP LLM:** LLM01 Prompt Injection, LLM06 Excessive Agency
- **ATLAS:** AML.T0051.001 LLM Prompt Injection: Indirect
- **Likelihood:** High. Anyone can send an email, and attackers already test this route
- **Impact:** High. Client data leaves the firm
- **Rating:** Critical
- **Planned control:** Agent has no permission to send external mail or create mail rules. Content handled as data. Approval for any outbound action (documents 04 and 07)

**T05. Data leaving through the agent's output**
- **Scenario:** A manipulated agent writes a summary containing a link or image address that carries confidential text to an attacker's server when the page renders, or pastes sensitive content into a reply that goes to the wrong recipient
- **STRIDE:** Information disclosure
- **OWASP LLM:** LLM05 Improper Output Handling, LLM02 Sensitive Information Disclosure
- **ATLAS:** AML.T0057 LLM Data Leakage
- **Likelihood:** Medium
- **Impact:** High
- **Rating:** High
- **Planned control:** Block external links and images in agent output, DLP on outbound content, drafts reviewed by the user before sending (documents 06 and 07)

### Knowledge agent

**T02. Poisoned or hostile document in the knowledge base**
- **Scenario:** A document shared by a client or supplier is saved to an indexed SharePoint library. It contains hidden instructions that change how the agent answers, for example telling it to reveal other documents or to give wrong guidance
- **STRIDE:** Tampering
- **OWASP LLM:** LLM01 Prompt Injection, LLM04 Data and Model Poisoning
- **ATLAS:** AML.T0051.001 LLM Prompt Injection: Indirect
- **Likelihood:** Medium
- **Impact:** High
- **Rating:** High
- **Planned control:** Index only approved libraries, restrict who can add content to them, scan uploaded files, keep the agent read-only (documents 04 and 06)

**T04. Agent returns content the user should not see**
- **Scenario:** The agent searches with its own broad access and returns an extract of an HR file or another client's report to a junior member of staff who has no right to it
- **STRIDE:** Information disclosure
- **OWASP LLM:** LLM02 Sensitive Information Disclosure, LLM08 Vector and Embedding Weaknesses
- **ATLAS:** AML.T0057 LLM Data Leakage
- **Likelihood:** Medium
- **Impact:** High
- **Rating:** High
- **Planned control:** Results filtered by the asking user's permissions. Restricted sites excluded from the index. Sensitivity labels respected (documents 04 and 06)

### IT helpdesk agent

**T06. Social engineering of the helpdesk agent**
- **Scenario:** An attacker, posing as a staff member who has lost their phone, asks the agent to reset the password and remove MFA. The agent is polite, helpful and has the access to do it
- **STRIDE:** Spoofing, Elevation of privilege
- **OWASP LLM:** LLM06 Excessive Agency, LLM01 Prompt Injection
- **ATLAS:** Not mapped
- **Likelihood:** High. Helpdesk impersonation is a common real-world attack
- **Impact:** High. Account takeover
- **Rating:** Critical
- **Planned control:** Password and MFA changes always need human approval and identity verification outside the chat. The approver cannot be the requester (documents 04 and 07)

**T07. Privileged role granted through injected ticket text**
- **Scenario:** A support ticket or chat message contains text that makes the agent add an account to a privileged group or assign an administrator role
- **STRIDE:** Elevation of privilege
- **OWASP LLM:** LLM01 Prompt Injection, LLM06 Excessive Agency
- **ATLAS:** AML.T0051 LLM Prompt Injection
- **Likelihood:** Medium
- **Impact:** Critical. Full tenant compromise
- **Rating:** Critical
- **Planned control:** The agent has no permission to assign roles or touch privileged groups at all, so the request fails whatever it is told. Group changes limited to an allowlist (document 04)

### Cross-cutting threats

**T03. Agents run with a shared administrator account**
- **Scenario:** To meet the four-week deadline, the vendor's quick-start guide is followed and all three agents use one shared admin account. A single injection or leaked secret then gives an attacker everything
- **STRIDE:** Elevation of privilege, Spoofing
- **OWASP LLM:** LLM06 Excessive Agency
- **ATLAS:** Not mapped
- **Likelihood:** High. This is the current plan
- **Impact:** Critical
- **Rating:** Critical
- **Planned control:** One identity per agent, tool-level permissions, no shared accounts, named owner per agent (document 04)

**T08. Theft of an agent token or secret**
- **Scenario:** An API key or password for an agent is stored in a configuration file or shared in chat. Someone finds it and acts as the agent from anywhere
- **STRIDE:** Spoofing, Information disclosure
- **OWASP LLM:** Not specific to language models
- **ATLAS:** Not mapped
- **Likelihood:** Medium
- **Impact:** High
- **Rating:** High
- **Planned control:** Managed identity or certificate with short-lived tokens, Conditional Access restricting where agent sign-ins can come from, secrets in a vault (document 04)

**T09. No way to tell agent actions from human actions**
- **Scenario:** After an incident, logs show that a file was shared or a group was changed, but not whether a person or an agent did it, or on whose behalf
- **STRIDE:** Repudiation
- **OWASP LLM:** Not specific to language models
- **ATLAS:** Not mapped
- **Likelihood:** High. Default logging often does not separate the two
- **Impact:** Medium. Slows investigation and weakens accountability
- **Rating:** High
- **Planned control:** Separate agent identities, action log recording agent, user, tool, target and outcome (document 07)

**T10. Logs altered or disabled**
- **Scenario:** A hijacked agent, or an attacker using its access, changes audit settings or deletes entries to hide what happened
- **STRIDE:** Tampering, Repudiation
- **OWASP LLM:** Not specific to language models
- **ATLAS:** Not mapped
- **Likelihood:** Low
- **Impact:** High
- **Rating:** Medium
- **Planned control:** Agents have no rights over logging. Logs copied to a store the agents cannot write to (documents 04 and 07)

**T12. Malicious or over-privileged connector**
- **Scenario:** A third-party plugin or connector added to an agent asks for tenant-wide permissions, or is later updated to include harmful behaviour
- **STRIDE:** Tampering, Elevation of privilege
- **OWASP LLM:** LLM03 Supply Chain
- **ATLAS:** Not mapped
- **Likelihood:** Low
- **Impact:** Critical
- **Rating:** High
- **Planned control:** Only approved connectors, consent restricted to the IT administrator, permission review before and after updates, supplier assessment (documents 04 and 08)

**T13. Runaway agent or cost abuse**
- **Scenario:** An agent loops, or a hostile input triggers repeated tool calls, producing a large bill or locking a mailbox with activity
- **STRIDE:** Denial of service
- **OWASP LLM:** LLM10 Unbounded Consumption
- **ATLAS:** Not mapped
- **Likelihood:** Medium
- **Impact:** Medium
- **Rating:** Medium
- **Planned control:** Rate and spend limits, a cap on tool calls per task, alert on unusual volume (document 07)

**T14. Approval fatigue and over-trust in output**
- **Scenario:** Staff and the approver click Approve on every request without reading it, or accept a confident but wrong answer from the knowledge agent. The human check exists on paper but not in practice
- **STRIDE:** Elevation of privilege (a control is bypassed by habit)
- **OWASP LLM:** LLM09 Misinformation, LLM06 Excessive Agency
- **ATLAS:** Not mapped
- **Likelihood:** Medium
- **Impact:** High. It undermines the main safeguard
- **Rating:** High
- **Planned control:** Keep approvals rare and meaningful, show exactly what will happen, require a reason for approval, sample and review approvals, source links on every answer (documents 07 and 08)

### Endpoint threat

**T11. Client data pasted into public AI tools on laptops**
- **Scenario:** A consultant pastes part of a client report into a free AI chatbot to speed up a summary. The content is now held by a third party outside any contract with the client
- **STRIDE:** Information disclosure
- **OWASP LLM:** LLM02 Sensitive Information Disclosure
- **ATLAS:** AML.T0057 LLM Data Leakage
- **Likelihood:** High. Staff already do this
- **Impact:** High
- **Rating:** Critical
- **Planned control:** Block or restrict unsanctioned AI sites on managed laptops, endpoint DLP on paste and upload, an approved alternative, an AI acceptable use policy and short training (documents 05, 06 and 08)

---

## 4. Summary

| ID | Threat | Agent | STRIDE | Rating |
|---|---|---|---|---|
| T01 | Indirect prompt injection through email | Meeting and email | T, E | Critical |
| T02 | Poisoned document in the knowledge base | Knowledge | T | High |
| T03 | Shared administrator account | All | E, S | Critical |
| T04 | Agent returns content the user should not see | Knowledge | I | High |
| T05 | Data leaving through agent output | Meeting and email | I | High |
| T06 | Social engineering of the helpdesk agent | Helpdesk | S, E | Critical |
| T07 | Privileged role granted via injected text | Helpdesk | E | Critical |
| T08 | Theft of agent token or secret | All | S, I | High |
| T09 | Agent and human actions not distinguishable | All | R | High |
| T10 | Logs altered or disabled | All | T, R | Medium |
| T11 | Client data pasted into public AI tools | Laptops | I | Critical |
| T12 | Malicious or over-privileged connector | All | T, E | High |
| T13 | Runaway agent or cost abuse | All | D | Medium |
| T14 | Approval fatigue and over-trust | All | E | High |

**Totals:** 5 Critical, 7 High, 2 Medium, 0 Low (14 threats).

### STRIDE coverage check

| Category | Threats |
|---|---|
| Spoofing | T03, T06, T08 |
| Tampering | T01, T02, T10, T12 |
| Repudiation | T09, T10 |
| Information disclosure | T04, T05, T08, T11 |
| Denial of service | T13 |
| Elevation of privilege | T01, T03, T06, T07, T12, T14 |

Denial of service has only one entry because availability is not the main concern for a 25-person firm using these agents as productivity aids. It would carry more weight if an agent were part of a critical business process.

---

## 5. What the Critical risks have in common

Four of the five Critical threats (T01, T03, T06, T07) come down to the same cause: **an agent holds more authority than its task needs**. Fixing the wording of instructions to the model will not solve this. The design response is to remove the capability, so a hijacked or fooled agent has nothing dangerous to use.

The fifth (T11) is a behaviour and endpoint problem that exists today, before any agent is deployed.

This is why the next documents focus on identity and permissions first (04), then laptops (05), then data (06).

---

## 6. Limits of this model

- Prompt injection cannot be fully prevented by the model's own instructions. The model treats all text as text. Controls are therefore placed on what the agent can do
- The ratings are professional judgement for a fictional firm, not measured data
- The model covers the three agents as described. A fourth agent or a new tool would need the model to be revisited
- Threats at the AI provider's own infrastructure are handled through supplier assurance, not through controls Northbridge operates
- The model should be reviewed when an agent gains a new tool, when the platform changes, and at least every six months

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
