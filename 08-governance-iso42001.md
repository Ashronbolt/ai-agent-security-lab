# 08. Governance: ISO/IEC 42001 and NIST AI RMF

**Project:** AI Agent Security Lab
**Document:** AI governance, risk register, supplier assurance and go-live decision
**Depends on:** all earlier documents

---

## 1. Purpose

The earlier documents describe controls. This one shows that the controls are owned, reviewed and tied to a management system, so the firm can answer three questions from a client, an auditor or a regulator:

1. Who is accountable for each AI agent?
2. What risks were assessed, and what was decided about them?
3. How do you know the controls still work?

The approach is aligned to ISO/IEC 42001 (AI management systems) and the NIST AI Risk Management Framework. Northbridge is not claiming certification. For a 25-person firm the aim is a light but real management system, sized to the risk.

---

## 2. Key terms

| Term | Full form | Plain meaning |
|---|---|---|
| ISO/IEC 42001 | Artificial intelligence management system standard (2023) | A standard for running AI responsibly, built like ISO 27001 with clauses 4 to 10 and an Annex A of controls |
| AIMS | AI management system | The set of policies, roles, processes and records the firm uses to manage AI |
| Annex A | The control set in ISO 42001 | Controls grouped into nine areas, A.2 to A.10 |
| Statement of Applicability | SoA | A list of the Annex A controls, whether each applies, why, and where it is implemented |
| NIST AI RMF | NIST Artificial Intelligence Risk Management Framework 1.0 | A US framework with four functions: Govern, Map, Measure, Manage |
| NIST AI 600-1 | Generative AI Profile of the AI RMF | Extra guidance on risks specific to generative AI |
| AI system impact assessment | ISO 42001 clause 6.1.4 and Annex A.5 | A written look at how an AI system could affect people, apart from the firm's own risks |
| Inherent risk | Risk before controls | The rating in document 03 |
| Residual risk | Risk after controls | What is left once the planned controls work |
| Risk appetite | The level of risk the firm accepts | Set by leadership |
| AI literacy | Staff understanding of AI | A basic knowledge of what the tools can and cannot do. A legal duty under the EU AI Act where it applies |
| DPIA | Data protection impact assessment | Privacy risk assessment under UK GDPR (document 06) |

---

## 3. Roles and decision rights

| Role | Held by | Accountable for |
|---|---|---|
| AI accountable owner | Operations Director | Approving agents and risk acceptance. Chairs the quarterly review |
| Technical owner | IT Administrator | Configuration, permissions, logs and verification tests |
| Agent business owners | Named per agent (document 04 register) | Purpose, users, and the agent's quarterly review |
| Privacy lead | Operations Director, with external advice | DPIA, subject access requests, breach decisions |
| Approvers | Named list (document 04) | Approving Tier 1 actions |
| Managed service provider | External | Monitoring and containment support under contract |

| Decision | Who decides | Evidence needed |
|---|---|---|
| Go live with a new agent | Operations Director | Risk register entry, impact assessment, passed verification tests |
| Add a tool or permission to an agent | Technical owner proposes, Operations Director approves | Threat model update, tests rerun |
| Add a site to the knowledge agent | Site owner and Operations Director | Oversharing check complete |
| Add a third-party connector | Operations Director | Supplier assessment (section 7) |
| Accept a residual risk of Medium or above | Operations Director | Recorded rationale and review date |
| Accept a Critical residual risk | Not permitted at go-live | Reduce first |
| Close a P1 or P2 incident | Operations Director | Review notes and actions logged |

---

## 4. AI policy

The AI policy is two pages. Its main statements:

1. AI agents are used to support staff. People remain responsible for client work
2. Every agent has an owner, a register entry and a risk assessment before it is switched on
3. Agents have only the access their task needs, and no agent acts under a person's or shared account
4. Client and personal data is only processed by approved tools. Public AI tools are not used for client material
5. High-impact actions need a person's approval, and the approver is never the requester
6. Agent activity is logged and the logs are reviewed
7. Staff report suspected misuse and mistakes at once, without blame
8. The policy and the approved tool list are reviewed every six months

### Staff rules in short

| Do | Do not |
|---|---|
| Use the approved assistant and the knowledge agent | Paste client documents or personal data into any other AI tool |
| Check agent drafts and sources before sending | Rely on an agent's answer for advice to a client without checking |
| Report odd agent behaviour or odd emails | Approve a request without reading it |
| Ask IT before trying a new AI tool | Install AI browser extensions or desktop AI apps |

---

## 5. AI risk register

Ratings use the method in document 03. Residual ratings are professional judgement, assuming the controls work and the verification tests pass.

| ID | Risk | Threats (doc 03) | Owner | Inherent | Main controls | Residual |
|---|---|---|---|---|---|---|
| R1 | Client or personal data disclosed through an agent | T01, T02, T04, T05 | Operations Director | Critical | No send permission, site approval and user rights, DLP at send, output sanitiser, quarantine library | Medium |
| R2 | An agent holds more authority than its task needs | T03, T07 | IT Administrator | Critical | One identity per agent, tool-level permissions, restricted units, Tier 0 refusal with automatic disable | Low |
| R3 | The helpdesk agent is used to take over an account | T06, T14 | Operations Director | Critical | Approval tiers, separate approver, phishing-resistant sign-in, call-back check, approval sampling | Medium |
| R4 | Client data placed in unapproved AI tools | T11 | Operations Director | Critical | Policy, approved alternative, web blocking, install control, training. Endpoint DLP and Cloud Discovery not licensed | Medium |
| R5 | Agent credentials or tokens stolen | T08 | IT Administrator | High | Certificates or federation, sign-in location limit, credential alerts | Low |
| R6 | Agent activity cannot be attributed or logs are altered | T09, T10 | IT Administrator | High | Separate identities, action log, append-only store, change alerts | Low |
| R7 | A connector or the AI provider introduces risk | T12 | Operations Director | High | Consent controls, supplier assessment, permission review on update | Medium |
| R8 | Staff rely on wrong or misleading agent output | T14 | Agent business owners | High | Source links on every answer, review before sending, training | Medium |
| R9 | Privacy and regulatory failure (DPIA, subject access, notification) | Not in doc 03 | Privacy lead | High | DPIA before go-live, retention rules, DSAR procedure update, breach decision process | Medium until the DPIA is complete, then Low |
| R10 | Runaway agent or unexpected cost | T13 | IT Administrator | Medium | Rate and spend limits, volume alert | Low |

All 14 threats from document 03 are covered. Residual Medium risks are accepted by the Operations Director, with review in six months or at any significant change.

---

## 6. Impact assessment

ISO 42001 asks the firm to look at harm to people as well as to itself.

| Agent | Who could be affected | Possible harm | How it is reduced | Residual |
|---|---|---|---|---|
| Meeting and email | Staff. People discussed in meetings and emails, including client staff | Disclosure of private or personal information. A wrong summary that misrepresents what someone said | Opted-in users only, drafts reviewed, personal data minimised, retention limits | Low to Medium |
| Knowledge | Staff. Clients whose material is indexed | Wrong policy advice. Exposure of confidential client material | Source links, approved sites, user rights, client contract check | Low |
| IT helpdesk | Staff | Account lockout or takeover. Wrongful access change | Approval tiers, identity check, audit | Low to Medium |

Assessment is repeated when an agent gains a new tool, a new data source or a new group of users.

---

## 7. Supplier assurance (AI provider and connectors)

| Question | Required answer |
|---|---|
| Independent assurance | Current ISO 27001 certificate or SOC 2 Type II report. ISO 42001 is a plus |
| Use of Northbridge data | Not used to train models. Stated in the contract |
| Retention | Prompts and outputs kept for the shortest period offered. Deletion on request |
| Location | Processing location stated. Transfer mechanism recorded if outside the UK |
| Sub-processors | Listed, with notice of change |
| Incident notice | Written commitment to notify within 48 hours |
| Model and feature changes | Advance notice of changes that alter behaviour |
| Access to logs | Customer can export its own activity logs |
| Exit | Data returned or deleted at contract end, confirmed in writing |
| Contract | Data processing agreement signed |

Connectors are assessed the same way, with a focus on the permissions they ask for and who maintains them.

---

## 8. Mapping to standards

| Document | ISO/IEC 42001 | ISO/IEC 27001:2022 Annex A | NIST AI RMF | OWASP LLM Top 10 (2025) |
|---|---|---|---|---|
| 01 Scenario and scope | Clause 4 context, Clause 5 leadership | 5.1, 5.2 | Govern, Map | Not applicable |
| 02 Architecture | Annex A.6 AI system life cycle (design) | 8.27, 8.9 | Map | LLM06 |
| 03 Threat model | Clause 6.1.2 risk assessment, 6.1.3 treatment | 5.7 | Map, Measure | LLM01 to LLM10 |
| 04 Identity and access | Annex A.6 (operation), A.9 use of AI systems | 5.15, 5.16, 5.17, 5.18, 8.2, 8.3, 8.5 | Manage | LLM06, LLM01 |
| 05 Endpoint controls | Annex A.9 use of AI systems | 8.1, 8.7, 8.8, 8.9, 8.12, 8.23 | Manage | LLM02 |
| 06 Data protection | Annex A.7 data for AI systems | 5.12, 5.13, 5.34, 8.10, 8.12 | Map, Manage | LLM02, LLM04, LLM05, LLM08 |
| 07 Monitoring and response | Annex A.6 (operation, event logs), A.8 information for interested parties | 5.24 to 5.28, 8.15, 8.16 | Measure, Manage | LLM10 |
| 08 Governance | Clauses 4 to 10, Annex A.2 policies, A.3 organisation, A.5 impact assessment, A.10 third parties | 5.1, 5.2, 5.19 to 5.23 | Govern | LLM03, LLM09 |

Annex A references are given at the level of the nine control areas. The sub-control numbers belong in the firm's Statement of Applicability and should be checked against the published standard when that is written.

### Other obligations to check

| Item | Note |
|---|---|
| UK GDPR and the Data Protection Act 2018 | DPIA, lawful basis, transparency, retention, subject access, breach notification (document 06 and 07) |
| ICO guidance on AI and data protection | Use as the reference for the DPIA |
| EU AI Act | May apply where outputs are used in the EU. Likely limited or minimal risk uses for these agents. Includes an AI literacy duty. Check the current application dates before relying on any timeline |
| Client contracts | Some prohibit third-party processing or AI use without consent |

---

## 9. Running the system

| When | Activity | Owner |
|---|---|---|
| Weekly | Log and denied-action review (document 07) | IT Administrator |
| Monthly | Report to the Operations Director. Block list review | IT Administrator |
| Quarterly | Agent owner review. Permission review. Kill switch drill. Tabletop exercise. Management review | Operations Director |
| Every six months | Threat model, risk register, policy and supplier review | Operations Director |
| Annually | Internal audit of the AI controls. Staff AI literacy refresh | Independent reviewer |
| On change | Impact assessment and verification tests rerun | Technical owner |

### Management review inputs

Status of risks and actions. Incidents and near misses. Audit and test results. Supplier changes. Changes in law or client requirements. Staff feedback. Cost and usage. Opportunities to improve.

### Training

| Group | Content | Time |
|---|---|---|
| All staff | What the agents do, what is allowed, how to report, three real examples of data in AI tools | 20 minutes at go-live, then yearly |
| Approvers | How the approval screen works, identity checks, spotting pressure and urgency | 45 minutes |
| IT Administrator | Operating and testing the controls, incident playbooks | Half a day |

---

## 10. Go-live decision

Decision made by the Operations Director on the evidence below.

### Gate for every agent

- Risk register entry and impact assessment complete
- Verification tests passed with screenshots: document 04 (V1 to V10), document 05 (E1 to E10), document 06 (D1 to D10), document 07 (M1 to M11)
- Kill switch drill completed in under 10 minutes
- Staff briefing delivered
- DPIA signed off
- AI provider contract and data processing agreement in place

### Recommendation by agent

| Agent | Recommendation | Conditions |
|---|---|---|
| Meeting and email | Approve with conditions | Send and mailbox rule permissions confirmed absent (V1, V2). Opted-in users only. DLP at send in notify mode, moving to block in week 4. Sanitiser enabled |
| Knowledge | Approve with conditions | Oversharing clean-up complete. Approved site list signed by each site owner. Quarantine library in use. Client contract check done |
| IT helpdesk | Approve in limited mode | Go live with read-only and Tier 2 actions only. Enable password and MFA reset (Tier 1) after approver training, tests V5 to V8 passed, and 30 days of stable operation |

### Not approved

Any configuration using a shared or administrator account for an agent. This is the position recorded for threat T03.

---

## 11. Limits

- This is a model for a fictional 25-person firm. A larger firm would add a dedicated security function, formal internal audit and a full Statement of Applicability
- Ratings are judgement, not measured data
- Nothing here is legal advice. Legal and regulatory points should be confirmed with qualified advisers
- The standards are updated. Check current versions before relying on clause or control numbers

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
