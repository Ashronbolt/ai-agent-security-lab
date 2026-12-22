# AI Agent Security Lab

A worked example of deploying AI agents safely in a small professional services firm, with the security engineering done properly: identity, access, devices, data, monitoring, response and governance.

The firm, **Northbridge Advisory**, is fictional (25 staff, London, 25 Intune-managed laptops, Microsoft 365 and Entra ID). It deploys three AI agents:

| Agent | Identity | Job |
|---|---|---|
| Meeting and email | `agt-mail-meeting-prod` | Summarises meetings, reads mail and calendar, writes drafts |
| Knowledge | `agt-knowledge-prod` | Answers staff questions from approved policy, template and procedure sites |
| IT helpdesk | `agt-helpdesk-prod` | Checks devices, adds users to approved groups, requests password and MFA resets |

The main design idea: **remove the capability instead of forbidding it in words.** Prompt injection cannot be fully prevented, so each agent is given only the permissions that limit the damage if the model is fooled.

## Documents

| # | Document | What it covers |
|---|---|---|
| 01 | [Scenario and scope](01-scenario-and-scope.md) | The firm, the agents, data classes, assumptions |
| 02 | [Architecture and trust boundaries](02-architecture-and-trust-boundaries.md) | How the agents connect, where trust changes |
| 03 | [Threat model](03-threat-model.md) | 14 threats (STRIDE, OWASP LLM Top 10 2025, MITRE ATLAS) with ratings |
| 04 | [Identity and access](04-identity-and-access.md) | Agent identities, permissions, Conditional Access, approval tiers, kill switch |
| 05 | [Endpoint controls](05-endpoint-controls.md) | Intune, Defender, ASR rules, browser and app controls on the laptops |
| 06 | [Data protection](06-data-protection.md) | Labels, DLP policies, oversharing clean-up, output sanitising, DPIA |
| 07 | [Monitoring and response](07-monitoring-and-response.md) | Action log, 14 detection rules, severity, playbooks, reviews |
| 08 | [Governance](08-governance-iso42001.md) | ISO/IEC 42001 and NIST AI RMF alignment, risk register, go-live decision |

## Tickets

Worked examples in the Problem, Investigation, Root Cause, Resolution, Lessons Learned format.

| Ticket | Scenario |
|---|---|
| [TICKET-AI-001](tickets/TICKET-AI-001-prompt-injection-via-email.md) | Hidden instructions in a client email reach the mail agent |
| [TICKET-AI-002](tickets/TICKET-AI-002-helpdesk-agent-social-engineering.md) | A ticket tries to make the helpdesk agent grant administrator rights |
| [TICKET-AI-003](tickets/TICKET-AI-003-shadow-ai-client-data.md) | A client document is pasted into an unapproved AI tool |

## Demo

The [`demo/`](demo/) folder holds a small Python simulation (standard library only, no AI service called) of the gateway pattern: tool allowlists, approval gates, a content scanner, an output sanitiser, a kill switch and a tamper-evident audit log. Twenty checks map back to the verification tests in the documents.

```
cd demo
python agent_demo.py
```

## Repository structure

```
ai-agent-security-lab/
|-- README.md
|-- 01-scenario-and-scope.md
|-- 02-architecture-and-trust-boundaries.md
|-- 03-threat-model.md
|-- 04-identity-and-access.md
|-- 05-endpoint-controls.md
|-- 06-data-protection.md
|-- 07-monitoring-and-response.md
|-- 08-governance-iso42001.md
|-- tickets/
|   |-- TICKET-AI-001-prompt-injection-via-email.md
|   |-- TICKET-AI-002-helpdesk-agent-social-engineering.md
|   `-- TICKET-AI-003-shadow-ai-client-data.md
`-- demo/
    |-- README.md
    |-- agent_demo.py
    |-- content_scanner.py
    |-- policy.json
    `-- sample_audit_log.jsonl
```

## Skills shown

Threat modelling for AI systems. Non-human identity design in Entra ID. Least privilege and approval design. Intune and Defender hardening. Purview DLP and labelling. Detection engineering and incident playbooks. AI governance against ISO/IEC 42001 and NIST AI RMF. Writing tickets and verification tests.

## Notes

- All scenarios are fictional and for educational and demonstration purposes
- Licensing and configuration details should be checked against current Microsoft documentation before use
- Nothing here is legal advice

Licence: MIT
