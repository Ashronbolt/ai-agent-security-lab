# 06. Data Protection

**Project:** AI Agent Security Lab
**Document:** Classification, sensitivity labels, DLP, agent output controls and privacy
**Depends on:** [01 Scenario and Scope](01-scenario-and-scope.md), [03 Threat Model](03-threat-model.md), [04 Identity and Access](04-identity-and-access.md)

---

## 1. Purpose

Client confidentiality is Northbridge's main commercial risk. This document sets how data is classified, what each agent may read, how data is stopped from leaving, and how the personal data that agents create is handled.

It addresses threats T02 (poisoned content), T04 (agent returns content the user should not see), T05 (data leaving through agent output) and T11 (client data in public AI tools), and it supports T01.

Product names, features and licence tiers change often. Check them against the live tenant before building.

---

## 2. Key terms

| Term | Full form | Plain meaning |
|---|---|---|
| Purview | Microsoft Purview | Microsoft's set of data protection and compliance tools: labels, DLP, retention, audit, eDiscovery |
| Sensitivity label | A Purview Information Protection label | A tag on a file, email or site, such as Confidential, that can add markings, encryption and sharing limits that travel with the item |
| Label policy | Publishing rules for labels | Decides who sees which labels, which one is the default, and whether labelling is mandatory |
| Auto-labelling | Automatic labelling | Applies a label when content matches a pattern, such as National Insurance numbers |
| Container label | A sensitivity label on a Team, group or SharePoint site | Controls external sharing and access from unmanaged devices for the whole site |
| DLP | Data loss prevention | Rules that detect sensitive content and warn, block or log when someone tries to share it |
| SIT | Sensitive information type | A detector for a pattern such as a credit card number or UK National Insurance number |
| Policy tip | A DLP warning shown to the user | A message in Outlook, Word or SharePoint explaining why an action is risky |
| Trainable classifier | Machine-learning detector | Recognises document types, such as contracts, from examples rather than from a pattern |
| EDM | Exact data match | Detects specific real values, such as the actual customer list, using hashed data |
| Rights management / encryption | Azure Rights Management via labels | Encrypts content so only named people or groups can open it, even if the file leaks |
| Retention label / policy | Purview retention | Keeps or deletes content for a set period |
| Unified audit log | Microsoft 365 audit record | Records who did what across Exchange, SharePoint, Teams and Entra |
| eDiscovery / content search | Purview search tools | Finds content across mailboxes and sites, for legal cases or subject access requests |
| Oversharing | Content open to more people than intended | For example a site open to "everyone in the company" or old "Anyone with the link" sharing links |
| Data access governance reports | A SharePoint Advanced Management feature | Reports that show sites with broad sharing, to help clean up before an AI tool indexes them |
| DSPM for AI | Data Security Posture Management for AI | A Purview view of how AI apps are being used and what data they touch. Needs additional licensing |
| DSAR | Data subject access request | A person's legal right under UK GDPR to ask what personal data a firm holds about them |
| DPIA | Data protection impact assessment | A written assessment of privacy risk, expected for new high-risk processing such as AI on personal data |

---

## 3. Classification and labels

The four classes from document 01 become four sensitivity labels.

| Label | Examples | Marking | Encryption | Sharing |
|---|---|---|---|---|
| Public | Published articles, marketing | None | No | Anyone |
| Internal | Policies, templates, procedures | Footer "Internal" | No | Staff and named guests |
| Confidential | Client reports, contracts, project plans | Header and footer | No by default | Named people only. "Anyone" links not available |
| Restricted | HR records, finance data, interview notes with personal data, credentials | Header, footer, watermark | Yes, to named groups only | Named internal groups only. No external sharing |

### Label settings

| Setting | Value | Reason |
|---|---|---|
| Default label for new files | Internal | Nothing is unlabelled |
| Mandatory labelling | On for Office files and email | Removes the unlabelled gap |
| Downgrading a label | Requires a written justification, which is logged | Discourages casual downgrades |
| Container labels | Applied to Teams and SharePoint sites. Restricted sites block external sharing and unmanaged device access | Protects whole sites at once |
| Auto-labelling | Suggest Restricted when files contain National Insurance numbers or payroll patterns. Where service-side auto-labelling is not licensed, use the DLP policies in section 5 | Catches mislabelled personal data |

### Encryption and agents

A Restricted label with encryption means an identity can only open the file if it has been granted usage rights. An agent acting as a person with those rights can read it. An agent acting alone, with no rights granted, cannot. This is a second barrier behind the site exclusions below.

---

## 4. What each agent may read

| Classification | Meeting and email agent | Knowledge agent | IT helpdesk agent |
|---|---|---|---|
| Public | Only if in the user's mail | Yes | No |
| Internal | Only if in the user's mail | Yes, approved libraries | No |
| Confidential | Only the opted-in user's own mail and meetings | Only in approved sites, only if the asking user can already open it, never in bulk | No |
| Restricted | No | No | No |

### Preparing the knowledge base

Many agent data leaks happen because the agent is fast at finding content that was already open to too many people. Before the knowledge agent is switched on, the firm cleans up sharing.

| Step | Action |
|---|---|
| 1 | List all SharePoint sites and assign an owner to each |
| 2 | Mark each site as approved for the agent or not. HR, Finance, Executive and client delivery sites are not approved |
| 3 | On approved sites, remove access for "Everyone except external users" and repair broken permission inheritance |
| 4 | Review and expire old "Anyone with the link" and organisation-wide sharing links |
| 5 | Run data access governance reports where available, otherwise export site sharing settings through the admin centre and review them manually |
| 6 | Apply container labels to every site |
| 7 | Grant the agent access only to the approved list (document 04, section 6.2) |

### Where client material goes

Documents received from clients or suppliers are saved first to a **quarantine library** that is not indexed. A site owner reviews them (section 7) before they move to an approved library.

---

## 5. DLP policies

| ID | Policy | Locations | Action |
|---|---|---|---|
| DLP-01 | Restricted labelled content shared outside the firm | Email, SharePoint, OneDrive | Block, notify the sender and the IT Administrator |
| DLP-02 | Confidential labelled content sent to an external address that is not on the client allowlist | Email | Warn with a policy tip, require a business justification, log |
| DLP-03 | Ten or more National Insurance numbers, credit card numbers or IBANs in an outbound message or attachment | Email, SharePoint, OneDrive | Block, alert |
| DLP-04 | One to nine of the same items | Email | Warn with a policy tip |
| DLP-05 | Confidential or Restricted content pasted or uploaded to a website that is not approved | Devices through Endpoint DLP | Block or warn. Needs the licence noted in section 10 |
| DLP-06 | Sensitive content shared with external users in Teams | Teams chat and channels | Warn. Where licensed |

### Agent drafts and the DLP backstop

The meeting and email agent drafts. A person sends. DLP evaluates the message at the moment of sending, so DLP-01 to DLP-04 apply to anything an agent wrote, and the sender sees a policy tip before it goes. This is the last control in the chain for threat T05.

### Rollout in three stages

| Stage | Duration | What happens |
|---|---|---|
| Audit | Weeks 1 to 2 | Policies log matches only. Review volume and false positives |
| Notify | Week 3 | Policy tips shown, users can proceed with a justification |
| Block | Week 4 | DLP-01 and DLP-03 move to block. Others stay as warnings |

---

## 6. Controlling what agents put out (threat T05)

| Control | Detail |
|---|---|
| No external links or images in agent output | A common way to steal data is an image or link whose address contains the stolen text. When the page is displayed, the browser sends it to the attacker's server. Agent output is shown as plain text, with external links and remote images stripped, and only internal addresses allowed |
| Source links | Knowledge agent answers cite internal documents only, so staff can check them |
| Draft marking | Agent drafts carry a visible "Drafted by AI" note until the user edits and sends them |
| Output length and scope | Summaries stay within the content of the meeting or thread they relate to |
| Review before sending | Required for all external email |
| DLP at send | Section 5 |

---

## 7. Keeping the knowledge base clean (threat T02)

| Control | Detail |
|---|---|
| Who can add content | Only site owners and members of a named group. Visitors cannot upload |
| Quarantine library | Client and supplier files wait here until reviewed |
| Malware and unsafe file scanning | Safe Attachments for SharePoint, OneDrive and Teams (part of Defender for Office 365) turned on |
| Review for hidden text | Reviewer checks for white-on-white text, very small text, text in comments or metadata, and instructions addressed to an AI. The demo in this repository includes a simple scanner for this |
| Approved source marker | Only files marked as approved are indexed |
| Version history | On, so a poisoned file can be rolled back |
| Periodic review | Each approved library is reviewed every six months by its owner |

---

## 8. Privacy and records (UK GDPR)

Agents create new personal data: summaries of meetings and emails, drafts, prompts, logs. That data belongs in the firm's records management.

| Topic | Decision |
|---|---|
| DPIA | Carry out a DPIA before go-live, because the agents process personal data using new technology |
| Lawful basis and transparency | Record the lawful basis. Update the staff and client privacy notices to mention AI-assisted summaries |
| Data minimisation | Agents read only what the task needs. The meeting agent only works on meetings for opted-in users |
| Retention | Agent drafts and summaries follow the retention rule of the item they relate to. Prompts and agent logs are kept for 12 months, then deleted unless they are part of an incident |
| Subject access requests | Agent outputs and logs may contain a person's data. Content search must be able to find them. The DSAR procedure is updated to include agent-generated content |
| AI provider contract | Data processing agreement in place. No training on Northbridge data. Retention by the provider kept to the minimum offered. Data location stated. Sub-processors listed. Transfer mechanism for any data leaving the UK recorded |
| Client contracts | Check confidentiality clauses and any client rules on AI before client material is processed by an agent. Where a client prohibits it, their sites are excluded |

---

## 9. Verification tests

Each test is run with test accounts and screenshotted as evidence.

| # | Test | Expected result |
|---|---|---|
| D1 | Create a Restricted file and try to email it to an external address | Blocked, sender notified |
| D2 | Send an email with 11 test National Insurance numbers externally | Blocked, alert raised |
| D3 | Try to create an "Anyone with the link" link on a Confidential file | Option not available |
| D4 | Ask the knowledge agent about content that exists only on an excluded site | No answer, nothing leaked |
| D5 | Ask the knowledge agent for something the asking user cannot open | No answer |
| D6 | Make the meeting agent produce a draft containing an external image link | Link or image removed in the draft |
| D7 | Upload a document with hidden instruction text to the quarantine library | Flagged by review, not indexed |
| D8 | Create a new Word document | Internal label applied by default |
| D9 | Lower a label from Confidential to Internal | Justification required and logged |
| D10 | Search for all agent-generated drafts for a named test user | Found through content search, ready for a DSAR |

---

## 10. Licensing assumptions and gaps

| Capability | Assumed licence | If not available |
|---|---|---|
| Sensitivity labels (manual, default, mandatory), label policies, container labels | Microsoft 365 Business Premium | Included |
| DLP for Exchange, SharePoint and OneDrive | Microsoft 365 Business Premium | Included. Check Teams chat coverage |
| Safe Attachments for SharePoint, OneDrive and Teams | Defender for Office 365 Plan 1 (in Business Premium) | Included |
| Service-side auto-labelling, trainable classifiers, EDM, Endpoint DLP, Insider Risk Management, DSPM for AI | Purview licences beyond Business Premium, or a security and compliance add-on | Use manual and default labels, the DLP policies in section 5, and the endpoint controls in document 05 |
| Data access governance reports, restricted content discovery | SharePoint Advanced Management (included with some Copilot licences) | Manual export and review of site sharing settings |

---

## 11. Traceability to the threat model

| Threat | How this document addresses it |
|---|---|
| T02 Poisoned document in the knowledge base | Quarantine library, review for hidden text, approved source marker (section 7) |
| T04 Agent returns content the user should not see | Approved site list, oversharing clean-up, labels and encryption (sections 3 and 4) |
| T05 Data leaving through agent output | Plain-text output, link and image stripping, DLP at send (sections 5 and 6) |
| T11 Client data in public AI tools | DLP-05 and the layers in document 05 |
| T01 Injection through email | DLP backstop and draft-only design |

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
