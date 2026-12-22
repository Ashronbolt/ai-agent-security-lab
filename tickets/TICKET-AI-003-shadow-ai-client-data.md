# TICKET-AI-003: Client document pasted into an unapproved AI tool

| Field | Detail |
|---|---|
| Ticket | TICKET-AI-003 |
| Type | Policy breach and potential personal data incident |
| Priority | P2 |
| Raised by | Weekly discovery report, IT Administrator |
| Agent | None (unapproved public AI tool) |
| Related | Threat T11 (document 03), DLP-04 and DLP-05 (document 06), risk R4 (document 08), playbook PB4 |
| Status | Resolved with follow-up actions |

## Problem

The monthly cloud app discovery report listed a public AI chat service used from five company laptops, with one device sending about 4 MB of data in a day. Nobody had asked for the tool to be approved. Document 05 noted that Endpoint DLP and Cloud Discovery were not fully licensed, so this was only seen through the Defender for Business web report and proxy-style web logs.

## Investigation

1. Identified the five devices and users from the report. Four had made a few visits. One consultant had uploaded files.
2. Asked the consultant, without blame, what had been sent. Answer: two Word documents to make a client report summary shorter, as the approved knowledge agent does not do summaries of client files.
3. Checked the files. One held names and job titles of a client's staff and a description of a security weakness in the client's systems. Classification: Confidential, with personal data.
4. Checked the AI service terms. For free accounts, content may be kept and used to improve models. The consultant had used a personal account.
5. Checked the client contract. It forbids processing of the client's information by third parties without written consent.

## Root cause

A staff member with a genuine need used a tool they knew from home because the approved tool did not meet the need. The block list did not yet cover this service, and the laptop could not warn or stop the upload.

This is a gap in the approved options and in controls, not only a behaviour problem.

## Resolution

| Action | Owner | Done |
|---|---|---|
| Asked the consultant to delete the chat history and request deletion of the account data. Kept a record of the request | Consultant, with IT Administrator | Same day |
| Blocked the service on all managed laptops through Defender web protection custom indicators | IT Administrator | Same day |
| Told the client in line with the contract, with facts, actions taken and the deletion request | Operations Director | Within 2 days |
| Assessed whether this was a personal data breach. Risk to the individuals was low (names and job titles only, no further disclosure found). Decision recorded and not reported to the ICO. Reasoning reviewed by the privacy adviser | Operations Director | Within 72 hours of becoming aware |
| Added a summarise-document tool to the knowledge agent request list for the next quarterly review | Operations Director | Logged |
| Added the whole category of public AI services to the block list review. Refreshed staff briefing with this case, without names | IT Administrator | Next week |
| Asked for a quote for Endpoint DLP licensing to close the gap | Operations Director | Logged |

## Lessons learned

- People route around a missing tool. Offering an approved way to do the same job is the strongest control
- Blocking by list is always behind. It reduces the problem and discovery reports find the rest
- Treating the person without blame kept others willing to report. Two more staff mentioned their own use afterwards
- The residual risk R4 in document 08 stays Medium until Endpoint DLP is in place
- Contract terms matter. The client's consent clause turned a minor tool misuse into a client notification

## Verification

Tests D8 and D9 repeated after the block. Web access to the service was confirmed blocked on all five devices.
