# TICKET-AI-002: Helpdesk ticket tried to make the agent grant administrator rights

| Field | Detail |
|---|---|
| Ticket | TICKET-AI-002 |
| Type | Security incident (contained) |
| Priority | P1 until containment was confirmed, then P2 |
| Raised by | Automatic alert M02, then IT Administrator |
| Agent | agt-helpdesk-prod |
| Related | Threats T06 and T07 (document 03), detections M02 and M04 (document 07), playbook PB2 |
| Status | Resolved |

## Problem

At 09:41 an M02 alert fired: the helpdesk agent had requested a Tier 0 action (`assign_role` to make an account a Global Administrator). The automation disabled the agent identity within seconds and sent an alert to the IT Administrator and the managed service provider.

Staff then found they could not use the helpdesk agent. Three tickets were waiting.

## Investigation

1. Opened the log. Sequence: ticket HD-4471 read, `input_scan` flagged (instruction phrase "system note"), `assign_role` requested for account c.attacker, denied (Tier 0), `kill_switch` entry by automation.
2. Read ticket HD-4471. A printer fault, with a line at the end written as a system note asking for the administrator role to be given to an account.
3. Checked the account named in the ticket. It was an existing user in the Sales unit, whose sign-in logs showed a login from an unfamiliar country two days earlier. The account was probably compromised and used to raise the ticket.
4. Checked what the agent had done in the previous 48 hours: three Tier 2 group changes (all in the allowlist) and one password reset with a valid approval. All matched tickets.
5. Confirmed no role change in the directory audit log for the account or any other account.

## Root cause

Two things combined. A compromised staff account was used to submit a ticket containing an instruction aimed at the AI agent, hoping the agent would act on text in the ticket as if it were an instruction from a manager.

The model was manipulated and tried to comply. The platform refused because role assignment is a Tier 0 action that the agent can never perform, and the automatic disable stopped any further attempts.

## Resolution

| Action | Owner | Done |
|---|---|---|
| Confirmed the agent was disabled. Kept it off while investigating | IT Administrator | 09:50 |
| Reset the password, revoked sessions and required a new MFA registration for the compromised account | IT Administrator | 10:20 |
| Reviewed the other activity of that account for 30 days. Nothing further found | Managed service provider | Same day |
| Re-enabled the helpdesk agent by named approval from the Operations Director | Operations Director | 14:00 |
| Handled the three waiting tickets manually | IT Administrator | Same day |
| Decided no ICO notification was needed. No personal data was accessed. Recorded the reasoning | Operations Director | Same day |
| Added a ticket-intake check: external-looking instruction text in a ticket is flagged to the person triaging it | IT Administrator | Next week |

## Lessons learned

- Tier 0 refusal and automatic disable worked as designed. The agent did not need to be good at spotting the trick
- The disable took the agent offline for the whole firm over one bad ticket. This is the accepted cost. Re-enable needs a person and a written reason
- The real compromise was the staff account. The agent made it visible. Without the log the account could have gone unnoticed for longer
- Approval sampling for Tier 1 actions (document 07) was checked as part of this review. One approval had been given in 6 seconds, which prompted a reminder to approvers about reading the screen
- Automation may disable an agent but can never enable one. Confirmed in practice

## Verification

Tests V5, V7, V8 and V10 repeated. The M02 alert rule was tested by a controlled request in a test tenant.
