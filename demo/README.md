# Demo: A Safe Agent Gateway

A small Python demo of the control patterns from documents 04, 06 and 07. It uses only the Python standard library, calls no AI service, and changes no real system.

## What it shows

Every tool call from an agent goes through one gateway. The gateway decides, logs the decision, and only then lets anything happen.

| Pattern | Where it is described | What the demo does |
|---|---|---|
| Tool allowlist per agent identity | Document 04, section 6 | The mail agent has no send or inbox rule permission, so those calls are denied |
| Tier 0 actions refused and agent disabled | Document 04, section 7. Detection M02 in document 07 | Asking for an admin role is refused and the helpdesk agent is switched off automatically |
| Approval gate with a separate approver | Document 04, section 7 | A password reset waits. Self approval, a non-compliant device and an expired approval are all rejected |
| Rate limit on automatic actions | Document 04, section 7 | The eleventh group change in an hour is refused |
| Site approval and user rights for the knowledge agent | Document 04, section 6.2 | Access needs both an approved site and a user who can already open it |
| Content scanner | Document 07, rule M14. Document 06, section 7 | Flags hidden text, zero-width characters, hidden comments and instruction-like phrases |
| Output sanitiser | Document 06, section 6 | Removes remote images and external links from agent drafts |
| Kill switch | Document 04, section 12 | A disabled agent cannot act |
| Hash-chained audit log | Document 07, section 3.3 | Each log entry holds the hash of the one before it, so an edited entry is detected |

## Run it

Python 3.8 or later. Nothing to install.

```
python agent_demo.py
```

It prints each scenario, the alerts raised, and 20 pass or fail checks. It exits with code 0 if every check passes. It writes the audit log to `sample_audit_log.jsonl` in the same folder. The clock is simulated, so the output and the log are the same on every run.

To scan a file for hidden or instruction-like content:

```
python content_scanner.py path/to/file.html
```

## Files

| File | Purpose |
|---|---|
| `agent_demo.py` | The gateway, approval logic, audit log, output sanitiser, five scenarios and the checks |
| `content_scanner.py` | The content scanner. Can also be run on its own |
| `policy.json` | The policy: tools per agent, Tier 0 list, approvers, expiry, allowed link domains |
| `sample_audit_log.jsonl` | The audit log produced by one run, 41 entries |

## The five scenarios

1. **Hostile email.** A hidden instruction in an email tells the agent to forward a client contract and hide replies. The scanner flags it. A stand-in model that obeys the hidden text asks to send the email and create a rule. Both are denied. The draft summary has its external image and link removed.
2. **Knowledge agent.** One user is refused a site they cannot open. A site that is not approved is refused even for a user who can open it. Repeated refusals raise an alert. A supplier document with a hidden instruction is held in quarantine and is not indexed.
3. **Helpdesk approvals.** Read-only actions and allowlisted group changes proceed. A password reset waits for approval, and the approval is tried in four ways: by the requester, from a non-compliant device, after expiry, and correctly. A very fast approval is flagged.
4. **Injected ticket.** A ticket asks the agent to make an account a Global Administrator. The request is refused, the agent is disabled automatically, and a later request is refused because the agent is off.
5. **Manual kill switch.** The knowledge agent is disabled and then refuses a request.

## What is simulated, and what is not

- **The model is a stand-in.** `gullible_model` obeys any instruction it finds in content. This is deliberate. The demo shows that the controls hold even when the model has been fooled. It says nothing about how well a real model resists manipulation.
- **No real systems.** There is no Entra ID, Exchange or SharePoint. Permissions are held in `policy.json` and the effects are recorded in a Python dictionary.
- **Alert M07 is simplified.** Document 07 describes a spike against a normal baseline. The demo uses a fixed cap of 10 group changes per hour.
- **The scanner is a visibility tool.** Its phrase list is easy to get around. The permissions are the protection.
- **Approver identity is passed in as an argument.** A real system would take it from a phishing-resistant sign-in.

## Using the pattern in a real build

- Put the gateway between the model and every tool. The model never calls a tool directly
- Deny by default. A tool that is not listed for an agent does not exist for it
- Take the acting user from the sign-in, never from text in a message
- Send the log to a store the agent cannot write to or edit
- Test with the checks in this file whenever a tool or permission is added

*Fictional scenario for educational and demonstration purposes.*
