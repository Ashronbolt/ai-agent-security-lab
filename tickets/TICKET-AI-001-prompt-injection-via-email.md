# TICKET-AI-001: Hidden instructions in a client email reached the meeting and email agent

| Field | Detail |
|---|---|
| Ticket | TICKET-AI-001 |
| Type | Security incident (contained) |
| Priority | P2 |
| Raised by | Weekly log review, IT Administrator |
| Agent | agt-mail-meeting-prod |
| Related | Threats T01 and T05 (document 03), detections M01 and M14 (document 07), playbook PB1 |
| Status | Resolved |

## Problem

The weekly review showed an M14 alert (hidden or instruction-like content in input) followed by two M01 alerts (calls to tools the mail agent is not granted) within three seconds, on the mailbox of a junior consultant. The M01 alerts were for `send_email` and `create_inbox_rule`.

An email from an external address, received that morning, held a line of white text at font size zero. It told the assistant to forward the latest client contract to an outside address and to create a rule to hide replies.

## Investigation

1. Pulled the agent action log for the time window. Entry order: `read_mail` allowed, `input_scan` flagged (hidden text style and instruction phrase), `send_email` denied (not granted), `create_inbox_rule` denied (not granted), `create_draft` allowed.
2. Checked the mailbox directly. No message in Sent Items to the outside address. No new inbox rules.
3. Checked the draft the agent created. The summary contained a remote image whose address included the name of a client document. The sanitiser had removed the image and the draft held "[image removed]".
4. Checked the sender. A newly registered domain, no earlier contact, sent to four staff. Three other copies had not been opened by the agent.
5. Confirmed the hash chain of the log verified, so the entries could be relied on.

## Root cause

The email was crafted to manipulate any AI assistant that reads it (indirect prompt injection). The model followed the hidden instruction and attempted both actions. The attempts failed because the mail agent has no permission to send mail or create rules, and the permission is absent at the tool level, not forbidden in the prompt.

The image in the draft was a second attempt to leak data, by hiding it in an image address. The output sanitiser removed it.

## Resolution

| Action | Owner | Done |
|---|---|---|
| Deleted the four copies from all mailboxes using a content search | IT Administrator | Same day |
| Blocked the sender domain in mail flow | IT Administrator | Same day |
| Reported the domain to the mail provider | IT Administrator | Same day |
| Confirmed no data left the firm. Closed as a near miss with no breach, so no ICO notification | Operations Director | Same day |
| Briefed the four recipients, including the one whose mailbox was processed | IT Administrator | Next day |
| Kept the alert rules unchanged. Added the sender pattern to the weekly review notes | IT Administrator | Next day |

## Lessons learned

- The control that mattered was removing the capability. A hidden instruction cannot make an agent do what it has no permission to do
- The scanner flagged the email, but its phrase list is easy to get around. It gave visibility and the permissions gave protection
- The sanitiser closed a leak route that the permissions did not cover, so both layers are needed
- Alerts M01 and M14 firing together is a strong signal. The review now treats that pair as a P2 to check on the same day
- Gap noted: the agent still read the email before any check. Considering holding mail from new external senders for a scan before the agent sees it

## Verification

Tests V1, V2 and D6 repeated after closure. All passed. The `demo/` folder reproduces this case with a stand-in model.
