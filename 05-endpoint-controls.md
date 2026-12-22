# 05. Endpoint Controls

**Project:** AI Agent Security Lab
**Document:** Laptop baseline, device compliance and control of unsanctioned AI tools
**Depends on:** [03 Threat Model](03-threat-model.md), [04 Identity and Access](04-identity-and-access.md)

---

## 1. Purpose

The agents run in the cloud, but the people who use them and approve their actions work on laptops. A compromised or unmanaged laptop undermines every control in document 04, because it is where staff read agent output, click Approve, and, today, paste client data into public AI tools.

This document sets the baseline for the 25 Northbridge laptops (20 Windows, 5 MacBook) and the controls that stop client data going into unsanctioned AI tools.

It mainly addresses threat T11 (client data pasted into public AI tools), and supports T01 (hostile attachments), T08 (token theft from a device) and T14 (approvals made from an unhealthy device).

Product names, features and licence tiers change often. Check them against the live tenant before building.

---

## 2. Key terms

| Term | Full form | Plain meaning |
|---|---|---|
| Intune | Microsoft Intune | Microsoft's cloud service for managing devices and apps. Pushes settings, checks health, wipes lost devices |
| MDM | Mobile device management | Management of the whole device. The device is enrolled, and the firm can enforce settings and wipe it |
| MAM | Mobile application management | Management of the work apps and their data only, on devices the firm does not fully control. Often called app protection policies. Can stop copying from work apps into personal apps |
| MDE | Microsoft Defender for Endpoint | Microsoft's endpoint protection, detection and response product |
| Defender for Business | Microsoft Defender for Business | The small-business version of MDE. Included in Microsoft 365 Business Premium |
| EDR | Endpoint detection and response | Software that records device activity, detects attacks by behaviour, and lets analysts isolate a device |
| ASR | Attack surface reduction (rules) | Switches that block risky behaviours, such as Office apps launching scripts or running downloaded programs |
| AIR | Automated investigation and remediation | Defender investigates an alert and fixes it automatically, without waiting for a person |
| MDVM | Microsoft Defender Vulnerability Management (formerly Threat and Vulnerability Management) | Lists missing patches and weak settings on each device, ranked by risk |
| SmartScreen | Microsoft Defender SmartScreen | Reputation check that warns about or blocks bad sites and downloads in Edge and Windows |
| Network protection | A Defender for Endpoint feature | Extends SmartScreen-style blocking to all browsers and apps on the device |
| Web content filtering | A Defender for Endpoint feature | Blocks whole categories of websites on managed devices |
| Custom indicators | Indicators of compromise (IoCs) in Defender for Endpoint | Your own allow and block lists for files, IP addresses, URLs and domains |
| Compliance policy | Intune policy | The rules a device must meet to count as "compliant": encryption on, firewall on, supported OS, acceptable risk level |
| Settings catalog | Intune configuration method | The way Intune pushes individual settings to devices. Replaces older profile types |
| Security baseline | Microsoft-recommended settings | A preset bundle of hardened settings that can be applied as a starting point |
| Autopilot / ADE | Windows Autopilot and Apple Automated Device Enrolment | Zero-touch enrolment. The device arrives already managed |
| BitLocker / FileVault | Disk encryption on Windows and macOS | Protects data if a laptop is lost or stolen |
| Windows LAPS | Local Administrator Password Solution | A unique, regularly changed local admin password for each device |
| App Control for Business | Formerly Windows Defender Application Control (WDAC) | Allowlisting. Only approved programs can run |
| MDCA | Microsoft Defender for Cloud Apps | A cloud access security broker (CASB). Its Cloud Discovery feature shows which cloud apps staff use and lets you mark apps as unsanctioned |
| Secure Score | Microsoft Secure Score | A scorecard of how well the tenant and devices follow recommended settings |
| Endpoint DLP | Microsoft Purview Endpoint Data Loss Prevention | Controls on the device itself: copy, paste, upload, print, USB. Covered in document 06 |

### MDM and MAM, in one line

MDM manages the device. MAM manages only the work apps on it. Northbridge uses MDM for all laptops. Where staff read work email on a personal phone, MAM app protection policies apply instead, because the firm does not own that phone.

---

## 3. Baseline for all laptops

| Control | Windows (20) | macOS (5) |
|---|---|---|
| Enrolment | Autopilot, devices arrive managed | Apple Automated Device Enrolment through Intune |
| Encryption | BitLocker, recovery key escrowed to Entra ID | FileVault, recovery key escrowed in Intune |
| Operating system updates | Windows Update rings: security updates within 7 days, features after a two-week pilot | Intune update policy: security updates within 7 days |
| Endpoint protection | Defender for Business with EDR, tamper protection on | Defender for Endpoint on macOS onboarded through Intune |
| Firewall | Windows Defender Firewall on, inbound blocked by default | macOS firewall on |
| Local administrator | Staff are standard users. Windows LAPS for the local admin account | Staff are standard users. Admin rights by request only |
| Screen lock | 10 minutes maximum | 10 minutes maximum |
| Removable media | USB storage blocked by default. Exceptions approved by IT | USB storage blocked by default |
| Browser | Edge as the managed browser, extension allowlist | Edge as the managed browser, extension allowlist |
| Software installation | Only from the approved catalogue (Company Portal) | Only from the approved catalogue |
| Starting configuration | Microsoft security baseline applied, reviewed against Secure Score | Equivalent Intune settings |

### Why staff are standard users

Most unsanctioned AI desktop apps, extensions with broad access and local agent tools need administrator rights to install. Removing local admin rights removes the easiest route for them and limits what malware can do.

---

## 4. Device compliance and its link to access

Intune checks each device against a compliance policy. Conditional Access policy CA-03 (document 04) then allows access to Microsoft 365 only from compliant devices.

| Compliance setting | Requirement |
|---|---|
| Disk encryption | On |
| Firewall | On |
| Antivirus and antispyware | Active, signatures up to date |
| Operating system | Supported version, current security update level |
| Defender risk level | Low or below (needs Defender for Endpoint connected to Intune) |
| Screen lock | Required |
| Jailbreak or root | Not allowed (phones only) |

| Non-compliance step | Timing |
|---|---|
| User notified by email and Company Portal | Immediately |
| Reminder | Day 1 |
| Device marked non-compliant, access blocked by Conditional Access | After a 24-hour grace period |

Agent approvals (document 04, section 7) are only accepted from a compliant device. This closes the gap where an attacker with malware on a laptop could approve a request.

---

## 5. Controlling unsanctioned AI tools (threat T11)

Blocking one website does not solve this. The approach has six layers, each covering a gap in the others.

| Layer | Control | What it covers |
|---|---|---|
| 1. Policy | AI acceptable use policy and a short approved-tool list (document 08) | Tells staff what is allowed and why |
| 2. Provide an alternative | An approved AI assistant that keeps data inside the tenant, with the knowledge agent for internal questions | People use unapproved tools because they are quicker. An approved route removes the reason |
| 3. Web blocking | Defender for Endpoint custom indicators block named consumer AI sites on managed devices. Network protection turned on so the block works in every browser, not only Edge. Block page points to the approved tool | Stops the most common route |
| 4. Install control | Standard user rights, approved software catalogue, browser extension allowlist | Stops AI desktop apps, AI browser extensions and local agent tools |
| 5. Data control | Endpoint DLP blocks paste or upload of labelled content to non-approved sites (document 06) | Catches what gets past the block list |
| 6. Visibility | Cloud Discovery in Defender for Cloud Apps to find AI apps in use and mark them unsanctioned. If it is not licensed, a monthly review of web protection reports | Finds new tools as they appear |

### A new kind of exposure: local AI agents and browser assistants

Some AI tools run on the laptop itself, such as browser assistants that read every page, coding assistants, or local agent tools that can read files and act with the user's signed-in session. They bypass a website block entirely. The install controls in layer 4 and the ASR rules in section 6 are the main protection.

### Block list handling

| Item | Rule |
|---|---|
| Source | A maintained list of consumer AI sites, held in the repository |
| Review | Monthly, and when a new tool is reported |
| Exceptions | Requested through IT, time-limited, logged, approved by the Operations Director |
| User message | Plain language: "This AI tool is not approved for client work. Use the approved assistant." |

### Personal phones

The firm does not allow personal devices to hold client data in apps other than Outlook, Teams and OneDrive. Those apps are covered by MAM app protection policies, which block copy and paste from work apps into personal apps.

---

## 6. Attack surface reduction and detection

| ASR rule (Windows) | Purpose | Related threat |
|---|---|---|
| Block executable content from email client and webmail | Stops attachment payloads | T01 |
| Block all Office applications from creating child processes | Stops macro attacks launching scripts | T01 |
| Block JavaScript or VBScript from launching downloaded executable content | Stops script downloaders | T01 |
| Block credential stealing from the Windows local security authority (LSASS) | Protects stored credentials and tokens | T08 |
| Block untrusted and unsigned processes that run from USB | Backs up the USB block | T11 |

All ASR rules start in audit mode for two weeks. The audit log is reviewed, exclusions are added for legitimate software, and then the rules are set to block.

| Detection and response | Setting |
|---|---|
| EDR | On for all devices, with tamper protection |
| Automated investigation and remediation | Full automation, so threats are remediated without waiting for a person. Reviewed weekly |
| Alerts | Sent to the IT Administrator and the managed service provider. High severity alerts on a device used by an approver also notify the Operations Director |
| Host isolation | The IT Administrator or the provider can isolate a device from the console |
| Vulnerability management | Missing patches and weak settings reviewed weekly through Defender Vulnerability Management |

On macOS the ASR rules do not exist. Equivalent protection comes from Defender for Endpoint on macOS, Gatekeeper, XProtect and Intune configuration.

---

## 7. Rollout over four weeks

| Week | Work |
|---|---|
| 1 | Confirm all 25 devices are enrolled. Apply encryption, update rings and the security baseline to a pilot group of 3 devices, then to all. Switch on compliance policy in report-only mode |
| 2 | Onboard to Defender. Start ASR rules in audit mode. Start AI site blocking in warn mode. Remove local admin rights from staff, with an exceptions list |
| 3 | Enforce ASR, AI blocking and USB control. Enforce compliance through Conditional Access. Apply the browser extension allowlist |
| 4 | Run the verification tests below. Deliver a 20-minute briefing to all staff using three real examples of data going into AI tools. Review Secure Score |

---

## 8. Verification tests

Each test is run on a pilot device and screenshotted as evidence.

| # | Test | Expected result |
|---|---|---|
| E1 | Open a blocked consumer AI site in Edge | Block page appears with the approved-tool message |
| E2 | Open the same site in a second browser | Blocked (shows network protection working) |
| E3 | Try to install an unapproved browser extension | Install blocked by the extension allowlist |
| E4 | Standard user tries to install an AI desktop app | Install fails, administrator rights needed |
| E5 | Download the standard antivirus test file | Detected and removed by Defender |
| E6 | Open a test document that tries to start a script from Office | Blocked by the ASR rule, event recorded |
| E7 | Plug in a USB storage device | Blocked |
| E8 | Turn off disk encryption on a test device | Device marked non-compliant, access to Microsoft 365 blocked after the grace period |
| E9 | Isolate a test device from the Defender console | Device loses network access except to the console |
| E10 | Request an agent approval from a non-compliant device | Approval refused |

---

## 9. Licensing assumptions and gaps

| Capability | Assumed licence | If not available |
|---|---|---|
| Intune, device compliance, Defender for Business, EDR, ASR, web protection, custom indicators | Microsoft 365 Business Premium | Included |
| Cloud Discovery and unsanctioning of apps | Defender for Cloud Apps (not part of Business Premium) | Monthly review of web protection reports and block list maintenance |
| Endpoint DLP (paste and upload control on devices) | Needs a Purview licence beyond Business Premium, or a security and compliance add-on | Rely on layers 1 to 4, and DLP on email and SharePoint (document 06) |
| Risk-based Conditional Access on devices and sign-ins | Entra ID P2 | Alerting on risky sign-ins and device risk through Defender |

---

## 10. Traceability to the threat model

| Threat | How this document addresses it |
|---|---|
| T11 Client data pasted into public AI tools | Six-layer approach in section 5 |
| T01 Hostile attachment or macro | ASR rules, EDR, automated remediation (section 6) |
| T08 Theft of tokens and secrets from a device | Credential theft ASR rule, EDR, compliant-device requirement (sections 4 and 6) |
| T14 Approval from an unhealthy device | Approvals only from compliant devices (section 4) |

---

*All scenarios in this repository are fictionalised for educational and demonstration purposes.*
