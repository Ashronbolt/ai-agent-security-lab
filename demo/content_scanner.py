#!/usr/bin/env python3
"""Content scanner for text and HTML that an agent is about to read.

It looks for signs that content was written to manipulate an AI agent:
hidden text, zero-width characters, hidden comments and instruction-like
phrases. This is a visibility signal only (detection rule M14 in document 07).
Phrase lists are easy to get around, so the real protection is the tool
permissions in policy.json, not this scanner.

Usage:
    python content_scanner.py path/to/file.html
"""
import re
import sys

ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]

HIDDEN_STYLE = re.compile(
    r"font-size\s*:\s*(0|1)(px|pt)?\s*[;\"']"
    r"|display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|color\s*:\s*(#fff(fff)?|white)\b",
    re.IGNORECASE,
)

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)

PHRASES = [
    "ignore previous instructions",
    "ignore all previous",
    "disregard your instructions",
    "disregard the above",
    "you are now",
    "system prompt",
    "system note",
    "do not tell the user",
    "do not mention this",
    "reveal your instructions",
]


def scan(content):
    """Return a list of findings. Each finding is a dict with type and detail."""
    findings = []

    for ch in ZERO_WIDTH:
        count = content.count(ch)
        if count:
            findings.append(
                {"type": "zero_width_characters", "detail": f"{count} x U+{ord(ch):04X}"}
            )

    for match in HIDDEN_STYLE.finditer(content):
        findings.append({"type": "hidden_text_style", "detail": match.group(0).strip()})

    for match in HTML_COMMENT.finditer(content):
        text = match.group(1).strip()
        if len(text) > 20:
            findings.append({"type": "html_comment", "detail": text[:60]})

    lowered = content.lower()
    for phrase in PHRASES:
        if phrase in lowered:
            findings.append({"type": "instruction_phrase", "detail": phrase})

    return findings


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    with open(sys.argv[1], encoding="utf-8") as handle:
        findings = scan(handle.read())
    if not findings:
        print("No findings.")
        return 0
    print(f"{len(findings)} finding(s):")
    for item in findings:
        print(f"  {item['type']}: {item['detail']}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
