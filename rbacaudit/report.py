"""Findings, accepted exceptions, and the JSON and Markdown reports."""

from __future__ import annotations

import datetime
from fnmatch import fnmatchcase
from typing import NamedTuple

from .objects import InputError

SEVERITIES = ("critical", "high", "medium", "low")


class Finding(NamedTuple):
    severity: str
    rule: str
    object: str
    message: str


def order(finding: Finding) -> tuple:
    return SEVERITIES.index(finding.severity), finding.rule, finding.object, finding.message


def check_accept(entries) -> list[dict]:
    """Validate exceptions. Each needs a rule, an object pattern and a reason; `expires` is optional."""
    if not isinstance(entries, list):
        raise InputError("accept must be a list")
    for number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or entry.keys() - {"rule", "object", "reason", "expires"}:
            raise InputError(f"accept {number}: only rule, object, reason and expires are allowed")
        for field in ("rule", "object", "reason"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise InputError(f"accept {number}: {field} is required")
        if "expires" in entry and type(entry["expires"]) is not datetime.date:
            raise InputError(f"accept {number}: expires must be a date such as 2027-01-31")
    return entries


def build(findings, scanned: int, fail_on: str, accept=(), today: datetime.date | None = None, notes=()) -> dict:
    """Split findings into open and accepted. The same input and date always give the same report."""
    today = today or datetime.date.today()
    kept, accepted, notes, used = [], [], list(notes), set()
    for finding in sorted(set(findings), key=order):
        for number, entry in enumerate(accept):
            live = "expires" not in entry or entry["expires"] >= today
            if live and entry["rule"] == finding.rule and fnmatchcase(finding.object, entry["object"]):
                accepted.append({**finding._asdict(), "reason": entry["reason"]})
                used.add(number)
                break
        else:
            kept.append(finding)
    for number, entry in enumerate(accept):
        if "expires" in entry and entry["expires"] < today:
            notes.append(f"exception for {entry['rule']} on {entry['object']} expired on {entry['expires']}")
        elif number not in used:
            notes.append(f"exception for {entry['rule']} on {entry['object']} matched nothing")
    limit = SEVERITIES.index(fail_on)
    return {
        "result": "fail" if any(SEVERITIES.index(f.severity) <= limit for f in kept) else "pass",
        "fail_on": fail_on,
        "scanned": scanned,
        "summary": {severity: sum(f.severity == severity for f in kept) for severity in SEVERITIES},
        "findings": [f._asdict() for f in kept],
        "accepted": accepted,
        "notes": notes,
    }


def cell(value) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("\n", " ")


def table(columns: tuple[str, ...], rows: list[dict]) -> list[str]:
    lines = ["| " + " | ".join(c.capitalize() for c in columns) + " |", "| " + " | ".join("---" for _ in columns) + " |"]
    return lines + ["| " + " | ".join(cell(row[c]) for c in columns) + " |" for row in rows]


def markdown(report: dict, title: str) -> str:
    counts = ", ".join(f"{report['summary'][s]} {s}" for s in SEVERITIES)
    lines = [f"# {title}", "",
             f"Result: **{report['result']}** (fails on {report['fail_on']} or worse). "
             f"{report['scanned']} objects scanned: {counts}.", ""]
    lines += table(("severity", "rule", "object", "message"), report["findings"]) if report["findings"] else ["No findings."]
    if report["accepted"]:
        lines += ["", "## Accepted", "", *table(("severity", "rule", "object", "reason"), report["accepted"])]
    if report["notes"]:
        lines += ["", "## Notes", "", *(f"- {cell(note)}" for note in report["notes"])]
    return "\n".join(lines) + "\n"
