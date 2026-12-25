"""Combines parsing, rules and anomaly detection into one report."""

import re
from collections import Counter

from .anomaly import (
    PROBLEM_LEVELS,
    build_timeline,
    find_brute_force,
    find_gaps,
    find_spikes,
)
from .parser import LEVELS, Entry, parse
from .redact import redact
from .rules import SEVERITIES, match_rule

MAX_SAMPLES = 5
MAX_ISSUES = 100
MAX_ANOMALIES = 50
SAMPLE_LENGTH = 1_500

_VARIABLE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b|\"[^\"]{0,200}\"|'[^']{0,200}'|\d+",
    re.I,
)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def fingerprint(message: str) -> str:
    """Two messages that differ only in ids, numbers or quoted values get the same result."""
    first_line = redact(message.split("\n", 1)[0])[:300]
    return _VARIABLE.sub("#", first_line).strip().lower()


def analyze(text: str, max_lines: int = 100_000) -> dict:
    entries, line_count, truncated = parse(text, max_lines)
    issues: dict[str, dict] = {}
    login_failures = []

    for entry in entries:
        rule = match_rule(entry.message, entry.level)
        if rule:
            key = rule.id
        elif entry.level in PROBLEM_LEVELS:
            key = "other:" + fingerprint(entry.message)
        else:
            continue

        issue = issues.get(key)
        if issue is None:
            issue = issues[key] = _new_issue(key, rule, entry)
        _add_to_issue(issue, entry)

        if key == "login-failed":
            address = entry.ip or next(iter(_IPV4.findall(entry.message)), None)
            if address:
                login_failures.append((address, entry.timestamp))

    timeline, bucket_seconds = build_timeline(entries)
    anomalies = find_brute_force(login_failures) + find_spikes(timeline) + find_gaps(entries)
    anomalies.sort(key=lambda a: SEVERITIES.index(a["severity"]))
    ordered = sorted(issues.values(), key=lambda i: (SEVERITIES.index(i["severity"]), -i["count"]))
    levels = Counter(e.level for e in entries)
    return {
        "lines": line_count,
        "entries": len(entries),
        "truncated": truncated,
        "levels": {level: levels[level] for level in LEVELS},
        "issue_count": len(ordered),
        "issues": ordered[:MAX_ISSUES],
        "anomalies": anomalies[:MAX_ANOMALIES],
        "timeline": timeline,
        "bucket_seconds": bucket_seconds,
    }


def _new_issue(key: str, rule, entry: Entry) -> dict:
    issue = {"id": key, "count": 0, "first_seen": None, "last_seen": None, "samples": []}
    if rule:
        return issue | {
            "title": rule.title,
            "category": rule.category,
            "severity": rule.severity,
            "steps": list(rule.steps),
        }
    return issue | {
        "title": redact(entry.message.split("\n", 1)[0])[:160],
        "category": "Unclassified",
        "severity": "high" if entry.level == "CRITICAL" else "medium",
        "steps": [
            "Read the stack trace, starting with the first line from your own code.",
            "Check what changed shortly before the first occurrence.",
        ],
    }


def _add_to_issue(issue: dict, entry: Entry) -> None:
    issue["count"] += 1
    if entry.timestamp:
        at = entry.timestamp.isoformat()
        issue["first_seen"] = min(issue["first_seen"] or at, at)
        issue["last_seen"] = max(issue["last_seen"] or at, at)
    if len(issue["samples"]) < MAX_SAMPLES:
        # Redact before cutting, so a secret split by the cut is still recognised.
        text = redact(entry.message)[:SAMPLE_LENGTH]
        issue["samples"].append({"line": entry.line, "text": text})
