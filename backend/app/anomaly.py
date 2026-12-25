"""Finds unusual moments: error spikes, gaps in logging and password guessing."""

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from statistics import median

from .parser import Entry

BUCKET_SECONDS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 86400, 604800, 2592000)
MAX_BUCKETS = 60
PROBLEM_LEVELS = ("ERROR", "CRITICAL")


def build_timeline(entries: list[Entry]) -> tuple[list[dict], int]:
    """Counts entries in equal time buckets. Returns the buckets and their size in seconds."""
    times = [e.timestamp.timestamp() for e in entries if e.timestamp]
    if not times:
        return [], 0
    first, last = min(times), max(times)
    span = last - first
    size = next((s for s in BUCKET_SECONDS if span / s < MAX_BUCKETS - 1), None)
    if size is None:  # decades of logs, or a wrong date in the file
        size = int(span / (MAX_BUCKETS - 2)) + 1

    counts: dict[int, Counter] = defaultdict(Counter)
    for entry in entries:
        if entry.timestamp:
            counts[int(entry.timestamp.timestamp() // size)][entry.level] += 1

    return [
        {
            "start": datetime.fromtimestamp(slot * size, UTC).isoformat(),
            "total": counts[slot].total(),
            "errors": counts[slot]["ERROR"] + counts[slot]["CRITICAL"],
            "warnings": counts[slot]["WARNING"],
        }
        for slot in range(int(first // size), int(last // size) + 1)
    ], size


def find_spikes(timeline: list[dict], minimum: int = 5, threshold: float = 3.5) -> list[dict]:
    """Uses the median and its deviation, which a single huge spike cannot distort."""
    if len(timeline) < 5:
        return []
    errors = [bucket["errors"] for bucket in timeline]
    middle = median(errors)
    # The floor of 1 stops tiny changes in a quiet log from counting as spikes.
    deviation = max(median(abs(e - middle) for e in errors) * 1.4826, 1.0)
    return [
        {
            "kind": "spike",
            "severity": "high",
            "title": "Error spike",
            "at": bucket["start"],
            "detail": f"{bucket['errors']} errors in this period. The usual number is {middle:g}.",
        }
        for bucket in timeline
        if bucket["errors"] >= minimum and (bucket["errors"] - middle) / deviation >= threshold
    ]


def find_gaps(entries: list[Entry], minimum: timedelta = timedelta(minutes=5)) -> list[dict]:
    times = sorted(e.timestamp for e in entries if e.timestamp)
    if len(times) < 20:
        return []
    steps = [b - a for a, b in zip(times, times[1:], strict=False)]
    limit = max(minimum, median(steps) * 20)
    return [
        {
            "kind": "gap",
            "severity": "medium",
            "title": "Logging stopped",
            "at": start.isoformat(),
            "detail": f"Nothing was logged for {round(step.total_seconds() / 60)} minutes. "
            "The service may have been down.",
        }
        for start, step in zip(times, steps, strict=False)
        if step > limit
    ]


def find_brute_force(attempts: list[tuple[str, datetime | None]], minimum: int = 5) -> list[dict]:
    """Takes (address, time) for each failed login."""
    by_address: dict[str, list[datetime | None]] = defaultdict(list)
    for address, at in attempts:
        by_address[address].append(at)
    found = []
    for address, times in by_address.items():
        if len(times) >= minimum:
            known = [t for t in times if t]
            found.append(
                {
                    "kind": "brute-force",
                    "severity": "critical",
                    "title": "Possible password guessing",
                    "at": min(known).isoformat() if known else None,
                    "detail": f"{len(times)} failed logins from {address}.",
                }
            )
    return found
