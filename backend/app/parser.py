"""Turns raw log text into structured entries."""

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime

MAX_LINE_LENGTH = 4_000
MAX_ENTRY_LENGTH = 16_000
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

_LEVEL_NAMES = {
    "TRACE": "DEBUG", "DEBUG": "DEBUG", "INFO": "INFO", "NOTICE": "INFO",
    "WARN": "WARNING", "WARNING": "WARNING", "ERR": "ERROR", "ERROR": "ERROR",
    "SEVERE": "ERROR", "CRIT": "CRITICAL", "CRITICAL": "CRITICAL", "FATAL": "CRITICAL",
    "ALERT": "CRITICAL", "EMERG": "CRITICAL", "PANIC": "CRITICAL",
}  # fmt: skip

_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]{1,40})\] "(?P<request>[^"]*)" (?P<status>\d{3}) \S+'
)
_ISO = re.compile(
    r"^\[?(?P<ts>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*(?P<rest>.*)$",
    re.S,
)
_SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ (?P<rest>.*)$", re.S
)
_LEVEL = re.compile(r"\b(" + "|".join(_LEVEL_NAMES) + r")\b")
_LEVEL_LOWER = re.compile(r"(?:\[|level=)\"?(" + "|".join(_LEVEL_NAMES) + r")\b", re.I)
_CONTINUATION = re.compile(
    r"^(?:\s+\S|Traceback \(most recent|Caused by:|\}|(?:[\w$]+\.)*[\w$]*(?:Error|Exception)\b)"
)


@dataclass(slots=True)
class Entry:
    line: int
    level: str
    message: str
    timestamp: datetime | None = None
    ip: str | None = None
    status: int | None = None


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def parse_timestamp(value: object) -> datetime | None:
    """Reads ISO dates and Unix times (seconds or milliseconds). No zone means UTC."""
    try:
        if isinstance(value, int | float) and not isinstance(value, bool):
            return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, UTC)
        if isinstance(value, str):
            return _utc(datetime.fromisoformat(value.replace("/", "-").replace(",", ".")))
    except (ValueError, OverflowError, OSError):
        pass
    return None


def _syslog_timestamp(value: str, now: datetime) -> datetime | None:
    # Syslog has no year. Use this year, or last year if that would be in the future.
    for year in (now.year, now.year - 1):
        try:
            found = datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            continue
        if (found - now).days < 1:
            return found
    return None


def find_level(text: str) -> str:
    head = text[:200]
    match = _LEVEL.search(head) or _LEVEL_LOWER.search(head)
    if match:
        return _LEVEL_NAMES[match.group(1).upper()]
    if re.search(r"\b(?:error|failed|failure|exception|traceback)\b", text[:1000], re.I):
        return "ERROR"
    return "INFO"


def _parse_json(line: str, number: int) -> Entry | None:
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None

    def first(*names: str) -> object:
        return next((data[n] for n in names if data.get(n) not in (None, "")), None)

    message = str(first("message", "msg", "event", "error") or line)
    detail = first("exception", "stack", "stack_trace", "exc_info")
    if detail:
        message += f"\n{detail}"
    level = _LEVEL_NAMES.get(str(first("level", "severity", "levelname", "lvl") or "").upper())
    timestamp = parse_timestamp(first("timestamp", "time", "ts", "@timestamp", "asctime"))
    return Entry(number, level or find_level(message), message, timestamp)


def parse_line(line: str, number: int, now: datetime | None = None) -> Entry:
    if line.startswith("{"):
        entry = _parse_json(line, number)
        if entry:
            return entry

    if match := _ACCESS.match(line):
        status = int(match["status"])
        level = "ERROR" if status >= 500 else "WARNING" if status >= 400 else "INFO"
        try:
            timestamp = _utc(datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z"))
        except ValueError:
            timestamp = None
        return Entry(
            number, level, f"HTTP {status} {match['request']}", timestamp, match["ip"], status
        )

    if match := _ISO.match(line):
        return Entry(number, find_level(match["rest"]), match["rest"], parse_timestamp(match["ts"]))

    if match := _SYSLOG.match(line):
        timestamp = _syslog_timestamp(match["ts"], now or datetime.now(UTC))
        return Entry(number, find_level(match["rest"]), match["rest"], timestamp)

    return Entry(number, find_level(line), line)


def parse(text: str, max_lines: int = 100_000) -> tuple[list[Entry], int, bool]:
    """Returns the entries, the number of lines read and whether the log was cut short."""
    entries: list[Entry] = []
    now = datetime.now(UTC)
    count = 0
    for count, raw in enumerate(text.splitlines(), start=1):  # noqa: B007
        if count > max_lines:
            return entries, max_lines, True
        line = raw[:MAX_LINE_LENGTH].rstrip()
        if not line:
            continue
        # Stack trace lines belong to the entry above them.
        if entries and _CONTINUATION.match(line):
            last = entries[-1]
            if len(last.message) < MAX_ENTRY_LENGTH:
                last.message += "\n" + line
            if last.level in ("DEBUG", "INFO") and line.startswith("Traceback"):
                last.level = "ERROR"
            continue
        entries.append(parse_line(line, count, now))
    return entries, count, False
