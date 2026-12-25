from datetime import UTC, datetime

import pytest

from app.parser import find_level, parse, parse_line, parse_timestamp


def test_application_log_line():
    entry = parse_line("2026-03-01 10:00:00,123 ERROR payments - card declined", 7)
    assert entry.line == 7
    assert entry.level == "ERROR"
    assert entry.message == "ERROR payments - card declined"
    assert entry.timestamp == datetime(2026, 3, 1, 10, 0, 0, 123000, UTC)


def test_time_zones_are_converted_to_utc():
    entry = parse_line("2026-03-01T10:00:00+05:30 INFO started", 1)
    assert entry.timestamp == datetime(2026, 3, 1, 4, 30, tzinfo=UTC)


@pytest.mark.parametrize(("status", "level"), [(200, "INFO"), (404, "WARNING"), (503, "ERROR")])
def test_access_log_level_comes_from_status(status, level):
    line = f'10.0.0.9 - - [01/Mar/2026:10:00:00 +0000] "GET /a HTTP/1.1" {status} 12 "-" "curl"'
    entry = parse_line(line, 1)
    assert (entry.level, entry.ip, entry.status) == (level, "10.0.0.9", status)
    assert entry.timestamp == datetime(2026, 3, 1, 10, tzinfo=UTC)


def test_access_log_with_bad_date_is_kept():
    entry = parse_line('10.0.0.9 - - [nonsense] "GET / HTTP/1.1" 500 1', 1)
    assert entry.level == "ERROR"
    assert entry.timestamp is None


def test_json_log_line():
    entry = parse_line('{"level":"fatal","msg":"boom","ts":1772359200,"stack":"at x"}', 1)
    assert entry.level == "CRITICAL"
    assert entry.message == "boom\nat x"
    assert entry.timestamp == datetime(2026, 3, 1, 10, tzinfo=UTC)


@pytest.mark.parametrize("line", ["{broken json", '{"a":' * 5000])
def test_invalid_json_is_treated_as_text(line):
    assert parse_line(line, 1).message == line


def test_syslog_uses_last_year_for_future_dates():
    now = datetime(2026, 1, 2, tzinfo=UTC)
    entry = parse_line("Dec 31 23:00:00 web sshd[1]: Failed password for root", 1, now)
    assert entry.timestamp == datetime(2025, 12, 31, 23, tzinfo=UTC)
    assert entry.level == "ERROR"


def test_syslog_with_impossible_date():
    assert parse_line("Feb 31 23:00:00 web app: hi", 1).timestamp is None


@pytest.mark.parametrize("value", ["not a date", None, True, 1e300, [], "2026-99-99 10:00:00"])
def test_bad_timestamps_return_none(value):
    assert parse_timestamp(value) is None


def test_millisecond_timestamps():
    assert parse_timestamp(1772359200000) == datetime(2026, 3, 1, 10, tzinfo=UTC)


@pytest.mark.parametrize(
    ("text", "level"),
    [
        ("[warn] slow", "WARNING"),
        ("level=error msg=x", "ERROR"),
        ("the job failed", "ERROR"),
        ("all good", "INFO"),
        ("INFO nothing failed", "INFO"),
    ],
)
def test_find_level(text, level):
    assert find_level(text) == level


def test_stack_trace_joins_the_entry_above():
    text = (
        "2026-03-01 10:00:00 ERROR crash\n"
        "Traceback (most recent call last):\n"
        '  File "a.py", line 1\n'
        "ValueError: bad\n"
        "\n"
        "2026-03-01 10:00:01 INFO next"
    )
    entries, lines, truncated = parse(text)
    assert [e.line for e in entries] == [1, 6]
    assert "ValueError: bad" in entries[0].message
    assert (lines, truncated) == (6, False)


def test_traceback_raises_the_level_of_an_info_entry():
    entries, _, _ = parse("2026-03-01 10:00:00 INFO run\nTraceback (most recent call last):")
    assert entries[0].level == "ERROR"


def test_line_limit():
    entries, lines, truncated = parse("a\nb\nc", max_lines=2)
    assert (len(entries), lines, truncated) == (2, 2, True)


def test_very_long_input_is_cut():
    entries, _, _ = parse("x" * 50_000 + "\n" + "\n".join("  " + "y" * 3000 for _ in range(50)))
    assert len(entries[0].message) < 25_000
