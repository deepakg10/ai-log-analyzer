from datetime import UTC, datetime, timedelta

from app.analyzer import analyze, fingerprint
from app.anomaly import build_timeline, find_brute_force, find_gaps, find_spikes
from app.parser import Entry

START = datetime(2026, 3, 1, 10, tzinfo=UTC)


def entries_at(*minutes, level="INFO"):
    return [Entry(i, level, "x", START + timedelta(minutes=m)) for i, m in enumerate(minutes, 1)]


def timeline(*errors):
    return [{"start": str(i), "errors": e, "warnings": 0, "total": e} for i, e in enumerate(errors)]


def test_fingerprint_ignores_changing_values():
    a = fingerprint("Order 17 failed for 'ravi' id 550e8400-e29b-41d4-a716-446655440000")
    b = fingerprint("Order 99 failed for 'meera' id 123e4567-e89b-12d3-a456-426614174000")
    assert a == b
    assert a != fingerprint("Invoice 17 failed")


def test_timeline_fills_empty_buckets():
    buckets, size = build_timeline(entries_at(0, 50, level="ERROR"))
    assert size == 60
    assert len(buckets) == 51
    assert sum(b["errors"] for b in buckets) == 2


def test_timeline_stays_small_for_extreme_ranges():
    entries = [Entry(1, "INFO", "", datetime(1970, 1, 2, tzinfo=UTC)), Entry(2, "INFO", "", START)]
    assert len(build_timeline(entries)[0]) <= 60


def test_timeline_without_timestamps():
    assert build_timeline([Entry(1, "ERROR", "x")]) == ([], 0)


def test_spike_is_found():
    found = find_spikes(timeline(1, 0, 1, 2, 40, 1, 0))
    assert [f["at"] for f in found] == ["4"]
    assert "40 errors" in found[0]["detail"]


def test_steady_or_short_logs_have_no_spikes():
    assert find_spikes(timeline(9, 10, 11, 10, 9, 10)) == []
    assert find_spikes(timeline(0, 100)) == []


def test_gap_is_found():
    found = find_gaps(entries_at(*range(15), *range(100, 115)))
    assert len(found) == 1
    assert "86 minutes" in found[0]["detail"]


def test_regular_logging_has_no_gap():
    assert find_gaps(entries_at(*range(30))) == []
    assert find_gaps(entries_at(0, 500)) == []


def test_brute_force_needs_repeated_failures_from_one_address():
    many = [("203.0.113.5", START)] * 5 + [("198.51.100.1", None)] * 4
    found = find_brute_force(many)
    assert len(found) == 1
    assert "203.0.113.5" in found[0]["detail"]
    assert find_brute_force([("203.0.113.5", None)] * 5)[0]["at"] is None


def test_report_groups_orders_and_hides_secrets():
    log = "\n".join(
        [
            "2026-03-01 10:00:00 INFO started",
            "2026-03-01 10:00:01 ERROR Order 1 rejected password=hunter2",
            "2026-03-01 10:00:02 ERROR Order 2 rejected password=hunter3",
            "2026-03-01 10:00:03 ERROR No space left on device",
        ]
    )
    report = analyze(log)
    assert [i["category"] for i in report["issues"]] == ["Disk", "Unclassified"]
    assert report["issues"][1]["count"] == 2
    assert report["issues"][1]["first_seen"] == "2026-03-01T10:00:01+00:00"
    assert report["issues"][1]["samples"][1]["line"] == 3
    assert "hunter" not in str(report)
    assert report["levels"]["ERROR"] == 3
    assert report["entries"] == 4


def test_report_finds_password_guessing():
    log = "\n".join(
        f"Mar  1 10:00:0{i} web sshd[1]: Failed password for root from 203.0.113.5"
        for i in range(6)
    )
    report = analyze(log)
    assert report["anomalies"][0]["kind"] == "brute-force"
    assert len(report["issues"][0]["samples"]) == 5


def test_clean_log():
    report = analyze("2026-03-01 10:00:00 INFO ok")
    assert report["issues"] == []
    assert report["anomalies"] == []
