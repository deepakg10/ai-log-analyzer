import time

import pytest

from app.redact import redact
from app.rules import RULES, SEVERITIES, match_rule

EXAMPLES = {
    "sql-injection": "HTTP 200 GET /p?id=1%20UNION%20SELECT%20password HTTP/1.1",
    "path-traversal": "HTTP 403 GET /../../etc/shadow HTTP/1.1",
    "out-of-memory": "FATAL ERROR: JavaScript heap out of memory",
    "disk-full": "OSError: [Errno 28] No space left on device",
    "db-pool": "FATAL: sorry, too many clients already",
    "db-deadlock": "Deadlock found when trying to get lock",
    "db-connection": "could not connect to postgres at db:5432",
    "tls": "certificate verify failed: certificate has expired",
    "dns": "getaddrinfo ENOTFOUND api.example.com",
    "login-failed": "Failed password for root from 203.0.113.5",
    "permission": "open /var/data: permission denied",
    "timeout": "upstream request timed out",
    "connection": "connect ECONNREFUSED 10.0.0.1:80",
    "rate-limited": "HTTP 429 GET /v1/items",
    "missing-module": "ModuleNotFoundError: No module named 'numpy'",
    "config": "Missing required environment variable DATABASE_URL",
    "null-reference": "TypeError: Cannot read properties of undefined (reading 'id')",
    "server-error": "HTTP 500 POST /checkout",
    "not-found": "HTTP 404 GET /old",
}


def test_every_rule_has_an_example_and_valid_data():
    assert {r.id for r in RULES} == set(EXAMPLES)
    assert all(r.severity in SEVERITIES and r.steps for r in RULES)


@pytest.mark.parametrize(("rule_id", "message"), EXAMPLES.items())
def test_rule_matches(rule_id, message):
    assert match_rule(message, "ERROR").id == rule_id


def test_info_lines_only_match_rules_that_allow_it():
    assert match_rule("request timed out, retrying", "INFO") is None
    assert match_rule("Failed password for root", "INFO").id == "login-failed"


def test_normal_message_matches_nothing():
    assert match_rule("user opened the reunion selection page", "ERROR") is None


@pytest.mark.parametrize("piece", ["../", "postgres ", "' ", "missing ", "a" * 10, "%20"])
def test_patterns_stay_fast_on_hostile_input(piece):
    text = piece * 2_000
    start = time.perf_counter()
    match_rule(text, "ERROR")
    redact(text)
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("password=hunter2 user=a", "hunter2"),
        ('{"api_key": "abc 123"}', "abc 123"),
        ("DB_PASSWORD='two words'", "two words"),
        ("Authorization: Bearer abc.def.ghijk", "ghijk"),
        ("postgres://app:s3cret@db/x", "s3cret"),
        ("key AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE"),
        ("ghp_abcdefghijklmnopqrstuvwxyz0123", "ghp_"),
        ("jwt eyJhbGciOi.eyJzdWIiOi.c2lnbmF0", "eyJ"),
        ("mail sent to priya@example.com", "priya"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc", "MIIE"),
    ],
)
def test_redact_hides_secrets(text, secret):
    assert secret not in redact(text)


def test_redact_leaves_normal_text_alone():
    text = "GET /orders/42 took 120 ms on host web-1"
    assert redact(text) == text
