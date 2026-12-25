import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.analyzer import analyze
from app.config import Settings
from app.llm import summarize
from app.main import create_app
from app.security import RateLimiter


def make_client(**settings):
    app = create_app(Settings(_env_file=None, **settings))
    return TestClient(app, base_url="http://localhost")


@pytest.fixture
def client():
    return make_client()


def upload(client, content: bytes, **data):
    return client.post("/api/analyze", files={"file": ("app.log", content)}, data=data)


def test_health_and_security_headers(client):
    response = client.get("/api/health")
    assert response.json() == {"status": "ok", "ai_enabled": False, "max_upload_mb": 5}
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"


def test_analyze(client):
    response = upload(client, b"2026-03-01 10:00:00 ERROR connection refused")
    assert response.status_code == 200
    assert response.json()["issues"][0]["id"] == "connection"
    assert response.json()["ai"] is None


def test_utf16_log(client):
    response = upload(client, "ERROR disk full".encode("utf-16"))
    assert response.json()["issues"][0]["id"] == "disk-full"


@pytest.mark.parametrize(("content", "status"), [(b"  \n ", 422), (b"\x7fELF\x00\x01", 415)])
def test_unusable_files_are_rejected(client, content, status):
    assert upload(client, content).status_code == status


def test_file_is_required(client):
    assert client.post("/api/analyze").status_code == 422


def test_large_upload_is_rejected():
    client = make_client(max_upload_mb=1)
    assert upload(client, b"a" * (1024 * 1024 + 1)).status_code == 413
    assert upload(client, b"a" * (2 * 1024 * 1024)).status_code == 413


def test_large_chunked_upload_without_length_is_rejected():
    client = make_client(max_upload_mb=1)

    def body():
        yield b'--x\r\nContent-Disposition: form-data; name="file"; filename="a"\r\n\r\n'
        for _ in range(40):
            yield b"a" * 65_536

    headers = {"content-type": "multipart/form-data; boundary=x"}
    assert client.post("/api/analyze", content=body(), headers=headers).status_code == 413


def test_unknown_host_is_rejected(client):
    assert client.get("/api/health", headers={"host": "evil.example"}).status_code == 400


def test_rate_limit():
    client = make_client(rate_limit_per_minute=2)
    statuses = [upload(client, b"ok").status_code for _ in range(3)]
    assert statuses == [200, 200, 429]


def test_rate_limit_window_moves_on():
    now = [0.0]
    limiter = RateLimiter(1, clock=lambda: now[0])
    assert limiter.allow("a")
    assert not limiter.allow("a")
    assert limiter.allow("b")
    now[0] = 61
    assert limiter.allow("a")


def test_rate_limiter_forgets_old_clients():
    now = [0.0]
    limiter = RateLimiter(1, clock=lambda: now[0])
    for i in range(10_001):
        limiter.allow(str(i))
    now[0] = 100
    limiter.allow("new")
    assert len(limiter.hits) == 1


REPORT = analyze("2026-03-01 10:00:00 ERROR disk full token=abc123")
AI_ON = Settings(_env_file=None, ollama_model="llama3.2")


def ollama(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_ai_summary_receives_redacted_findings():
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"response": " The disk is full. "})

    assert summarize(REPORT, AI_ON, ollama(handler)) == {
        "status": "ok",
        "text": "The disk is full.",
    }
    assert seen["model"] == "llama3.2"
    assert "Disk full" in seen["prompt"]
    assert "abc123" not in seen["prompt"]


@pytest.mark.parametrize(
    "answer",
    [httpx.Response(404), httpx.Response(200, json={}), httpx.Response(200, json={"response": ""})],
)
def test_ai_failure_does_not_break_the_report(answer):
    assert summarize(REPORT, AI_ON, ollama(lambda _: answer))["status"] == "error"


def test_ai_not_needed_for_a_clean_log():
    assert summarize(analyze("INFO ok"), AI_ON)["status"] == "ok"


def test_ai_off(client):
    assert upload(client, b"ERROR disk full", use_ai="true").json()["ai"]["status"] == "off"


def test_ai_server_not_running():
    client = make_client(ollama_model="m", ollama_url="http://127.0.0.1:9")
    assert upload(client, b"ERROR disk full", use_ai="true").json()["ai"]["status"] == "error"
