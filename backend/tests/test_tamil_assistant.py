import io
import json
import os
import sys
import uuid
from urllib.error import HTTPError

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import main  # noqa: E402

client = TestClient(main.app)


def _auth_for_user(role="user"):
    user_id = f"tamil-{role}-{uuid.uuid4().hex[:10]}"
    conn = main.get_connection()
    conn.execute(
        """
        INSERT INTO users (id, full_name, email, password_hash, role, created_at)
        VALUES (?, ?, ?, ?, ?, datetime('now'))
        """,
        (user_id, "Assistant Test", f"{user_id}@invalid.example", main.hash_password("test"), role),
    )
    conn.commit()
    conn.close()
    return {"Authorization": f"Bearer {main.create_session(user_id, role)}"}


def _enable_assistant(monkeypatch):
    monkeypatch.setenv("ENABLE_TAMIL_ASSISTANT", "1")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)


def test_tamil_assistant_disabled_by_default():
    response = client.post("/tamil-assistant", json={"query": "How do I report a suspicious link?"})
    assert response.status_code == 404


def test_tamil_assistant_requires_authentication(monkeypatch):
    _enable_assistant(monkeypatch)
    response = client.post("/tamil-assistant", json={"query": "புகார் எப்படி?"})
    assert response.status_code == 401


def test_tamil_assistant_is_user_faq_only(monkeypatch):
    _enable_assistant(monkeypatch)
    user_response = client.post(
        "/tamil-assistant",
        headers=_auth_for_user(),
        json={"query": "How do I report a suspicious message?"},
    )
    assert user_response.status_code == 200
    assert user_response.json()["advisory_only"] is False

    user_ioc_response = client.post(
        "/tamil-assistant",
        headers=_auth_for_user(),
        json={"query": "Explain this indicator", "mode": "ioc"},
    )
    assert user_ioc_response.status_code == 403

    admin_response = client.post(
        "/tamil-assistant",
        headers=_auth_for_user("admin"),
        json={"query": "How do I report a suspicious message?"},
    )
    assert admin_response.status_code == 403

    cert_response = client.post(
        "/tamil-assistant",
        headers=_auth_for_user("cert"),
        json={"query": "How do I report a suspicious message?"},
    )
    assert cert_response.status_code == 403


def test_tamil_assistant_429_falls_back_without_sending_query(monkeypatch):
    _enable_assistant(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-a-secret")
    captured = []

    def rate_limited(request, timeout):
        assert timeout == 5
        captured.append(request.data.decode("utf-8"))
        raise HTTPError(request.full_url, 429, "Quota exceeded", None, io.BytesIO())

    monkeypatch.setattr(main, "urlopen", rate_limited)
    response = client.post(
        "/tamil-assistant",
        headers=_auth_for_user(),
        json={"query": "Please help user@example.invalid report a scam"},
    )

    assert response.status_code == 200
    assert response.json()["source"] == "fallback"
    assert "user@example.invalid" not in captured[0]
    assert "Please help" not in captured[0]


def test_tamil_assistant_uses_gemini_within_quota_then_falls_back(monkeypatch):
    _enable_assistant(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-a-secret")
    monkeypatch.setenv("TAMIL_ASSISTANT_DAILY_QUOTA", "1")
    monkeypatch.setattr(main, "_tamil_assistant_quota_day", "")
    monkeypatch.setattr(main, "_tamil_assistant_quota_count", 0)
    calls = []

    def generated_response(request, timeout):
        assert timeout == 5
        calls.append(request)
        return io.BytesIO(json.dumps({
            "candidates": [{"content": {"parts": [{"text": "பாதுகாப்பான வழிகாட்டல்"}]}}],
        }).encode("utf-8"))

    monkeypatch.setattr(main, "urlopen", generated_response)
    headers = _auth_for_user()
    first = client.post("/tamil-assistant", headers=headers, json={"query": "புகார் எப்படி?"})
    second = client.post("/tamil-assistant", headers=headers, json={"query": "புகார் எப்படி?"})

    assert first.json()["source"] == "gemini"
    assert second.json()["source"] == "fallback"
    assert len(calls) == 1
    assert "புகார்" not in calls[0].data.decode("utf-8")
