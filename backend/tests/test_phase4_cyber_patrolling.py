import io
import sys
import os
import uuid

import pandas as pd
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from main import app  # noqa: E402


client = TestClient(app, raise_server_exceptions=False)
_TOKENS = {}


def _admin_token():
    if "admin" not in _TOKENS:
        res = client.post(
            "/login",
            json={"email": "test-admin@invalid.example", "password": "test-admin-password-only"},
        )
        assert res.status_code == 200
        _TOKENS["admin"] = res.json()["token"]
    return _TOKENS["admin"]


def _cert_token():
    if "cert" not in _TOKENS:
        res = client.post(
            "/login",
            json={"email": "test-cert@invalid.example", "password": "test-cert-password-only"},
        )
        assert res.status_code == 200
        _TOKENS["cert"] = res.json()["token"]
    return _TOKENS["cert"]


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def _get_complaint_id():
    res = client.get("/complaints", headers=_auth(_admin_token()))
    if res.status_code == 200 and res.json():
        return res.json()[0]["id"]

    email = f"phase4_{uuid.uuid4().hex[:8]}@test.com"
    client.post("/register", json={"full_name": "Phase 4", "email": email, "password": "pass123", "role": "user"})
    login = client.post("/login", json={"email": email, "password": "pass123"})
    token = login.json()["token"]
    uid = login.json()["user"]["id"]
    submitted = client.post(
        "/complaints",
        data={
            "user_id": uid,
            "user_name": "Phase 4",
            "category": "Serving Personnel",
            "complaint_text": "NCRP evidence sample for phase 4 testing.",
            "suspicious_url": "https://ncrp-test.example/login",
        },
        headers=_auth(token),
    )
    assert submitted.status_code == 200
    return submitted.json()["complaint_id"]


class TestCyberPatrollingIntake:
    def test_valid_csv_intake_extracts_iocs_and_payment_flags(self):
        csv_text = (
            "description,url,email,phone,telegram,whatsapp,upi,payment_note\n"
            "Fake login,https://evil.example/login,analyst@example.com,9876543210,@ncrp_alert,https://wa.me/919876543210,merchant@upi,UPI collect request\n"
        )
        res = client.post(
            "/cyber-patrolling/intake",
            headers=_auth(_admin_token()),
            files={"file": ("ncrp.csv", csv_text.encode("utf-8"), "text/csv")},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["accepted_rows"] == 1
        assert data["rejected_rows"] == 0
        assert "upi" in data["payment_flags_detected"]
        assert data["source_sha256"]

    def test_valid_xlsx_intake(self):
        frame = pd.DataFrame([{
            "description": "Telegram fraud",
            "url": "https://fraud.example/phish",
            "email": "fraud@example.com",
            "phone": "9876543210",
            "telegram": "t.me/fraud_channel",
            "whatsapp": "https://wa.me/919876543210",
            "upi": "fraud@upi",
            "payment_note": "bank transfer",
        }])
        buffer = io.BytesIO()
        with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
            frame.to_excel(writer, index=False)

        res = client.post(
            "/ncrp/intake",
            headers=_auth(_cert_token()),
            files={"file": ("ncrp.xlsx", buffer.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        )
        assert res.status_code == 200
        assert res.json()["accepted_rows"] == 1

    def test_formula_injection_row_is_rejected(self):
        csv_text = (
            "description,url,email,phone\n"
            "=SUM(A1:A2),https://safe.example,none@example.com,9876543210\n"
        )
        res = client.post(
            "/cyber-patrolling/intake",
            headers=_auth(_admin_token()),
            files={"file": ("formula.csv", csv_text.encode("utf-8"), "text/csv")},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["accepted_rows"] == 0
        assert data["rejected_rows"] >= 1
        assert any("Formula injection" in item["reason"] for item in data["rejections"])

    def test_invalid_csv_encoding_is_rejected(self):
        content = b"description,url\nbad,\xff\xfehttps://evil.example\n"
        res = client.post(
            "/cyber-patrolling/intake",
            headers=_auth(_admin_token()),
            files={"file": ("bad.csv", content, "text/csv")},
        )
        assert res.status_code == 400
        assert "UTF-8" in res.json()["detail"]

    def test_malformed_row_without_ioc_is_rejected(self):
        csv_text = "description,url,email,phone\nNo incident indicators,,,\n"
        res = client.post(
            "/cyber-patrolling/intake",
            headers=_auth(_admin_token()),
            files={"file": ("malformed.csv", csv_text.encode("utf-8"), "text/csv")},
        )
        assert res.status_code == 200
        assert res.json()["accepted_rows"] == 0
        assert res.json()["rejected_rows"] == 1

    def test_over_size_limit_is_rejected(self):
        content = b"x" * (10 * 1024 * 1024 + 1)
        res = client.post(
            "/cyber-patrolling/intake",
            headers=_auth(_admin_token()),
            files={"file": ("huge.csv", content, "text/csv")},
        )
        assert res.status_code == 413


class TestIOCCorrelation:
    def test_repeat_ioc_is_previously_reported(self):
        url = f"https://repeat-{uuid.uuid4().hex[:8]}.example/path"
        csv_template = "description,url\nFraud,{url}\n"
        for _ in range(2):
            res = client.post(
                "/cyber-patrolling/intake",
                headers=_auth(_admin_token()),
                files={"file": ("repeat.csv", csv_template.format(url=url).encode("utf-8"), "text/csv")},
            )
            assert res.status_code == 200

        listed = client.get(
            "/cyber-patrolling/iocs",
            headers=_auth(_admin_token()),
        )
        assert listed.status_code == 200
        matches = [
            ioc for ioc in listed.json()["iocs"]
            if ioc["ioc_type"] == "url" and ioc["normalized_value"] == url.lower().rstrip("/")
        ]
        assert matches
        assert matches[0]["status"] == "Previously Reported"

    def test_ioc_can_be_blacklisted_or_monitored(self):
        url = f"https://status-{uuid.uuid4().hex[:8]}.example"
        client.post(
            "/cyber-patrolling/intake",
            headers=_auth(_admin_token()),
            files={"file": ("status.csv", f"description,url\nFraud,{url}\n".encode("utf-8"), "text/csv")},
        )
        listed = client.get("/cyber-patrolling/iocs", headers=_auth(_admin_token())).json()
        ioc = next(i for i in listed["iocs"] if i["normalized_value"] == url.lower().rstrip("/"))

        res = client.post(
            f"/cyber-patrolling/iocs/{ioc['id']}/status",
            headers=_auth(_admin_token()),
            json={"status": "Blacklisted", "remarks": "Confirmed NCRP feed"},
        )
        assert res.status_code == 200
        assert res.json()["status"] == "Blacklisted"

        res = client.post(
            f"/cyber-patrolling/iocs/{ioc['id']}/status",
            headers=_auth(_cert_token()),
            json={"status": "Under Monitoring", "remarks": "Keep watch"},
        )
        assert res.status_code == 200
        assert res.json()["status"] == "Under Monitoring"


class TestVerificationAndDraft:
    def test_cert_override_persists_and_audit_logged(self):
        cid = _get_complaint_id()
        res = client.post(
            f"/complaints/{cid}/verification",
            headers=_auth(_cert_token()),
            json={"state": "Modify", "remarks": "Corrected threat category", "watchlist": True},
        )
        assert res.status_code == 200
        assert res.json()["state"] == "Modify"
        assert res.json()["watchlist"] is True

        fetched = client.get(
            f"/cert/complaints/{cid}/verification",
            headers=_auth(_cert_token()),
        )
        assert fetched.status_code == 200
        assert fetched.json()["verification_state"] == "Modify"
        assert fetched.json()["watchlist"] is True

        audit = client.get("/audit-logs", headers=_auth(_admin_token())).json()
        assert any(item["action"] == "CERT_VERIFICATION_UPDATED" for item in audit)

    def test_false_positive_persistence(self):
        cid = _get_complaint_id()
        res = client.post(
            f"/cyber-patrolling/complaints/{cid}/verification",
            headers=_auth(_admin_token()),
            json={"state": "False Positive", "remarks": "Benign source", "watchlist": False},
        )
        assert res.status_code == 200
        fetched = client.get(
            f"/complaints/{cid}/verification",
            headers=_auth(_admin_token()),
        )
        assert fetched.status_code == 200
        assert fetched.json()["verification_state"] == "False Positive"

    def test_invalid_verification_state_rejected(self):
        cid = _get_complaint_id()
        res = client.post(
            f"/complaints/{cid}/verification",
            headers=_auth(_cert_token()),
            json={"state": "Unknown", "remarks": "Invalid"},
        )
        assert res.status_code == 400

    def test_79_3_b_draft_export_is_downloadable_and_disclaimed(self):
        cid = _get_complaint_id()
        res = client.get(
            f"/admin/complaints/{cid}/79-3-b-draft",
            headers=_auth(_admin_token()),
        )
        assert res.status_code == 200
        assert "text/html" in res.headers["content-type"]
        assert "attachment;" in res.headers["content-disposition"]
        assert "NON-FINAL DRAFT ONLY" in res.text
        assert "SHA-256" in res.text
        assert "@media print" in res.text
        assert "evidence" in res.text.lower()
        assert cid in res.text
