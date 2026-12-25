from fastapi import FastAPI, UploadFile, File, Form, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, EmailStr, Field
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional
import pandas as pd
import sqlite3
import os
import hashlib
import secrets
import mimetypes
import json
import re
import csv
import io
import logging
import threading
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from html import escape

# Load .env file if present (optional — does not crash if missing)
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
except ImportError:
    pass

from ml_engine import (
    hybrid_analyze_complaint,
    train_threat_model,
    load_model_info,
    normalize_threat_label,
    maybe_auto_retrain,
    get_retrain_status,
    AUTO_RETRAIN_ENABLED,
    MAX_SYNTHETIC_RATIO,
)
from integrations import send_high_risk_alert, check_url_threat_intel, dispatch_cert_alert
from security_utils import (
    SecurityHeadersMiddleware,
    RateLimitMiddleware,
    sanitize_text,
    sanitize_url,
    validate_file_upload,
    generate_safe_filename,
    check_upload_path,
    read_upload_chunked,
    encrypt_payload,
    decrypt_payload,
    validate_crypto_config,
    MAX_FILE_SIZE_BYTES,
)
from rule_engine import calculate_rule_risk
from seed_data import seed_complaints
from cyber_patrolling import (
    MAX_INTAKE_BYTES,
    extract_iocs,
    normalize_ioc,
    parse_intake_file,
)

app = FastAPI(title="Rakshak AI - Hybrid ML Backend")


@app.on_event("startup")
def validate_startup_crypto_config() -> None:
    validate_crypto_config()
    init_db()
    bootstrap_privileged_accounts_from_env()


def bootstrap_privileged_accounts_from_env() -> None:
    """Create configured privileged accounts once; incomplete configurations are skipped."""
    from bootstrap_privileged_account import bootstrap_privileged_accounts_from_env as bootstrap_accounts

    bootstrap_accounts()

# Security middleware — order matters: rate limit first, then headers
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        # Production
        "https://rakshakai.online",
        "https://www.rakshakai.online",
        "https://admin.rakshakai.online",
        "https://cert.rakshakai.online",
        # Local development
        "http://localhost:3000",
        "http://localhost:3001",
        "http://localhost:3002",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:3001",
        "http://127.0.0.1:3002",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "complaints.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
# MAX_FILE_SIZE_BYTES and extension allowlists are authoritative in security_utils.py

os.makedirs(UPLOAD_DIR, exist_ok=True)


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_column(cursor, table_name: str, column_name: str, definition: str):
    columns = [row[1] for row in cursor.execute(f"PRAGMA table_info({table_name})").fetchall()]
    if column_name not in columns:
        cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")


# ---------------- Security Helpers ----------------
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, digest_hex = stored_hash.split("$", 1)
    test_digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120000).hex()
    return secrets.compare_digest(test_digest, digest_hex)


def create_session(user_id: str, role: str) -> str:
    token = secrets.token_urlsafe(40)
    created_at = datetime.now()
    expires_at = created_at + timedelta(hours=12)

    conn = get_connection()
    conn.execute(
        "INSERT INTO sessions (token, user_id, role, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
        (token, user_id, role, expires_at.isoformat(), created_at.isoformat()),
    )
    conn.commit()
    conn.close()
    return token


def extract_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    prefix = "Bearer "
    if authorization.startswith(prefix):
        return authorization[len(prefix):].strip()
    return authorization.strip()


def get_current_user(authorization: Optional[str]) -> dict:
    token = extract_token(authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Missing access token")

    conn = get_connection()
    session = conn.execute("SELECT * FROM sessions WHERE token = ?", (token,)).fetchone()

    if not session:
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid session")

    if datetime.fromisoformat(session["expires_at"]) < datetime.now():
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
        conn.close()
        raise HTTPException(status_code=401, detail="Session expired")

    user = conn.execute(
        "SELECT id, full_name, email, role, created_at FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    return dict(user)


def require_roles(authorization: Optional[str], allowed_roles: list[str]) -> dict:
    user = get_current_user(authorization)
    if user["role"] not in allowed_roles:
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    return user


_tamil_assistant_logger = logging.getLogger("tamil_assistant")
_tamil_assistant_quota_lock = threading.Lock()
_tamil_assistant_quota_day = ""
_tamil_assistant_quota_count = 0

_TAMIL_ASSISTANT_GUIDANCE = {
    "general": (
        "RAKSHAK-AI portal-இல் Submit Complaint திறந்து, incident வகை மற்றும் சுருக்கமான விவரத்தைச் சேர்க்கவும். "
        "OTP, password, அல்லது bank விவரங்களை யாருடனும் பகிர வேண்டாம். / "
        "Open Submit Complaint in the portal and add the incident type and a brief summary. Never share OTPs, passwords, or bank details."
    ),
    "reporting": (
        "Submit Complaint-இல் சம்பவ நேரம், நடந்தது என்ன, தொடர்புடைய channel ஆகியவற்றை மட்டும் தெளிவாக எழுதுங்கள். "
        "ஆதாரத்தின் அசல் நகலை பாதுகாப்பாக வைத்திருங்கள்; OTP/password சேர்க்க வேண்டாம். / "
        "In Submit Complaint, describe when it happened, what occurred, and the channel. Preserve original evidence securely; omit OTPs and passwords."
    ),
    "evidence": (
        "அசல் screenshot/message-ஐ மாற்றாமல் பாதுகாப்பாக வைத்திருந்து, portal கேட்கும் ஆதாரத்தை மட்டும் பதிவேற்றவும். "
        "தனிப்பட்ட அல்லது account தகவல்களை பொதுவாகப் பகிர வேண்டாம். / "
        "Keep the original screenshot/message unchanged and upload only evidence requested by the portal. Do not share personal or account information publicly."
    ),
    "ioc": (
        "IOC என்பது விசாரணைக்கு உதவும் indicator மட்டுமே; அது தனியாக தீங்கிழைப்பை நிரூபிக்காது. "
        "மூலம், நேரம், மற்றும் தொடர்புடைய ஆதாரத்தைச் சரிபார்த்து, அங்கீகரிக்கப்பட்ட analyst-க்கு escalate செய்யவும். / "
        "An IOC is an investigation indicator, not proof of malicious activity. Verify its source, time, and supporting evidence, then escalate to an authorized analyst."
    ),
    "draft": (
        "Draft என்பது மதிப்பாய்வுக்கான தொடக்க ஆவணம் மட்டுமே. உண்மைகள், ஆதாரம், மற்றும் சட்ட அடிப்படையை அங்கீகரிக்கப்பட்ட reviewer சரிபார்க்க வேண்டும். "
        "இது இறுதி முடிவு அல்லது சட்ட ஆலோசனை அல்ல. / "
        "A draft is only a starting point for review. An authorized reviewer must verify facts, evidence, and legal basis. It is not a final decision or legal advice."
    ),
}


def _tamil_assistant_topic(mode: str, query: str) -> str:
    if mode in {"ioc", "draft"}:
        return mode
    lowered = query.lower()
    if any(term in lowered for term in ("evidence", "screenshot", "ஆதாரம்", "படம்")):
        return "evidence"
    if any(term in lowered for term in ("report", "complaint", "புகார்", "சம்பவம்")):
        return "reporting"
    return "general"


def _reserve_tamil_assistant_quota() -> bool:
    global _tamil_assistant_quota_count, _tamil_assistant_quota_day
    try:
        daily_limit = int(os.getenv("TAMIL_ASSISTANT_DAILY_QUOTA", "100"))
    except ValueError:
        return False
    if daily_limit < 1 or daily_limit > 100000:
        return False

    current_day = datetime.now(timezone.utc).date().isoformat()
    with _tamil_assistant_quota_lock:
        if _tamil_assistant_quota_day != current_day:
            _tamil_assistant_quota_day = current_day
            _tamil_assistant_quota_count = 0
        if _tamil_assistant_quota_count >= daily_limit:
            return False
        _tamil_assistant_quota_count += 1
        return True


def _request_tamil_assistant_guidance(role: str, mode: str, topic: str, tamil_query: bool) -> Optional[str]:
    api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not api_key or not _reserve_tamil_assistant_quota():
        return None

    audience = "public user" if role == "user" else "authorized Admin/CERT analyst"
    language = "Tamil and English" if tamil_query else "simple Tamil-English (Tanglish-friendly) and English"
    topic_label = {
        "general": "portal FAQ",
        "reporting": "safe incident reporting",
        "evidence": "safe evidence handling",
        "ioc": "read-only IOC interpretation",
        "draft": "read-only explanation of a non-final draft",
    }[topic]
    prompt = (
        "Give concise, general cyber-safety guidance in "
        f"{language} for a {audience}. Topic: {topic_label}. "
        f"Requested assistant mode: {mode}. Do not ask for or invent names, identifiers, "
        "case details, contact information, or secrets. Do not make decisions or take actions. "
        "For IOC/draft topics, state that human review is required and the advice is non-final."
    )
    request = Request(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent",
        data=json.dumps({
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": 300, "temperature": 0.2},
        }).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
        method="POST",
    )
    try:
        with urlopen(request, timeout=5) as response:
            provider_data = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        _tamil_assistant_logger.warning("Gemini request unavailable (HTTP %s).", exc.code)
        return None
    except (URLError, TimeoutError, OSError):
        _tamil_assistant_logger.warning("Gemini request unavailable due to a network error.")
        return None
    except (json.JSONDecodeError, UnicodeDecodeError):
        _tamil_assistant_logger.warning("Gemini returned an unreadable response.")
        return None

    try:
        generated = provider_data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError):
        _tamil_assistant_logger.warning("Gemini response did not contain guidance text.")
        return None
    if not isinstance(generated, str) or not generated.strip():
        return None
    return sanitize_text(generated, max_length=2000)


def write_audit(
    actor_user_id,
    actor_name,
    actor_role,
    action,
    target_type,
    target_id=None,
    old_value=None,
    new_value=None,
    details=None,
):
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO audit_logs (
            id, actor_user_id, actor_name, actor_role, action, target_type,
            target_id, old_value, new_value, details, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            f"AUD-{datetime.now().strftime('%Y%m%d%H%M%S%f')}",
            actor_user_id,
            actor_name,
            actor_role,
            action,
            target_type,
            target_id,
            old_value,
            new_value,
            details,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    conn.commit()
    conn.close()


# ---------------- Database Init ----------------
def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT,
            password_hash TEXT,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS complaints (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            user_name TEXT NOT NULL,
            category TEXT NOT NULL,
            complaint_text TEXT NOT NULL,
            suspicious_url TEXT,
            screenshot_path TEXT,
            threat_type TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            ai_reason TEXT NOT NULL,
            mitigation TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    ensure_column(cursor, "complaints", "evidence_path", "TEXT")
    ensure_column(cursor, "complaints", "evidence_name", "TEXT")
    ensure_column(cursor, "complaints", "evidence_type", "TEXT")
    ensure_column(cursor, "complaints", "evidence_hash", "TEXT")
    ensure_column(cursor, "complaints", "attack_channel", "TEXT")
    ensure_column(cursor, "complaints", "ai_confidence", "INTEGER DEFAULT 0")
    ensure_column(cursor, "complaints", "linked_case_count", "INTEGER DEFAULT 0")
    ensure_column(cursor, "complaints", "ml_prediction", "TEXT")
    ensure_column(cursor, "complaints", "model_used", "TEXT")
    ensure_column(cursor, "complaints", "ml_predicted_type", "TEXT")
    ensure_column(cursor, "complaints", "rule_based_type", "TEXT")
    ensure_column(cursor, "complaints", "campaign_signature", "TEXT")
    ensure_column(cursor, "complaints", "incident_hour", "INTEGER")
    ensure_column(cursor, "complaints", "incident_day", "TEXT")
    ensure_column(cursor, "complaints", "geo_bucket", "TEXT")
    ensure_column(cursor, "complaints", "decision_path", "TEXT")
    ensure_column(cursor, "complaints", "corrected_label", "TEXT")
    ensure_column(cursor, "complaints", "correction_reason", "TEXT")
    ensure_column(cursor, "complaints", "corrected_by", "TEXT")
    ensure_column(cursor, "complaints", "corrected_at", "TEXT")
    ensure_column(cursor, "complaints", "evidence_size", "INTEGER")
    ensure_column(cursor, "complaints", "evidence_indicators", "TEXT")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id TEXT PRIMARY KEY,
            actor_user_id TEXT,
            actor_name TEXT,
            actor_role TEXT,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT,
            old_value TEXT,
            new_value TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        )
    """)

    # Phase 2 — case notes (internal, admin/cert only)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS case_notes (
            id TEXT PRIMARY KEY,
            complaint_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            actor_name TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            note TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # Phase 2 — AI classification feedback (verdict, not ML retrain)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ai_feedback (
            id TEXT PRIMARY KEY,
            complaint_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            actor_name TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            verdict TEXT NOT NULL,
            comment TEXT,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cyber_intake_batches (
            id TEXT PRIMARY KEY,
            source_name TEXT NOT NULL,
            source_sha256 TEXT NOT NULL,
            content_type TEXT,
            accepted_rows INTEGER NOT NULL,
            rejected_rows INTEGER NOT NULL,
            imported_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cyber_intake_rejections (
            id TEXT PRIMARY KEY,
            batch_id TEXT NOT NULL,
            row_number INTEGER NOT NULL,
            reason TEXT NOT NULL,
            raw_preview TEXT,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ioc_records (
            id TEXT PRIMARY KEY,
            ioc_type TEXT NOT NULL,
            normalized_value TEXT NOT NULL,
            status TEXT NOT NULL,
            is_blacklisted INTEGER NOT NULL DEFAULT 0,
            watchlist INTEGER NOT NULL DEFAULT 0,
            report_count INTEGER NOT NULL DEFAULT 1,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE(ioc_type, normalized_value)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ioc_matches (
            id TEXT PRIMARY KEY,
            batch_id TEXT,
            complaint_id TEXT,
            ioc_id TEXT NOT NULL,
            source_row INTEGER,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cert_verifications (
            id TEXT PRIMARY KEY,
            complaint_id TEXT NOT NULL,
            verification_state TEXT NOT NULL,
            remarks TEXT,
            watchlist INTEGER NOT NULL DEFAULT 0,
            actor_id TEXT NOT NULL,
            actor_name TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(complaint_id)
        )
    """)

    conn.commit()

    rows = cursor.execute("SELECT id, password, password_hash FROM users").fetchall()
    for row in rows:
        if row["password"] and not row["password_hash"]:
            cursor.execute(
                "UPDATE users SET password_hash = ?, password = NULL WHERE id = ?",
                (hash_password(row["password"]), row["id"]),
            )

    conn.commit()
    conn.close()


# ---------------- AI / ML Helpers ----------------
def detect_channel(text: str, url: str, evidence_name: str) -> str:
    base = f"{text} {url} {evidence_name}".lower()

    if any(word in base for word in ["whatsapp", "wa.me"]):
        return "WhatsApp"
    if any(word in base for word in ["telegram", "t.me"]):
        return "Telegram"
    if any(word in base for word in ["sms", "otp", "text message"]):
        return "SMS"
    if any(word in base for word in ["email", "mail", ".eml"]):
        return "Email"
    if any(word in base for word in ["call", "voice", "audio"]):
        return "Voice Call"
    if any(word in base for word in ["instagram", "facebook", "x.com", "twitter", "social"]):
        return "Social Media"
    if "http" in base or "www." in base:
        return "Web"

    return "Unknown"


# ---------------------------------------------------------------------------
# ML helpers — thin wrappers around ml_engine
# ---------------------------------------------------------------------------
def get_ml_result(complaint_text: str) -> dict:
    """Legacy compatibility shim — kept so nothing else breaks."""
    from ml_engine import predict_threat_ml
    ml = predict_threat_ml(complaint_text)
    return {
        "prediction": ml["label"].lower().split("/")[0].strip(),
        "confidence": ml["confidence"],
        "all_scores": ml.get("all_scores", {}),
        "model_used": "TF-IDF + LogisticRegression" if ml["available"] else "Rule-Based Fallback",
    }


def extract_evidence_indicators(text: str, url: str) -> dict:
    """Extract URLs, phone numbers, and email addresses from complaint text + URL."""
    import re
    combined = f"{text or ''} {url or ''}"
    urls = re.findall(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', combined)
    phones = re.findall(r'\b(?:\+91[\-\s]?)?[6-9]\d{9}\b|\b\d{10,12}\b', combined)
    emails = re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', combined)
    return {
        "urls": list(set(urls))[:10],
        "phones": list(set(phones))[:10],
        "emails": list(set(emails))[:10],
    }


def build_hybrid_result(complaint_text: str, suspicious_url: str, evidence_name: str = ""):
    """Full hybrid analysis using rule engine + ML engine."""
    rule_result = calculate_rule_risk(complaint_text, suspicious_url, evidence_name)
    return hybrid_analyze_complaint(
        complaint_text=complaint_text,
        suspicious_url=suspicious_url,
        evidence_name=evidence_name,
        rule_result=rule_result,
    )


def _safe_decrypt_complaint_text(raw: str) -> str:
    """
    Attempt to decrypt an AES-256-GCM encrypted complaint description.
    If decryption fails (legacy plaintext row, wrong key, or corrupt ciphertext)
    return the raw value unchanged — graceful degradation for existing rows.
    """
    if not raw:
        return raw
    try:
        return decrypt_payload(raw)
    except Exception:
        return raw


def _hydrate_complaint_row(row) -> dict:
    hydrated = dict(row)
    hydrated["complaint_text"] = _safe_decrypt_complaint_text(
        hydrated.get("complaint_text") or ""
    )
    return hydrated


def compute_file_hash(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as file_obj:
        while chunk := file_obj.read(8192):
            digest.update(chunk)
    return digest.hexdigest()


def get_linked_case_count(suspicious_url: str, evidence_hash: str) -> int:
    conn = get_connection()
    count = conn.execute(
        """
        SELECT COUNT(*) AS total FROM complaints
        WHERE (suspicious_url != '' AND suspicious_url = ?)
           OR (evidence_hash != '' AND evidence_hash = ?)
        """,
        (suspicious_url or "", evidence_hash or ""),
    ).fetchone()["total"]
    conn.close()
    return int(count or 0)


def get_all_complaints_data():
    conn = get_connection()
    rows = [_hydrate_complaint_row(row) for row in conn.execute(
        "SELECT * FROM complaints ORDER BY created_at DESC"
    ).fetchall()]
    conn.close()
    return rows


def build_analytics(rows: list[dict]):
    total = len(rows)
    critical = sum(1 for r in rows if r["risk_level"] == "Critical")
    high = sum(1 for r in rows if r["risk_level"] == "High")
    medium = sum(1 for r in rows if r["risk_level"] == "Medium")
    low = sum(1 for r in rows if r["risk_level"] == "Low")
    open_cases = sum(1 for r in rows if r["status"] == "Open")
    under_review = sum(1 for r in rows if r["status"] == "Under Review")
    escalated = sum(1 for r in rows if r["status"] == "Escalated")
    resolved = sum(1 for r in rows if r["status"] == "Resolved")
    action_initiated = sum(1 for r in rows if r["status"] == "Action Initiated")
    archived = sum(1 for r in rows if r["status"] == "Archived")

    threat_distribution = {}
    channel_distribution = {}
    category_distribution = {}
    model_distribution = {}

    linked_indicator_cases = 0
    auto_escalated_cases = 0

    for row in rows:
        for threat in (row.get("threat_type") or "Unknown").split(" | "):
            threat = threat.strip() or "Unknown"
            threat_distribution[threat] = threat_distribution.get(threat, 0) + 1

        channel = row.get("attack_channel") or "Unknown"
        channel_distribution[channel] = channel_distribution.get(channel, 0) + 1

        category = row.get("category") or "Unknown"
        category_distribution[category] = category_distribution.get(category, 0) + 1

        model_name = row.get("model_used") or "Rule-Based"
        model_distribution[model_name] = model_distribution.get(model_name, 0) + 1

        try:
            if int(row.get("linked_case_count") or 0) > 0:
                linked_indicator_cases += 1
        except (ValueError, TypeError):
            pass

        if row.get("status") == "Escalated" and row.get("risk_level") == "Critical":
            auto_escalated_cases += 1

    daily_trend = {}
    for row in rows:
        created = row.get("created_at") or ""
        date_only = created.split(" ")[0] if created else "unknown"
        if date_only:
            daily_trend[date_only] = daily_trend.get(date_only, 0) + 1

    return {
        "total": total,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "open_cases": open_cases,
        "under_review": under_review,
        "escalated": escalated,
        "resolved": resolved,
        "action_initiated": action_initiated,
        "archived": archived,
        "threat_distribution": threat_distribution,
        "channel_distribution": channel_distribution,
        "category_distribution": category_distribution,
        "daily_trend": daily_trend,
        "risk_distribution": {"Low": low, "Medium": medium, "High": high, "Critical": critical},
        "linked_indicator_cases": linked_indicator_cases,
        "auto_escalated_cases": auto_escalated_cases,
        "model_distribution": model_distribution,
    }


def build_campaign_graph(rows: list[dict]):
    nodes = []
    edges = []
    seen_nodes = set()
    seen_edges = set()

    def add_node(node_id, label, kind, severity="normal"):
        if node_id not in seen_nodes:
            seen_nodes.add(node_id)
            nodes.append({"id": node_id, "label": label, "kind": kind, "severity": severity})

    def add_edge(source, target, label):
        key = (source, target, label)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": source, "target": target, "label": label})

    repeated_rows = [r for r in rows if int(r.get("linked_case_count") or 0) > 0][:12]

    for row in repeated_rows:
        complaint_id = row["id"]
        risk = row.get("risk_level", "Low")
        add_node(complaint_id, complaint_id[-8:], "complaint", risk.lower())

        if row.get("suspicious_url"):
            url_value = row["suspicious_url"]
            url_key = f"url:{url_value[:60]}"
            label = (url_value[:28] + "...") if len(url_value) > 28 else url_value
            add_node(url_key, label, "url", "alert")
            add_edge(complaint_id, url_key, "targets")

        if row.get("evidence_name"):
            ev_key = f"file:{row.get('evidence_hash') or row.get('evidence_name')}"
            add_node(ev_key, row["evidence_name"][:24], "evidence", "normal")
            add_edge(complaint_id, ev_key, "evidence")

        if row.get("attack_channel"):
            ch_key = f"channel:{row['attack_channel']}"
            add_node(ch_key, row["attack_channel"], "channel", "normal")
            add_edge(complaint_id, ch_key, "via")

    return {"nodes": nodes[:30], "edges": edges[:40]}


def build_cert_intel(rows: list[dict]):
    if not rows:
        return {
            "total_cases": 0, "critical_alerts": 0, "escalated_cases": 0,
            "open_cases": 0, "linked_campaigns": 0, "opsec_priority": 0,
            "highest_risk_score": 0, "recent_critical_ids": [], "avg_ai_confidence": 0.0,
        }

    live_alerts = [r for r in rows if r.get("risk_level") == "Critical"]
    escalated_cases = [r for r in rows if r.get("status") == "Escalated"]
    repeated_cases = [r for r in rows if int(r.get("linked_case_count") or 0) > 0]
    opsec_cases = [
        r for r in rows
        if "OPSEC" in (r.get("threat_type") or "") or "Espionage" in (r.get("threat_type") or "")
    ]

    conf_vals = [
        float(r["ai_confidence"])
        for r in rows
        if r.get("ai_confidence") is not None and str(r["ai_confidence"]).strip() != ""
    ]
    avg_confidence = round(sum(conf_vals) / len(conf_vals), 1) if conf_vals else 0.0

    risk_scores = [int(r.get("risk_score") or 0) for r in rows]
    highest = max(risk_scores) if risk_scores else 0

    return {
        "total_cases": len(rows),
        "critical_alerts": len(live_alerts),
        "escalated_cases": len(escalated_cases),
        "open_cases": sum(1 for r in rows if r.get("status") == "Open"),
        "linked_campaigns": len(repeated_cases),
        "opsec_priority": len(opsec_cases),
        "highest_risk_score": highest,
        "recent_critical_ids": [r["id"] for r in live_alerts[:5]],
        "avg_ai_confidence": avg_confidence,
    }


def build_heatmaps(rows: list[dict]) -> dict:
    """Build three heatmap structures. Safe against empty data and missing fields."""
    HOURS = [str(h) for h in range(0, 24)]
    DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    CHANNELS = ["Email", "WhatsApp", "Telegram", "SMS", "Web", "Social Media", "Voice Call", "Unknown"]
    RISK_LEVELS = ["Low", "Medium", "High", "Critical"]
    CATEGORIES = [
        "Phishing", "Suspicious Communication", "Malware / APK Threat",
        "Honeytrap / Romance Manipulation", "Espionage / OPSEC Risk",
        "Identity / Financial Fraud", "Unknown / Needs Review",
    ]

    def _empty_grid(y_len, x_len):
        return [[0] * x_len for _ in range(y_len)]

    if not rows:
        return {
            "hourly_risk_heatmap": {
                "title": "Hour vs Day Threat Heatmap",
                "x_labels": HOURS, "y_labels": DAYS,
                "values": _empty_grid(len(DAYS), len(HOURS)),
            },
            "channel_risk_heatmap": {
                "title": "Channel vs Risk Heatmap",
                "x_labels": RISK_LEVELS, "y_labels": CHANNELS,
                "values": _empty_grid(len(CHANNELS), len(RISK_LEVELS)),
            },
            "category_channel_heatmap": {
                "title": "Category vs Channel Heatmap",
                "x_labels": CHANNELS, "y_labels": CATEGORIES,
                "values": _empty_grid(len(CATEGORIES), len(CHANNELS)),
            },
        }

    # 1. Hour vs Day
    hour_day: dict = {}
    for r in rows:
        try:
            hour = str(int(r.get("incident_hour") or 0))
        except (ValueError, TypeError):
            hour = "0"
        day = r.get("incident_day") or "Monday"
        if day not in DAYS:
            day = "Monday"
        if hour not in HOURS:
            hour = "0"
        hour_day[(hour, day)] = hour_day.get((hour, day), 0) + 1

    hourly_values = [
        [hour_day.get((h, day), 0) for h in HOURS]
        for day in DAYS
    ]

    # 2. Channel vs Risk
    ch_risk: dict = {}
    for r in rows:
        ch = r.get("attack_channel") or "Unknown"
        ch = ch if ch in CHANNELS else "Unknown"
        rl = r.get("risk_level") or "Low"
        rl = rl if rl in RISK_LEVELS else "Low"
        ch_risk[(ch, rl)] = ch_risk.get((ch, rl), 0) + 1

    channel_values = [
        [ch_risk.get((ch, rl), 0) for rl in RISK_LEVELS]
        for ch in CHANNELS
    ]

    # 3. Category vs Channel
    cat_ch: dict = {}
    for r in rows:
        threat = r.get("threat_type") or "Unknown / Needs Review"
        cat = normalize_threat_label(threat)
        if cat not in CATEGORIES:
            cat = "Unknown / Needs Review"
        ch = r.get("attack_channel") or "Unknown"
        ch = ch if ch in CHANNELS else "Unknown"
        cat_ch[(cat, ch)] = cat_ch.get((cat, ch), 0) + 1

    cat_values = [
        [cat_ch.get((cat, ch), 0) for ch in CHANNELS]
        for cat in CATEGORIES
    ]

    return {
        "hourly_risk_heatmap": {
            "title": "Hour vs Day Threat Heatmap",
            "x_labels": HOURS, "y_labels": DAYS,
            "values": hourly_values,
        },
        "channel_risk_heatmap": {
            "title": "Channel vs Risk Heatmap",
            "x_labels": RISK_LEVELS, "y_labels": CHANNELS,
            "values": channel_values,
        },
        "category_channel_heatmap": {
            "title": "Category vs Channel Heatmap",
            "x_labels": CHANNELS, "y_labels": CATEGORIES,
            "values": cat_values,
        },
    }


def build_campaign_clusters(rows: list[dict]) -> list[dict]:
    """
    Group complaints by campaign_signature into cluster summaries.
    Includes: count, dominant risk, avg confidence, dominant category/channel.
    """
    clusters: dict = {}
    for r in rows:
        sig = (r.get("campaign_signature") or "").strip()
        if not sig:
            continue
        if sig not in clusters:
            clusters[sig] = {
                "signature": sig,
                "count": 0,
                "categories": {},
                "channels": {},
                "risk_levels": {},
                "risk_scores": [],
                "confidence_vals": [],
            }
        c = clusters[sig]
        c["count"] += 1

        cat = normalize_threat_label(r.get("threat_type") or "Unknown")
        c["categories"][cat] = c["categories"].get(cat, 0) + 1

        ch = r.get("attack_channel") or "Unknown"
        c["channels"][ch] = c["channels"].get(ch, 0) + 1

        rl = r.get("risk_level") or "Low"
        c["risk_levels"][rl] = c["risk_levels"].get(rl, 0) + 1

        try:
            c["risk_scores"].append(int(r.get("risk_score") or 0))
        except (ValueError, TypeError):
            pass

        try:
            conf = r.get("ai_confidence")
            if conf is not None and str(conf).strip() != "":
                c["confidence_vals"].append(float(conf))
        except (ValueError, TypeError):
            pass

    result = []
    for sig, c in sorted(clusters.items(), key=lambda x: x[1]["count"], reverse=True)[:15]:
        dominant_cat = max(c["categories"], key=c["categories"].get) if c["categories"] else "Unknown"
        dominant_ch = max(c["channels"], key=c["channels"].get) if c["channels"] else "Unknown"
        dominant_risk = max(c["risk_levels"], key=c["risk_levels"].get) if c["risk_levels"] else "Low"
        avg_risk = round(sum(c["risk_scores"]) / len(c["risk_scores"]), 1) if c["risk_scores"] else 0
        avg_conf = round(sum(c["confidence_vals"]) / len(c["confidence_vals"]), 1) if c["confidence_vals"] else 0

        result.append({
            "signature": sig,
            "count": c["count"],
            "dominant_category": dominant_cat,
            "dominant_channel": dominant_ch,
            "dominant_risk_level": dominant_risk,
            "avg_risk_score": avg_risk,
            "avg_confidence": avg_conf,
        })
    return result


init_db()
seed_complaints(DB_NAME)


# ---------------------------------------------------------------------------
# Phase 1 — Judge-impact helpers
# ---------------------------------------------------------------------------

def build_mitigation_steps(threat_type: str, risk_level: str) -> list[str]:
    """
    Return a structured list of mitigation steps based on threat_type and risk_level.
    Purely rule-based — does not touch ML logic.
    """
    t = (threat_type or "").lower()
    steps: list[str] = []

    if "phishing" in t:
        steps = [
            "Do NOT click any links or download attachments from the suspicious message.",
            "Change your password immediately on any accounts that may be affected.",
            "Enable Two-Factor Authentication (2FA) on your accounts.",
            "Block the sender and report the message to your unit cyber cell.",
            "Report the incident to your Admin/CERT officer via this portal.",
        ]
    elif "malware" in t or "apk" in t:
        steps = [
            "Uninstall the suspicious APK or application immediately.",
            "Disconnect the device from the internet (Wi-Fi and mobile data).",
            "Run a full antivirus/anti-malware scan on the device.",
            "Do NOT use the device for sensitive communications until cleared.",
            "Preserve the APK file as evidence and report to your unit security officer.",
        ]
    elif "opsec" in t or "espionage" in t:
        steps = [
            "Delete or retract any sensitive content that was shared.",
            "Notify your unit intelligence officer and commanding officer immediately.",
            "Do NOT share any further operational details on digital platforms.",
            "Preserve all communication records as evidence.",
            "Avoid contact with the suspicious individual until investigation is complete.",
        ]
    elif "honeytrap" in t or "social engineering" in t:
        steps = [
            "Cease all communication with the suspicious contact immediately.",
            "Do NOT share personal documents, credentials, or financial details.",
            "Report the contact details to your unit security officer.",
            "Inform family members to be cautious of similar approaches.",
            "Verify any official communication through authorised channels only.",
        ]
    elif "fraud" in t or "financial" in t:
        steps = [
            "Do NOT make any payments or share card/OTP details.",
            "Contact your bank immediately if any financial details were shared.",
            "Block the suspicious number/account.",
            "File a complaint at cybercrime.gov.in or your nearest cyber cell.",
            "Report the incident to your unit welfare officer.",
        ]
    elif "spam" in t or "suspicious communication" in t:
        steps = [
            "Block the sender and mark the message as spam.",
            "Do NOT engage with or respond to the message.",
            "Register on the DND (Do Not Disturb) service with your telecom provider.",
            "Report repeated harassment to your local cyber cell.",
        ]
    else:
        steps = [
            "Do NOT act on any instructions from the suspicious message.",
            "Preserve all evidence (screenshots, message logs, files).",
            "Report the incident to your unit cyber cell or Admin/CERT officer.",
            "Avoid sharing the content further until it is reviewed.",
        ]

    # Add escalation step for High/Critical
    if risk_level in ("High", "Critical"):
        steps.append(
            "URGENT: This case has been flagged as high priority. "
            "Contact your CERT officer immediately for expedited review."
        )

    return steps


def build_severity_explanation(
    risk_level: str,
    risk_score: int,
    ai_confidence: int,
    threat_type: str,
    indicators: list[str],
) -> dict:
    """
    Return a human-readable explanation of why this risk level was assigned.
    Uses only existing analysis fields — does not call ML model.
    """
    level_descriptions = {
        "Critical": "This complaint shows multiple high-confidence indicators of a serious cyber threat. Immediate action is required.",
        "High":     "This complaint contains strong indicators of a cyber threat. Prompt review and action is recommended.",
        "Medium":   "This complaint shows moderate risk indicators. Review is recommended to determine if further action is needed.",
        "Low":      "This complaint shows limited risk indicators. It is logged for awareness but may not require immediate action.",
    }

    score_band = (
        "very high (81–100)" if risk_score >= 81 else
        "high (61–80)"       if risk_score >= 61 else
        "moderate (41–60)"   if risk_score >= 41 else
        "low (0–40)"
    )

    top_indicators = indicators[:3] if indicators else []

    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "score_band": score_band,
        "ai_confidence_pct": ai_confidence,
        "threat_type": threat_type,
        "summary": level_descriptions.get(risk_level, "Risk level assigned based on AI analysis."),
        "top_indicators": top_indicators,
        "note": (
            "This assessment combines rule-based keyword analysis with a "
            "TF-IDF + Logistic Regression ML model. Higher scores reflect "
            "more suspicious patterns detected in the complaint."
        ),
    }


def extract_ioc(complaint_text: str, suspicious_url: str) -> dict:
    """
    Extract Indicators of Compromise (IOCs) from complaint text and URL.
    Returns urls, domains, emails, phones as separate lists.
    Returns empty lists if nothing found — never raises.
    """
    import re
    combined = f"{complaint_text or ''} {suspicious_url or ''}"

    urls = re.findall(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', combined)
    domains = []
    for u in urls:
        try:
            from urllib.parse import urlparse
            netloc = urlparse(u if u.startswith("http") else f"https://{u}").netloc
            if netloc:
                domains.append(netloc.lower())
        except Exception:
            pass

    phones = re.findall(r'\b(?:\+91[\-\s]?)?[6-9]\d{9}\b|\b\d{10,12}\b', combined)
    emails = re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', combined)

    return {
        "urls":    list(dict.fromkeys(urls))[:10],
        "domains": list(dict.fromkeys(domains))[:10],
        "emails":  list(dict.fromkeys(emails))[:10],
        "phones":  list(dict.fromkeys(phones))[:10],
    }


# ---------------- Request Models ----------------
class RegisterRequest(BaseModel):
    full_name: str
    email: EmailStr
    password: str
    role: str = "user"


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class StatusUpdate(BaseModel):
    status: str


class IOCStatusUpdate(BaseModel):
    status: str
    remarks: Optional[str] = None


class VerificationUpdate(BaseModel):
    state: str
    remarks: Optional[str] = None
    watchlist: bool = False


# ---------------- Routes ----------------
@app.get("/")
def root():
    return {"message": "Rakshak AI Hybrid Backend Running"}


@app.get("/health")
def health_check():
    """Public health check — no auth, no DB, no ML. Safe for uptime monitors."""
    return {"status": "ok", "service": "rakshak-ai-backend"}


class TamilAssistantRequest(BaseModel):
    query: str = Field(min_length=1, max_length=1000)
    mode: Literal["faq", "ioc", "draft"] = "faq"


@app.post("/tamil-assistant")
def tamil_assistant(
    payload: TamilAssistantRequest,
    authorization: Optional[str] = Header(default=None),
):
    """Provide read-only topic guidance without forwarding query text to the AI provider."""
    if os.getenv("ENABLE_TAMIL_ASSISTANT", "0").strip().lower() not in {"1", "true", "yes", "on"}:
        raise HTTPException(status_code=404, detail="Tamil Assistant is disabled")

    actor = require_roles(authorization, ["user"])
    if payload.mode != "faq":
        raise HTTPException(status_code=403, detail="Users may only request FAQ guidance")

    query = sanitize_text(payload.query, max_length=1000).strip()
    if not query:
        raise HTTPException(status_code=400, detail="Query must contain readable text")

    topic = _tamil_assistant_topic(payload.mode, query)
    tamil_query = any("\u0b80" <= character <= "\u0bff" for character in query)
    generated = _request_tamil_assistant_guidance(actor["role"], payload.mode, topic, tamil_query)
    return {
        "reply": generated or _TAMIL_ASSISTANT_GUIDANCE[topic],
        "source": "gemini" if generated else "fallback",
        "advisory_only": False,
    }


@app.post("/cyber-patrolling/intake")
@app.post("/ncrp/intake")
async def cyber_patrolling_intake(
    file: UploadFile = File(...),
    authorization: Optional[str] = Header(default=None),
):
    """Bulk intake for NCRP CSV/XLSX reports; returns accepted/rejected row summaries."""
    actor = require_roles(authorization, ["admin", "cert"])
    if not file.filename:
        raise HTTPException(status_code=400, detail="A CSV or XLSX file is required.")

    filename = file.filename.lower()
    if not filename.endswith((".csv", ".xlsx")):
        raise HTTPException(status_code=400, detail="Unsupported file type. Upload .csv or .xlsx only.")

    content = await file.read(MAX_INTAKE_BYTES + 1)
    if len(content) > MAX_INTAKE_BYTES:
        raise HTTPException(status_code=413, detail="Intake file exceeds the 10 MB size limit.")

    try:
        rows, rejection_rows = parse_intake_file(file.filename, content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    batch_id = f"CP-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"
    source_sha256 = hashlib.sha256(content).hexdigest()
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    accepted = 0

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO cyber_intake_batches (
            id, source_name, source_sha256, content_type, accepted_rows,
            rejected_rows, imported_by, created_at
        ) VALUES (?, ?, ?, ?, 0, 0, ?, ?)
        """,
        (batch_id, file.filename, source_sha256, file.content_type or "", actor["id"], created_at),
    )

    for rejection in rejection_rows:
        conn.execute(
            """
            INSERT INTO cyber_intake_rejections (
                id, batch_id, row_number, reason, raw_preview, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                f"CPR-{secrets.token_hex(8)}",
                batch_id,
                rejection["row_number"],
                rejection["reason"],
                rejection["raw_preview"],
                created_at,
            ),
        )

    statuses = []
    rejection_details = list(rejection_rows)
    for source_row, row in enumerate(rows, start=2):
        iocs = extract_iocs(row)
        has_ioc = any(iocs[key] for key in ("urls", "domains", "emails", "phones", "upi"))
        has_ioc = has_ioc or any(iocs["social_handles"].values())

        if not has_ioc:
            rejection_details.append({
                "row_number": source_row,
                "reason": "Malformed row: no supported IOC found.",
                "raw_preview": str(row)[:500],
            })
            conn.execute(
                """
                INSERT INTO cyber_intake_rejections (
                    id, batch_id, row_number, reason, raw_preview, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    f"CPR-{secrets.token_hex(8)}",
                    batch_id,
                    source_row,
                    "Malformed row: no supported IOC found.",
                    str(row)[:500],
                    created_at,
                ),
            )
            continue

        accepted += 1
        row_statuses = []
        flattened = []
        flattened.extend(("url", value) for value in iocs["urls"])
        flattened.extend(("domain", value) for value in iocs["domains"])
        flattened.extend(("email", value) for value in iocs["emails"])
        flattened.extend(("phone", value) for value in iocs["phones"])
        flattened.extend(("upi", value) for value in iocs["upi"])
        flattened.extend(("telegram_handle", value) for value in iocs["social_handles"]["telegram"])
        flattened.extend(("whatsapp_handle", value) for value in iocs["social_handles"]["whatsapp"])

        for ioc_type, raw_value in flattened:
            normalized = normalize_ioc(ioc_type, raw_value)
            if not normalized:
                continue
            existing = conn.execute(
                "SELECT * FROM ioc_records WHERE ioc_type = ? AND normalized_value = ?",
                (ioc_type, normalized),
            ).fetchone()

            if existing:
                if existing["is_blacklisted"]:
                    status = "Blacklisted"
                elif existing["watchlist"]:
                    status = "Under Monitoring"
                else:
                    status = "Previously Reported"
                conn.execute(
                    """
                    UPDATE ioc_records
                    SET status = ?, report_count = report_count + 1, last_seen = ?
                    WHERE id = ?
                    """,
                    (status, created_at, existing["id"]),
                )
                ioc_id = existing["id"]
            else:
                status = "New"
                ioc_id = f"IOC-{secrets.token_hex(10)}"
                conn.execute(
                    """
                    INSERT INTO ioc_records (
                        id, ioc_type, normalized_value, status, is_blacklisted,
                        watchlist, report_count, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, 0, 0, 1, ?, ?)
                    """,
                    (ioc_id, ioc_type, normalized, status, created_at, created_at),
                )

            conn.execute(
                """
                INSERT INTO ioc_matches (
                    id, batch_id, complaint_id, ioc_id, source_row, created_at
                ) VALUES (?, ?, NULL, ?, ?, ?)
                """,
                (f"IOCM-{secrets.token_hex(8)}", batch_id, ioc_id, source_row, created_at),
            )
            row_statuses.append({"type": ioc_type, "value": normalized, "status": status})
        if row_statuses:
            statuses.append({"row": source_row, "iocs": row_statuses, "payment_flags": iocs["payment_flags"]})

    rejected_count = len(rejection_rows) + sum(
        1 for row in rows
        if not any(extract_iocs(row)[key] for key in ("urls", "domains", "emails", "phones", "upi"))
        and not any(extract_iocs(row)["social_handles"].values())
    )
    conn.execute(
        "UPDATE cyber_intake_batches SET accepted_rows = ?, rejected_rows = ? WHERE id = ?",
        (accepted, rejected_count, batch_id),
    )
    conn.commit()
    conn.close()

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "CYBER_PATROLLING_INTAKE", "cyber_intake", batch_id,
        details=f"file={file.filename} sha256={source_sha256} accepted={accepted} rejected={rejected_count}",
    )
    return {
        "success": True,
        "batch_id": batch_id,
        "source_sha256": source_sha256,
        "accepted_rows": accepted,
        "rejected_rows": rejected_count,
        "rejections": rejection_details,
        "payment_flags_detected": sorted({
            flag
            for row in statuses
            for flag in row["payment_flags"]
        }),
        "rows": statuses,
    }


@app.get("/cyber-patrolling/iocs")
def list_normalized_iocs(
    status: Optional[str] = None,
    ioc_type: Optional[str] = None,
    limit: int = 500,
    authorization: Optional[str] = Header(default=None),
):
    require_roles(authorization, ["admin", "cert"])
    limit = max(1, min(limit, 5000))
    conn = get_connection()
    clauses = []
    params = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if ioc_type:
        clauses.append("ioc_type = ?")
        params.append(ioc_type)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    params.append(limit)
    rows = conn.execute(
        f"SELECT * FROM ioc_records{where} ORDER BY last_seen DESC LIMIT ?",
        params,
    ).fetchall()
    conn.close()
    return {"success": True, "count": len(rows), "iocs": [dict(row) for row in rows]}


@app.post("/cyber-patrolling/iocs/{ioc_id}/status")
def update_ioc_status(
    ioc_id: str,
    payload: IOCStatusUpdate,
    authorization: Optional[str] = Header(default=None),
):
    actor = require_roles(authorization, ["admin", "cert"])
    allowed = {"New", "Previously Reported", "Blacklisted", "Under Monitoring"}
    if payload.status not in allowed:
        raise HTTPException(status_code=400, detail="status must be New, Previously Reported, Blacklisted, or Under Monitoring.")

    conn = get_connection()
    row = conn.execute("SELECT * FROM ioc_records WHERE id = ?", (ioc_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="IOC not found.")
    old_status = row["status"]
    conn.execute(
        """
        UPDATE ioc_records
        SET status = ?, is_blacklisted = ?, watchlist = ?, last_seen = ?
        WHERE id = ?
        """,
        (
            payload.status,
            1 if payload.status == "Blacklisted" else 0,
            1 if payload.status in {"Blacklisted", "Under Monitoring"} else 0,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ioc_id,
        ),
    )
    conn.commit()
    conn.close()

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "IOC_STATUS_CHANGED", "ioc", ioc_id,
        old_value=old_status,
        new_value=payload.status,
        details=payload.remarks or "",
    )
    return {"success": True, "ioc_id": ioc_id, "status": payload.status}


@app.post("/complaints/{complaint_id}/verification")
@app.post("/cyber-patrolling/complaints/{complaint_id}/verification")
@app.post("/cert/complaints/{complaint_id}/verification")
def persist_cert_verification(
    complaint_id: str,
    payload: VerificationUpdate,
    authorization: Optional[str] = Header(default=None),
):
    actor = require_roles(authorization, ["admin", "cert"])
    allowed = {"Accept", "Reject", "Modify", "False Positive"}
    if payload.state not in allowed:
        raise HTTPException(status_code=400, detail="state must be Accept, Reject, Modify, or False Positive.")

    conn = get_connection()
    exists = conn.execute("SELECT id FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    if not exists:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found.")
    existing = conn.execute(
        "SELECT * FROM cert_verifications WHERE complaint_id = ?",
        (complaint_id,),
    ).fetchone()
    old_state = existing["verification_state"] if existing else None
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if existing:
        conn.execute(
            """
            UPDATE cert_verifications
            SET verification_state = ?, remarks = ?, watchlist = ?, actor_id = ?,
                actor_name = ?, actor_role = ?, created_at = ?
            WHERE complaint_id = ?
            """,
            (
                payload.state,
                payload.remarks,
                1 if payload.watchlist else 0,
                actor["id"],
                actor["full_name"],
                actor["role"],
                created_at,
                complaint_id,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO cert_verifications (
                id, complaint_id, verification_state, remarks, watchlist,
                actor_id, actor_name, actor_role, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"CV-{secrets.token_hex(10)}",
                complaint_id,
                payload.state,
                payload.remarks,
                1 if payload.watchlist else 0,
                actor["id"],
                actor["full_name"],
                actor["role"],
                created_at,
            ),
        )
    conn.commit()
    conn.close()

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "CERT_VERIFICATION_UPDATED", "complaint", complaint_id,
        old_value=old_state,
        new_value=payload.state,
        details=f"remarks={payload.remarks or ''}; watchlist={payload.watchlist}",
    )
    return {
        "success": True,
        "complaint_id": complaint_id,
        "state": payload.state,
        "remarks": payload.remarks,
        "watchlist": payload.watchlist,
        "updated_at": created_at,
        "actor": actor["full_name"],
    }


@app.get("/complaints/{complaint_id}/verification")
@app.get("/cyber-patrolling/complaints/{complaint_id}/verification")
@app.get("/cert/complaints/{complaint_id}/verification")
def get_cert_verification(
    complaint_id: str,
    authorization: Optional[str] = Header(default=None),
):
    require_roles(authorization, ["admin", "cert"])
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM cert_verifications WHERE complaint_id = ?",
        (complaint_id,),
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Verification state not found.")
    result = dict(row)
    result["watchlist"] = bool(result["watchlist"])
    return result


@app.get("/admin/complaints/{complaint_id}/79-3-b-draft")
@app.get("/cyber-patrolling/complaints/{complaint_id}/79-3-b-draft")
def get_section_79_3_b_draft(
    complaint_id: str,
    authorization: Optional[str] = Header(default=None),
):
    """Generate a structured, non-final Section 79(3)(b) draft notice."""
    actor = require_roles(authorization, ["admin", "cert"])
    conn = get_connection()
    row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found.")

    row = dict(row)
    row = _hydrate_complaint_row(row)
    evidence_refs = []
    evidence_hash = row.get("evidence_hash")
    evidence_path = row.get("evidence_path")
    evidence_verification = "No physical evidence attachment"
    if evidence_hash:
        if evidence_path and os.path.exists(evidence_path):
            actual_hash = hashlib.sha256()
            with open(evidence_path, "rb") as evidence_file:
                for chunk in iter(lambda: evidence_file.read(8192), b""):
                    actual_hash.update(chunk)
            reference_matches = actual_hash.hexdigest() == str(evidence_hash).lower()
            evidence_verification = (
                "SHA-256 reference CHECKED — matches stored evidence"
                if reference_matches
                else "SHA-256 reference CHECK FAILED — recompute before use"
            )
        else:
            evidence_verification = "SHA-256 reference from stored evidence metadata (file unavailable)"
        evidence_refs.append(
            f"{escape(row.get('evidence_name') or 'Evidence attachment')} — SHA-256: {escape(str(evidence_hash))} — {evidence_verification}"
        )
    elif evidence_path and os.path.exists(evidence_path):
        actual_hash = hashlib.sha256()
        with open(evidence_path, "rb") as evidence_file:
            for chunk in iter(lambda: evidence_file.read(8192), b""):
                actual_hash.update(chunk)
        evidence_refs.append(
            f"{escape(row.get('evidence_name') or 'Evidence attachment')} — SHA-256: {actual_hash.hexdigest()} — SHA-256 reference CHECKED"
        )
    else:
        complaint_reference = json.dumps({
            "complaint_id": row.get("id"),
            "created_at": row.get("created_at"),
            "threat_type": row.get("threat_type"),
            "risk_score": row.get("risk_score"),
        }, sort_keys=True).encode("utf-8")
        evidence_refs.append(
            f"No physical evidence attachment; complaint-reference SHA-256: {hashlib.sha256(complaint_reference).hexdigest()}"
        )

    ev_indicators = {}
    try:
        ev_indicators = json.loads(row.get("evidence_indicators") or "{}")
    except Exception:
        pass

    ioc_items = []
    for ioc_type in ("urls", "domains", "emails", "phones"):
        for value in ev_indicators.get(ioc_type, []):
            ioc_items.append(f"{ioc_type.rstrip('s').upper()}: {escape(str(value))}")

    verification = conn.execute(
        "SELECT * FROM cert_verifications WHERE complaint_id = ?",
        (complaint_id,),
    ).fetchone()
    conn.close()

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    verification_text = "No CERT/Admin verification recorded"
    if verification:
        verification_text = (
            f"{verification['verification_state']} — "
            f"{escape(verification['remarks'] or 'No remarks')} "
            f"(watchlist={'Yes' if verification['watchlist'] else 'No'}, "
            f"updated {verification['created_at']})"
        )

    ioc_html = "<li>" + "</li><li>".join(ioc_items) + "</li>" if ioc_items else "<li>None extracted</li>"
    evidence_html = "<li>" + "</li><li>".join(evidence_refs) + "</li>" if evidence_refs else "<li>No evidence attachment hash available</li>"
    draft_id = f"79-3b-{complaint_id}-{datetime.now().strftime('%Y%m%d%H%M%S')}"

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Section 79(3)(b) Draft — {escape(complaint_id)}</title>
<style>body{{font-family:Arial,sans-serif;max-width:900px;margin:32px auto;color:#172033}} 
.draft{{background:#fff3cd;border:2px solid #a15c00;padding:16px;font-weight:bold}}
table{{width:100%;border-collapse:collapse}}th,td{{border:1px solid #ccd3df;padding:8px;text-align:left}}
.print-note{{display:none}}
@media print{{body{{margin:0;max-width:none;color:#000}}.draft{{border:3px solid #000;break-inside:avoid}}table{{break-inside:avoid}}button{{display:none}}.print-note{{display:block;font-size:10px;margin-top:8px}}}}</style></head>
<body>
<div class="draft">NON-FINAL DRAFT ONLY — This document is not an issued legal notice and requires competent legal review and authorized action before use.</div>
<button type="button" onclick="window.print()">Print / Save PDF</button>
<h1>Section 79(3)(b) Notice Draft</h1>
<table>
<tr><th>Draft ID</th><td>{escape(draft_id)}</td></tr>
<tr><th>Complaint ID</th><td>{escape(str(complaint_id))}</td></tr>
<tr><th>Generated At</th><td>{generated_at}</td></tr>
<tr><th>Generated By</th><td>{escape(actor['full_name'])} ({escape(actor['role'])})</td></tr>
<tr><th>Verification State</th><td>{verification_text}</td></tr>
<tr><th>Threat / Risk</th><td>{escape(str(row.get('threat_type', 'Unknown')))} / {escape(str(row.get('risk_level', 'Unknown')))} ({escape(str(row.get('risk_score', 0)))}/100)</td></tr>
</table>
<h2>Notice Basis</h2>
<p>This structured draft summarizes reported cyber incident indicators for CERT/Admin review. It does not establish guilt or constitute an official direction.</p>
<h2>Indicators of Compromise</h2><ul>{ioc_html}</ul>
<h2>Evidence References</h2><ul>{evidence_html}</ul>
<h2>Case Timeline</h2>
<table><tr><th>Event</th><th>Description</th><th>Time</th></tr>
{''.join(f"<tr><td>{escape(str(e['event']))}</td><td>{escape(str(e['description']))}</td><td>{escape(str(e['created_at']))}</td></tr>" for e in build_complaint_timeline(complaint_id))}
</table>
<h2>Required Authorized Review</h2>
<ol><li>Verify factual basis and preserve chain of custody.</li><li>Obtain competent legal review for Section 79(3)(b) applicability.</li><li>Obtain designated authority approval before issuance or transmission.</li></ol>
</body></html>"""

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "79_3_B_DRAFT_EXPORTED", "complaint", complaint_id,
        details=f"draft_id={draft_id}; generated_at={generated_at}",
    )
    headers = {"Content-Disposition": f'attachment; filename="{draft_id}.html"'}
    return HTMLResponse(content=html, headers=headers)


@app.head("/health")
def health_check_head():
    """HEAD /health — for UptimeRobot and other uptime monitors that send HEAD requests."""
    from fastapi.responses import Response
    return Response(status_code=200)


@app.post("/register")
def register_user(payload: RegisterRequest):
    conn = get_connection()
    existing = conn.execute("SELECT * FROM users WHERE email = ?", (payload.email.lower(),)).fetchone()
    if existing:
        conn.close()
        return {"success": False, "message": "Email already registered"}

    user_id = f"USR-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.execute(
        "INSERT INTO users (id, full_name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (
            user_id,
            payload.full_name.strip(),
            payload.email.lower(),
            hash_password(payload.password),
            "user",
            created_at,
        ),
    )
    conn.commit()
    conn.close()

    write_audit(
        user_id,
        payload.full_name.strip(),
        "user",
        "USER_REGISTERED",
        "user",
        user_id,
        details=payload.email.lower(),
    )
    return {"success": True, "message": "User registered successfully", "user_id": user_id}


@app.post("/login")
def login_user(payload: LoginRequest):
    conn = get_connection()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (payload.email.lower(),)).fetchone()
    conn.close()

    if not user or not verify_password(payload.password, user["password_hash"]):
        return {"success": False, "message": "Invalid email or password"}

    token = create_session(user["id"], user["role"])
    safe_user = {
        "id": user["id"],
        "full_name": user["full_name"],
        "email": user["email"],
        "role": user["role"],
        "created_at": user["created_at"],
    }

    write_audit(user["id"], user["full_name"], user["role"], "USER_LOGIN", "session", details="Session created")
    return {"success": True, "message": "Login successful", "user": safe_user, "token": token}


@app.get("/me")
def get_me(authorization: Optional[str] = Header(default=None)):
    return {"success": True, "user": get_current_user(authorization)}


@app.post("/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    token = extract_token(authorization)
    if not token:
        return {"success": False, "message": "Missing token"}

    conn = get_connection()
    deleted = conn.execute("DELETE FROM sessions WHERE token = ?", (token,)).rowcount
    conn.commit()
    conn.close()

    return {"success": bool(deleted), "message": "Logged out" if deleted else "Session not found"}


@app.post("/complaints")
async def create_complaint(
    user_id: str = Form(...),
    user_name: str = Form(...),
    category: str = Form(...),
    complaint_text: str = Form(...),
    suspicious_url: str = Form(""),
    evidence: UploadFile | None = File(None),
    screenshot: UploadFile | None = File(None),
    authorization: Optional[str] = Header(default=None),
):
    current_user = get_current_user(authorization)
    if current_user["id"] != user_id:
        raise HTTPException(status_code=403, detail="User mismatch")

    uploaded_file = evidence or screenshot
    evidence_path = ""
    evidence_name = ""
    evidence_type = ""
    evidence_hash = ""
    complaint_id = f"RK-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"

    if uploaded_file and uploaded_file.filename:
        # Read in 64 KB chunks — aborts with HTTP 413 before exceeding MAX_FILE_SIZE_BYTES
        content = await read_upload_chunked(uploaded_file)
        is_valid, reason = validate_file_upload(
            uploaded_file.filename,
            uploaded_file.content_type or "",
            len(content),
            content,
        )
        if not is_valid:
            raise HTTPException(status_code=400, detail=reason)

        safe_name = generate_safe_filename(uploaded_file.filename, prefix=complaint_id, content=content)
        evidence_path = os.path.join(UPLOAD_DIR, safe_name)
        # Guard against path traversal using commonpath — not startswith
        if not check_upload_path(UPLOAD_DIR, evidence_path):
            raise HTTPException(status_code=400, detail="Invalid filename.")

        evidence_name = os.path.basename(uploaded_file.filename)
        with open(evidence_path, "wb") as out_file:
            out_file.write(content)

        evidence_type = (
            uploaded_file.content_type
            or mimetypes.guess_type(uploaded_file.filename)[0]
            or "application/octet-stream"
        )
        evidence_hash = compute_file_hash(evidence_path)

    # Sanitize text inputs — html.escape + truncation (see security_utils)
    complaint_text = sanitize_text(complaint_text)
    suspicious_url = sanitize_url(suspicious_url)
    user_name = sanitize_text(user_name, max_length=200)

    # URL threat intelligence check (non-blocking, enriches indicators)
    url_intel = {}
    if suspicious_url:
        try:
            url_intel = check_url_threat_intel(suspicious_url)
        except Exception:
            url_intel = {}

    ai_result = build_hybrid_result(complaint_text, suspicious_url, evidence_name)

    # Boost score if URL flagged as malicious by threat intel
    if url_intel.get("is_malicious"):
        ai_result["score"] = min(ai_result["score"] + 15, 100)
        ai_result["reason"] += f"\n\nThreat Intel:\n• URL flagged: {url_intel.get('details', '')}"
        if ai_result["score"] >= 81:
            ai_result["level"] = "Critical"
            ai_result["status"] = "Escalated"
    linked_case_count = get_linked_case_count(suspicious_url, evidence_hash)

    if linked_case_count >= 1:
        ai_result["score"] = min(ai_result["score"] + 10, 100)
        ai_result["confidence"] = min(ai_result["confidence"] + 5, 99)
        ai_result["reason"] += f"\n\nCampaign Alert:\n• Linked indicator found in {linked_case_count} earlier case(s)."

        if ai_result["score"] >= 81:
            ai_result["level"] = "Critical"
            ai_result["status"] = "Escalated"

    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    attack_channel = detect_channel(complaint_text, suspicious_url, evidence_name)
    incident_hour = datetime.now().hour
    incident_day = datetime.now().strftime("%A")
    decision_path = ai_result.get("decision_path", "")

    # Extract evidence indicators from text + URL
    import json as _json
    ev_indicators = extract_evidence_indicators(complaint_text, suspicious_url)
    evidence_indicators_json = _json.dumps(ev_indicators)

    # Evidence file size
    evidence_size = 0
    if evidence_path and os.path.exists(evidence_path):
        try:
            evidence_size = os.path.getsize(evidence_path)
        except Exception:
            pass

    # Derive campaign_signature: domain + threat type for consistent grouping
    campaign_signature = ""
    threat_slug = (ai_result.get("rule_based_type") or ai_result["threat_type"] or "unknown")[:20].lower().replace(" ", "-").replace("/", "-")
    if suspicious_url:
        try:
            from urllib.parse import urlparse
            domain = urlparse(suspicious_url).netloc or suspicious_url[:40]
            campaign_signature = f"url:{domain}:{threat_slug}"
        except Exception:
            campaign_signature = f"url:{suspicious_url[:30]}:{threat_slug}"
    elif evidence_hash:
        campaign_signature = f"file:{evidence_hash[:12]}:{threat_slug}"
    elif attack_channel and attack_channel != "Unknown":
        campaign_signature = f"ch:{attack_channel.lower()}:{threat_slug}"

    # Encrypt complaint_text at rest using AES-256-GCM before storing in SQLite
    try:
        stored_complaint_text = encrypt_payload(complaint_text)
    except Exception:
        # Fail-open for testing mode so tests without AES key still work;
        # in production _get_aes_key() already raised at startup if key is missing.
        stored_complaint_text = complaint_text

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO complaints (
            id, user_id, user_name, category, complaint_text, suspicious_url,
            screenshot_path, threat_type, risk_score, risk_level, ai_reason, mitigation,
            status, created_at, evidence_path, evidence_name, evidence_type,
            evidence_hash, attack_channel, ai_confidence, linked_case_count,
            ml_prediction, model_used, ml_predicted_type, rule_based_type,
            campaign_signature, incident_hour, incident_day, decision_path,
            evidence_size, evidence_indicators
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            complaint_id, user_id, user_name, category, stored_complaint_text, suspicious_url,
            evidence_path, ai_result["threat_type"], ai_result["score"], ai_result["level"],
            ai_result["reason"], ai_result["mitigation"], ai_result["status"], created_at,
            evidence_path, evidence_name, evidence_type, evidence_hash, attack_channel,
            ai_result["confidence"], linked_case_count, ai_result["ml_prediction"],
            ai_result["model_used"], ai_result.get("ml_predicted_type", ai_result["ml_prediction"]),
            ai_result.get("rule_based_type", ""), campaign_signature, incident_hour, incident_day,
            decision_path, evidence_size, evidence_indicators_json,
        ),
    )
    conn.commit()
    conn.close()

    write_audit(
        user_id,
        user_name,
        current_user["role"],
        "COMPLAINT_CREATED",
        "complaint",
        complaint_id,
        details=f"Risk {ai_result['level']} / {ai_result['threat_type']} / ML {ai_result['ml_prediction']}",
    )

    if ai_result["status"] == "Escalated":
        write_audit(
            user_id,
            user_name,
            current_user["role"],
            "AUTO_ESCALATED",
            "complaint",
            complaint_id,
            new_value="Escalated",
            details="Critical risk threshold met",
        )

    response = {
        "success": True,
        "message": "Complaint submitted successfully",
        "complaint_id": complaint_id,
        "risk_score": ai_result["score"],
        "risk_level": ai_result["level"],
        "threat_type": ai_result["threat_type"],
        "ai_reason": ai_result["reason"],
        "mitigation": ai_result["mitigation"],
        "mitigation_steps": build_mitigation_steps(ai_result["threat_type"], ai_result["level"]),
        "severity_explanation": build_severity_explanation(
            ai_result["level"],
            ai_result["score"],
            int(ai_result["confidence"]),
            ai_result["threat_type"],
            ev_indicators.get("urls", []) + [ai_result["threat_type"]],
        ),
        "ioc": extract_ioc(complaint_text, suspicious_url),
        "ai_confidence": ai_result["confidence"],
        "status": ai_result["status"],
        "linked_case_count": linked_case_count,
        "attack_channel": attack_channel,
        "ml_prediction": ai_result["ml_prediction"],
        "model_used": ai_result["model_used"],
    }

    # Safe auto-retrain — never blocks the response
    try:
        import threading
        threading.Thread(target=maybe_auto_retrain, daemon=True).start()
    except Exception:
        pass

    # Send email alert for High/Critical cases (non-blocking background thread)
    if ai_result["level"] in ("High", "Critical"):
        try:
            import threading
            threading.Thread(
                target=send_high_risk_alert,
                args=(complaint_id, ai_result["level"], ai_result["threat_type"],
                      user_name, int(ai_result["confidence"])),
                daemon=True,
            ).start()
        except Exception:
            pass

    return response


# ---------------------------------------------------------------------------
# Firebase-authenticated complaint submission
# ---------------------------------------------------------------------------
# This endpoint is intentionally separate from POST /complaints so that the
# existing session-token flow (and its 169 passing tests) remain completely
# untouched.  New frontend builds using Firebase Auth should call this route.
#
# Key differences from POST /complaints:
#   - Auth is a verified Firebase ID Token (via verify_firebase_token dep).
#   - user_id and user_name are NEVER accepted from the client body.
#   - uid comes from the verified token; display name falls back to email prefix.
#   - A local DB user record is upserted so audit logs and /my-complaints work.
# ---------------------------------------------------------------------------
from fastapi import Depends as _Depends  # noqa: E402  (import already at top via fastapi)
from firebase_auth import verify_firebase_token as _verify_firebase_token  # noqa: E402


def _upsert_firebase_user(uid: str, email: str) -> dict:
    """
    Ensure a local users row exists for the Firebase uid.
    If not present, creates one with role='user'.
    Returns the row as a dict.
    """
    conn = get_connection()
    row = conn.execute(
        "SELECT id, full_name, email, role FROM users WHERE id = ?", (uid,)
    ).fetchone()

    if row:
        conn.close()
        return dict(row)

    # First time — create a local shadow user
    display_name = email.split("@")[0] if email else uid[:16]
    conn.execute(
        """
        INSERT INTO users (id, full_name, email, password_hash, role, created_at)
        VALUES (?, ?, ?, '', 'user', ?)
        """,
        (uid, display_name, email, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    conn.close()
    return {"id": uid, "full_name": display_name, "email": email, "role": "user"}


@app.post("/complaints/firebase")
async def create_complaint_firebase(
    category: str = Form(...),
    complaint_text: str = Form(...),
    suspicious_url: str = Form(""),
    evidence: UploadFile | None = File(None),
    screenshot: UploadFile | None = File(None),
    firebase_user: dict = _Depends(_verify_firebase_token),
):
    """
    Submit a complaint using a Firebase ID Token for authentication.

    The caller must NOT send user_id or user_name — these are derived from the
    verified Firebase token to prevent identity spoofing.
    """
    # Identity comes exclusively from the verified token
    uid: str = firebase_user["uid"]
    email: str = firebase_user.get("email", "")

    local_user = _upsert_firebase_user(uid, email)
    user_name: str = local_user["full_name"]

    uploaded_file = evidence or screenshot
    evidence_path = ""
    evidence_name = ""
    evidence_type = ""
    evidence_hash = ""
    complaint_id = f"RK-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"

    if uploaded_file and uploaded_file.filename:
        # Read in 64 KB chunks — aborts with HTTP 413 before exceeding MAX_FILE_SIZE_BYTES
        content = await read_upload_chunked(uploaded_file)
        is_valid, reason = validate_file_upload(
            uploaded_file.filename,
            uploaded_file.content_type or "",
            len(content),
            content,
        )
        if not is_valid:
            raise HTTPException(status_code=400, detail=reason)

        safe_name = generate_safe_filename(uploaded_file.filename, prefix=complaint_id, content=content)
        evidence_path = os.path.join(UPLOAD_DIR, safe_name)
        # Guard against path traversal using commonpath — not startswith
        if not check_upload_path(UPLOAD_DIR, evidence_path):
            raise HTTPException(status_code=400, detail="Invalid filename.")

        evidence_name = os.path.basename(uploaded_file.filename)
        with open(evidence_path, "wb") as out_file:
            out_file.write(content)

        evidence_type = (
            uploaded_file.content_type
            or mimetypes.guess_type(uploaded_file.filename)[0]
            or "application/octet-stream"
        )
        evidence_hash = compute_file_hash(evidence_path)

    complaint_text = sanitize_text(complaint_text)
    suspicious_url = sanitize_url(suspicious_url)

    url_intel: dict = {}
    if suspicious_url:
        try:
            url_intel = check_url_threat_intel(suspicious_url)
        except Exception:
            url_intel = {}

    ai_result = build_hybrid_result(complaint_text, suspicious_url, evidence_name)

    if url_intel.get("is_malicious"):
        ai_result["score"] = min(ai_result["score"] + 15, 100)
        ai_result["reason"] += f"\n\nThreat Intel:\n• URL flagged: {url_intel.get('details', '')}"
        if ai_result["score"] >= 81:
            ai_result["level"] = "Critical"
            ai_result["status"] = "Escalated"

    linked_case_count = get_linked_case_count(suspicious_url, evidence_hash)

    if linked_case_count >= 1:
        ai_result["score"] = min(ai_result["score"] + 10, 100)
        ai_result["confidence"] = min(ai_result["confidence"] + 5, 99)
        ai_result["reason"] += (
            f"\n\nCampaign Alert:\n• Linked indicator found in {linked_case_count} earlier case(s)."
        )
        if ai_result["score"] >= 81:
            ai_result["level"] = "Critical"
            ai_result["status"] = "Escalated"

    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    attack_channel = detect_channel(complaint_text, suspicious_url, evidence_name)
    incident_hour = datetime.now().hour
    incident_day = datetime.now().strftime("%A")
    decision_path = ai_result.get("decision_path", "")

    import json as _json
    ev_indicators = extract_evidence_indicators(complaint_text, suspicious_url)
    evidence_indicators_json = _json.dumps(ev_indicators)

    evidence_size = 0
    if evidence_path and os.path.exists(evidence_path):
        try:
            evidence_size = os.path.getsize(evidence_path)
        except Exception:
            pass

    campaign_signature = ""
    threat_slug = (
        (ai_result.get("rule_based_type") or ai_result["threat_type"] or "unknown")[:20]
        .lower()
        .replace(" ", "-")
        .replace("/", "-")
    )
    if suspicious_url:
        try:
            from urllib.parse import urlparse
            domain = urlparse(suspicious_url).netloc or suspicious_url[:40]
            campaign_signature = f"url:{domain}:{threat_slug}"
        except Exception:
            campaign_signature = f"url:{suspicious_url[:30]}:{threat_slug}"
    elif evidence_hash:
        campaign_signature = f"file:{evidence_hash[:12]}:{threat_slug}"
    elif attack_channel and attack_channel != "Unknown":
        campaign_signature = f"ch:{attack_channel.lower()}:{threat_slug}"

    # Encrypt complaint_text at rest using AES-256-GCM before storing in SQLite
    try:
        stored_complaint_text_fb = encrypt_payload(complaint_text)
    except Exception:
        stored_complaint_text_fb = complaint_text

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO complaints (
            id, user_id, user_name, category, complaint_text, suspicious_url,
            screenshot_path, threat_type, risk_score, risk_level, ai_reason, mitigation,
            status, created_at, evidence_path, evidence_name, evidence_type,
            evidence_hash, attack_channel, ai_confidence, linked_case_count,
            ml_prediction, model_used, ml_predicted_type, rule_based_type,
            campaign_signature, incident_hour, incident_day, decision_path,
            evidence_size, evidence_indicators
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            complaint_id, uid, user_name, category, stored_complaint_text_fb, suspicious_url,
            evidence_path, ai_result["threat_type"], ai_result["score"], ai_result["level"],
            ai_result["reason"], ai_result["mitigation"], ai_result["status"], created_at,
            evidence_path, evidence_name, evidence_type, evidence_hash, attack_channel,
            ai_result["confidence"], linked_case_count, ai_result["ml_prediction"],
            ai_result["model_used"],
            ai_result.get("ml_predicted_type", ai_result["ml_prediction"]),
            ai_result.get("rule_based_type", ""), campaign_signature,
            incident_hour, incident_day, decision_path,
            evidence_size, evidence_indicators_json,
        ),
    )
    conn.commit()
    conn.close()

    write_audit(
        uid,
        user_name,
        local_user["role"],
        "COMPLAINT_CREATED",
        "complaint",
        complaint_id,
        details=(
            f"Risk {ai_result['level']} / {ai_result['threat_type']} "
            f"/ ML {ai_result['ml_prediction']} [firebase-auth]"
        ),
    )

    if ai_result["status"] == "Escalated":
        write_audit(
            uid,
            user_name,
            local_user["role"],
            "AUTO_ESCALATED",
            "complaint",
            complaint_id,
            new_value="Escalated",
            details="Critical risk threshold met",
        )

    response = {
        "success": True,
        "message": "Complaint submitted successfully",
        "complaint_id": complaint_id,
        "risk_score": ai_result["score"],
        "risk_level": ai_result["level"],
        "threat_type": ai_result["threat_type"],
        "ai_reason": ai_result["reason"],
        "mitigation": ai_result["mitigation"],
        "mitigation_steps": build_mitigation_steps(ai_result["threat_type"], ai_result["level"]),
        "severity_explanation": build_severity_explanation(
            ai_result["level"],
            ai_result["score"],
            int(ai_result["confidence"]),
            ai_result["threat_type"],
            ev_indicators.get("urls", []) + [ai_result["threat_type"]],
        ),
        "ioc": extract_ioc(complaint_text, suspicious_url),
        "ai_confidence": ai_result["confidence"],
        "status": ai_result["status"],
        "linked_case_count": linked_case_count,
        "attack_channel": attack_channel,
        "ml_prediction": ai_result["ml_prediction"],
        "model_used": ai_result["model_used"],
    }

    try:
        import threading
        threading.Thread(target=maybe_auto_retrain, daemon=True).start()
    except Exception:
        pass

    if ai_result["level"] in ("High", "Critical"):
        try:
            import threading
            threading.Thread(
                target=send_high_risk_alert,
                args=(
                    complaint_id, ai_result["level"], ai_result["threat_type"],
                    user_name, int(ai_result["confidence"]),
                ),
                daemon=True,
            ).start()
        except Exception:
            pass

    return response


@app.get("/complaints")
def get_all_complaints(authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["admin", "cert"])
    return get_all_complaints_data()


@app.get("/my-complaints/{user_id}")
def get_my_complaints(user_id: str, authorization: Optional[str] = Header(default=None)):
    current_user = get_current_user(authorization)
    if current_user["id"] != user_id:
        raise HTTPException(status_code=403, detail="Access denied")

    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM complaints WHERE user_id = ? ORDER BY created_at DESC",
        (user_id,),
    ).fetchall()
    conn.close()

    results = []
    for row in rows:
        r = _hydrate_complaint_row(row)
        # Parse stored indicators for IOC
        import json as _json
        ev_ind = {}
        try:
            raw = r.get("evidence_indicators") or "{}"
            ev_ind = _json.loads(raw) if raw else {}
        except Exception:
            pass

        r["mitigation_steps"] = build_mitigation_steps(
            r.get("threat_type", ""), r.get("risk_level", "Low")
        )
        r["severity_explanation"] = build_severity_explanation(
            r.get("risk_level", "Low"),
            int(r.get("risk_score") or 0),
            int(r.get("ai_confidence") or 0),
            r.get("threat_type", ""),
            ev_ind.get("urls", []),
        )
        r["ioc"] = {
            "urls":    ev_ind.get("urls", []),
            "domains": [],
            "emails":  ev_ind.get("emails", []),
            "phones":  ev_ind.get("phones", []),
        }
        results.append(r)

    return results


@app.get("/complaints/{complaint_id}/evidence")
def get_evidence_file(complaint_id: str, authorization: Optional[str] = Header(default=None)):
    user = get_current_user(authorization)

    conn = get_connection()
    row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Complaint not found")

    row = _hydrate_complaint_row(row)

    if user["role"] == "user" and row["user_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="Access denied")

    if not row.get("evidence_path") or not os.path.exists(row["evidence_path"]):
        raise HTTPException(status_code=404, detail="Evidence file not found")

    write_audit(
        user["id"],
        user.get("full_name", user["id"]),
        user["role"],
        "EVIDENCE_DOWNLOADED",
        "complaint",
        complaint_id,
        details=f"Evidence file accessed: {row.get('evidence_name', '')}",
    )

    return FileResponse(
        path=row["evidence_path"],
        filename=row.get("evidence_name") or os.path.basename(row["evidence_path"]),
    )


@app.patch("/complaints/{complaint_id}/status")
def update_status(complaint_id: str, payload: StatusUpdate, authorization: Optional[str] = Header(default=None)):
    actor = require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    old_row = conn.execute("SELECT status FROM complaints WHERE id = ?", (complaint_id,)).fetchone()

    if not old_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found")

    conn.execute("UPDATE complaints SET status = ? WHERE id = ?", (payload.status, complaint_id))
    conn.commit()
    conn.close()

    write_audit(
        actor["id"],
        actor["full_name"],
        actor["role"],
        "STATUS_UPDATED",
        "complaint",
        complaint_id,
        old_value=old_row["status"],
        new_value=payload.status,
    )
    return {"success": True, "message": "Status updated successfully"}


@app.get("/audit-logs")
def get_audit_logs(limit: int = 50, authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    conn.close()

    return [dict(row) for row in rows]


@app.get("/analytics")
def get_analytics(authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["admin", "cert"])
    return build_analytics(get_all_complaints_data())


@app.get("/admin/overview")
def get_admin_overview(authorization: Optional[str] = Header(default=None)):
    actor = require_roles(authorization, ["admin"])

    complaints = get_all_complaints_data()
    analytics = build_analytics(complaints)

    conn = get_connection()
    audit_rows = [dict(row) for row in conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 20").fetchall()]
    users = [dict(row) for row in conn.execute("SELECT id, full_name, email, role, created_at FROM users ORDER BY created_at DESC").fetchall()]
    conn.close()

    write_audit(actor["id"], actor["full_name"], actor["role"], "ADMIN_OVERVIEW_VIEWED", "dashboard", details="Admin dashboard loaded")

    return {
        "analytics": analytics,
        "complaints": complaints,
        "audit_logs": audit_rows,
        "users": users,
        "campaign_graph": build_campaign_graph(complaints),
    }


@app.get("/cert/live-alerts")
def get_live_alerts(authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["cert", "admin"])
    return [r for r in get_all_complaints_data() if r["risk_level"] == "Critical"]


@app.get("/cert/escalated")
def get_escalated_cases(authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["cert", "admin"])
    return [r for r in get_all_complaints_data() if r["status"] == "Escalated"]


@app.get("/cert/summary")
def get_cert_summary(authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["cert", "admin"])
    return build_cert_intel(get_all_complaints_data())


@app.get("/cert/intel")
def get_cert_intel(authorization: Optional[str] = Header(default=None)):
    actor = require_roles(authorization, ["cert", "admin"])

    complaints = get_all_complaints_data()
    analytics = build_analytics(complaints)
    summary = build_cert_intel(complaints)
    heatmaps = build_heatmaps(complaints)
    campaign_clusters = build_campaign_clusters(complaints)
    model_info = load_model_info()

    repeated_cases = sorted(
        [r for r in complaints if int(r.get("linked_case_count") or 0) > 0],
        key=lambda x: int(x.get("linked_case_count") or 0),
        reverse=True,
    )[:10]

    opsec_cases = [
        r for r in complaints
        if "OPSEC" in (r.get("threat_type") or "") or "Espionage" in (r.get("threat_type") or "")
    ][:10]

    write_audit(actor["id"], actor["full_name"], actor["role"], "CERT_INTEL_VIEWED", "dashboard", details="CERT intel dashboard loaded")

    return {
        "analytics": analytics,
        "summary": summary,
        "campaign_graph": build_campaign_graph(complaints),
        "campaign_clusters": campaign_clusters,
        "heatmaps": heatmaps,
        "model_info": model_info,
        "trend_data": analytics.get("daily_trend", {}),
        "feed": {
            "live_alerts": [r for r in complaints if r["risk_level"] == "Critical"][:10],
            "escalated_cases": [r for r in complaints if r["status"] == "Escalated"][:10],
            "recent_cases": complaints[:10],
            "repeated_cases": repeated_cases,
            "opsec_cases": opsec_cases,
        },
    }


@app.put("/update-status/{case_id}")
def update_status_simple(case_id: str, status: str, authorization: Optional[str] = Header(default=None)):
    actor = require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    old_row = conn.execute("SELECT status FROM complaints WHERE id = ?", (case_id,)).fetchone()

    if not old_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found")

    conn.execute("UPDATE complaints SET status = ? WHERE id = ?", (status, case_id))
    conn.commit()
    conn.close()

    write_audit(
        actor["id"],
        actor["full_name"],
        actor["role"],
        "STATUS_UPDATED",
        "complaint",
        case_id,
        old_value=old_row["status"],
        new_value=status,
    )

    return {"success": True, "message": "Status updated successfully"}


# ---------------------------------------------------------------------------
# AI / ML endpoints
# ---------------------------------------------------------------------------

class TrainRequest(BaseModel):
    use_synthetic: bool = True
    synthetic_ratio_override: Optional[float] = None
    force_retrain: bool = False
    trigger_reason: str = "manual"


@app.post("/ai/train")
def train_model_endpoint(
    payload: TrainRequest = TrainRequest(),
    authorization: Optional[str] = Header(default=None),
):
    """Admin-only: retrain the LogisticRegression model."""
    actor = require_roles(authorization, ["admin"])

    # Validate synthetic ratio
    if payload.synthetic_ratio_override is not None:
        if not (0.0 <= payload.synthetic_ratio_override <= MAX_SYNTHETIC_RATIO):
            raise HTTPException(
                status_code=400,
                detail=f"synthetic_ratio_override must be between 0.0 and {MAX_SYNTHETIC_RATIO}.",
            )

    result = train_threat_model(
        use_synthetic=payload.use_synthetic,
        synthetic_ratio_override=payload.synthetic_ratio_override,
        trigger_reason=payload.trigger_reason,
    )
    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "AI_MODEL_TRAINED", "model",
        details=(
            f"samples={result.get('sample_count')} "
            f"real={result.get('real_sample_count')} "
            f"syn={result.get('synthetic_sample_count')} "
            f"acc={result.get('training_accuracy')} "
            f"f1={result.get('macro_f1')} "
            f"trigger={payload.trigger_reason}"
        ),
    )
    return result


@app.get("/ai/model-info")
def get_model_info(authorization: Optional[str] = Header(default=None)):
    """Admin or CERT: return complete model metadata."""
    require_roles(authorization, ["admin", "cert"])
    return load_model_info()


@app.get("/ai/retrain-status")
def retrain_status(authorization: Optional[str] = Header(default=None)):
    """Admin or CERT: return auto-retrain status."""
    require_roles(authorization, ["admin", "cert"])
    return get_retrain_status()


class SyntheticGenRequest(BaseModel):
    per_class_count: int = 60
    clear_existing_before_insert: bool = False


@app.post("/ai/generate-synthetic-data")
def generate_synthetic_data_endpoint(
    payload: SyntheticGenRequest = SyntheticGenRequest(),
    authorization: Optional[str] = Header(default=None),
):
    """Admin-only: generate and store synthetic training samples."""
    actor = require_roles(authorization, ["admin"])

    from synthetic_data import generate_synthetic_samples, insert_synthetic_samples

    if payload.per_class_count < 1 or payload.per_class_count > 500:
        raise HTTPException(status_code=400, detail="per_class_count must be between 1 and 500.")

    samples = generate_synthetic_samples(per_class_count=payload.per_class_count)
    result  = insert_synthetic_samples(
        samples,
        clear_existing=payload.clear_existing_before_insert,
    )

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "SYNTHETIC_DATA_GENERATED", "model",
        details=(
            f"inserted={result['total_inserted']} "
            f"skipped={result['duplicate_skipped_count']} "
            f"per_class={payload.per_class_count}"
        ),
    )
    return result


@app.get("/ai/synthetic-summary")
def synthetic_summary(authorization: Optional[str] = Header(default=None)):
    """Admin or CERT: return synthetic sample statistics."""
    require_roles(authorization, ["admin", "cert"])
    from synthetic_data import get_synthetic_summary
    return get_synthetic_summary()


# ---------------------------------------------------------------------------
# Admin action endpoints
# ---------------------------------------------------------------------------

class AdminActionRequest(BaseModel):
    action: str   # mark_safe | escalate_cert | flag_campaign | close | reopen
    reason: Optional[str] = None


@app.post("/admin/action/{complaint_id}")
def admin_action(
    complaint_id: str,
    payload: AdminActionRequest,
    authorization: Optional[str] = Header(default=None),
):
    """Admin-only: perform quick actions on a complaint."""
    actor = require_roles(authorization, ["admin"])

    action_status_map = {
        "mark_safe":      "Resolved",
        "escalate_cert":  "Escalated",
        "flag_campaign":  "Under Review",
        "close":          "Archived",
        "reopen":         "Open",
    }
    if payload.action not in action_status_map:
        raise HTTPException(status_code=400, detail=f"Unknown action: {payload.action}")

    new_status = action_status_map[payload.action]
    conn = get_connection()
    row = conn.execute("SELECT status FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found")

    old_status = row["status"]
    conn.execute("UPDATE complaints SET status = ? WHERE id = ?", (new_status, complaint_id))
    conn.commit()
    conn.close()

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        f"ADMIN_ACTION_{payload.action.upper()}", "complaint", complaint_id,
        old_value=old_status, new_value=new_status,
        details=payload.reason or f"Admin action: {payload.action}",
    )
    return {"success": True, "action": payload.action, "new_status": new_status}


# ---------------------------------------------------------------------------
# ML feedback / label correction
# ---------------------------------------------------------------------------

class FeedbackRequest(BaseModel):
    corrected_label: str
    correction_reason: Optional[str] = None


@app.post("/admin/feedback/{complaint_id}")
def save_feedback(
    complaint_id: str,
    payload: FeedbackRequest,
    authorization: Optional[str] = Header(default=None),
):
    """Admin-only: correct the AI threat label for a complaint."""
    actor = require_roles(authorization, ["admin"])

    from ml_engine import THREAT_LABELS, normalize_threat_label
    normalized = normalize_threat_label(payload.corrected_label)

    conn = get_connection()
    row = conn.execute("SELECT id, threat_type FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found")

    conn.execute(
        """UPDATE complaints SET corrected_label=?, correction_reason=?, corrected_by=?, corrected_at=?
           WHERE id=?""",
        (normalized, payload.correction_reason, actor["id"],
         datetime.now().strftime("%Y-%m-%d %H:%M:%S"), complaint_id),
    )
    conn.commit()
    conn.close()

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "AI_LABEL_CORRECTED", "complaint", complaint_id,
        old_value=dict(row)["threat_type"], new_value=normalized,
        details=payload.correction_reason or "Manual correction",
    )
    return {"success": True, "corrected_label": normalized, "message": "Feedback saved for next retrain"}


@app.get("/admin/feedback-count")
def get_feedback_count(authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["admin", "cert"])
    conn = get_connection()
    count = conn.execute(
        "SELECT COUNT(*) FROM complaints WHERE corrected_label IS NOT NULL AND corrected_label != ''"
    ).fetchone()[0]
    conn.close()
    return {"feedback_count": int(count or 0)}


# ---------------------------------------------------------------------------
# Enhanced evidence meta
# ---------------------------------------------------------------------------

@app.get("/complaints/{complaint_id}/evidence-meta")
def get_evidence_meta(complaint_id: str, authorization: Optional[str] = Header(default=None)):
    user = get_current_user(authorization)

    conn = get_connection()
    row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Complaint not found")

    row = _hydrate_complaint_row(row)

    if user["role"] == "user" and row["user_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="Access denied")

    if not row.get("evidence_path"):
        return {"available": False}

    write_audit(
        user["id"],
        user.get("full_name", user["id"]),
        user["role"],
        "EVIDENCE_META_VIEWED",
        "complaint",
        complaint_id,
        details=f"Evidence metadata accessed by {user['role']}",
    )

    import json as _json
    ev_indicators = {}
    try:
        raw = row.get("evidence_indicators") or "{}"
        ev_indicators = _json.loads(raw) if raw else {}
    except Exception:
        pass

    return {
        "available": True,
        "complaint_id": complaint_id,
        "file_name": row.get("evidence_name"),
        "file_type": row.get("evidence_type") or mimetypes.guess_type(row.get("evidence_name") or "")[0] or "application/octet-stream",
        "file_size": row.get("evidence_size"),
        "uploaded_at": row.get("created_at"),
        "download_url": f"http://127.0.0.1:8000/complaints/{complaint_id}/evidence",
        "extracted_urls": ev_indicators.get("urls", []),
        "extracted_phones": ev_indicators.get("phones", []),
        "extracted_emails": ev_indicators.get("emails", []),
    }


# ---------------------------------------------------------------------------
# Enhanced Excel export
# ---------------------------------------------------------------------------

@app.get("/download/excel")
def download_excel(authorization: Optional[str] = Header(default=None)):
    require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    df = pd.read_sql_query(
        """SELECT id, threat_type, rule_based_type, ml_predicted_type, decision_path,
                  risk_score, risk_level, ai_confidence, campaign_signature,
                  linked_case_count, status, attack_channel, category,
                  user_name, created_at, corrected_label
           FROM complaints ORDER BY created_at DESC""",
        conn,
    )
    conn.close()

    file_name = os.path.join(BASE_DIR, "complaints_export.xlsx")
    df.to_excel(file_name, index=False)

    return FileResponse(
        path=file_name,
        filename="complaints_export.xlsx",
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )


# ---------------------------------------------------------------------------
# GET /ai/metrics — model performance metrics (admin/cert)
# ---------------------------------------------------------------------------

@app.get("/ai/metrics")
def get_ai_metrics(authorization: Optional[str] = Header(default=None)):
    """
    Return current model performance metrics.
    Includes accuracy, precision, recall, F1, class distribution,
    feedback count, synthetic ratio, and auto-retrain status.
    """
    require_roles(authorization, ["admin", "cert"])

    info = load_model_info()
    retrain = get_retrain_status()

    return {
        "model_exists":           info.get("model_exists", False),
        "algorithm":              info.get("algorithm", "LogisticRegression"),
        "trained_at":             info.get("trained_at"),
        "sample_count":           info.get("sample_count"),
        "real_sample_count":      info.get("real_sample_count"),
        "synthetic_sample_count": info.get("synthetic_sample_count"),
        "synthetic_ratio":        info.get("synthetic_ratio"),
        "feature_count":          info.get("feature_count"),
        "classes":                info.get("classes", []),
        # Core metrics
        "accuracy":               info.get("training_accuracy"),
        "macro_precision":        info.get("macro_precision"),
        "macro_recall":           info.get("macro_recall"),
        "macro_f1":               info.get("macro_f1"),
        # Comparison
        "previous_accuracy":      info.get("previous_accuracy"),
        "previous_macro_f1":      info.get("previous_macro_f1"),
        "accuracy_delta":         info.get("accuracy_delta"),
        "macro_f1_delta":         info.get("macro_f1_delta"),
        # Distribution
        "class_distribution":     info.get("class_distribution", {}),
        "feedback_count":         info.get("feedback_count", 0),
        # Status
        "fallback_active":        info.get("fallback_active", True),
        "auto_retrain_enabled":   retrain.get("auto_retrain_enabled"),
        "model_age_hours":        retrain.get("model_age_hours"),
        "complaints_since_last_train": retrain.get("complaints_since_last_train"),
        "should_retrain_now":     retrain.get("should_retrain_now"),
        "warning":                info.get("warning"),
    }


# ---------------------------------------------------------------------------
# POST /cert/alert — dispatch a CERT alert for a complaint (cert/admin)
# ---------------------------------------------------------------------------

@app.post("/cert/alert")
def trigger_cert_alert(complaint_id: str, authorization: Optional[str] = Header(default=None)):
    """
    Manually dispatch a CERT alert for a specific complaint.
    Sends email alert and returns structured alert record.
    """
    actor = require_roles(authorization, ["cert", "admin"])

    conn = get_connection()
    row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Complaint not found")

    row = _hydrate_complaint_row(row)
    alert = dispatch_cert_alert(
        complaint_id=complaint_id,
        risk_level=row.get("risk_level", "Unknown"),
        threat_type=row.get("threat_type", "Unknown"),
        user_name=row.get("user_name", "Unknown"),
        details=f"Manually triggered by {actor['full_name']} ({actor['role']})",
    )

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "CERT_ALERT_DISPATCHED", "complaint", complaint_id,
        details=f"Alert ID: {alert.get('alert_id')}",
    )

    return {"success": True, "alert": alert}


# ---------------------------------------------------------------------------
# GET /complaints/{complaint_id}/url-intel — URL threat intel for a complaint
# ---------------------------------------------------------------------------

@app.get("/complaints/{complaint_id}/url-intel")
def get_url_intel(complaint_id: str, authorization: Optional[str] = Header(default=None)):
    """
    Run threat intelligence check on the URL attached to a complaint.
    Returns heuristic + optional VirusTotal result.
    """
    require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    row = conn.execute(
        "SELECT suspicious_url FROM complaints WHERE id = ?", (complaint_id,)
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Complaint not found")

    url = (row["suspicious_url"] or "").strip()
    if not url:
        return {"complaint_id": complaint_id, "url": None, "result": {"is_malicious": False, "details": "No URL attached."}}

    result = check_url_threat_intel(url)
    return {"complaint_id": complaint_id, "url": url, "result": result}


# ---------------------------------------------------------------------------
# POST /test-email-alert — Admin-only test endpoint for Resend/SMTP alerts
# ---------------------------------------------------------------------------

@app.post("/test-email-alert")
def test_email_alert(authorization: Optional[str] = Header(default=None)):
    """
    Admin-only: send a test alert email to verify Resend/SMTP configuration.
    Returns which channel was used and whether it succeeded.
    """
    from integrations import send_resend_alert, send_alert_email, RESEND_ENABLED, EMAIL_ENABLED

    actor = require_roles(authorization, ["admin"])

    subject = "Rakshak AI — Test Alert"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html_body = f"""
    <html><body style="background:#020617;color:#e2e8f0;font-family:Arial,sans-serif;padding:24px;">
      <div style="max-width:600px;margin:0 auto;background:#0f172a;border:1px solid #1e293b;
                  border-radius:16px;padding:24px;">
        <div style="color:#38bdf8;font-weight:800;font-size:0.85rem;letter-spacing:2px;
                    margin-bottom:12px;">RAKSHAK AI · TEST ALERT</div>
        <h2 style="color:#f8fafc;margin-bottom:16px;">Email Alert Configuration Test</h2>
        <p style="color:#cbd5e1;">This is a test alert triggered by <strong>{actor['full_name']}</strong>
           ({actor['role']}) at {timestamp}.</p>
        <p style="color:#94a3b8;font-size:0.85rem;">If you received this, your alert configuration is working correctly.</p>
      </div>
    </body></html>
    """

    plain_body = (
        f"Test alert triggered by {actor['full_name']} ({actor['role']}) at {timestamp}.\n"
        f"If you received this, your alert configuration is working correctly."
    )

    channel_used = None
    success = False

    if RESEND_ENABLED:
        success = send_resend_alert(subject, html_body)
        if success:
            channel_used = "resend"

    if not success and EMAIL_ENABLED:
        success = send_alert_email(subject, plain_body)
        if success:
            channel_used = "smtp"

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "TEST_ALERT_SENT", "system",
        details=f"channel={channel_used or 'none'} success={success}",
    )

    return {
        "success": success,
        "channel_used": channel_used,
        "resend_enabled": RESEND_ENABLED,
        "smtp_enabled": EMAIL_ENABLED,
        "message": (
            f"Test alert sent via {channel_used}." if success
            else "No alert sent — both Resend and SMTP are disabled or misconfigured."
        ),
    }


# ===========================================================================
# Phase 2 — Case Notes, Timeline, AI Feedback
# ===========================================================================

# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class CaseNoteRequest(BaseModel):
    note: str


class AIFeedbackRequest(BaseModel):
    verdict: str          # "correct" | "wrong_classification" | "needs_review"
    comment: Optional[str] = None


# ---------------------------------------------------------------------------
# Helper — build timeline for a complaint
# ---------------------------------------------------------------------------

def build_complaint_timeline(complaint_id: str) -> list[dict]:
    """
    Build a read-only timeline for a complaint from:
    - The complaint row itself (reported, AI analyzed, auto-escalated)
    - Audit log entries for this complaint
    Returns events sorted oldest-first.
    """
    conn = get_connection()
    row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    audit_rows = conn.execute(
        "SELECT * FROM audit_logs WHERE target_id = ? ORDER BY created_at ASC",
        (complaint_id,),
    ).fetchall()
    conn.close()

    if not row:
        return []

    row = _hydrate_complaint_row(row)
    events: list[dict] = []

    # 1. Reported
    events.append({
        "event": "Reported",
        "description": f"Complaint submitted by {row.get('user_name', 'user')}.",
        "actor": row.get("user_name", "user"),
        "role": "user",
        "created_at": row.get("created_at", ""),
    })

    # 2. AI analyzed
    events.append({
        "event": "AI Analyzed",
        "description": (
            f"Hybrid ML engine classified as {row.get('threat_type', 'Unknown')} "
            f"with risk level {row.get('risk_level', 'Unknown')} "
            f"(score {row.get('risk_score', 0)}, confidence {row.get('ai_confidence', 0)}%)."
        ),
        "actor": "Rakshak AI",
        "role": "system",
        "created_at": row.get("created_at", ""),
    })

    # 3. Auto-escalated if applicable
    if row.get("status") == "Escalated" or row.get("risk_level") in ("High", "Critical"):
        events.append({
            "event": "Auto Escalated",
            "description": (
                f"Case automatically escalated due to {row.get('risk_level', '')} risk threshold."
            ),
            "actor": "Rakshak AI",
            "role": "system",
            "created_at": row.get("created_at", ""),
        })

    # 4. Events from audit log
    action_map = {
        "STATUS_UPDATED":       ("Status Updated",       "Status changed"),
        "ADMIN_OVERVIEW_VIEWED":("Admin Reviewed",       "Admin viewed the dashboard"),
        "CERT_INTEL_VIEWED":    ("CERT Reviewed",        "CERT officer viewed intel dashboard"),
        "EVIDENCE_DOWNLOADED":  ("Evidence Downloaded",  "Evidence file accessed"),
        "EVIDENCE_META_VIEWED": ("Evidence Viewed",      "Evidence metadata accessed"),
        "NOTE_ADDED":           ("Note Added",           "Internal note added"),
        "FEEDBACK_ADDED":       ("Feedback Recorded",    "AI classification feedback recorded"),
        "AUTO_ESCALATED":       ("Auto Escalated",       "Critical risk threshold met"),
        "CERT_ALERT_DISPATCHED":("CERT Alert Dispatched","CERT alert sent"),
    }

    for log in audit_rows:
        log = dict(log)
        action = log.get("action", "")
        label, default_desc = action_map.get(action, (action.replace("_", " ").title(), ""))

        desc = default_desc
        if action == "STATUS_UPDATED":
            desc = f"Status changed from '{log.get('old_value', '?')}' to '{log.get('new_value', '?')}'."
        elif log.get("details"):
            desc = log["details"]

        events.append({
            "event": label,
            "description": desc,
            "actor": log.get("actor_name") or "system",
            "role": log.get("actor_role") or "system",
            "created_at": log.get("created_at", ""),
        })

    # Sort by created_at ascending
    events.sort(key=lambda e: e.get("created_at") or "")
    return events


# ---------------------------------------------------------------------------
# POST /admin/complaints/{complaint_id}/notes
# ---------------------------------------------------------------------------

@app.post("/admin/complaints/{complaint_id}/notes")
def add_case_note(
    complaint_id: str,
    payload: CaseNoteRequest,
    authorization: Optional[str] = Header(default=None),
):
    """Admin or CERT: add an internal note to a complaint."""
    actor = require_roles(authorization, ["admin", "cert"])

    if not payload.note or not payload.note.strip():
        raise HTTPException(status_code=400, detail="Note cannot be empty")

    conn = get_connection()
    exists = conn.execute("SELECT id FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    if not exists:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found")

    note_id = f"NOTE-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.execute(
        """INSERT INTO case_notes (id, complaint_id, actor_id, actor_name, actor_role, note, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (note_id, complaint_id, actor["id"], actor["full_name"], actor["role"],
         payload.note.strip(), created_at),
    )
    conn.commit()
    conn.close()

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "NOTE_ADDED", "complaint", complaint_id,
        details=f"Note added: {payload.note.strip()[:80]}",
    )

    return {
        "success": True,
        "note_id": note_id,
        "complaint_id": complaint_id,
        "actor": actor["full_name"],
        "role": actor["role"],
        "note": payload.note.strip(),
        "created_at": created_at,
    }


# ---------------------------------------------------------------------------
# GET /admin/complaints/{complaint_id}/notes
# ---------------------------------------------------------------------------

@app.get("/admin/complaints/{complaint_id}/notes")
def get_case_notes(
    complaint_id: str,
    authorization: Optional[str] = Header(default=None),
):
    """Admin or CERT: retrieve all internal notes for a complaint."""
    require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM case_notes WHERE complaint_id = ? ORDER BY created_at ASC",
        (complaint_id,),
    ).fetchall()
    conn.close()

    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# GET /admin/complaints/{complaint_id}/timeline
# ---------------------------------------------------------------------------

@app.get("/admin/complaints/{complaint_id}/timeline")
def get_complaint_timeline(
    complaint_id: str,
    authorization: Optional[str] = Header(default=None),
):
    """Admin or CERT: retrieve the full event timeline for a complaint."""
    actor = require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    exists = conn.execute("SELECT id FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    conn.close()

    if not exists:
        raise HTTPException(status_code=404, detail="Complaint not found")

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "TIMELINE_VIEWED", "complaint", complaint_id,
        details="Case timeline accessed",
    )

    return {
        "complaint_id": complaint_id,
        "timeline": build_complaint_timeline(complaint_id),
    }


# ---------------------------------------------------------------------------
# POST /admin/complaints/{complaint_id}/feedback
# ---------------------------------------------------------------------------

VALID_VERDICTS = {"correct", "wrong_classification", "needs_review"}


@app.post("/admin/complaints/{complaint_id}/feedback")
def add_ai_feedback(
    complaint_id: str,
    payload: AIFeedbackRequest,
    authorization: Optional[str] = Header(default=None),
):
    """
    Admin or CERT: record a verdict on the AI classification.
    Does NOT retrain the model or change the stored ML prediction.
    """
    actor = require_roles(authorization, ["admin", "cert"])

    if payload.verdict not in VALID_VERDICTS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid verdict. Must be one of: {', '.join(sorted(VALID_VERDICTS))}",
        )

    conn = get_connection()
    exists = conn.execute("SELECT id FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    if not exists:
        conn.close()
        raise HTTPException(status_code=404, detail="Complaint not found")

    feedback_id = f"FB-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.execute(
        """INSERT INTO ai_feedback (id, complaint_id, actor_id, actor_name, actor_role, verdict, comment, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (feedback_id, complaint_id, actor["id"], actor["full_name"], actor["role"],
         payload.verdict, payload.comment, created_at),
    )
    conn.commit()
    conn.close()

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "FEEDBACK_ADDED", "complaint", complaint_id,
        details=f"verdict={payload.verdict} comment={payload.comment or ''}",
    )

    return {
        "success": True,
        "feedback_id": feedback_id,
        "complaint_id": complaint_id,
        "verdict": payload.verdict,
        "comment": payload.comment,
        "actor": actor["full_name"],
        "role": actor["role"],
        "created_at": created_at,
        "note": "Feedback recorded. ML prediction is unchanged.",
    }


# ---------------------------------------------------------------------------
# GET /admin/complaints/{complaint_id}/feedback
# ---------------------------------------------------------------------------

@app.get("/admin/complaints/{complaint_id}/feedback")
def get_ai_feedback(
    complaint_id: str,
    authorization: Optional[str] = Header(default=None),
):
    """Admin or CERT: retrieve all AI feedback verdicts for a complaint."""
    require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM ai_feedback WHERE complaint_id = ? ORDER BY created_at ASC",
        (complaint_id,),
    ).fetchall()
    conn.close()

    return [dict(row) for row in rows]


# ===========================================================================
# Phase D — Public Awareness Dashboard (no PII)
# ===========================================================================

@app.get("/public/awareness")
def public_awareness():
    """
    Public endpoint — returns anonymized aggregate statistics only.
    No names, complaint text, evidence, phone numbers, or PII.
    Safe for embedding in a public-facing awareness page.
    """
    conn = get_connection()
    rows = [dict(r) for r in conn.execute(
        "SELECT risk_level, threat_type, attack_channel, status, created_at FROM complaints"
    ).fetchall()]
    conn.close()

    total = len(rows)
    risk_dist = {}
    threat_dist = {}
    channel_dist = {}
    status_dist = {}
    daily_trend = {}

    for r in rows:
        rl = r.get("risk_level") or "Unknown"
        risk_dist[rl] = risk_dist.get(rl, 0) + 1

        for t in (r.get("threat_type") or "Unknown").split(" | "):
            t = t.strip() or "Unknown"
            threat_dist[t] = threat_dist.get(t, 0) + 1

        ch = r.get("attack_channel") or "Unknown"
        channel_dist[ch] = channel_dist.get(ch, 0) + 1

        st = r.get("status") or "Unknown"
        status_dist[st] = status_dist.get(st, 0) + 1

        date = (r.get("created_at") or "")[:10]
        if date:
            daily_trend[date] = daily_trend.get(date, 0) + 1

    top_threats = sorted(threat_dist.items(), key=lambda x: x[1], reverse=True)[:5]
    top_channels = sorted(channel_dist.items(), key=lambda x: x[1], reverse=True)[:5]

    return {
        "total_reports": total,
        "risk_distribution": risk_dist,
        "top_threat_types": [{"type": k, "count": v} for k, v in top_threats],
        "top_channels": [{"channel": k, "count": v} for k, v in top_channels],
        "status_distribution": status_dist,
        "recent_trend": dict(sorted(daily_trend.items())[-14:]),
        "note": "All data is anonymized. No personal information is included.",
    }


# ===========================================================================
# Phase E — HTML Incident Report (admin/cert only)
# ===========================================================================

@app.get("/admin/complaints/{complaint_id}/report")
def get_incident_report(
    complaint_id: str,
    authorization: Optional[str] = Header(default=None),
):
    """
    Admin or CERT: generate an HTML incident report for a complaint.
    Includes: ID, risk, threat, IOC summary, severity explanation,
    mitigation steps, timeline, evidence metadata.
    Does NOT include raw evidence files or complaint text PII.
    """
    actor = require_roles(authorization, ["admin", "cert"])

    conn = get_connection()
    row = conn.execute("SELECT * FROM complaints WHERE id = ?", (complaint_id,)).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Complaint not found")

    row = _hydrate_complaint_row(row)

    import json as _json
    ev_ind = {}
    try:
        ev_ind = _json.loads(row.get("evidence_indicators") or "{}")
    except Exception:
        pass

    mitigation = build_mitigation_steps(row.get("threat_type", ""), row.get("risk_level", "Low"))
    severity = build_severity_explanation(
        row.get("risk_level", "Low"),
        int(row.get("risk_score") or 0),
        int(row.get("ai_confidence") or 0),
        row.get("threat_type", ""),
        ev_ind.get("urls", []),
    )
    ioc = extract_ioc(row.get("complaint_text", ""), row.get("suspicious_url", ""))
    timeline = build_complaint_timeline(complaint_id)

    mit_html = "".join(f"<li>{s}</li>" for s in mitigation)
    ioc_html = ""
    if ioc["urls"]:
        ioc_html += f"<p><strong>URLs:</strong> {', '.join(ioc['urls'])}</p>"
    if ioc["domains"]:
        ioc_html += f"<p><strong>Domains:</strong> {', '.join(ioc['domains'])}</p>"
    if ioc["emails"]:
        ioc_html += f"<p><strong>Emails:</strong> {', '.join(ioc['emails'])}</p>"
    if ioc["phones"]:
        ioc_html += f"<p><strong>Phones:</strong> {', '.join(ioc['phones'])}</p>"

    tl_html = "".join(
        f"<tr><td>{e['event']}</td><td>{e['description']}</td><td>{e['actor']}</td><td>{e['created_at']}</td></tr>"
        for e in timeline
    )

    risk_color = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#22c55e"}.get(
        row.get("risk_level", "Low"), "#94a3b8"
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Incident Report — {complaint_id}</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #f8fafc; color: #1e293b; padding: 32px; max-width: 900px; margin: 0 auto; }}
  h1 {{ color: #0f172a; }} h2 {{ color: #1e40af; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  .badge {{ display: inline-block; padding: 4px 12px; border-radius: 20px; font-weight: 700; color: white; background: {risk_color}; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px 12px; text-align: left; font-size: 13px; }}
  th {{ background: #f1f5f9; }} ol {{ padding-left: 20px; }} li {{ margin-bottom: 4px; }}
  .meta {{ background: #f1f5f9; border-radius: 8px; padding: 16px; margin-bottom: 20px; }}
  .footer {{ color: #94a3b8; font-size: 12px; margin-top: 32px; border-top: 1px solid #e2e8f0; padding-top: 12px; }}
</style>
</head>
<body>
<h1>Rakshak AI — Incident Report</h1>
<div class="meta">
  <p><strong>Complaint ID:</strong> {complaint_id}</p>
  <p><strong>Risk Level:</strong> <span class="badge">{row.get('risk_level', 'Unknown')}</span></p>
  <p><strong>Risk Score:</strong> {row.get('risk_score', 0)} / 100</p>
  <p><strong>Threat Type:</strong> {row.get('threat_type', 'Unknown')}</p>
  <p><strong>AI Confidence:</strong> {row.get('ai_confidence', 0)}%</p>
  <p><strong>Attack Channel:</strong> {row.get('attack_channel', 'Unknown')}</p>
  <p><strong>Status:</strong> {row.get('status', 'Unknown')}</p>
  <p><strong>Category:</strong> {row.get('category', 'Unknown')}</p>
  <p><strong>Reported At:</strong> {row.get('created_at', '')}</p>
  <p><strong>Evidence:</strong> {row.get('evidence_name') or 'None attached'}</p>
</div>

<h2>Severity Explanation</h2>
<p>{severity['summary']}</p>
<p><em>Score band: {severity['score_band']} · {severity['note']}</em></p>

<h2>Indicators of Compromise (IOC)</h2>
{ioc_html if ioc_html else '<p>No IOCs extracted.</p>'}

<h2>Mitigation Steps</h2>
<ol>{mit_html}</ol>

<h2>Case Timeline</h2>
<table><thead><tr><th>Event</th><th>Description</th><th>Actor</th><th>Time</th></tr></thead>
<tbody>{tl_html}</tbody></table>

<div class="footer">
  Generated by Rakshak AI · {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · Accessed by {actor['full_name']} ({actor['role']})
  <br>CONFIDENTIAL — For internal use only. Do not distribute.
</div>
</body></html>"""

    write_audit(
        actor["id"], actor["full_name"], actor["role"],
        "REPORT_EXPORTED", "complaint", complaint_id,
        details="HTML incident report generated",
    )

    from fastapi.responses import HTMLResponse
    return HTMLResponse(content=html, status_code=200)
