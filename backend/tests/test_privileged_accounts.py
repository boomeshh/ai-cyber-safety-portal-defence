import sqlite3

from main import init_db


def test_startup_initialization_does_not_create_privileged_demo_accounts(tmp_path, monkeypatch):
    test_db = tmp_path / "startup.db"
    monkeypatch.setattr("main.DB_NAME", str(test_db))

    init_db()

    conn = sqlite3.connect(test_db)
    privileged = conn.execute(
        "SELECT role FROM users WHERE role IN ('admin', 'cert')"
    ).fetchall()
    conn.close()

    assert privileged == []


def test_bootstrap_accounts_from_environment_are_idempotent(tmp_path, monkeypatch):
    test_db = tmp_path / "bootstrap.db"
    monkeypatch.setattr("main.DB_NAME", str(test_db))
    monkeypatch.setenv("RAKSHAK_BOOTSTRAP_ADMIN_EMAIL", "admin@example.com")
    monkeypatch.setenv("RAKSHAK_BOOTSTRAP_ADMIN_NAME", "Bootstrap Admin")
    monkeypatch.setenv("RAKSHAK_BOOTSTRAP_ADMIN_PASSWORD", "admin-password")
    monkeypatch.setenv("RAKSHAK_BOOTSTRAP_CERT_EMAIL", "cert@example.com")
    monkeypatch.setenv("RAKSHAK_BOOTSTRAP_CERT_NAME", "Bootstrap CERT")
    monkeypatch.setenv("RAKSHAK_BOOTSTRAP_CERT_PASSWORD", "cert-password")

    import main

    main.init_db()
    main.bootstrap_privileged_accounts_from_env()
    main.bootstrap_privileged_accounts_from_env()

    conn = sqlite3.connect(test_db)
    roles = conn.execute(
        "SELECT role, COUNT(*) FROM users WHERE role IN ('admin', 'cert') GROUP BY role"
    ).fetchall()
    conn.close()

    assert sorted(roles) == [("admin", 1), ("cert", 1)]


def test_bootstrap_skips_incomplete_environment(monkeypatch):
    monkeypatch.delenv("RAKSHAK_BOOTSTRAP_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("RAKSHAK_BOOTSTRAP_ADMIN_NAME", raising=False)
    monkeypatch.delenv("RAKSHAK_BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("RAKSHAK_BOOTSTRAP_CERT_EMAIL", raising=False)
    monkeypatch.delenv("RAKSHAK_BOOTSTRAP_CERT_NAME", raising=False)
    monkeypatch.delenv("RAKSHAK_BOOTSTRAP_CERT_PASSWORD", raising=False)

    import main

    main.bootstrap_privileged_accounts_from_env()
