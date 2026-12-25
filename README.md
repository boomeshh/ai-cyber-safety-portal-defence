# Rakshak AI

[![CI](https://github.com/boomeshh/ai-cyber-safety-portal-defence/actions/workflows/ci.yml/badge.svg)](https://github.com/boomeshh/ai-cyber-safety-portal-defence/actions/workflows/ci.yml)

## Project overview

Rakshak AI is a **Zero-Trust Defence Cyber-Incident & Threat Triage Portal**. It gives citizens, administrators, and cyber emergency response teams a controlled workflow for submitting suspicious content, preserving evidence, classifying threats, scoring risk, and coordinating response.

The platform combines three role-specific React portals with a FastAPI API, Firebase-backed identity, hybrid machine-learning analysis, auditable case management, and evidence storage. Its operating model is:

**Report → Verify → Sanitize → Analyze → Score → Triage → Respond**

Live deployments: [rakshakai.online](https://www.rakshakai.online) · [admin.rakshakai.online](https://admin.rakshakai.online) · [cert.rakshakai.online](https://cert.rakshakai.online)

Research paper: [Zenodo publication](https://zenodo.org/records/24224537)

## System architecture

```mermaid
graph TD
    U[user-frontend<br/>Citizen portal]
    A[admin-frontend<br/>Operations portal]
    C[cert-frontend<br/>CERT portal]
    N[Nginx Alpine<br/>Reverse proxy and static assets]
    API[FastAPI backend<br/>python:3.11-slim<br/>non-root appuser]
    AUTH[Security and auth layer<br/>Firebase Admin JWT verification<br/>html.escape XSS sanitization<br/>Deny-by-default upload allowlist<br/>SHA-256 evidence hashing<br/>AES-256 encryption]
    ML[Hybrid ML risk scoring engine<br/>Rules + TF-IDF + classifier<br/>IOC extraction and campaign signals]
    DB[(Persistent storage<br/>SQLite-only)]
    EV[(Evidence volume)]
    CI[GitHub Actions CI/CD gatekeeper<br/>276 Pytest tests<br/>Matrix frontend builds<br/>Docker Buildx verification]

    U --> N
    A --> N
    C --> N
    N --> API
    API --> AUTH
    AUTH --> ML
    ML --> DB
    AUTH --> EV
    ML --> EV
    CI -. validates .-> API
    CI -. builds .-> N
```

### Request and trust boundaries

All portal traffic enters through the reverse proxy. The API does not trust client-supplied identity, file metadata, HTML, or risk assertions: it verifies Firebase Admin JWTs, applies role checks, sanitizes user-controlled text, validates uploads against an explicit allowlist, hashes evidence, and encrypts protected data before persistence.

TLS termination is required for production and must be provided by a TLS-enabled reverse proxy or hosting platform. The default local Docker Compose deployment serves HTTP and does not itself terminate TLS.

### Triage result framing

In the published held-out benchmark, the standalone ML-only classifier reached **98.10% accuracy** (0.9809 macro F1). The production rule-override hybrid deliberately escalated rule/model disagreements to manual review and reached **33.33% exact-label accuracy** (0.2749 macro F1). The 98.10% result is therefore an ML ablation result, not the exact-label accuracy of the conservative hybrid workflow.

## Repository structure

```text
.
├── .github/
│   └── workflows/
│       └── ci.yml
├── admin-frontend/       # Admin and management React portal
├── backend/              # FastAPI API, ML engine, models, and tests
│   └── tests/            # Backend security and feature tests
├── cert-frontend/        # Cyber emergency response team React portal
├── user-frontend/        # Citizen reporting React portal
├── screenshots/          # Product screenshots
├── docker-compose.yml    # Local backend + user portal orchestration
├── LOCALHOST_SETUP.md    # Local environment notes
└── README.md
```

## Security engineering highlights

- **Zero-trust authentication:** Firebase Admin verifies JWTs server-side; email verification and role-based access controls gate protected workflows.
- **XSS defense:** User-controlled text is escaped with `html.escape` before it is rendered or included in generated reports.
- **Evidence controls:** File uploads use a deny-by-default extension and MIME allowlist, bounded validation, SHA-256 integrity hashing, and authenticated access.
- **Confidentiality:** AES-256-GCM encrypts stored complaint text in SQLite where configured; this repository does not implement encrypted SQLite database files or encrypted evidence files as an out-of-the-box feature.
- **Abuse resistance:** Authentication and sensitive API paths use rate limiting, security headers, and explicit error handling.
- **Accountability:** Administrative actions and security-relevant events are recorded in an audit trail.
- **ML safety:** Hybrid rules and ML signals produce explainable risk prioritization; model retraining is guarded against replacing a model when quality degrades.

## Quickstart

### Local Docker Compose

Requires Docker Desktop with the Compose plugin.

```bash
docker compose up --build
```

Open the user portal at <http://localhost:3000> and the API health endpoint at <http://localhost:8000/>. Admin and CERT are separate manual-development services at <http://localhost:3001> and <http://localhost:3002>. Docker Compose currently starts the backend on host port 8000 and the user portal on host port 3000 only.

Stop the stack with:

```bash
docker compose down
```

Compose persists uploaded evidence in the `rakshak-evidence` named volume.

### Manual development

The following commands run the API and each React portal independently. Use separate terminals.

```powershell
# Backend
cd backend
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

```powershell
# User portal
cd user-frontend
npm install
npm start
```

```powershell
# Admin portal
cd admin-frontend
npm install
npm start
```

```powershell
# CERT portal
cd cert-frontend
npm install
npm start
```

Configure frontend API and Firebase values using the environment variables documented by each portal. Never commit credentials; use `.env.example` as the template.

### Tamil Assistant configuration

The read-only `/tamil-assistant` endpoint is disabled unless `ENABLE_TAMIL_ASSISTANT=1` is set. When enabled, it requires an authenticated user-role session and provides FAQ/reporting guidance only; Admin/CERT roles and IOC/draft modes are denied. Set `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) to enable Gemini responses and optionally set `TAMIL_ASSISTANT_DAILY_QUOTA` (default `100` requests per process-local day).

The assistant never forwards the entered query, IOC values, case details, or personal information to Google AI; it sends only a fixed prompt for the selected topic. When the key is absent, the local quota is exhausted, or Google AI returns a rate-limit, network, or unusable response, deterministic bilingual guidance is returned instead. The daily quota is in-memory and applies per backend process.

## Testing and CI

Run the backend suite locally:

```bash
py -m pytest backend/tests/ -q
```

The CI gatekeeper runs the 276-test backend suite, builds all three frontends through a Node matrix, and verifies container builds with Docker Buildx. Pull requests targeting `main` must pass all required jobs.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Portals | React, React Router, Firebase client SDK |
| Edge | Nginx Alpine reverse proxy and static asset server |
| API | FastAPI, Uvicorn, Python 3.11 |
| Analysis | scikit-learn TF-IDF, Logistic Regression, hybrid rules, IOC extraction |
| Storage | SQLite-only local/database storage; evidence volume |
| Delivery | Docker Compose, GitHub Actions, Docker Buildx |

## API surface

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Health check |
| POST | `/register` | User registration |
| POST | `/login` | User login |
| POST | `/complaints` | Submit a complaint with evidence |
| GET | `/my-complaints/{id}` | Retrieve a user's complaint history |
| GET | `/admin/overview` | Admin dashboard data |
| GET | `/public/awareness` | Public anonymized statistics |
| GET | `/admin/complaints/{id}/report` | Generate an incident report |
| POST | `/tamil-assistant` | Authenticated, read-only Tamil/English/Tanglish guidance (feature-flagged) |
| POST | `/cyber-patrolling/intake` | Admin/CERT CSV or XLSX NCRP IOC intake |
| GET | `/cyber-patrolling/iocs` | List normalized IOC correlation records |
| POST | `/cyber-patrolling/iocs/{ioc_id}/status` | Update an IOC status and audit the change |
| POST/GET | `/complaints/{id}/verification` | Persist or retrieve CERT/Admin verification state |
| GET | `/admin/complaints/{id}/79-3-b-draft` | Download a structured, non-final Section 79(3)(b) draft |

## Contributing

Keep changes scoped, add focused tests for behavior changes, and run the backend test suite before opening a pull request. Security-sensitive changes should include the threat model, affected trust boundary, and validation strategy in the pull request description.

## Research & Citation

Rakshak AI: A Zero-Trust, Containerized Hybrid Machine Learning Framework for Low-Latency Cyber Threat Triage in Defense Environments. [Published on Zenodo](https://zenodo.org/records/24224537).

## License and ownership

Rakshak AI is maintained by [Boomesh](https://github.com/boomeshh). Refer to the repository license and contribution policy for project-specific terms.
