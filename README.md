# SecureLens AI v4.0.0


## v4.0.0 — Complete deployment and release engineering upgrade

This release consolidates the existing scanning, AI explanation, false-positive review, vulnerability intelligence, remediation, SLA, scan comparison, regression policy, CI gate, and export workflows into a deployment-ready package. It adds a containerised deployment path, persistent database storage, non-root backend execution, Nginx reverse proxying, health/readiness probes, release metadata, and automated backend/frontend quality checks.

### Fastest run: Docker Compose

Requirements: Docker Desktop (or Docker Engine) with the Compose plugin.

```powershell
Copy-Item .env.docker.example .env.docker
# Edit .env.docker and add your rotated Gemini API key if AI explanations are wanted.
docker compose --env-file .env.docker up --build -d
```

Open `http://localhost:8080`. The frontend proxies `/api` requests to the backend; the SQLite database is stored in the persistent `securelens_data` Docker volume. Check service status with `docker compose ps` and logs with `docker compose logs -f`. Stop with `docker compose --env-file .env.docker down`; this preserves the database volume. To intentionally remove stored scan data too, use `docker compose down -v`.

For internet-facing deployments, put the application behind a trusted HTTPS reverse proxy, restrict network access to the backend, configure `FRONTEND_ORIGIN` to the exact public frontend origin, use a managed database where appropriate, and store secrets in the hosting platform's secret manager. The bundled Compose file is a practical single-instance deployment baseline, not a substitute for an organisation's production security review.

### Local development (Windows PowerShell)

Backend (terminal 1):

```powershell
cd backend
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --reload --port 8000
```

Frontend (terminal 2):

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL (normally `http://localhost:5173`). Preserve your existing `.env` and database when upgrading an existing local installation.

### Health and release endpoints

- `GET /api/health` — liveness check.
- `GET /api/health/ready` — readiness check including a database connectivity probe.
- `GET /api/version` — machine-readable release metadata.
- `GET /docs` — interactive API documentation (disable or restrict this route in hardened production deployments if required).

### Verification

Run `pytest -q` from `backend` to execute backend regression tests. The GitHub Actions workflow at `.github/workflows/quality.yml` runs backend tests/compilation and a frontend production build on pushes and pull requests. The frontend build was not verified in the authoring environment because npm dependency installation did not finish; CI or a local `npm install && npm run build` is required to confirm it.

---

A defensive source-code security assessment tool for projects you own or are authorised to assess. Uploaded archives are inspected as source files and are never executed.

## v3.2.0 — Archive and API hardening

- Uses one hardened ZIP extraction path for uploaded archives and public GitHub repository archives.
- Rejects path traversal, absolute and Windows drive paths, NTFS alternate-stream paths, symbolic links, and special files.
- Enforces limits of 5,000 archive entries, 1 MB per extracted file, and 100 MB total expanded content.
- Adds browser security response headers and validates the configured upload-size range.
- Fixes the health endpoint release version so it matches the API and UI release metadata.
- No database migration is required. Preserve your existing `.env` and `backend/securelens.db` during upgrades.

## v3.1.0 — Complete security review workflow

- Added cautious false-positive assessment using transparent metadata signals, with optional Gemini review when configured. Findings are never automatically dismissed.
- Gemini explanation and review requests now fall back to local defensive guidance when the provider is unavailable, rate-limited, or not configured.
- Added clear provider/source indicators and kept source code and raw secret values out of AI requests.
- Preserved scan comparison, regression gates, GitHub Actions integration, vulnerability correlations, risk prioritisation, remediation plans, SLA tracking, SARIF/CSV/JUnit exports, and executive scorecards.
- No database migration is required. Existing `.env` and `backend/securelens.db` remain local and must be preserved during upgrades.

## v3.0.0 — Executive security scorecard

- Build a scan-specific posture snapshot at `GET /api/scans/{scan_id}/scorecard`.
- See the stored risk score translated into a simple posture indicator, plus open/fixed/false-positive counts, severity distribution, and OWASP mapping coverage.
- Review concise recommendations derived from the current scan snapshot.
- No new database tables or migrations are required. Existing `.env` and local database files are not included in the release archive.
- The posture score is `100 - stored risk score`; it is a triage indicator, not a certification, formal risk assessment, or guarantee of security.

## Requirements

- Python 3.11+; Node.js 18+; npm.
- Optional: Semgrep, Gitleaks, and Trivy for additional scanner coverage.
- Optional: Gemini API key for AI explanations.

## Run backend (Windows PowerShell)

```powershell
cd backend
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --reload --port 8000
```

If `.env` already exists, keep it and preserve its database settings and API key. Never commit `.env` or expose API keys. If a key was exposed in a screenshot, chat, repository, or `.env.example`, revoke it in Google AI Studio and create a replacement before continuing.

## Run frontend (second terminal)

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://localhost:5173`).

## Tests

```powershell
cd backend
.venv\Scripts\Activate.ps1
pytest -q
```

## SARIF export

Open a completed scan and select **Export SARIF** beside **Download PDF**. The backend endpoint is `GET /api/scans/{scan_id}/report.sarif`. The generated report uses SARIF 2.1.0. Critical and high findings map to SARIF `error`, medium to `warning`, and low to `note`. The export intentionally excludes raw evidence strings; review the original finding in SecureLens before acting on it.

## CI security gate

Open a completed scan and select **Evaluate CI gate**. The default policy fails when the risk score exceeds 25/100 or when an open critical/high finding remains. You can select a different maximum risk score in the UI.

The JSON endpoint is also available to CI systems:

```text
GET /api/scans/{scan_id}/security-gate?max_risk_score=25&fail_on=critical,high
```

`max_risk_score` must be between 0 and 100. `fail_on` accepts a comma-separated subset of `critical`, `high`, `medium`, and `low`. The endpoint returns HTTP 200 with `passed: true|false` for a valid policy evaluation; CI should inspect the JSON `passed` field and fail the job when it is `false`. Invalid policies return HTTP 422 and an unknown scan returns HTTP 404. Findings marked `fixed` or `false_positive` are excluded; unreviewed findings are treated as open. The gate evaluates the saved scan snapshot and does not rerun scanners or modify triage data.

Example PowerShell request (replace the scan ID and API host):

```powershell
$result = Invoke-RestMethod "http://localhost:8000/api/scans/1/security-gate?max_risk_score=25&fail_on=critical,high"
if (-not $result.passed) { throw "SecureLens policy gate failed" }
```

The gate is a configurable release policy, not a security certification. It only evaluates the findings and risk score recorded by SecureLens.


### JUnit XML export

Use **Export CI JUnit** beside the PDF and SARIF report actions, or call:

```text
GET /api/scans/{scan_id}/security-gate/junit.xml?max_risk_score=25&fail_on=critical,high
```

The endpoint returns a downloadable JUnit XML test suite containing one test case per policy check. Failed checks are represented as JUnit failures, so CI systems that ingest JUnit reports can display the policy result. The XML contains policy metadata and check details, but not raw finding evidence or matched secret values. A valid policy evaluation returns HTTP 200 even when the report contains failures; CI jobs should use the JUnit failure count (or the JSON endpoint's `passed` field) to decide whether to fail. Invalid policies return HTTP 422 and unknown scans return HTTP 404.

## Remediation plan

Open a scan and choose **Build remediation plan**. The plan orders open findings by severity, provides safe remediation and validation steps, and excludes findings already marked fixed or false positive. It does not edit source code or apply automatic fixes. Treat all guidance as a review aid; confirm findings and run regression tests before deployment.

## Security notes

- Only scan repositories you own or are authorised to assess.
- Rotate credentials that may have been committed, even if scanner output redacts values.
- Validate dependency advisories against the deployed dependency tree.
- AI explanations and remediation playbooks are advisory, not a certification of security.
- CVSS values are severity-based estimates, not formal CVSS vector calculations.
- The distributable archive does not include a local scan database. On an existing installation, preserve your own `backend/securelens.db` and `.env` when upgrading.


## Security regression gate (v2.4.0)
Compare a current scan against a baseline and evaluate newly introduced open findings:

`GET /api/scans/regression?baseline_id=1&current_id=2&fail_on=critical,high&max_new_findings=0&max_risk_increase=0`

The response contains a PASS/FAIL decision and policy checks. Findings reviewed as Fixed or False Positive in the current scan are excluded. The comparison fingerprint uses rule, category, and file identity; it is a triage aid, not proof that no regression exists.


## v2.5.0 — Findings CSV export

Each scan now offers an **Export findings CSV** action. The export contains finding metadata and review status, but deliberately excludes raw evidence and reviewer notes. Spreadsheet formula-leading cells are escaped.


## v2.6.0 — CI integration and remediation SLA tracking

- Download a ready-to-customise GitHub Actions workflow from `GET /api/integrations/github-actions.yml`. It manually scans an authorised public GitHub repository (or the current repository on push) through the SecureLens API and enforces the existing CI security gate.
- Configure the repository variable `SECURELENS_API_URL` to the publicly reachable base URL of your SecureLens backend. The workflow uses read-only repository permissions and does not embed API keys.
- View per-scan remediation response targets at `GET /api/scans/{scan_id}/sla`. Defaults are critical: 1 day, high: 7 days, medium: 30 days, low: 90 days. Findings marked fixed or false positive are excluded.
- The scan results page includes an optional SLA status panel; load it to see overdue and on-track open findings.
- SLA dates are calculated from scan creation time and are planning defaults, not contractual commitments. Adjust the policy to your organisation's requirements.

### GitHub Actions setup

1. Deploy SecureLens so the backend is reachable by GitHub-hosted runners.
2. Add a repository variable named `SECURELENS_API_URL`, for example `https://your-securelens-api.example.com` (no trailing slash).
3. Download `securelens-security.yml` from the Integrations action and place it at `.github/workflows/securelens-security.yml`.
4. Run it manually with a public repository URL you own or are authorised to assess, or use the current repository on a push to `main`.
5. The job fails when the default policy detects risk above 25 or an open critical/high finding. Review the policy before relying on it for release decisions.


## v2.8.0 — Explainable risk prioritisation

Open a completed scan and select **Assess priorities** in the results page, or call `GET /api/scans/{scan_id}/prioritization`. The assessment starts from a severity baseline and adds bounded, explainable metadata modifiers for credential/secret patterns, injection-related patterns, vulnerable dependencies, and access/request-boundary patterns. It returns a priority score, band, and score breakdown for each actionable finding. Findings triaged as Fixed or False Positive are excluded.

These scores are workflow estimates only; they do not prove exploitability or business impact and are not formal CVSS calculations. Raw evidence, matched secret values, and reviewer notes are not included in the response. Validate each finding before taking action.


## v2.8.0 CI security policy profiles
The security gate supports `strict`, `balanced`, `development`, and `custom` profiles.
Use `GET /api/security-policies` to inspect the built-in thresholds. Example:

`GET /api/scans/1/security-gate?profile=strict`

Custom thresholds remain supported with `profile=custom&max_risk_score=25&fail_on=critical,high`.
