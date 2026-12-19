import json
import csv
import logging
import os
import tempfile
from datetime import datetime, timedelta, timezone
import zipfile
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse, quote
import re
import xml.etree.ElementTree as ET
import requests

from fastapi import FastAPI, UploadFile, File, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, Response
from sqlalchemy.orm import Session
from sqlalchemy import text

from .config import settings
from .database import Base, engine, get_db
from .models import Scan, FindingExplanation, FindingTriage
from .scanner import scan_files, calculate_risk
from .archive_safety import extract_source_archive, UnsafeArchiveError
from .integrations import run_optional_scanners, scanner_status, deduplicate_findings
from .ai_assistant import (GeminiAPIError, explain_with_gemini, build_local_explanation,
                           build_false_positive_assessment, build_false_positive_review_prompt)

logger = logging.getLogger(__name__)

Base.metadata.create_all(bind=engine)
app = FastAPI(
    title="SecureLens AI API", version="4.0.0",
    description="Multi-engine security analysis, regression detection, CI policy evaluation, and JUnit reporting for source projects you own or are authorised to assess. Source code is analysed, never executed.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list({settings.frontend_origin, "http://localhost:5173", "http://127.0.0.1:5173"}),
    allow_credentials=True, allow_methods=["GET", "POST", "PATCH"], allow_headers=["*"]
)

@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-site")
    return response

TRIAGE_STATUSES = {"open", "false_positive", "fixed"}

# Built-in CI policy profiles are deterministic presets; custom thresholds remain supported.
SECURITY_POLICY_PROFILES = {
    "strict": {"label": "Strict", "description": "For production releases and security-sensitive repositories.", "max_risk_score": 10, "fail_on": ["critical", "high", "medium"]},
    "balanced": {"label": "Balanced", "description": "A practical default for continuously maintained projects.", "max_risk_score": 25, "fail_on": ["critical", "high"]},
    "development": {"label": "Development", "description": "For early development; critical findings still block the gate.", "max_risk_score": 50, "fail_on": ["critical"]},
}

def resolve_security_policy(profile: str, max_risk_score: int, fail_on: str) -> tuple[int, set[str], str]:
    name = str(profile or "custom").strip().lower()
    if name == "custom":
        levels = {part.strip().lower() for part in str(fail_on).split(",") if part.strip()}
        return int(max_risk_score), levels, name
    preset = SECURITY_POLICY_PROFILES.get(name)
    if not preset:
        raise ValueError("Unknown policy profile. Choose strict, balanced, development, or custom.")
    return preset["max_risk_score"], set(preset["fail_on"]), name

# Mapping is intentionally conservative: findings without a recognised CWE/rule
# remain "Unmapped" instead of being assigned an unsupported OWASP category.
OWASP_CWE_MAP = {
    "CWE-22": ("A01:2021", "Broken Access Control"),
    "CWE-23": ("A01:2021", "Broken Access Control"),
    "CWE-35": ("A01:2021", "Broken Access Control"),
    "CWE-59": ("A01:2021", "Broken Access Control"),
    "CWE-284": ("A01:2021", "Broken Access Control"),
    "CWE-862": ("A01:2021", "Broken Access Control"),
    "CWE-295": ("A02:2021", "Cryptographic Failures"),
    "CWE-327": ("A02:2021", "Cryptographic Failures"),
    "CWE-328": ("A02:2021", "Cryptographic Failures"),
    "CWE-89": ("A03:2021", "Injection"),
    "CWE-78": ("A03:2021", "Injection"),
    "CWE-95": ("A03:2021", "Injection"),
    "CWE-489": ("A05:2021", "Security Misconfiguration"),
    "CWE-798": ("A07:2021", "Identification and Authentication Failures"),
    "CWE-522": ("A07:2021", "Identification and Authentication Failures"),
    "CWE-502": ("A08:2021", "Software and Data Integrity Failures"),
    "CWE-918": ("A10:2021", "Server-Side Request Forgery"),
}
CVSS_ESTIMATES = {"critical": 9.5, "high": 7.5, "medium": 5.3, "low": 2.5}
OWASP_LABELS = [
    ("A01:2021", "Broken Access Control"),
    ("A02:2021", "Cryptographic Failures"),
    ("A03:2021", "Injection"),
    ("A04:2021", "Insecure Design"),
    ("A05:2021", "Security Misconfiguration"),
    ("A06:2021", "Vulnerable and Outdated Components"),
    ("A07:2021", "Identification and Authentication Failures"),
    ("A08:2021", "Software and Data Integrity Failures"),
    ("A09:2021", "Security Logging and Monitoring Failures"),
    ("A10:2021", "Server-Side Request Forgery"),
]

def enrich_finding(finding: dict) -> dict:
    """Attach explainable OWASP mapping and severity-based CVSS estimate."""
    item = dict(finding)
    cwe = str(item.get("cwe") or "").upper().replace(" ", "")
    mapping = OWASP_CWE_MAP.get(cwe)
    if not mapping:
        rule = str(item.get("rule_id") or "").lower()
        title = str(item.get("title") or "").lower()
        if "trivy" in str(item.get("tools") or "").lower() or "vulnerable dependency" in title or "outdated" in title:
            mapping = ("A06:2021", "Vulnerable and Outdated Components")
    item["owasp_id"] = mapping[0] if mapping else None
    item["owasp_category"] = mapping[1] if mapping else "Unmapped"
    severity = str(item.get("severity") or "medium").lower()
    item["cvss_estimate"] = CVSS_ESTIMATES.get(severity, 5.3)
    item["cvss_estimate_note"] = "Severity-based triage estimate only; not a CVSS vector or formal CVSS assessment. Validate exploitability and impact in context."
    return item

def classify_findings(findings: list) -> dict:
    counts = {code: {"id": code, "name": name, "count": 0} for code, name in OWASP_LABELS}
    unmapped = 0
    for finding in findings:
        item = enrich_finding(finding if isinstance(finding, dict) else {})
        code = item.get("owasp_id")
        if code in counts:
            counts[code]["count"] += 1
        else:
            unmapped += 1
    return {"categories": list(counts.values()), "unmapped": unmapped, "total": len(findings)}

def finding_fingerprint(finding: dict) -> str:
    """Build a stable cross-scan identity without using secret evidence values."""
    import hashlib
    fields = [
        str(finding.get("rule_id") or finding.get("title") or "").strip().lower(),
        str(finding.get("category") or "").strip().lower(),
        re.sub(r"/+", "/", str(finding.get("file") or "").replace("\\", "/").strip().lower()),
    ]
    return hashlib.sha256("|".join(fields).encode("utf-8", "ignore")).hexdigest()

def compare_finding_sets(baseline: list, current: list) -> dict:
    """Compare findings using stable rule/category/path identity."""
    def index(items):
        result = {}
        for item in items:
            if isinstance(item, dict):
                key = finding_fingerprint(item)
                result.setdefault(key, item)
        return result
    before, after = index(baseline), index(current)
    new_keys = after.keys() - before.keys()
    resolved_keys = before.keys() - after.keys()
    common_keys = before.keys() & after.keys()
    return {
        "new": [after[key] for key in sorted(new_keys)],
        "resolved": [before[key] for key in sorted(resolved_keys)],
        "unchanged": [after[key] for key in sorted(common_keys)],
        "summary": {"new": len(new_keys), "resolved": len(resolved_keys), "unchanged": len(common_keys)},
    }



SLA_DAYS = {"critical": 1, "high": 7, "medium": 30, "low": 90}

def build_sla_report(scan_id: int, findings: list, created_at, triage_by_index: dict | None = None) -> dict:
    """Calculate transparent response targets from scan time and finding severity."""
    triage_by_index = triage_by_index or {}
    if created_at is None:
        start = datetime.now(timezone.utc)
    elif created_at.tzinfo is None:
        start = created_at.replace(tzinfo=timezone.utc)
    else:
        start = created_at.astimezone(timezone.utc)
    now = datetime.now(timezone.utc)
    items = []
    for index, finding in enumerate(findings):
        status = str((triage_by_index.get(index) or {}).get("status", "open"))
        if status in {"fixed", "false_positive"}:
            continue
        severity = str(finding.get("severity", "medium")).lower()
        days = SLA_DAYS.get(severity, SLA_DAYS["medium"])
        due = start + timedelta(days=days)
        items.append({
            "finding_index": index, "title": str(finding.get("title", "Security finding"))[:240],
            "severity": severity, "status": status, "file": str(finding.get("file", ""))[:500],
            "line": finding.get("line"), "target_days": days,
            "due_at": due.isoformat(), "state": "overdue" if now > due else "on_track",
            "days_remaining": max(0, (due.date() - now.date()).days),
        })
    items.sort(key=lambda item: (item["state"] != "overdue", SLA_DAYS.get(item["severity"], 30), item["finding_index"]))
    return {
        "scan_id": scan_id, "policy": {"critical": "1 day", "high": "7 days", "medium": "30 days", "low": "90 days"},
        "summary": {"open": len(items), "overdue": sum(x["state"] == "overdue" for x in items),
                    "on_track": sum(x["state"] == "on_track" for x in items)},
        "items": items,
        "disclaimer": "Response targets are configurable planning defaults, not contractual SLAs. Due dates are calculated from scan creation time; validate and adjust them to your organisation's policy.",
    }


def build_vulnerability_correlations(findings: list, triage_by_index: dict | None = None) -> dict:
    """Build a conservative metadata-only relationship graph for open findings."""
    triage_by_index = triage_by_index or {}
    nodes = []
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        status = str((triage_by_index.get(index) or {}).get("status", "open"))
        if status in {"fixed", "false_positive"}:
            continue
        file_path = re.sub(r"\\+", "/", str(finding.get("file") or "").strip()).lower()
        cwe = str(finding.get("cwe") or "").strip().upper()
        title = str(finding.get("title") or "Security finding")[:240]
        nodes.append({
            "finding_index": index, "title": title,
            "severity": str(finding.get("severity") or "medium").lower(),
            "file": str(finding.get("file") or "")[:300],
            "cwe": cwe or None, "status": status,
            "owasp_id": enrich_finding(finding).get("owasp_id"),
            "_file_key": file_path,
        })
    edges = []
    for pos, left in enumerate(nodes):
        for right in nodes[pos + 1:]:
            reasons = []
            if left["_file_key"] and left["_file_key"] == right["_file_key"]:
                reasons.append("same_file")
            if left["cwe"] and left["cwe"] == right["cwe"]:
                reasons.append("same_cwe")
            if left["owasp_id"] and left["owasp_id"] == right["owasp_id"]:
                reasons.append("same_owasp_category")
            if reasons:
                edges.append({"source": left["finding_index"], "target": right["finding_index"], "reasons": reasons})
    for node in nodes:
        node.pop("_file_key", None)
    degree = {node["finding_index"]: 0 for node in nodes}
    for edge in edges:
        degree[edge["source"]] += 1
        degree[edge["target"]] += 1
    related = [node for node in nodes if degree[node["finding_index"]] > 0]
    return {
        "nodes": nodes, "edges": edges,
        "summary": {"open_findings": len(nodes), "related_findings": len(related), "relationships": len(edges), "isolated_findings": len(nodes) - len(related)},
        "method": "Relationships are metadata correlations only: shared file, CWE, or mapped OWASP category. They do not prove a common root cause or exploit chain.",
        "disclaimer": "Review each relationship manually. File paths, CWE identifiers, and OWASP mappings can be incomplete or noisy; this graph is not attack-path analysis.",
    }



def build_security_scorecard(findings: list, risk_score: int, triage_by_index: dict | None = None) -> dict:
    """Create a transparent executive snapshot from one persisted scan."""
    triage_by_index = triage_by_index or {}
    levels = ("critical", "high", "medium", "low")
    counts = {level: 0 for level in levels}
    open_count = fixed_count = false_positive_count = 0
    mapped = unmapped = 0
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        status = str((triage_by_index.get(index) or {}).get("status", "open"))
        if status == "fixed":
            fixed_count += 1
            continue
        if status == "false_positive":
            false_positive_count += 1
            continue
        open_count += 1
        severity = str(finding.get("severity") or "medium").lower()
        if severity not in counts:
            severity = "medium"
        counts[severity] += 1
        if enrich_finding(finding).get("owasp_id"):
            mapped += 1
        else:
            unmapped += 1
    score = max(0, min(100, int(risk_score or 0)))
    if score >= 80:
        band = "critical"
    elif score >= 60:
        band = "high"
    elif score >= 40:
        band = "elevated"
    elif score >= 20:
        band = "guarded"
    else:
        band = "low"
    recommendations = []
    if counts["critical"]:
        recommendations.append("Triage critical findings immediately and verify whether affected assets are exposed.")
    if counts["high"]:
        recommendations.append("Prioritise high-severity findings in the next remediation cycle.")
    if unmapped:
        recommendations.append("Manually review unmapped findings; automated OWASP classification is incomplete.")
    if not open_count:
        recommendations.append("No open findings remain in this scan snapshot; continue routine testing and dependency updates.")
    return {
        "score": 100 - score, "risk_score": score, "risk_band": band,
        "summary": {"total_findings": len([f for f in findings if isinstance(f, dict)]),
                    "open": open_count, "fixed": fixed_count, "false_positive": false_positive_count,
                    "severity": counts, "owasp_mapped": mapped, "owasp_unmapped": unmapped},
        "recommendations": recommendations,
        "method": "Posture score is 100 minus the scanner's stored risk score. Severity and review counts are descriptive; they do not independently validate coverage or exploitability.",
        "disclaimer": "This is a scan-specific triage snapshot, not a certification, formal risk assessment, or guarantee that the project is secure. Results depend on scanner coverage, configuration, and manual review."
    }

def build_github_actions_workflow() -> str:
    """Create a manual GitHub Actions workflow that scans an authorised public repo and enforces the CI gate."""
    return """name: SecureLens Security Scan\non:\n  workflow_dispatch:\n    inputs:\n      repository_url:\n        description: Public GitHub repository URL you own or are authorised to scan\n        required: true\n        type: string\n  push:\n    branches: [main]\npermissions:\n  contents: read\njobs:\n  securelens:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Scan repository with SecureLens\n        id: scan\n        env:\n          API_URL: ${{ vars.SECURELENS_API_URL }}\n          REPOSITORY_URL: ${{ inputs.repository_url }}\n        run: |\n          test -n \"$API_URL\" || { echo \"Set repository variable SECURELENS_API_URL\"; exit 1; }\n          test -n \"$REPOSITORY_URL\" || REPOSITORY_URL=\"https://github.com/${GITHUB_REPOSITORY}\"\n          RESPONSE=$(curl --fail-with-body -sS -X POST \"$API_URL/api/scans/github\" -H 'Content-Type: application/json' -d \"$(jq -n --arg url \"$REPOSITORY_URL\" '{url:$url}')\")\n          SCAN_ID=$(echo \"$RESPONSE\" | jq -r '.id')\n          test \"$SCAN_ID\" != null || { echo \"SecureLens did not return a scan ID\"; exit 1; }\n          echo \"scan_id=$SCAN_ID\" >> \"$GITHUB_OUTPUT\"\n      - name: Enforce SecureLens CI policy\n        env:\n          API_URL: ${{ vars.SECURELENS_API_URL }}\n          SCAN_ID: ${{ steps.scan.outputs.scan_id }}\n        run: |\n          RESULT=$(curl --fail-with-body -sS \"$API_URL/api/scans/$SCAN_ID/security-gate?max_risk_score=25&fail_on=critical,high\")\n          echo \"$RESULT\" | jq .\n          echo \"$RESULT\" | jq -e '.passed == true' >/dev/null\n"""


@app.get("/api/scans/{scan_id}/sla")
def get_scan_sla(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage = {item.finding_index: {"status": item.status} for item in triage_rows}
    return build_sla_report(scan_id, findings, row.created_at, triage)


@app.get("/api/integrations/github-actions.yml")
def download_github_actions_workflow():
    content = build_github_actions_workflow()
    return Response(content=content, media_type="text/yaml", headers={
        "Content-Disposition": 'attachment; filename="securelens-security.yml"'
    })


@app.get("/api/security-policies")
def get_security_policies():
    """List built-in deterministic CI policy profiles."""
    return {"profiles": [{"id": name, **details} for name, details in SECURITY_POLICY_PROFILES.items()] + [
        {"id": "custom", "label": "Custom", "description": "Use the supplied risk threshold and blocking severities.", "max_risk_score": None, "fail_on": None}
    ]}


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SecureLens AI", "version": "4.0.0"}


@app.get("/api/health/ready")
def readiness():
    """Readiness probe: confirms the API can reach its configured database."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception:
        logger.exception("Readiness check failed")
        raise HTTPException(status_code=503, detail="Database is not ready.")
    return {"status": "ready", "service": "SecureLens AI", "version": "4.0.0", "checks": {"database": "ok"}}


@app.get("/api/version")
def version_info():
    return {
        "name": "SecureLens AI",
        "version": "4.0.0",
        "api_version": "4.0.0",
        "supported_python": ">=3.11",
        "source_execution": False,
    }

@app.get("/api/scanner-status")
def get_scanner_status():
    return scanner_status()

@app.post("/api/scans")
async def create_scan(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a ZIP archive of a project you own or are authorised to assess.")
    max_bytes = settings.max_upload_mb * 1024 * 1024
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(413, f"Upload exceeds the {settings.max_upload_mb} MB limit.")
    try:
        with tempfile.TemporaryDirectory(prefix="securelens-") as temp:
            archive_path = Path(temp) / "upload.zip"
            archive_path.write_bytes(data)
            extract_root = Path(temp) / "source"
            extract_source_archive(archive_path, extract_root)
            findings, files_scanned = scan_files(extract_root)
            extra_findings, engine_info = run_optional_scanners(extract_root)
            findings = [enrich_finding(item) for item in deduplicate_findings(findings + extra_findings)]
    except UnsafeArchiveError as exc:
        status_code = 413 if "exceeds" in str(exc).lower() or "too many" in str(exc).lower() else 400
        raise HTTPException(status_code, str(exc))
    except zipfile.BadZipFile:
        raise HTTPException(400, "The uploaded file is not a valid ZIP archive.")
    except (OSError, RuntimeError, zipfile.LargeZipFile):
        raise HTTPException(400, "The archive could not be safely processed.")

    risk = calculate_risk(findings)
    counts = {level: sum(1 for item in findings if item["severity"] == level) for level in ["critical", "high", "medium", "low"]}
    record = Scan(
        filename=os.path.basename(file.filename)[:255], risk_score=risk,
        findings_count=len(findings), critical_count=counts["critical"],
        high_count=counts["high"], results_json=json.dumps(findings),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return {
        "id": record.id, "filename": record.filename, "risk_score": risk,
        "findings_count": len(findings), "severity_counts": counts,
        "files_scanned": files_scanned, "findings": findings, "engines": engine_info, "triage": {}, "created_at": record.created_at,
    }

@app.post("/api/scans/github")
async def create_github_scan(payload: dict, db: Session = Depends(get_db)):
    """Download and scan a public GitHub repository archive; no repository code is executed."""
    repo_url = str(payload.get("url", "")).strip()
    parsed = urlparse(repo_url)
    match = re.fullmatch(r"/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/)?", parsed.path)
    if parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.username or parsed.password or not match or parsed.query or parsed.fragment:
        raise HTTPException(400, "Enter a public GitHub repository URL such as https://github.com/owner/repository.")
    owner, repo = match.groups()
    repo = repo.removesuffix(".git")
    if not repo:
        raise HTTPException(400, "Invalid GitHub repository URL.")
    try:
        response = requests.get(f"https://api.github.com/repos/{owner}/{repo}/zipball", headers={"Accept": "application/vnd.github+json", "User-Agent": "SecureLens-AI"}, timeout=20, stream=True, allow_redirects=True)
        if response.url and urlparse(response.url).hostname not in {"api.github.com", "codeload.github.com"}:
            raise HTTPException(400, "GitHub returned an unexpected archive host.")
        if response.status_code == 404:
            raise HTTPException(404, "Repository not found or not publicly accessible.")
        response.raise_for_status()
        max_bytes = settings.max_upload_mb * 1024 * 1024
        chunks, size = [], 0
        for chunk in response.iter_content(64 * 1024):
            size += len(chunk)
            if size > max_bytes:
                raise HTTPException(413, f"Repository archive exceeds the {settings.max_upload_mb} MB limit.")
            chunks.append(chunk)
        data = b"".join(chunks)
    except HTTPException:
        raise
    except requests.RequestException:
        raise HTTPException(502, "Could not retrieve the public GitHub repository archive.")

    try:
        with tempfile.TemporaryDirectory(prefix="securelens-github-") as temp:
            archive_path = Path(temp) / "repository.zip"
            archive_path.write_bytes(data)
            extract_root = Path(temp) / "source"
            extract_source_archive(archive_path, extract_root, strip_root=True)
            findings, files_scanned = scan_files(extract_root)
            extra_findings, engine_info = run_optional_scanners(extract_root)
            findings = [enrich_finding(item) for item in deduplicate_findings(findings + extra_findings)]
    except UnsafeArchiveError as exc:
        status_code = 413 if "exceeds" in str(exc).lower() or "too many" in str(exc).lower() else 400
        raise HTTPException(status_code, str(exc))
    except zipfile.BadZipFile:
        raise HTTPException(400, "GitHub did not return a valid ZIP archive.")
    except (OSError, RuntimeError, zipfile.LargeZipFile):
        raise HTTPException(400, "The repository archive could not be safely processed.")

    risk = calculate_risk(findings)
    counts = {level: sum(1 for item in findings if item["severity"] == level) for level in ["critical", "high", "medium", "low"]}
    filename = f"{owner}/{repo}"[:255]
    record = Scan(filename=filename, risk_score=risk, findings_count=len(findings), critical_count=counts["critical"], high_count=counts["high"], results_json=json.dumps(findings))
    db.add(record); db.commit(); db.refresh(record)
    return {"id": record.id, "filename": filename, "risk_score": risk, "findings_count": len(findings), "severity_counts": counts,
            "files_scanned": files_scanned, "findings": findings, "engines": engine_info, "triage": {}, "created_at": record.created_at}


@app.get("/api/scans")
def list_scans(db: Session = Depends(get_db)):
    rows = db.query(Scan).order_by(Scan.id.desc()).limit(50).all()
    return [
        {"id": row.id, "filename": row.filename, "risk_score": row.risk_score,
         "findings_count": row.findings_count, "critical_count": row.critical_count,
         "high_count": row.high_count, "created_at": row.created_at}
        for row in rows
    ]

@app.get("/api/analytics/overview")
def analytics_overview(db: Session = Depends(get_db)):
    """Return trend and OWASP intelligence from persisted scan snapshots."""
    rows = db.query(Scan).order_by(Scan.created_at.asc(), Scan.id.asc()).all()
    trend = []
    severity_totals = {level: 0 for level in ("critical", "high", "medium", "low")}
    latest_findings = []
    for row in rows:
        try:
            findings = json.loads(row.results_json or "[]")
            if not isinstance(findings, list):
                findings = []
        except (TypeError, ValueError):
            findings = []
        counts = {level: sum(1 for f in findings if isinstance(f, dict) and str(f.get("severity", "medium")).lower() == level) for level in severity_totals}
        for level, count in counts.items():
            severity_totals[level] += count
        trend.append({"scan_id": row.id, "filename": row.filename, "created_at": row.created_at, "risk_score": row.risk_score, "findings_count": len(findings), "severity_counts": counts})
        latest_findings = findings
    trend = trend[-12:]
    return {
        "scan_count": len(rows),
        "severity_snapshot_totals": severity_totals,
        "trend": trend,
        "latest_scan": ({"id": rows[-1].id, "filename": rows[-1].filename, "risk_score": rows[-1].risk_score} if rows else None),
        "owasp": classify_findings(latest_findings),
        "cvss_estimate_disclaimer": "CVSS values shown on findings are severity-based estimates only, not formal CVSS v3.1 scores.",
    }

@app.get("/api/scans/{scan_id}/intelligence")
def scan_intelligence(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    enriched = [enrich_finding(item) for item in findings if isinstance(item, dict)]
    return {"scan_id": scan_id, "owasp": classify_findings(enriched), "findings": enriched,
            "cvss_estimate_disclaimer": "CVSS values shown are severity-based estimates only, not formal CVSS v3.1 scores."}


REMEDIATION_PLAYBOOK = {
    "injection": {
        "action": "Remove dynamic query or command construction. Use parameterized queries or safe APIs, validate input at the boundary, and avoid evaluating user-controlled strings.",
        "validation": "Add negative tests with quotes, delimiters, and unexpected input; verify data is treated as data and no command/query structure changes.",
        "effort": "medium",
    },
    "secret": {
        "action": "Revoke and rotate the exposed credential, remove it from source and repository history where appropriate, then load the replacement from environment variables or a secrets manager.",
        "validation": "Confirm the old credential is rejected, scan current files and repository history, and verify secret values are not present in logs or client bundles.",
        "effort": "medium",
    },
    "dependency": {
        "action": "Identify whether the affected package is direct or transitive, upgrade to a supported patched release, regenerate the lockfile, and review breaking changes before deployment.",
        "validation": "Run the package manager audit and the relevant test suite; confirm the resolved dependency tree contains the patched version.",
        "effort": "low",
    },
    "access": {
        "action": "Enforce server-side authorization for every sensitive operation. Deny by default and verify that the authenticated user owns or is permitted to access the requested resource.",
        "validation": "Add tests for unauthenticated, unauthorized, cross-account, and permitted access paths.",
        "effort": "high",
    },
    "crypto": {
        "action": "Replace weak or obsolete cryptographic algorithms and configurations with currently supported, vetted primitives. Use secure defaults and managed key storage.",
        "validation": "Inspect algorithm and key configuration, add compatibility tests, and confirm sensitive data uses the approved cryptographic configuration.",
        "effort": "medium",
    },
    "generic": {
        "action": "Inspect the reported location and confirm whether the pattern is executable and reachable. Apply the scanner recommendation only after verifying the actual data flow and runtime context.",
        "validation": "Add a focused regression test for the suspected behavior and rerun the relevant scanner after the change.",
        "effort": "medium",
    },
}


def remediation_for_finding(finding: dict) -> dict:
    title = str(finding.get("title") or "").lower()
    category = str(finding.get("category") or "").lower()
    cwe = str(finding.get("cwe") or "").lower()
    tools = " ".join(str(x) for x in (finding.get("tools") or [])).lower()
    text = " ".join((title, category, cwe, tools, str(finding.get("recommendation") or "").lower()))
    if any(term in text for term in ("secret", "credential", "password", "api key", "token")) or cwe in {"cwe-798", "cwe-522"}:
        key = "secret"
    elif any(term in text for term in ("dependency", "package", "vulnerable component", "outdated")) or "trivy" in tools:
        key = "dependency"
    elif any(term in text for term in ("sql injection", "command injection", "cross-site scripting", "eval", "injection")) or cwe in {"cwe-89", "cwe-78", "cwe-79", "cwe-95"}:
        key = "injection"
    elif any(term in text for term in ("access control", "authorization", "idor", "path traversal")) or cwe in {"cwe-22", "cwe-284", "cwe-862"}:
        key = "access"
    elif any(term in text for term in ("cryptographic", "weak hash", "weak cipher", "tls")) or cwe in {"cwe-327", "cwe-328", "cwe-295"}:
        key = "crypto"
    else:
        key = "generic"
    playbook = REMEDIATION_PLAYBOOK[key]
    return {"action": playbook["action"], "validation": playbook["validation"], "effort": playbook["effort"], "playbook": key}


def build_remediation_plan(findings: list, triage_by_index: dict | None = None) -> dict:
    triage_by_index = triage_by_index or {}
    severity_weight = {"critical": 100, "high": 75, "medium": 45, "low": 20}
    tasks = []
    excluded = {"fixed": 0, "false_positive": 0}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        status = triage_by_index.get(index, {}).get("status", "open")
        if status in excluded:
            excluded[status] += 1
            continue
        severity = str(finding.get("severity") or "medium").lower()
        severity = severity if severity in severity_weight else "medium"
        recipe = remediation_for_finding(finding)
        tasks.append({
            "finding_index": index,
            "title": str(finding.get("title") or "Security finding")[:240],
            "severity": severity,
            "priority_score": severity_weight[severity],
            "file": str(finding.get("file") or "")[:300],
            "line": finding.get("line"),
            "status": status if status in TRIAGE_STATUSES else "open",
            **recipe,
        })
    tasks.sort(key=lambda item: (-item["priority_score"], item["file"].lower(), item["finding_index"]))
    for position, task in enumerate(tasks, 1):
        task["order"] = position
    return {
        "tasks": tasks,
        "summary": {
            "actionable": len(tasks),
            "critical": sum(t["severity"] == "critical" for t in tasks),
            "high": sum(t["severity"] == "high" for t in tasks),
            "medium": sum(t["severity"] == "medium" for t in tasks),
            "low": sum(t["severity"] == "low" for t in tasks),
            "excluded_fixed": excluded["fixed"],
            "excluded_false_positive": excluded["false_positive"],
        },
        "disclaimer": "This is a deterministic prioritisation and remediation checklist, not an automatic code fix. Confirm each finding in context and run tests before deployment.",
    }


def build_priority_assessment(findings: list, triage_by_index: dict | None = None) -> dict:
    """Rank open findings with explainable, heuristic context modifiers.

    The score is a workflow aid, not exploitability proof or a formal risk model.
    It uses only bounded finding metadata and never returns raw evidence/secret values.
    """
    triage_by_index = triage_by_index or {}
    severity_base = {"critical": 80, "high": 65, "medium": 40, "low": 15}
    tasks = []
    excluded = {"fixed": 0, "false_positive": 0}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        status = str((triage_by_index.get(index) or {}).get("status", "open"))
        if status in excluded:
            excluded[status] += 1
            continue
        severity = str(finding.get("severity") or "medium").lower()
        severity = severity if severity in severity_base else "medium"
        metadata = " ".join(str(finding.get(key) or "") for key in ("title", "category", "cwe", "rule_id", "owasp_category", "recommendation")).lower()
        modifiers = []
        if any(term in metadata for term in ("secret", "credential", "password", "api key", "token", "cwe-798")):
            modifiers.append({"factor": "Credential or secret exposure pattern", "points": 12})
        if any(term in metadata for term in ("injection", "sql", "command execution", "cwe-89", "cwe-78", "cwe-95")):
            modifiers.append({"factor": "Injection-related pattern", "points": 10})
        if any(term in metadata for term in ("vulnerable depend", "outdated component", "trivy", "package")):
            modifiers.append({"factor": "Dependency vulnerability pattern", "points": 8})
        if any(term in metadata for term in ("ssrf", "server-side request forgery", "cwe-918", "broken access", "cwe-22", "cwe-862")):
            modifiers.append({"factor": "Access or request-boundary pattern", "points": 8})
        score = min(100, severity_base[severity] + sum(item["points"] for item in modifiers))
        band = "urgent" if score >= 90 else "high" if score >= 70 else "moderate" if score >= 40 else "routine"
        tasks.append({
            "finding_index": index,
            "title": str(finding.get("title") or "Security finding")[:240],
            "severity": severity,
            "priority_score": score,
            "priority_band": band,
            "file": str(finding.get("file") or "")[:300],
            "line": finding.get("line"),
            "status": status if status in TRIAGE_STATUSES else "open",
            "score_basis": {"severity_base": severity_base[severity], "context_modifiers": modifiers},
        })
    tasks.sort(key=lambda item: (-item["priority_score"], item["finding_index"]))
    for order, task in enumerate(tasks, 1):
        task["order"] = order
    return {
        "tasks": tasks,
        "summary": {
            "actionable": len(tasks),
            "urgent": sum(x["priority_band"] == "urgent" for x in tasks),
            "high": sum(x["priority_band"] == "high" for x in tasks),
            "moderate": sum(x["priority_band"] == "moderate" for x in tasks),
            "routine": sum(x["priority_band"] == "routine" for x in tasks),
            "excluded_fixed": excluded["fixed"],
            "excluded_false_positive": excluded["false_positive"],
        },
        "disclaimer": "Priority scores are transparent heuristic workflow estimates based on severity and metadata patterns. They do not establish exploitability, business impact, or a formal CVSS score. Validate findings in context; no source code or raw secret evidence is included.",
    }


@app.get("/api/scans/{scan_id}/prioritization")
def get_scan_prioritization(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage_by_index = {item.finding_index: {"status": item.status} for item in triage_rows}
    return {"scan_id": scan_id, "filename": row.filename, **build_priority_assessment(findings if isinstance(findings, list) else [], triage_by_index)}


@app.get("/api/scans/{scan_id}/correlations")
def get_scan_correlations(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage = {item.finding_index: {"status": item.status} for item in triage_rows}
    result = build_vulnerability_correlations(findings if isinstance(findings, list) else [], triage)
    return {"scan_id": scan_id, "filename": row.filename, **result}


@app.get("/api/scans/{scan_id}/scorecard")
def get_scan_scorecard(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    if not isinstance(findings, list):
        findings = []
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage = {item.finding_index: {"status": item.status} for item in triage_rows}
    return {"scan_id": scan_id, "filename": row.filename, "created_at": row.created_at,
            **build_security_scorecard(findings, row.risk_score, triage)}


@app.get("/api/scans/{scan_id}/remediation-plan")
def get_remediation_plan(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage_by_index = {item.finding_index: {"status": item.status, "note": item.note} for item in triage_rows}
    plan = build_remediation_plan(findings if isinstance(findings, list) else [], triage_by_index)
    return {"scan_id": scan_id, "filename": row.filename, **plan}


@app.get("/api/ai/status")
def get_ai_status():
    return {
        "available": bool(settings.gemini_api_key),
        "fallback_available": True,
        "provider": "Gemini",
        "model": os.getenv("GEMINI_MODEL", "gemini-3.8-flash"),
    }


@app.post("/api/scans/{scan_id}/findings/{finding_index}/explain")
def explain_finding(scan_id: int, finding_index: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    if not isinstance(findings, list) or finding_index < 0 or finding_index >= len(findings):
        raise HTTPException(404, "Finding not found.")

    finding = findings[finding_index]
    model = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
    source = "gemini"
    try:
        if not settings.gemini_api_key:
            raise GeminiAPIError(401, "MISSING_API_KEY")
        explanation = explain_with_gemini(finding, settings.gemini_api_key, model)
    except (requests.RequestException, GeminiAPIError, RuntimeError) as exc:
        # Provider outages must not break the review workflow. Fall back to bounded,
        # deterministic guidance and never log credentials or provider response bodies.
        status = getattr(exc, "status_code", None)
        logger.warning("Gemini explanation unavailable; using local fallback (%s).", status or type(exc).__name__)
        explanation = build_local_explanation(finding)
        model = "SecureLens local guidance"
        source = "local_fallback"

    saved = db.query(FindingExplanation).filter(
        FindingExplanation.scan_id == scan_id,
        FindingExplanation.finding_index == finding_index,
    ).first()
    if saved:
        saved.explanation = explanation
        saved.model = model
    else:
        db.add(FindingExplanation(
            scan_id=scan_id, finding_index=finding_index, model=model, explanation=explanation,
        ))
    db.commit()
    return {
        "scan_id": scan_id, "finding_index": finding_index, "model": model,
        "source": source, "explanation": explanation, "saved": True,
        "disclaimer": "AI-generated or local guidance is advisory. Validate findings and fixes with a qualified reviewer and tests.",
    }


@app.post("/api/scans/{scan_id}/findings/{finding_index}/assess")
def assess_finding(scan_id: int, finding_index: int, db: Session = Depends(get_db)):
    """Return a cautious false-positive review with local fallback during AI outages."""
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    if not isinstance(findings, list) or finding_index < 0 or finding_index >= len(findings):
        raise HTTPException(404, "Finding not found.")

    finding = findings[finding_index]
    assessment = build_false_positive_assessment(finding)
    review = None
    source = "local_heuristic"
    model = None
    if settings.gemini_api_key:
        try:
            review = explain_with_gemini(
                finding, settings.gemini_api_key,
                os.getenv("GEMINI_MODEL", "gemini-3.8-flash"),
                prompt_override=build_false_positive_review_prompt(finding),
            )
            source = "gemini_with_heuristic"
            model = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
        except (requests.RequestException, GeminiAPIError, RuntimeError) as exc:
            logger.warning("Gemini false-positive review unavailable; using local heuristic (%s).", getattr(exc, "status_code", None) or type(exc).__name__)
    return {
        "scan_id": scan_id, "finding_index": finding_index,
        "assessment": assessment, "ai_review": review,
        "source": source, "model": model,
        "disclaimer": "This is a triage aid, not a probability or proof of exploitability. Never auto-dismiss a finding; verify it manually and record the review decision.",
    }


@app.get("/api/scans/{scan_id}/explanations")
def get_scan_explanations(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    entries = db.query(FindingExplanation).filter(
        FindingExplanation.scan_id == scan_id
    ).order_by(FindingExplanation.finding_index.asc()).all()
    return [{
        "finding_index": item.finding_index, "model": item.model,
        "explanation": item.explanation, "created_at": item.created_at,
    } for item in entries]


@app.patch("/api/scans/{scan_id}/findings/{finding_index}/triage")
def update_finding_triage(scan_id: int, finding_index: int, payload: dict, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    if finding_index < 0 or finding_index >= len(findings):
        raise HTTPException(404, "Finding not found.")
    status = str(payload.get("status", "open")).strip().lower()
    if status not in TRIAGE_STATUSES:
        raise HTTPException(422, "Status must be open, false_positive, or fixed.")
    note = str(payload.get("note") or "").strip()
    if len(note) > 500:
        raise HTTPException(422, "Triage note must be 500 characters or fewer.")
    item = db.query(FindingTriage).filter(
        FindingTriage.scan_id == scan_id, FindingTriage.finding_index == finding_index
    ).first()
    if item:
        item.status, item.note = status, note
    else:
        item = FindingTriage(scan_id=scan_id, finding_index=finding_index, status=status, note=note)
        db.add(item)
    db.commit()
    db.refresh(item)
    return {"scan_id": scan_id, "finding_index": finding_index, "status": item.status, "note": item.note, "updated_at": item.updated_at}


@app.get("/api/scans/{scan_id}/triage")
def get_scan_triage(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    items = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    return [{"finding_index": item.finding_index, "status": item.status, "note": item.note, "updated_at": item.updated_at} for item in items]



def evaluate_security_gate(findings: list, risk_score: int, triage_by_index: dict | None = None,
                           max_risk_score: int = 25, fail_on: set | None = None) -> dict:
    """Evaluate a deterministic CI policy without modifying scan or triage data."""
    triage_by_index = triage_by_index or {}
    fail_on = {str(level).strip().lower() for level in (fail_on or {"critical", "high"})}
    severity_order = ("critical", "high", "medium", "low")
    blocking = []
    ignored = {"fixed": 0, "false_positive": 0}
    considered = 0
    severity_counts = {level: 0 for level in severity_order}

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        triage = triage_by_index.get(index) or {}
        status = str(triage.get("status") or "open").lower()
        if status in ignored:
            ignored[status] += 1
            continue
        considered += 1
        severity = str(finding.get("severity") or "medium").lower()
        if severity in severity_counts:
            severity_counts[severity] += 1
        if severity in fail_on:
            blocking.append({
                "finding_index": index,
                "title": str(finding.get("title") or "Security finding")[:180],
                "severity": severity,
                "file": str(finding.get("file") or "")[:240],
                "line": finding.get("line") if isinstance(finding.get("line"), int) else None,
                "rule_id": str(finding.get("rule_id") or finding.get("cwe") or "")[:120],
            })

    risk_passed = int(risk_score) <= int(max_risk_score)
    severity_passed = not blocking
    checks = [
        {"id": "max_risk_score", "passed": risk_passed, "actual": int(risk_score), "threshold": int(max_risk_score),
         "message": "Risk score is within the configured limit." if risk_passed else "Risk score exceeds the configured limit."},
        {"id": "severity_policy", "passed": severity_passed, "fail_on": [x for x in severity_order if x in fail_on],
         "blocking_findings": len(blocking),
         "message": "No open findings match the blocking severities." if severity_passed else "Open findings match one or more blocking severities."},
    ]
    failed = [item["id"] for item in checks if not item["passed"]]
    return {
        "passed": not failed, "decision": "pass" if not failed else "fail",
        "policy": {"max_risk_score": int(max_risk_score), "fail_on": [x for x in severity_order if x in fail_on]},
        "checks": checks, "failed_checks": failed,
        "summary": {"findings_considered": considered, "blocking_findings": len(blocking),
                    "severity_counts": severity_counts, "excluded_fixed": ignored["fixed"],
                    "excluded_false_positive": ignored["false_positive"]},
        "blocking_findings": blocking,
        "disclaimer": "A passing gate reflects only this configured policy and scanner output; it is not proof that the project is secure.",
    }

@app.get("/api/scans/compare")
def compare_scans(baseline_id: int, current_id: int, db: Session = Depends(get_db)):
    if baseline_id == current_id:
        raise HTTPException(422, "Choose two different scans to compare.")
    baseline = db.query(Scan).filter(Scan.id == baseline_id).first()
    current = db.query(Scan).filter(Scan.id == current_id).first()
    if not baseline or not current:
        raise HTTPException(404, "One or both scans were not found.")
    try:
        before = json.loads(baseline.results_json or "[]")
        after = json.loads(current.results_json or "[]")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    result = compare_finding_sets(before, after)
    result.update({
        "baseline": {"id": baseline.id, "filename": baseline.filename, "risk_score": baseline.risk_score, "created_at": baseline.created_at},
        "current": {"id": current.id, "filename": current.filename, "risk_score": current.risk_score, "created_at": current.created_at},
        "risk_score_change": current.risk_score - baseline.risk_score,
    })
    return result



def evaluate_security_regression(baseline_findings: list, current_findings: list,
                                 baseline_risk: int, current_risk: int,
                                 current_triage: dict | None = None,
                                 fail_on: set | None = None,
                                 max_new_findings: int = 0,
                                 max_risk_increase: int = 0) -> dict:
    """Evaluate newly introduced open findings and risk growth between scans."""
    if not 0 <= int(max_new_findings) <= 10000:
        raise ValueError("max_new_findings must be between 0 and 10000.")
    if not 0 <= int(max_risk_increase) <= 100:
        raise ValueError("max_risk_increase must be between 0 and 100.")
    allowed = {"critical", "high", "medium", "low"}
    levels = set(fail_on or {"critical", "high"})
    if not levels or not levels.issubset(allowed):
        raise ValueError("fail_on must contain critical, high, medium, or low.")

    baseline_keys = {finding_fingerprint(item) for item in baseline_findings if isinstance(item, dict)}
    triage = current_triage or {}
    new_findings = []
    excluded_fixed = 0
    excluded_false_positive = 0
    for index, item in enumerate(current_findings):
        if not isinstance(item, dict) or finding_fingerprint(item) in baseline_keys:
            continue
        status = (triage.get(index) or {}).get("status", "open")
        if status == "fixed":
            excluded_fixed += 1
            continue
        if status == "false_positive":
            excluded_false_positive += 1
            continue
        severity = str(item.get("severity") or "medium").lower()
        new_findings.append({
            "title": str(item.get("title") or "New security finding")[:240],
            "severity": severity if severity in allowed else "medium",
            "file": str(item.get("file") or "")[:300],
            "line": item.get("line") if isinstance(item.get("line"), int) else None,
            "rule_id": str(item.get("rule_id") or "")[:160],
        })

    severity_counts = {level: sum(1 for item in new_findings if item["severity"] == level)
                       for level in ("critical", "high", "medium", "low")}
    blocking = [item for item in new_findings if item["severity"] in levels]
    risk_change = int(current_risk) - int(baseline_risk)
    checks = [
        {"id": "new_findings", "passed": len(new_findings) <= int(max_new_findings),
         "actual": len(new_findings), "threshold": int(max_new_findings),
         "message": "New finding count is within the configured limit." if len(new_findings) <= int(max_new_findings) else "New findings exceed the configured limit."},
        {"id": "blocking_severity", "passed": not blocking, "fail_on": sorted(levels),
         "actual": len(blocking), "message": "No new findings match blocking severities." if not blocking else "New findings match one or more blocking severities."},
        {"id": "risk_increase", "passed": risk_change <= int(max_risk_increase),
         "actual": risk_change, "threshold": int(max_risk_increase),
         "message": "Risk score increase is within the configured limit." if risk_change <= int(max_risk_increase) else "Risk score increase exceeds the configured limit."},
    ]
    failed = [check["id"] for check in checks if not check["passed"]]
    return {
        "passed": not failed, "decision": "pass" if not failed else "fail",
        "policy": {"fail_on": sorted(levels), "max_new_findings": int(max_new_findings),
                   "max_risk_increase": int(max_risk_increase)},
        "checks": checks, "failed_checks": failed,
        "summary": {"new_findings": len(new_findings), "blocking_new_findings": len(blocking),
                    "severity_counts": severity_counts, "risk_score_change": risk_change,
                    "excluded_fixed": excluded_fixed, "excluded_false_positive": excluded_false_positive},
        "new_findings": new_findings,
        "disclaimer": "This regression gate compares scanner snapshots using rule, category, and file identity. It is a triage aid, not proof that no security regression exists.",
    }


@app.get("/api/scans/regression")
def get_security_regression(baseline_id: int, current_id: int,
                            fail_on: str = "critical,high", max_new_findings: int = 0,
                            max_risk_increase: int = 0, db: Session = Depends(get_db)):
    """Evaluate whether a newer scan introduced policy-breaking security regressions."""
    if baseline_id == current_id:
        raise HTTPException(422, "Choose two different scans to evaluate.")
    if not 0 <= max_new_findings <= 10000:
        raise HTTPException(422, "max_new_findings must be between 0 and 10000.")
    if not 0 <= max_risk_increase <= 100:
        raise HTTPException(422, "max_risk_increase must be between 0 and 100.")
    levels = {part.strip().lower() for part in str(fail_on).split(",") if part.strip()}
    if not levels or not levels.issubset({"critical", "high", "medium", "low"}):
        raise HTTPException(422, "fail_on must be a comma-separated list of critical, high, medium, or low.")
    baseline = db.query(Scan).filter(Scan.id == baseline_id).first()
    current = db.query(Scan).filter(Scan.id == current_id).first()
    if not baseline or not current:
        raise HTTPException(404, "One or both scans were not found.")
    try:
        before = json.loads(baseline.results_json or "[]")
        after = json.loads(current.results_json or "[]")
        if not isinstance(before, list) or not isinstance(after, list):
            raise ValueError("Stored findings must be lists.")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == current_id).all()
    triage = {row.finding_index: {"status": row.status, "note": row.note} for row in triage_rows}
    result = evaluate_security_regression(before, after, baseline.risk_score, current.risk_score,
                                          triage, levels, max_new_findings, max_risk_increase)
    result.update({"baseline": {"id": baseline.id, "filename": baseline.filename, "risk_score": baseline.risk_score},
                   "current": {"id": current.id, "filename": current.filename, "risk_score": current.risk_score}})
    return result


@app.get("/api/scans/{scan_id}/security-gate")
def get_security_gate(scan_id: int, max_risk_score: int = 25, fail_on: str = "critical,high",
                      profile: str = "custom", db: Session = Depends(get_db)):
    """Return a CI-friendly pass/fail decision using a named or custom policy."""
    try:
        max_risk_score, levels, profile = resolve_security_policy(profile, max_risk_score, fail_on)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    if not 0 <= max_risk_score <= 100:
        raise HTTPException(422, "max_risk_score must be between 0 and 100.")
    allowed = {"critical", "high", "medium", "low"}
    if not levels or not levels.issubset(allowed):
        raise HTTPException(422, "fail_on must be a comma-separated list of critical, high, medium, or low.")
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
        if not isinstance(findings, list):
            raise ValueError("Stored findings are not a list.")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage = {item.finding_index: {"status": item.status, "note": item.note} for item in triage_rows}
    result = evaluate_security_gate(findings, row.risk_score, triage, max_risk_score, levels)
    result["policy"]["profile"] = profile
    result.update({"scan_id": row.id, "filename": row.filename, "created_at": row.created_at})
    return result


def build_junit_report(gate_result: dict) -> bytes:
    """Render a CI-consumable JUnit XML report without exporting raw evidence."""
    checks = gate_result.get("checks") if isinstance(gate_result.get("checks"), list) else []
    failures = sum(1 for check in checks if not check.get("passed"))
    suite = ET.Element("testsuite", {
        "name": "SecureLens AI security gate",
        "tests": str(len(checks)),
        "failures": str(failures),
        "errors": "0",
        "skipped": "0",
        "time": "0",
    })
    properties = ET.SubElement(suite, "properties")
    policy = gate_result.get("policy") or {}
    for name, value in (
        ("decision", gate_result.get("decision", "unknown")),
        ("scan_id", gate_result.get("scan_id", "")),
        ("max_risk_score", policy.get("max_risk_score", "")),
        ("fail_on", ",".join(policy.get("fail_on") or [])),
    ):
        ET.SubElement(properties, "property", {"name": str(name), "value": str(value)})

    for check in checks:
        check_id = str(check.get("id") or "policy_check")[:100]
        case = ET.SubElement(suite, "testcase", {
            "classname": "securelens.security_gate",
            "name": check_id,
            "time": "0",
        })
        if not check.get("passed"):
            failure = ET.SubElement(case, "failure", {
                "message": str(check.get("message") or "Security policy check failed")[:500],
                "type": "SecurityPolicyFailure",
            })
            failure.text = json.dumps({
                "check": check_id,
                "blocking_findings": check.get("blocking_findings", 0),
                "actual": check.get("actual"),
                "threshold": check.get("threshold"),
                "fail_on": check.get("fail_on"),
            }, ensure_ascii=True)
    return ET.tostring(suite, encoding="utf-8", xml_declaration=True)


@app.get("/api/scans/{scan_id}/security-gate/junit.xml")
def download_security_gate_junit(
    scan_id: int,
    max_risk_score: int = 25,
    fail_on: str = "critical,high",
    profile: str = "custom",
    db: Session = Depends(get_db),
):
    """Download the same read-only CI policy evaluation as JUnit XML."""
    try:
        max_risk_score, levels, profile = resolve_security_policy(profile, max_risk_score, fail_on)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    if not 0 <= max_risk_score <= 100:
        raise HTTPException(422, "max_risk_score must be between 0 and 100.")
    allowed = {"critical", "high", "medium", "low"}
    if not levels or not levels.issubset(allowed):
        raise HTTPException(422, "fail_on must be a comma-separated list of critical, high, medium, or low.")
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        findings = json.loads(row.results_json or "[]")
        if not isinstance(findings, list):
            raise ValueError("Stored findings are not a list.")
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage = {item.finding_index: {"status": item.status, "note": item.note} for item in triage_rows}
    result = evaluate_security_gate(findings, row.risk_score, triage, max_risk_score, levels)
    result["policy"]["profile"] = profile
    result.update({"scan_id": row.id, "filename": row.filename})
    xml_data = build_junit_report(result)
    return Response(
        content=xml_data,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="securelens-scan-{scan_id}-security-gate.xml"'},
    )


def _sarif_rule_id(finding: dict) -> str:
    raw = str(finding.get("rule_id") or finding.get("cwe") or finding.get("category") or "SECURELENS-GENERIC")
    value = re.sub(r"[^A-Za-z0-9_.:-]+", "-", raw.strip())[:120]
    return value or "SECURELENS-GENERIC"


def _sarif_uri(file_value) -> str | None:
    """Return a repository-relative SARIF URI; never emit host absolute paths."""
    raw = str(file_value or "").replace("\\", "/").strip()
    if not raw:
        return None
    raw = re.sub(r"^[A-Za-z]:", "", raw).lstrip("/")
    parts = [part for part in raw.split("/") if part not in ("", ".", "..")] 
    return quote("/".join(parts)[:1000], safe="/-._~:") or None


def build_sarif_report(scan_id: int, filename: str, findings: list, triage_by_index: dict | None = None) -> dict:
    """Create a SARIF 2.1.0 report without exporting raw scanner evidence/secrets."""
    triage_by_index = triage_by_index or {}
    rules = {}
    results = []
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    for index, finding in enumerate(findings if isinstance(findings, list) else []):
        if not isinstance(finding, dict):
            continue
        item = enrich_finding(finding)
        rule_id = _sarif_rule_id(item)
        severity = str(item.get("severity") or "medium").lower()
        level = level_map.get(severity, "warning")
        title = str(item.get("title") or "Security finding")[:240]
        recommendation = str(item.get("recommendation") or "Review this finding in context.")[:1000]
        rules.setdefault(rule_id, {
            "id": rule_id,
            "shortDescription": {"text": title},
            "fullDescription": {"text": recommendation},
            "defaultConfiguration": {"level": level},
            "properties": {"tags": [str(item.get("cwe"))] if item.get("cwe") else []},
        })
        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{title}. Recommended action: {recommendation}"},
            "properties": {
                "securelensSeverity": severity,
                "cvssEstimate": item.get("cvss_estimate"),
                "cwe": item.get("cwe"),
                "owaspId": item.get("owasp_id"),
                "owaspCategory": item.get("owasp_category"),
                "detectors": item.get("tools") if isinstance(item.get("tools"), list) else [],
                "reviewStatus": triage_by_index.get(index, {}).get("status", "open"),
                "findingIndex": index,
            },
        }
        uri = _sarif_uri(item.get("file"))
        if uri:
            location = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
            try:
                line = int(item.get("line") or 1)
            except (TypeError, ValueError):
                line = 1
            if line > 0:
                location["physicalLocation"]["region"] = {"startLine": line}
            result["locations"] = [location]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SecureLens AI",
                "semanticVersion": "2.4.0",
                "rules": list(rules.values()),
            }},
            "automationDetails": {"id": f"securelens/scan/{scan_id}"},
            "properties": {"scanId": scan_id, "project": str(filename)[:255], "findingCount": len(results)},
            "results": results,
        }],
    }


def build_findings_csv(findings: list, triage_by_index: dict | None = None) -> str:
    """Build a spreadsheet-safe findings inventory; intentionally omit evidence and reviewer notes."""
    triage_by_index = triage_by_index or {}
    output = __import__("io").StringIO(newline="")
    columns = ["finding_id", "title", "severity", "cvss_estimate", "cvss_note", "cwe", "owasp_id", "owasp_category", "rule_id", "category", "file", "line", "detectors", "review_status", "recommendation"]
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()

    def safe_cell(value):
        text = "" if value is None else str(value)
        # Prevent spreadsheet formula execution when a CSV is opened in Excel/LibreOffice.
        if text.startswith(("=", "+", "-", "@", "\t", "\r")):
            return "'" + text
        return text

    for index, finding in enumerate(findings if isinstance(findings, list) else []):
        if not isinstance(finding, dict):
            continue
        item = enrich_finding(finding)
        triage = triage_by_index.get(index) or {}
        writer.writerow({
            "finding_id": index,
            "title": safe_cell(item.get("title")),
            "severity": safe_cell(str(item.get("severity") or "unknown").lower()),
            "cvss_estimate": item.get("cvss_estimate"),
            "cvss_note": safe_cell(item.get("cvss_estimate_note")),
            "cwe": safe_cell(item.get("cwe")),
            "owasp_id": safe_cell(item.get("owasp_id")),
            "owasp_category": safe_cell(item.get("owasp_category")),
            "rule_id": safe_cell(item.get("rule_id")),
            "category": safe_cell(item.get("category")),
            "file": safe_cell(_sarif_uri(item.get("file"))),
            "line": item.get("line") or "",
            "detectors": safe_cell(", ".join(str(x) for x in (item.get("tools") or [])[:10])),
            "review_status": safe_cell(triage.get("status", "open")),
            "recommendation": safe_cell(item.get("recommendation")),
        })
    return output.getvalue()


@app.get("/api/scans/{scan_id}/findings.csv")
def download_findings_csv(scan_id: int, db: Session = Depends(get_db)):
    """Download a safe inventory of finding metadata without evidence or secret values."""
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found")
    try:
        findings = json.loads(row.results_json or "[]")
        if not isinstance(findings, list):
            findings = []
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage_by_index = {item.finding_index: {"status": item.status} for item in triage_rows}
    payload = build_findings_csv(findings, triage_by_index).encode("utf-8-sig")
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(row.filename).stem)[:80] or f"scan-{scan_id}"
    return StreamingResponse(
        BytesIO(payload), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="securelens-{safe_name}-findings.csv"'},
    )


@app.get("/api/scans/{scan_id}/report.sarif")
def download_sarif_report(scan_id: int, db: Session = Depends(get_db)):
    """Export a scan in SARIF 2.1.0 for compatible code-scanning tools."""
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found")
    try:
        findings = json.loads(row.results_json or "[]")
        if not isinstance(findings, list):
            findings = []
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")
    triage_rows = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage_by_index = {item.finding_index: {"status": item.status, "note": item.note} for item in triage_rows}
    report = build_sarif_report(scan_id, row.filename, findings, triage_by_index)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(row.filename).stem)[:80] or f"scan-{scan_id}"
    payload = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
    return StreamingResponse(
        BytesIO(payload), media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="securelens-{safe_name}.sarif"'},
    )

@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found")
    findings = [enrich_finding(item) for item in json.loads(row.results_json) if isinstance(item, dict)]
    explanations = db.query(FindingExplanation).filter(
        FindingExplanation.scan_id == scan_id
    ).order_by(FindingExplanation.finding_index.asc()).all()
    triage = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage_by_index = {item.finding_index: {"status": item.status, "note": item.note} for item in triage}
    return {
        "id": row.id, "filename": row.filename, "risk_score": row.risk_score,
        "findings_count": row.findings_count, "findings": findings, "triage": triage_by_index,
        "explanations": [{"finding_index": item.finding_index, "model": item.model, "explanation": item.explanation, "created_at": item.created_at} for item in explanations],
        "severity_counts": {level: sum(1 for f in findings if f["severity"] == level) for level in ["critical", "high", "medium", "low"]},
        "created_at": row.created_at,
    }

@app.get("/api/scans/{scan_id}/report.pdf")
def download_report(scan_id: int, db: Session = Depends(get_db)):
    """Build a detailed, print-friendly PDF report from the persisted scan results."""
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(404, "Scan not found")
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER, TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
        from xml.sax.saxutils import escape
    except ImportError:
        raise HTTPException(503, "PDF reporting is not installed on this server.")

    try:
        findings = json.loads(row.results_json or "[]")
        if not isinstance(findings, list):
            findings = []
    except (TypeError, ValueError):
        raise HTTPException(500, "Stored scan results could not be read.")

    saved_explanations = db.query(FindingExplanation).filter(
        FindingExplanation.scan_id == scan_id
    ).order_by(FindingExplanation.finding_index.asc()).all()
    explanations_by_index = {item.finding_index: item for item in saved_explanations}
    triage_items = db.query(FindingTriage).filter(FindingTriage.scan_id == scan_id).all()
    triage_by_index = {item.finding_index: item for item in triage_items}

    levels = ("critical", "high", "medium", "low")
    counts = {
        level: sum(1 for item in findings if isinstance(item, dict) and str(item.get("severity", "medium")).lower() == level)
        for level in levels
    }
    risk = max(0, min(100, int(row.risk_score or 0)))
    risk_label = "Critical" if risk >= 80 else "High" if risk >= 60 else "Moderate" if risk >= 25 else "Low"
    palette = {
        "critical": colors.HexColor("#B42336"),
        "high": colors.HexColor("#C65D19"),
        "medium": colors.HexColor("#A47712"),
        "low": colors.HexColor("#2672A5"),
    }
    navy = colors.HexColor("#142447")
    muted = colors.HexColor("#64748B")
    border = colors.HexColor("#D9E1EC")
    pale = colors.HexColor("#F4F7FB")

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=17*mm, leftMargin=17*mm,
        topMargin=23*mm, bottomMargin=19*mm,
        title=f"SecureLens AI Security Report - {row.filename}",
        author="SecureLens AI",
        subject=f"Security assessment scan {row.id}",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportSubtitle", parent=styles["Normal"], fontSize=9, leading=13, textColor=muted, alignment=TA_CENTER, spaceAfter=2))
    styles.add(ParagraphStyle(name="SectionTitle", parent=styles["Heading2"], fontSize=14, leading=18, textColor=navy, spaceBefore=8, spaceAfter=7, keepWithNext=True))
    styles.add(ParagraphStyle(name="FindingHeading", parent=styles["Heading3"], fontSize=10, leading=14, textColor=navy, spaceBefore=4, spaceAfter=4))
    styles.add(ParagraphStyle(name="ReportBody", parent=styles["BodyText"], fontSize=8.5, leading=12, textColor=colors.HexColor("#263449"), spaceAfter=3))
    styles.add(ParagraphStyle(name="ReportSmall", parent=styles["BodyText"], fontSize=7.5, leading=10, textColor=muted))
    styles.add(ParagraphStyle(name="KpiValue", parent=styles["BodyText"], fontSize=17, leading=20, textColor=navy, alignment=TA_CENTER))
    styles.add(ParagraphStyle(name="KpiLabel", parent=styles["BodyText"], fontSize=7, leading=9, textColor=muted, alignment=TA_CENTER))
    styles.add(ParagraphStyle(name="WhiteHeader", parent=styles["BodyText"], fontSize=8, leading=10, textColor=colors.white, alignment=TA_LEFT))

    def para(value, style="ReportBody", limit=1800):
        text_value = str(value if value is not None else "n/a")[:limit]
        return Paragraph(escape(text_value).replace("\n", "<br/>"), styles[style])

    def draw_page(canvas, document):
        canvas.saveState()
        width, height = A4
        canvas.setFillColor(navy)
        canvas.rect(0, height - 13*mm, width, 13*mm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(17*mm, height - 8.5*mm, "SECURELENS AI")
        canvas.setFont("Helvetica", 7)
        canvas.drawRightString(width - 17*mm, height - 8.5*mm, "SOURCE CODE SECURITY ASSESSMENT")
        canvas.setStrokeColor(border)
        canvas.line(17*mm, 13*mm, width - 17*mm, 13*mm)
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(17*mm, 8*mm, "Confidential assessment report · Review findings before taking action")
        canvas.drawRightString(width - 17*mm, 8*mm, f"Page {document.page}")
        canvas.restoreState()

    story = [
        Spacer(1, 2*mm),
        Paragraph("Security Assessment Report", styles["Title"]),
        Paragraph("Multi-engine source-code analysis · Automated findings require human validation", styles["ReportSubtitle"]),
        Spacer(1, 6*mm),
        Paragraph("Project overview", styles["SectionTitle"]),
    ]
    generated = row.created_at.isoformat(sep=" ", timespec="seconds") if row.created_at else "Not recorded"
    overview = [
        [para("PROJECT", "ReportSmall"), para("SCAN ID", "ReportSmall"), para("SCAN DATE", "ReportSmall")],
        [para(row.filename, "ReportBody", 255), para(str(row.id)), para(generated, "ReportBody", 80)],
    ]
    overview_table = Table(overview, colWidths=[83*mm, 25*mm, 65*mm])
    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), pale), ("BOX", (0,0), (-1,-1), .6, border),
        ("INNERGRID", (0,0), (-1,-1), .35, border), ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 8), ("RIGHTPADDING", (0,0), (-1,-1), 8),
        ("TOPPADDING", (0,0), (-1,-1), 7), ("BOTTOMPADDING", (0,0), (-1,-1), 7),
    ]))
    story += [overview_table, Spacer(1, 5*mm), Paragraph("Risk and findings summary", styles["SectionTitle"])]

    kpis = [
        [para(str(risk), "KpiValue"), para(str(len(findings)), "KpiValue"), para(str(counts["critical"]), "KpiValue"), para(str(counts["high"]), "KpiValue")],
        [para(f"RISK SCORE · {risk_label.upper()}", "KpiLabel"), para("TOTAL FINDINGS", "KpiLabel"), para("CRITICAL", "KpiLabel"), para("HIGH", "KpiLabel")],
    ]
    kpi_table = Table(kpis, colWidths=[43.25*mm]*4, rowHeights=[11*mm, 8*mm])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), colors.white), ("BOX", (0,0), (-1,-1), .6, border),
        ("INNERGRID", (0,0), (-1,-1), .35, border), ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("TOPPADDING", (0,0), (-1,-1), 3), ("BOTTOMPADDING", (0,0), (-1,-1), 3),
    ]))
    severity_rows = [[para("SEVERITY", "WhiteHeader"), para("FINDINGS", "WhiteHeader")]]
    for level in levels:
        severity_rows.append([para(level.title()), para(str(counts[level]))])
    severity_table = Table(severity_rows, colWidths=[75*mm, 30*mm], hAlign="LEFT")
    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), navy), ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .4, border), ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, pale]),
        ("LEFTPADDING", (0,0), (-1,-1), 7), ("TOPPADDING", (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
    ]))
    story += [kpi_table, Spacer(1, 3*mm), severity_table, Spacer(1, 4*mm),
              para("Risk score is an aggregate prioritisation indicator generated by SecureLens AI; it is not a probability of compromise or a certification." , "ReportSmall")]

    story.append(Paragraph("Detailed findings", styles["SectionTitle"]))
    if not findings:
        story.append(para("No matching patterns were detected by the enabled scanners. A clean automated scan does not prove that the project is secure."))

    for index, finding in enumerate(findings, 1):
        if not isinstance(finding, dict):
            continue
        finding = enrich_finding(finding)
        severity = str(finding.get("severity", "medium")).lower()
        if severity not in levels:
            severity = "medium"
        title = str(finding.get("title") or "Security finding")[:240]
        tools = finding.get("tools") or ([finding.get("tool")] if finding.get("tool") else [])
        if isinstance(tools, str):
            tools = [tools]
        tool_text = ", ".join(str(tool)[:60] for tool in tools[:8]) or "Built-in scanner"
        heading = Table([[Paragraph(escape(f"{index}. {title}"), styles["FindingHeading"]),
                          Paragraph(escape(severity.upper()), ParagraphStyle(name=f"sev{index}", parent=styles["ReportSmall"], textColor=colors.white, alignment=TA_CENTER, fontName="Helvetica-Bold"))]],
                        colWidths=[145*mm, 28*mm])
        heading.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (0,0), pale), ("BACKGROUND", (1,0), (1,0), palette[severity]),
            ("BOX", (0,0), (-1,-1), .5, border), ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
            ("LEFTPADDING", (0,0), (-1,-1), 7), ("RIGHTPADDING", (0,0), (-1,-1), 7),
            ("TOPPADDING", (0,0), (-1,-1), 4), ("BOTTOMPADDING", (0,0), (-1,-1), 4),
        ]))
        story.append(heading)
        triage_item = triage_by_index.get(index - 1)
        triage_status = triage_item.status.replace("_", " ").title() if triage_item else "Open / not triaged"
        story.append(para("Review status: " + triage_status, "ReportSmall", 120))
        if triage_item and triage_item.note:
            story.append(para("Review note: " + triage_item.note, "ReportSmall", 600))
        metadata = (
            f"<b>Location:</b> {escape(str(finding.get('file') or 'unknown'))}:{escape(str(finding.get('line') or 1))}"
            f" &nbsp; <b>Category:</b> {escape(str(finding.get('category') or 'n/a'))}<br/>"
            f"<b>Rule:</b> {escape(str(finding.get('rule_id') or 'n/a'))}"
            f" &nbsp; <b>CWE:</b> {escape(str(finding.get('cwe') or 'n/a'))}"
            f" &nbsp; <b>Confidence:</b> {escape(str(finding.get('confidence') or 'n/a'))}<br/>"
            f"<b>Detected by:</b> {escape(tool_text)}<br/>"
            f"<b>OWASP:</b> {escape(str(finding.get('owasp_id') or 'Unmapped'))} — {escape(str(finding.get('owasp_category') or 'Unmapped'))}"
            f" &nbsp; <b>CVSS estimate:</b> {float(finding.get('cvss_estimate') or 0):.1f}/10 (triage estimate only)"
        )
        story.append(Paragraph(metadata, styles["ReportSmall"]))
        if finding.get("evidence"):
            story.append(para("Evidence: " + str(finding.get("evidence")), "ReportBody", 1200))
        if finding.get("recommendation"):
            story.append(para("Recommended action: " + str(finding.get("recommendation")), "ReportBody", 1200))
        saved_explanation = explanations_by_index.get(index - 1)
        if saved_explanation:
            story.append(para("Saved AI explanation", "FindingHeading", 120))
            story.append(para(saved_explanation.explanation, "ReportBody", 6000))
            story.append(para(f"Generated with {saved_explanation.model}. AI guidance is advisory and requires human validation.", "ReportSmall", 300))
        story.append(Spacer(1, 3*mm))

    story += [Spacer(1, 2*mm), Paragraph("Scope and limitations", styles["SectionTitle"]),
              para("SecureLens AI analyses uploaded source archives and scanner metadata; repository code is not executed. Automated tools may produce false positives and false negatives. Validate each finding in its actual application context, review dependency advisories against vendor guidance, and test changes before deployment."),
              para("This report reflects the findings and any saved AI explanations stored for this scan at the time of generation. AI guidance is advisory and is not a substitute for human security review.", "ReportSmall")]

    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
    buffer.seek(0)
    safe_name = "".join(ch for ch in row.filename.rsplit(".", 1)[0] if ch.isalnum() or ch in "-_ ").strip().replace(" ", "-") or "project"
    return StreamingResponse(buffer, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="securelens-{safe_name}-scan-{row.id}.pdf"'})

