from app.scanner import calculate_risk, scan_files


def test_detects_secret_and_insecure_patterns(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        'API_KEY = "abcdefghijklmnop123456"\n'
        'debug = True\n'
        'result = eval(user_input)\n',
        encoding="utf-8",
    )
    findings, scanned = scan_files(tmp_path)
    assert scanned == 1
    assert {item["rule_id"] for item in findings} >= {"generic-api-key", "debug-enabled", "dynamic-eval"}
    assert "abcdefghijklmnop123456" not in str(findings)
    assert calculate_risk(findings) > 0


def test_ignores_dependency_and_build_folders(tmp_path):
    ignored = tmp_path / "node_modules" / "sample.js"
    ignored.parent.mkdir()
    ignored.write_text("eval(input)", encoding="utf-8")
    findings, scanned = scan_files(tmp_path)
    assert findings == []
    assert scanned == 0


def test_risk_score_is_capped():
    findings = [{"severity": "critical"}] * 10
    assert calculate_risk(findings) == 100


def test_optional_finding_deduplication_merges_tool_names():
    from app.integrations import deduplicate_findings

    findings = [
        {"file": "src/app.js", "line": 4, "title": "Possible issue", "severity": "medium", "tools": ["Semgrep"]},
        {"file": "src/app.js", "line": 4, "title": "Possible issue", "severity": "high", "tools": ["Trivy"]},
    ]
    result = deduplicate_findings(findings)
    assert len(result) == 1
    assert result[0]["severity"] == "high"
    assert result[0]["tools"] == ["Semgrep", "Trivy"]


def test_severity_normalisation():
    from app.integrations import _severity

    assert _severity("CRITICAL") == "critical"
    assert _severity("unknown-value") == "medium"


def test_optional_engines_parse_reports_and_keep_provenance(tmp_path, monkeypatch):
    import json
    from pathlib import Path
    from app import integrations

    monkeypatch.setattr(integrations, "scanner_status", lambda: {
        "semgrep": {"available": True, "path": "semgrep"},
        "gitleaks": {"available": True, "path": "gitleaks"},
        "trivy": {"available": True, "path": "trivy"},
    })

    def fake_run(command, timeout=180):
        tool = Path(command[0]).name
        if tool == "semgrep":
            return json.dumps({"results": [{
                "check_id": "javascript.lang.security.audit.eval-detected",
                "path": "src/app.js", "start": {"line": 7},
                "extra": {"message": "Unsafe eval", "severity": "ERROR", "metadata": {"cwe": ["CWE-95"], "confidence": "HIGH"}},
            }]}), "", 1
        if tool == "gitleaks":
            report = Path(command[command.index("--report-path") + 1])
            report.write_text(json.dumps([{"RuleID": "generic-api-key", "File": "src/config.js", "StartLine": 3}]), encoding="utf-8")
            return "", "", 1
        if tool == "trivy":
            report = Path(command[command.index("--output") + 1])
            report.write_text(json.dumps({"Results": [{
                "Target": "package-lock.json",
                "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-1234", "PkgName": "demo", "Severity": "HIGH", "FixedVersion": "2.0.0"}],
                "Misconfigurations": [], "Secrets": [],
            }]}), encoding="utf-8")
            return "", "", 0
        raise AssertionError(f"Unexpected scanner command: {command}")

    monkeypatch.setattr(integrations, "_run", fake_run)
    findings, engine_info = integrations.run_optional_scanners(tmp_path)
    assert {item["tool"] for item in engine_info["executed"]} == {"Semgrep", "Gitleaks", "Trivy"}
    assert all(item["status"] == "completed" for item in engine_info["executed"])
    assert {item["category"] for item in findings} == {"Static analysis", "Secret detection", "Dependency vulnerability"}
    assert "secret value" in next(item["evidence"] for item in findings if item["category"] == "Secret detection")


def test_ai_prompt_does_not_forward_secret_values():
    from app.ai_assistant import build_explanation_prompt
    prompt = build_explanation_prompt({
        "title": "Hard-coded credential",
        "severity": "critical",
        "evidence": "api_key=SUPER_SECRET_VALUE",
        "recommendation": "Rotate token=ANOTHER_SECRET_VALUE",
        "file": "config.py",
        "line": 8,
    })
    assert "SUPER_SECRET_VALUE" not in prompt
    assert "ANOTHER_SECRET_VALUE" not in prompt
    assert "[REDACTED]" in prompt
    assert "no source code or secret values" in prompt


def test_gemini_interactions_response_is_extracted(monkeypatch):
    from app import ai_assistant

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"steps": [{"type": "model_output", "content": [{"type": "text", "text": "Use parameterized queries."}]}]}

    captured = {}
    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["payload"] = kwargs["json"]
        return FakeResponse()

    monkeypatch.setattr(ai_assistant.requests, "post", fake_post)
    answer = ai_assistant.explain_with_gemini({"title": "SQL injection", "evidence": "generic evidence"}, "test-key")
    assert answer == "Use parameterized queries."
    assert captured["payload"]["store"] is False
    assert captured["payload"]["model"] == "gemini-3.8-flash"


def test_gemini_retries_temporary_network_failures(monkeypatch):
    from requests.exceptions import ConnectionError
    from app import ai_assistant

    calls = {"count": 0}

    class FakeResponse:
        status_code = 200
        headers = {}

        def json(self):
            return {"steps": [{"type": "model_output", "content": [{"type": "text", "text": "Safe fix."}]}]}

    def fake_post(url, **kwargs):
        calls["count"] += 1
        if calls["count"] < 3:
            raise ConnectionError("temporary network failure")
        return FakeResponse()

    monkeypatch.setattr(ai_assistant.requests, "post", fake_post)
    monkeypatch.setattr(ai_assistant.time, "sleep", lambda _seconds: None)
    assert ai_assistant.explain_with_gemini({"title": "Example"}, "test-key") == "Safe fix."
    assert calls["count"] == 3


def test_gemini_http_error_is_classified_without_leaking_body(monkeypatch):
    from app import ai_assistant

    class FakeResponse:
        status_code = 429
        headers = {}

        def json(self):
            return {"error": {"status": "RESOURCE_EXHAUSTED", "message": "private provider detail"}}

    monkeypatch.setattr(ai_assistant.requests, "post", lambda *_args, **_kwargs: FakeResponse())
    try:
        ai_assistant.explain_with_gemini({"title": "Example"}, "test-key")
        assert False, "Expected GeminiAPIError"
    except ai_assistant.GeminiAPIError as exc:
        assert exc.status_code == 429
        assert exc.provider_status == "RESOURCE_EXHAUSTED"
        assert "private provider detail" not in str(exc)


def test_explanation_prompt_handles_invalid_line_and_string_tools():
    from app.ai_assistant import build_explanation_prompt

    prompt = build_explanation_prompt({"line": "not-a-number", "tools": "Semgrep"})
    assert '"line": 1' in prompt
    assert '"detectors": ["Semgrep"]' in prompt


def test_pdf_report_contains_valid_pdf_and_handles_finding_metadata():
    import asyncio
    import json
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from app.main import download_report

    finding = {
        "title": "Outdated dependency",
        "severity": "high",
        "category": "Dependency vulnerability",
        "file": "backend/package-lock.json",
        "line": 1,
        "rule_id": "CVE-2026-12345",
        "cwe": "CWE-400",
        "confidence": "high",
        "tools": ["Trivy"],
        "evidence": "Trivy identified a vulnerable dependency; no exploit payload is included.",
        "recommendation": "Upgrade the affected package to a supported fixed version.",
    }
    row = SimpleNamespace(
        id=7,
        filename="sample-project.zip",
        risk_score=68,
        findings_count=1,
        results_json=json.dumps([finding]),
        created_at=datetime(2026, 12, 12, tzinfo=timezone.utc),
    )

    class Query:
        def filter(self, *_args, **_kwargs):
            return self

        def first(self):
            return row

        def order_by(self, *_args, **_kwargs):
            return self

        def all(self):
            return []

    class Database:
        def query(self, *_args, **_kwargs):
            return Query()

    response = download_report(7, Database())

    async def read_body():
        return b"".join([chunk async for chunk in response.body_iterator])

    body = asyncio.run(read_body())
    assert body.startswith(b"%PDF-")
    assert b"application/pdf" in response.media_type.encode()
    assert "securelens-sample-project-scan-7.pdf" in response.headers["content-disposition"]


def test_pdf_report_returns_404_for_unknown_scan():
    from fastapi import HTTPException
    from app.main import download_report

    class Query:
        def filter(self, *_args, **_kwargs):
            return self

        def first(self):
            return None

    class Database:
        def query(self, *_args, **_kwargs):
            return Query()

    try:
        download_report(999, Database())
        assert False, "Expected a 404 for a missing scan"
    except HTTPException as exc:
        assert exc.status_code == 404


def test_ai_explanation_is_saved_for_scan_finding(monkeypatch):
    from types import SimpleNamespace
    from app import main

    scan = SimpleNamespace(id=12, results_json='[{"title":"Example","severity":"medium"}]')
    stored = []

    class Query:
        def __init__(self, model):
            self.model = model

        def filter(self, *_args, **_kwargs):
            return self

        def first(self):
            return scan if self.model is main.Scan else None

    class Database:
        def query(self, model):
            return Query(model)

        def add(self, item):
            stored.append(item)

        def commit(self):
            pass

    monkeypatch.setattr(main.settings, "gemini_api_key", "test-key")
    monkeypatch.setattr(main, "explain_with_gemini", lambda *_args: "Use a safe, parameterized API.")
    response = main.explain_finding(12, 0, Database())

    assert response["saved"] is True
    assert response["explanation"] == "Use a safe, parameterized API."
    assert len(stored) == 1
    assert stored[0].scan_id == 12
    assert stored[0].finding_index == 0


def test_cross_scan_comparison_classifies_new_resolved_and_unchanged():
    from app.main import compare_finding_sets

    old = [
        {"title": "SQL injection", "rule_id": "sql-injection", "category": "SAST", "file": "src/db.py"},
        {"title": "Old dependency", "rule_id": "old-cve", "category": "Dependency", "file": "package-lock.json"},
    ]
    current = [
        {"title": "SQL injection", "rule_id": "sql-injection", "category": "SAST", "file": "src/db.py"},
        {"title": "New secret", "rule_id": "new-secret", "category": "Secrets", "file": ".env.example"},
    ]
    result = compare_finding_sets(old, current)
    assert result["summary"] == {"new": 1, "resolved": 1, "unchanged": 1}
    assert result["new"][0]["rule_id"] == "new-secret"
    assert result["resolved"][0]["rule_id"] == "old-cve"


def test_finding_fingerprint_normalizes_path_separators():
    from app.main import finding_fingerprint

    left = {"rule_id": "demo-rule", "category": "SAST", "file": r"src\\app.py"}
    right = {"rule_id": "demo-rule", "category": "SAST", "file": "src/app.py"}
    assert finding_fingerprint(left) == finding_fingerprint(right)


def test_triage_status_allowlist_is_restricted():
    from app.main import TRIAGE_STATUSES

    assert TRIAGE_STATUSES == {"open", "false_positive", "fixed"}
    assert "ignored" not in TRIAGE_STATUSES
