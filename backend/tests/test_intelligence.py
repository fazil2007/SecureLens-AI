from app.main import classify_findings, enrich_finding


def test_sql_injection_maps_to_owasp_injection_and_cvss_estimate():
    result = enrich_finding({"title": "Possible SQL injection", "severity": "high", "cwe": "CWE-89"})
    assert result["owasp_id"] == "A03:2021"
    assert result["owasp_category"] == "Injection"
    assert result["cvss_estimate"] == 7.5
    assert "not a CVSS" in result["cvss_estimate_note"]


def test_secret_maps_to_authentication_failures():
    result = enrich_finding({"title": "Hard-coded password", "severity": "critical", "cwe": "CWE-798"})
    assert result["owasp_id"] == "A07:2021"
    assert result["cvss_estimate"] == 9.5


def test_unmapped_finding_is_not_forced_into_owasp_category():
    result = enrich_finding({"title": "Unknown issue", "severity": "low", "cwe": "CWE-9999"})
    assert result["owasp_id"] is None
    assert result["owasp_category"] == "Unmapped"


def test_owasp_aggregation_counts_known_and_unmapped_findings():
    result = classify_findings([
        {"severity": "high", "cwe": "CWE-89"},
        {"severity": "medium", "cwe": "CWE-78"},
        {"severity": "low", "cwe": "CWE-9999"},
    ])
    injection = next(item for item in result["categories"] if item["id"] == "A03:2021")
    assert injection["count"] == 2
    assert result["unmapped"] == 1
    assert result["total"] == 3


def test_remediation_plan_prioritises_open_findings():
    from app.main import build_remediation_plan
    findings = [
        {"title": "Possible SQL injection", "severity": "high", "cwe": "CWE-89", "file": "api.py"},
        {"title": "Hard-coded API key", "severity": "critical", "cwe": "CWE-798", "file": "config.py"},
        {"title": "Outdated dependency", "severity": "medium", "tools": ["Trivy"], "file": "package-lock.json"},
    ]
    plan = build_remediation_plan(findings)
    assert [task["finding_index"] for task in plan["tasks"]] == [1, 0, 2]
    assert plan["summary"]["actionable"] == 3


def test_remediation_playbook_detects_secrets_and_dependencies():
    from app.main import remediation_for_finding
    assert remediation_for_finding({"title": "Hard-coded password"})["playbook"] == "secret"
    assert remediation_for_finding({"title": "Vulnerable dependency", "tools": ["Trivy"]})["playbook"] == "dependency"


def test_remediation_plan_excludes_fixed_and_false_positive_findings():
    from app.main import build_remediation_plan
    plan = build_remediation_plan([{"title": "Issue", "severity": "critical"}, {"title": "Other", "severity": "high"}], {0: {"status": "fixed"}, 1: {"status": "false_positive"}})
    assert plan["tasks"] == []
    assert plan["summary"]["excluded_fixed"] == 1
    assert plan["summary"]["excluded_false_positive"] == 1



def test_sarif_report_uses_standard_schema_and_safe_relative_paths():
    from app.main import build_sarif_report
    report = build_sarif_report(7, "demo.zip", [{
        "title": "Possible SQL injection", "severity": "high", "cwe": "CWE-89",
        "rule_id": "semgrep.sql-injection", "file": "C:\\workspace\\src folder\\api.py",
        "line": 12, "evidence": "password=do-not-export", "recommendation": "Use parameters.",
        "tools": ["Semgrep"],
    }])
    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert run["tool"]["driver"]["name"] == "SecureLens AI"
    result = run["results"][0]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "workspace/src%20folder/api.py"
    assert "do-not-export" not in str(report)
    assert result["properties"]["owaspId"] == "A03:2021"


def test_sarif_report_handles_missing_paths_and_invalid_lines():
    from app.main import build_sarif_report
    report = build_sarif_report(1, "demo.zip", [{
        "title": "Unknown issue", "severity": "medium", "line": "not-a-line"
    }])
    result = report["runs"][0]["results"][0]
    assert result["level"] == "warning"
    assert "locations" not in result


def test_sarif_rule_ids_are_stable_and_sanitized():
    from app.main import _sarif_rule_id
    assert _sarif_rule_id({"rule_id": " Semgrep SQL Injection! "}) == "Semgrep-SQL-Injection-"



def test_sarif_download_endpoint_returns_attachment_and_review_status():
    import json
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import app
    from app.database import Base, get_db
    from app.models import Scan, FindingTriage

    test_engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        db = TestSession()
        row = Scan(
            filename="sample-project.zip", risk_score=35, findings_count=1,
            critical_count=0, high_count=1,
            results_json=json.dumps([{"title": "SQL injection", "severity": "high", "cwe": "CWE-89", "file": "src/api.py", "line": 9}]),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        db.add(FindingTriage(scan_id=row.id, finding_index=0, status="fixed", note="Patched"))
        db.commit()
        scan_id = row.id
        db.close()

        with TestClient(app) as client:
            response = client.get(f"/api/scans/{scan_id}/report.sarif")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/sarif+json")
        assert "attachment" in response.headers["content-disposition"]
        result = response.json()["runs"][0]["results"][0]
        assert result["properties"]["reviewStatus"] == "fixed"
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def test_security_gate_fails_on_configured_open_severity_and_risk_score():
    from app.main import evaluate_security_gate
    findings = [
        {"title": "Critical issue", "severity": "critical", "file": "src/a.py", "line": 4},
        {"title": "Medium issue", "severity": "medium", "file": "src/b.py", "line": 8},
    ]
    result = evaluate_security_gate(findings, 62, {}, 50, {"critical", "high"})
    assert result["passed"] is False
    assert result["decision"] == "fail"
    assert result["failed_checks"] == ["max_risk_score", "severity_policy"]
    assert result["summary"]["blocking_findings"] == 1
    assert result["blocking_findings"][0]["finding_index"] == 0


def test_security_gate_excludes_fixed_and_false_positive_findings():
    from app.main import evaluate_security_gate
    findings = [
        {"title": "Fixed critical", "severity": "critical"},
        {"title": "False positive high", "severity": "high"},
        {"title": "Open medium", "severity": "medium"},
    ]
    triage = {0: {"status": "fixed"}, 1: {"status": "false_positive"}}
    result = evaluate_security_gate(findings, 10, triage, 25, {"critical", "high"})
    assert result["passed"] is True
    assert result["summary"]["excluded_fixed"] == 1
    assert result["summary"]["excluded_false_positive"] == 1
    assert result["summary"]["findings_considered"] == 1


def test_security_gate_can_block_medium_and_low_when_policy_requests_them():
    from app.main import evaluate_security_gate
    result = evaluate_security_gate(
        [{"title": "Medium issue", "severity": "medium"}], 0, {}, 100, {"medium", "low"}
    )
    assert result["passed"] is False
    assert result["policy"]["fail_on"] == ["medium", "low"]


def test_security_gate_endpoint_returns_ci_friendly_result_and_validates_policy():
    import json
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import app
    from app.database import Base, get_db
    from app.models import Scan, FindingTriage

    test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        db = TestSession()
        row = Scan(
            filename="gate-project.zip", risk_score=40, findings_count=2,
            critical_count=1, high_count=1,
            results_json=json.dumps([
                {"title": "Critical issue", "severity": "critical", "file": "src/a.py", "line": 2},
                {"title": "High issue", "severity": "high", "file": "src/b.py", "line": 5},
            ]),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        db.add(FindingTriage(scan_id=row.id, finding_index=0, status="fixed", note="Patched"))
        db.commit()
        scan_id = row.id
        db.close()

        with TestClient(app) as client:
            response = client.get(f"/api/scans/{scan_id}/security-gate?max_risk_score=50&fail_on=critical,high")
            assert response.status_code == 200
            payload = response.json()
            assert payload["passed"] is False
            assert payload["summary"]["excluded_fixed"] == 1
            assert payload["summary"]["blocking_findings"] == 1
            assert payload["blocking_findings"][0]["title"] == "High issue"
            assert client.get(f"/api/scans/{scan_id}/security-gate?max_risk_score=101").status_code == 422
            assert client.get(f"/api/scans/{scan_id}/security-gate?fail_on=urgent").status_code == 422
            assert client.get("/api/scans/999/security-gate").status_code == 404
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def test_junit_report_exports_failed_policy_checks_and_escapes_xml():
    from xml.etree import ElementTree as ET
    from app.main import build_junit_report

    report = build_junit_report({
        "decision": "fail",
        "scan_id": 12,
        "policy": {"max_risk_score": 25, "fail_on": ["critical", "high"]},
        "checks": [
            {"id": "max_risk_score", "passed": False, "actual": 60, "threshold": 25,
             "message": "Risk score <limit> exceeded."},
            {"id": "severity_policy", "passed": True, "blocking_findings": 0},
        ],
    })
    root = ET.fromstring(report)
    assert root.tag == "testsuite"
    assert root.attrib["tests"] == "2"
    assert root.attrib["failures"] == "1"
    failure = root.find("testcase/failure")
    assert failure is not None
    assert "Risk score <limit> exceeded." in failure.attrib["message"]
    assert "do-not-export" not in report.decode("utf-8")


def test_junit_export_endpoint_returns_attachment_and_honours_triage():
    import json
    from xml.etree import ElementTree as ET
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import app
    from app.database import Base, get_db
    from app.models import Scan, FindingTriage

    test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        db = TestSession()
        row = Scan(
            filename="ci-project.zip", risk_score=10, findings_count=1,
            critical_count=1, high_count=0,
            results_json=json.dumps([{"title": "Critical <finding>", "severity": "critical", "file": "src/app.py", "line": 3, "evidence": "secret-value-must-not-export"}]),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        db.add(FindingTriage(scan_id=row.id, finding_index=0, status="fixed", note="Patched"))
        db.commit()
        scan_id = row.id
        db.close()

        with TestClient(app) as client:
            response = client.get(f"/api/scans/{scan_id}/security-gate/junit.xml?max_risk_score=25&fail_on=critical,high")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/xml")
        assert "attachment" in response.headers["content-disposition"]
        root = ET.fromstring(response.content)
        assert root.attrib["failures"] == "0"
        assert "secret-value-must-not-export" not in response.text
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def test_regression_gate_fails_for_new_high_finding_and_risk_increase():
    from app.main import evaluate_security_regression
    baseline = [{"title": "Existing issue", "rule_id": "R1", "category": "secret", "file": "a.py", "severity": "low"}]
    current = baseline + [{"title": "New SQL injection", "rule_id": "R2", "category": "injection", "file": "api.py", "severity": "high", "line": 12}]
    result = evaluate_security_regression(baseline, current, 20, 35)
    assert result["decision"] == "fail"
    assert result["summary"]["new_findings"] == 1
    assert result["summary"]["blocking_new_findings"] == 1
    assert result["summary"]["risk_score_change"] == 15
    assert "blocking_severity" in result["failed_checks"]
    assert result["new_findings"][0]["file"] == "api.py"


def test_regression_gate_passes_when_new_finding_is_within_explicit_policy():
    from app.main import evaluate_security_regression
    current = [{"title": "New low issue", "rule_id": "R2", "category": "style", "file": "a.py", "severity": "low"}]
    result = evaluate_security_regression([], current, 20, 21, fail_on={"critical", "high"},
                                          max_new_findings=1, max_risk_increase=1)
    assert result["passed"] is True
    assert result["decision"] == "pass"
    assert result["summary"]["severity_counts"]["low"] == 1


def test_regression_gate_excludes_fixed_and_false_positive_findings():
    from app.main import evaluate_security_regression
    current = [
        {"title": "Fixed issue", "rule_id": "R1", "category": "x", "file": "a.py", "severity": "critical"},
        {"title": "False alarm", "rule_id": "R2", "category": "x", "file": "b.py", "severity": "high"},
    ]
    result = evaluate_security_regression([], current, 40, 40,
                                          {0: {"status": "fixed"}, 1: {"status": "false_positive"}})
    assert result["passed"] is True
    assert result["summary"]["new_findings"] == 0
    assert result["summary"]["excluded_fixed"] == 1
    assert result["summary"]["excluded_false_positive"] == 1


def test_regression_gate_validates_thresholds_and_severities():
    import pytest
    from app.main import evaluate_security_regression
    with pytest.raises(ValueError):
        evaluate_security_regression([], [], 0, 0, max_new_findings=-1)
    with pytest.raises(ValueError):
        evaluate_security_regression([], [], 0, 0, fail_on={"urgent"})


def test_regression_gate_does_not_export_raw_evidence_or_secret_values():
    from app.main import evaluate_security_regression
    result = evaluate_security_regression([], [{
        "title": "Exposed key", "rule_id": "secret.rule", "category": "secret", "file": ".env",
        "severity": "critical", "evidence": "API_KEY=must-not-leak", "secret": "must-not-leak",
    }], 10, 20)
    assert "must-not-leak" not in str(result)
    assert result["new_findings"][0]["title"] == "Exposed key"


def test_findings_csv_exports_safe_metadata_and_omits_secret_evidence():
    from app.main import build_findings_csv
    import csv
    from io import StringIO
    secret = "ghp_SUPERSECRETEXAMPLE1234567890"
    csv_text = build_findings_csv([{
        "title": "Possible secret", "severity": "critical", "cwe": "CWE-798",
        "rule_id": "secret.rule", "file": "C:/work/src/app.py", "line": 9,
        "evidence": f"token={secret}", "recommendation": "Rotate the credential.",
        "tools": ["Gitleaks"],
    }], {0: {"status": "open", "note": f"contains {secret}"}})
    rows = list(csv.DictReader(StringIO(csv_text)))
    assert len(rows) == 1
    assert rows[0]["owasp_id"] == "A07:2021"
    assert rows[0]["file"] == "work/src/app.py"
    assert rows[0]["review_status"] == "open"
    assert secret not in csv_text
    assert "evidence" not in csv_text.lower()
    assert "contains" not in csv_text


def test_findings_csv_neutralises_spreadsheet_formulas():
    from app.main import build_findings_csv
    csv_text = build_findings_csv([{
        "title": "=HYPERLINK(\"https://bad.example\")", "severity": "low",
        "category": "@SUM(A1:A2)", "recommendation": "+cmd|' /C calc'!A0",
    }])
    assert "'=HYPERLINK" in csv_text
    assert "'@SUM" in csv_text
    assert "'+cmd" in csv_text


def test_sla_report_assigns_targets_and_excludes_triaged_findings():
    from datetime import datetime, timedelta, timezone
    from app.main import build_sla_report
    start = datetime.now(timezone.utc) - timedelta(days=2)
    report = build_sla_report(9, [
        {"title": "Critical issue", "severity": "critical"},
        {"title": "High issue", "severity": "high"},
        {"title": "Fixed issue", "severity": "low"},
    ], start, {2: {"status": "fixed"}})
    assert report["summary"]["open"] == 2
    assert report["summary"]["overdue"] == 1
    assert report["items"][0]["severity"] == "critical"
    assert report["items"][0]["target_days"] == 1
    assert all(item["finding_index"] != 2 for item in report["items"])


def test_github_actions_workflow_uses_api_variable_and_ci_gate():
    from app.main import build_github_actions_workflow
    workflow = build_github_actions_workflow()
    assert "SECURELENS_API_URL" in workflow
    assert "/api/scans/github" in workflow
    assert "/security-gate?max_risk_score=25" in workflow
    assert "contents: read" in workflow
    assert "API_KEY" not in workflow


def test_sla_endpoint_returns_saved_scan_targets_and_triage_exclusions():
    import json
    from datetime import datetime, timedelta, timezone
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import app
    from app.database import Base, get_db
    from app.models import Scan, FindingTriage

    test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()
    app.dependency_overrides[get_db] = override_get_db
    try:
        db = TestSession()
        row = Scan(filename="sla.zip", risk_score=20, findings_count=2, critical_count=1, high_count=1,
                   results_json=json.dumps([{"title":"Critical","severity":"critical"},{"title":"Fixed","severity":"high"}]),
                   created_at=datetime.now(timezone.utc) - timedelta(days=2))
        db.add(row); db.commit(); db.refresh(row)
        db.add(FindingTriage(scan_id=row.id, finding_index=1, status="fixed", note="Resolved")); db.commit()
        scan_id = row.id; db.close()
        with TestClient(app) as client:
            response = client.get(f"/api/scans/{scan_id}/sla")
        assert response.status_code == 200
        assert response.json()["summary"]["open"] == 1
        assert response.json()["items"][0]["severity"] == "critical"
        with TestClient(app) as client:
            workflow = client.get("/api/integrations/github-actions.yml")
        assert workflow.status_code == 200
        assert "SECURELENS_API_URL" in workflow.text
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def test_priority_assessment_uses_explainable_context_and_excludes_triage():
    from app.main import build_priority_assessment
    findings = [
        {"title": "Possible SQL injection", "severity": "high", "cwe": "CWE-89", "file": "api.py",
         "evidence": "password=never-return-this"},
        {"title": "Hard-coded API key", "severity": "high", "cwe": "CWE-798", "file": "settings.py"},
        {"title": "Minor style issue", "severity": "low", "file": "ui.py"},
        {"title": "Fixed critical secret", "severity": "critical", "file": ".env"},
    ]
    report = build_priority_assessment(findings, {3: {"status": "fixed"}})
    assert report["tasks"][0]["finding_index"] == 1
    assert report["tasks"][0]["priority_score"] == 77
    injection = next(item for item in report["tasks"] if item["finding_index"] == 0)
    assert injection["priority_score"] == 75
    assert injection["score_basis"]["context_modifiers"][0]["factor"] == "Injection-related pattern"
    assert report["summary"]["excluded_fixed"] == 1
    assert report["summary"]["actionable"] == 3
    assert "never-return-this" not in str(report)
    assert report["tasks"][-1]["priority_band"] == "routine"


def test_priority_assessment_caps_score_and_ignores_unknown_severity():
    from app.main import build_priority_assessment
    report = build_priority_assessment([{
        "title": "Credential SQL injection vulnerable dependency SSRF",
        "severity": "unknown", "category": "secret", "file": "app.py"
    }])
    task = report["tasks"][0]
    assert task["severity"] == "medium"
    assert task["priority_score"] == 78
    assert task["priority_band"] == "high"


def test_priority_endpoint_returns_404_for_unknown_scan():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as client:
        response = client.get("/api/scans/987654321/prioritization")
    assert response.status_code == 404


def test_security_policy_profiles_are_deterministic_and_custom_is_backward_compatible():
    from app.main import resolve_security_policy
    assert resolve_security_policy("strict", 25, "critical,high") == (10, {"critical", "high", "medium"}, "strict")
    assert resolve_security_policy("balanced", 90, "low") == (25, {"critical", "high"}, "balanced")
    assert resolve_security_policy("development", 25, "critical,high") == (50, {"critical"}, "development")
    assert resolve_security_policy("custom", 30, "critical,medium") == (30, {"critical", "medium"}, "custom")


def test_unknown_security_policy_profile_is_rejected():
    from app.main import resolve_security_policy
    import pytest
    with pytest.raises(ValueError):
        resolve_security_policy("unknown", 25, "critical,high")


def test_vulnerability_correlations_link_shared_file_and_cwe():
    from app.main import build_vulnerability_correlations
    result = build_vulnerability_correlations([
        {"title": "SQL injection", "severity": "high", "file": "src/api.py", "cwe": "CWE-89"},
        {"title": "Command injection", "severity": "medium", "file": "src/api.py", "cwe": "CWE-78"},
        {"title": "Other SQL injection", "severity": "low", "file": "src/other.py", "cwe": "CWE-89"},
        {"title": "Unrelated", "severity": "low", "file": "README.md", "cwe": "CWE-999"},
    ])
    assert result["summary"] == {"open_findings": 4, "related_findings": 3, "relationships": 3, "isolated_findings": 1}
    reasons = [edge["reasons"] for edge in result["edges"]]
    assert any("same_file" in reason for reason in reasons)
    assert any("same_cwe" in reason for reason in reasons)
    assert "same_owasp_category" in str(reasons)


def test_vulnerability_correlations_exclude_fixed_and_false_positive():
    from app.main import build_vulnerability_correlations
    result = build_vulnerability_correlations([
        {"title": "Issue A", "file": "src/a.py", "severity": "high"},
        {"title": "Issue B", "file": "src/a.py", "severity": "medium"},
    ], {0: {"status": "fixed"}, 1: {"status": "false_positive"}})
    assert result["nodes"] == []
    assert result["edges"] == []
    assert result["summary"]["open_findings"] == 0


def test_security_scorecard_counts_triage_and_clamps_score():
    from app.main import build_security_scorecard
    result = build_security_scorecard([
        {"title": "Critical", "severity": "critical", "cwe": "CWE-89"},
        {"title": "High", "severity": "high", "cwe": "CWE-999"},
        {"title": "Fixed", "severity": "high"},
        {"title": "FP", "severity": "medium"},
    ], 120, {2: {"status": "fixed"}, 3: {"status": "false_positive"}})
    assert result["score"] == 0
    assert result["risk_band"] == "critical"
    assert result["summary"]["open"] == 2
    assert result["summary"]["fixed"] == 1
    assert result["summary"]["false_positive"] == 1
    assert result["summary"]["severity"]["critical"] == 1
    assert result["summary"]["owasp_mapped"] == 1
    assert result["summary"]["owasp_unmapped"] == 1


def test_security_scorecard_endpoint_returns_snapshot_and_404():
    import json
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import app
    from app.database import Base, get_db
    from app.models import Scan, FindingTriage

    test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()
    app.dependency_overrides[get_db] = override_get_db
    try:
        db = TestSession()
        row = Scan(filename="scorecard.zip", risk_score=35, findings_count=2, critical_count=1, high_count=1,
                   results_json=json.dumps([{"title":"SQL injection", "severity":"critical", "cwe":"CWE-89"},
                                            {"title":"Dependency", "severity":"high"}]))
        db.add(row); db.commit(); db.refresh(row)
        db.add(FindingTriage(scan_id=row.id, finding_index=1, status="fixed", note="patched")); db.commit()
        scan_id = row.id; db.close()
        with TestClient(app) as client:
            response = client.get(f"/api/scans/{scan_id}/scorecard")
            assert response.status_code == 200
            payload = response.json()
            assert payload["score"] == 65
            assert payload["summary"]["open"] == 1
            assert payload["summary"]["fixed"] == 1
            assert client.get("/api/scans/99999/scorecard").status_code == 404
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def test_false_positive_assessment_is_cautious_and_never_auto_dismisses():
    from app.ai_assistant import build_false_positive_assessment

    likely_example = build_false_positive_assessment({
        "title": "Example API key placeholder",
        "severity": "high",
        "category": "Secret detection",
        "file": "docs/examples/config.py",
        "confidence": "low",
        "evidence": "dummy value for example only",
        "tools": ["Gitleaks"],
    })
    assert likely_example["verdict"] == "possible_false_positive"
    assert "Do not automatically mark it false positive" in likely_example["suggested_action"]

    corroborated = build_false_positive_assessment({
        "title": "Hard-coded credential",
        "severity": "critical",
        "category": "Secret detection",
        "file": "src/settings.py",
        "confidence": "high",
        "evidence": "credential-like value detected",
        "tools": ["Gitleaks", "Semgrep"],
    })
    assert corroborated["confidence_score"] > likely_example["confidence_score"]
    assert corroborated["verdict"] == "likely_valid"


def test_local_explanation_fallback_contains_safe_context():
    from app.ai_assistant import build_local_explanation

    explanation = build_local_explanation({
        "title": "Unsafe dynamic evaluation", "severity": "high",
        "category": "Static analysis", "file": "src/app.py", "line": 17,
        "recommendation": "Replace eval with a structured parser.",
        "tools": ["Semgrep"],
    })
    assert "Unsafe dynamic evaluation" in explanation
    assert "src/app.py:17" in explanation
    assert "structured parser" in explanation
    assert "never executed" not in explanation.lower()


def test_false_positive_review_prompt_redacts_secret_values():
    from app.ai_assistant import build_false_positive_review_prompt

    prompt = build_false_positive_review_prompt({
        "title": "Credential detected", "evidence": "api_key=DO_NOT_SEND_THIS_SECRET",
        "recommendation": "Rotate token=ANOTHER_SECRET_VALUE", "tools": ["Gitleaks"],
    })
    assert "DO_NOT_SEND_THIS_SECRET" not in prompt
    assert "ANOTHER_SECRET_VALUE" not in prompt
    assert "metadata only" in prompt.lower()


def test_explain_endpoint_uses_local_fallback_when_gemini_is_not_configured(monkeypatch):
    import json
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import app
    from app.database import Base, get_db
    from app.models import Scan, FindingExplanation
    from app.config import settings

    test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings, "gemini_api_key", "")
    app.dependency_overrides[get_db] = override_get_db
    try:
        db = TestSession()
        db.add(Scan(filename="fallback.zip", risk_score=20, findings_count=1,
                    critical_count=0, high_count=0,
                    results_json=json.dumps([{"title":"Unsafe eval", "severity":"high", "file":"app.py", "line":4, "recommendation":"Replace eval with a safe parser."}])))
        db.commit()
        db.close()
        response = TestClient(app).post("/api/scans/1/findings/0/explain")
        assert response.status_code == 200
        payload = response.json()
        assert payload["source"] == "local_fallback"
        assert "Unsafe eval" in payload["explanation"]
        db = TestSession()
        assert db.query(FindingExplanation).filter_by(scan_id=1, finding_index=0).count() == 1
        db.close()
    finally:
        app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()


def test_assess_endpoint_returns_advisory_metadata_review(monkeypatch):
    import json
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import app
    from app.database import Base, get_db
    from app.models import Scan
    from app.config import settings

    test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings, "gemini_api_key", "")
    app.dependency_overrides[get_db] = override_get_db
    try:
        db = TestSession()
        db.add(Scan(filename="review.zip", risk_score=20, findings_count=1,
                    critical_count=0, high_count=0,
                    results_json=json.dumps([{"title":"Example token", "severity":"medium", "file":"docs/example.py", "line":2, "confidence":"low", "evidence":"dummy value for example only"}])))
        db.commit()
        db.close()
        response = TestClient(app).post("/api/scans/1/findings/0/assess")
        assert response.status_code == 200
        payload = response.json()
        assert payload["source"] == "local_heuristic"
        assert payload["assessment"]["verdict"] == "possible_false_positive"
        assert "Never auto-dismiss" in payload["disclaimer"]
    finally:
        app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()
