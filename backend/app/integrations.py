"""Safe adapters for optional local security scanners.

Source trees are analysed only; SecureLens never executes repository code.
External scanner binaries must be installed by the operator.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOOL_BINARIES = {"semgrep": "semgrep", "gitleaks": "gitleaks", "trivy": "trivy"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".next"}


def _resolve_binary(name: str) -> str | None:
    """Resolve PATH commands and common Windows WinGet/Python install locations."""
    binary = TOOL_BINARIES[name]
    found = shutil.which(binary)
    if found:
        return found

    candidates: list[Path] = []
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            winget_packages = Path(local) / "Microsoft" / "WinGet" / "Packages"
            if winget_packages.exists():
                # WinGet packages are versioned directories; find the executable
                # directly so a stale terminal PATH does not hide an installation.
                try:
                    candidates.extend(winget_packages.glob(f"**/{binary}.exe"))
                except OSError:
                    pass
        if name == "semgrep":
            candidates.extend([
                Path(sys.prefix) / "Scripts" / "semgrep.exe",
                Path(sys.prefix) / "Scripts" / "semgrep-script.py",
            ])
    else:
        candidates.append(Path(sys.prefix) / "bin" / binary)

    for candidate in candidates:
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return None


def scanner_status():
    status = {}
    for name in TOOL_BINARIES:
        resolved = _resolve_binary(name)
        status[name] = {
            "available": resolved is not None,
            "binary": TOOL_BINARIES[name],
            "path": resolved,
        }
    return status


def _run(command: list[str], timeout: int = 180):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            cwd=None,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
        return result.stdout or "", result.stderr or "", result.returncode
    except subprocess.TimeoutExpired:
        return "", f"Scanner timed out after {timeout} seconds.", -1
    except OSError as exc:
        return "", f"Could not start scanner: {exc}", -1


def _status(tool: str, code: int, parsed: bool, stderr: str = ""):
    # Semgrep, Gitleaks and Trivy use non-zero exit codes when findings exist.
    # A valid report is the authoritative signal that a scan completed.
    completed = parsed and code in (0, 1)
    item = {"tool": tool, "status": "completed" if completed else "error"}
    if not completed:
        item["message"] = (stderr.strip().splitlines()[-1][:240] if stderr.strip() else "Scanner did not produce a valid report.")
    return item


def _severity(value):
    value = str(value or "medium").lower()
    return value if value in {"critical", "high", "medium", "low"} else "medium"


def _cwe(extra):
    metadata = (extra or {}).get("metadata", {}) or {}
    cwe = metadata.get("cwe", "n/a")
    if isinstance(cwe, list):
        return ", ".join(str(value) for value in cwe)
    return str(cwe)


def _finding(tool, rule_id, title, severity, category, cwe, confidence, file, line, evidence, recommendation):
    return {
        "rule_id": str(rule_id or "unknown"),
        "title": str(title or "Security finding")[:240],
        "severity": _severity(severity),
        "category": category,
        "cwe": cwe or "n/a",
        "confidence": confidence,
        "file": str(file or "unknown"),
        "line": max(1, int(line or 1)),
        "evidence": evidence,
        "recommendation": recommendation,
        "tools": [tool],
    }


def deduplicate_findings(findings: list[dict]) -> list[dict]:
    """Merge exact-location duplicates while retaining every contributing engine."""
    merged: dict[tuple, dict] = {}
    for finding in findings:
        key = (
            str(finding.get("file", "")).replace("\\", "/").casefold(),
            int(finding.get("line") or 1),
            str(finding.get("title", "")).strip().casefold(),
        )
        if key not in merged:
            merged[key] = finding
            continue
        current = merged[key]
        current["tools"] = sorted(set(current.get("tools", [])) | set(finding.get("tools", [])))
        if current.get("confidence") != "high" and finding.get("confidence") == "high":
            current["confidence"] = "high"
        severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        if severity_rank.get(finding["severity"], 0) > severity_rank.get(current["severity"], 0):
            current["severity"] = finding["severity"]
    return list(merged.values())


def run_optional_scanners(root: Path):
    """Run installed tools against a temporary extracted source tree."""
    status = scanner_status()
    findings: list[dict] = []
    executed: list[dict] = []

    semgrep = status["semgrep"].get("path")
    if semgrep:
        out, err, code = _run([
            semgrep, "scan", "--json", "--quiet", "--metrics=off",
            "--config", "p/default", str(root),
        ], timeout=240)
        try:
            payload = json.loads(out or "{}")
            parsed = isinstance(payload, dict) and isinstance(payload.get("results", []), list)
            if parsed:
                for item in payload.get("results", []):
                    extra = item.get("extra", {}) or {}
                    findings.append(_finding(
                        "Semgrep", item.get("check_id", "semgrep"), extra.get("message", "Semgrep finding"),
                        extra.get("severity"), "Static analysis", _cwe(extra),
                        str((extra.get("metadata", {}) or {}).get("confidence", "medium")).lower(),
                        item.get("path", "unknown"), (item.get("start", {}) or {}).get("line", 1),
                        "Semgrep detected a matching source-code pattern.",
                        "Review the Semgrep rule guidance and remediate the underlying issue.",
                    ))
            executed.append(_status("Semgrep", code, parsed, err))
        except (ValueError, TypeError, AttributeError):
            executed.append(_status("Semgrep", code, False, err))

    gitleaks = status["gitleaks"].get("path")
    if gitleaks:
        with tempfile.TemporaryDirectory(prefix="securelens-gitleaks-") as tmp:
            report = Path(tmp) / "gitleaks.json"
            out, err, code = _run([
                gitleaks, "dir", str(root), "--report-format", "json",
                "--report-path", str(report), "--no-banner",
            ], timeout=180)
            try:
                entries = json.loads(report.read_text(encoding="utf-8")) if report.exists() else []
                parsed = isinstance(entries, list)
                if parsed:
                    for item in entries:
                        findings.append(_finding(
                            "Gitleaks", item.get("RuleID", "gitleaks"), "Potential exposed secret", "critical",
                            "Secret detection", "CWE-798", "high", item.get("File", "unknown"),
                            item.get("StartLine", 1), "Potential secret detected; secret value intentionally omitted.",
                            "Revoke and rotate the credential, remove it from source, and check repository history.",
                        ))
                executed.append(_status("Gitleaks", code, parsed, err))
            except (ValueError, OSError, TypeError, AttributeError):
                executed.append(_status("Gitleaks", code, False, err))

    trivy = status["trivy"].get("path")
    if trivy:
        with tempfile.TemporaryDirectory(prefix="securelens-trivy-") as tmp:
            report = Path(tmp) / "trivy.json"
            out, err, code = _run([
                trivy, "fs", "--format", "json", "--output", str(report),
                "--scanners", "vuln,misconfig,secret", "--timeout", "5m", str(root),
            ], timeout=360)
            try:
                payload = json.loads(report.read_text(encoding="utf-8")) if report.exists() else {}
                parsed = isinstance(payload, dict) and isinstance(payload.get("Results", []), list)
                if parsed:
                    for result in payload.get("Results", []) or []:
                        target = result.get("Target", "unknown")
                        for item in result.get("Vulnerabilities", []) or []:
                            pkg = item.get("PkgName", "dependency")
                            vuln_id = item.get("VulnerabilityID", "trivy-vulnerability")
                            fixed = item.get("FixedVersion")
                            recommendation = f"Upgrade {pkg} to {fixed}." if fixed else f"Review {pkg} and update to a vendor-supported version that resolves {vuln_id}."
                            findings.append(_finding(
                                "Trivy", vuln_id, f"{pkg}: {item.get('Title') or vuln_id}", item.get("Severity"),
                                "Dependency vulnerability", ", ".join(item.get("CweIDs") or []) or "n/a", "high",
                                target, 1, "Trivy identified a vulnerable dependency; no exploit payload is included.", recommendation,
                            ))
                        for item in result.get("Misconfigurations", []) or []:
                            findings.append(_finding(
                                "Trivy", item.get("ID", "trivy-misconfiguration"), item.get("Title", "Misconfiguration"),
                                item.get("Severity"), "Misconfiguration", "n/a", "medium", target,
                                (item.get("CauseMetadata", {}) or {}).get("StartLine", 1),
                                "Trivy identified a configuration weakness.", item.get("Resolution") or "Review and correct the reported configuration.",
                            ))
                        for item in result.get("Secrets", []) or []:
                            findings.append(_finding(
                                "Trivy", item.get("RuleID", "trivy-secret"), "Potential exposed secret", item.get("Severity", "critical"),
                                "Secret detection", "CWE-798", "high", target,
                                (item.get("StartLine") or 1), "Potential secret detected; secret value intentionally omitted.",
                                "Revoke and rotate the credential, remove it from source, and check repository history.",
                            ))
                executed.append(_status("Trivy", code, parsed, err))
            except (ValueError, OSError, TypeError, AttributeError):
                executed.append(_status("Trivy", code, False, err))

    return deduplicate_findings(findings), {"available": status, "executed": executed}
