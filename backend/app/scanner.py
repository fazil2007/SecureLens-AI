"""Deterministic, pattern-based checks for authorised source-code reviews.

This is a lightweight triage scanner, not a replacement for a full SAST/SCA suite.
"""
import re
from pathlib import Path

TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".php", ".rb",
    ".env", ".yaml", ".yml", ".json", ".toml", ".ini", ".config", ".xml",
    ".sh", ".sql", ".txt", ".properties", ".conf", ".html",
}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".next"}
MAX_FILE_BYTES = 1_000_000
MAX_FINDINGS = 2_000

SECRET_PATTERNS = [
    ("generic-api-key", "Generic API key or token", re.compile(r"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}")),
    ("private-key", "Private key material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("hardcoded-password", "Hard-coded password assignment", re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
    ("aws-access-key", "Possible cloud access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

CODE_PATTERNS = [
    ("sql-injection", "Possible SQL injection", "high", "CWE-89", re.compile(r"(?i)(?:execute|query)\s*\(\s*['\"][^'\"]*(?:%s|\{\})|\+\s*(?:request|params|input)\b"), "Use parameterised queries instead of concatenating untrusted input."),
    ("tls-verification-disabled", "TLS certificate verification disabled", "high", "CWE-295", re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"), "Keep certificate verification enabled and configure trusted certificates."),
    ("unsafe-deserialization", "Potentially unsafe pickle deserialization", "high", "CWE-502", re.compile(r"\bpickle\.(?:load|loads)\s*\("), "Do not deserialize untrusted data with pickle; use a safe data format."),
    ("shell-command", "Shell execution with a constructed command", "high", "CWE-78", re.compile(r"(?i)subprocess\.(?:run|Popen|call)\s*\([^\n]*shell\s*=\s*True"), "Avoid shell=True with untrusted input; pass an argument list and validate inputs."),
    ("debug-enabled", "Debug mode enabled", "medium", "CWE-489", re.compile(r"(?i)(?:debug\s*=\s*True|DEBUG\s*=\s*['\"]?(?:true|1))"), "Disable debug mode in production to avoid exposing internal details."),
    ("dynamic-eval", "Potentially unsafe eval", "medium", "CWE-95", re.compile(r"\beval\s*\("), "Avoid eval where possible; parse data with safe, structured APIs."),
    ("unsafe-yaml", "Potentially unsafe YAML loading", "medium", "CWE-502", re.compile(r"\byaml\.load\s*\("), "Use yaml.safe_load for untrusted YAML input."),
]

def _redact(line: str) -> str:
    """Avoid persisting likely credential values in findings and reports."""
    line = re.sub(
        r"(?i)(key|token|secret|password|passwd|pwd)(\s*[:=]\s*)['\"]?[^\s,'\"]+",
        r"\1\2[REDACTED]", line.strip(),
    )
    line = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_ACCESS_KEY]", line)
    return line[:180]

def scan_files(root: Path):
    findings = []
    scanned = 0
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in TEXT_EXTENSIONS:
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        for number, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*")):
                continue
            for rule_id, title, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "rule_id": rule_id, "title": title, "severity": "critical",
                        "category": "Exposed secret", "cwe": "CWE-798",
                        "confidence": "medium", "file": str(path.relative_to(root)),
                        "line": number, "evidence": _redact(line),
                        "recommendation": "Remove the credential, rotate it immediately, and load secrets from environment variables or a secrets manager.",
                    })
                    break
            for rule_id, title, severity, cwe, pattern, recommendation in CODE_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "rule_id": rule_id, "title": title, "severity": severity,
                        "category": "Insecure coding", "cwe": cwe,
                        "confidence": "low", "file": str(path.relative_to(root)),
                        "line": number, "evidence": _redact(line),
                        "recommendation": recommendation,
                    })
            if len(findings) >= MAX_FINDINGS:
                return findings, scanned
    return findings, scanned

def calculate_risk(findings):
    weights = {"critical": 25, "high": 15, "medium": 7, "low": 2}
    return min(100, sum(weights.get(item["severity"], 1) for item in findings))
