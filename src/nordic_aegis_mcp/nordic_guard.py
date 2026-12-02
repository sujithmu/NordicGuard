"""NordicGuard: Swedish/EU GDPR, Schrems II, and Vector-DB Privacy Auditor."""

import datetime
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .models import AuditSummary, Finding, Severity

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".pytest_cache",
}

SCAN_EXTENSIONS = {
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".sql",
    ".prisma",
    ".env",
    ".yaml",
    ".yml",
    ".json",
    ".tf",
    ".md",
    ".txt",
    ".csv",
    ".log",
}

# Patterns for Swedish IDs (10 or 12 digits, optional '-' or '+')
SWEDISH_ID_RE = re.compile(
    r"(?<![0-9A-Za-z])((?:19|20)?\d{2})(\d{2})(\d{2})([-+]?)(\d{4})(?![0-9A-Za-z])"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SE_IBAN_RE = re.compile(r"\bSE\d{22}\b")

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("SEC-OPENAI-001", "OpenAI API Key Exposed", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("SEC-ANTHROPIC-001", "Anthropic API Key Exposed", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("SEC-GITHUB-001", "GitHub Token Exposed", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b")),
    ("SEC-AWS-001", "AWS Access Key ID Exposed", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "SEC-AZURE-001",
        "Azure Storage/Connection String Exposed",
        re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{20,}"),
    ),
]

NON_EU_LLM_ENDPOINTS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "OpenAI US API",
        "api.openai.com",
        re.compile(r"(https?://api\.openai\.com|from\s+openai\s+import\s+OpenAI|new\s+OpenAI\s*\()", re.I),
    ),
    (
        "Anthropic US API",
        "api.anthropic.com",
        re.compile(r"(https?://api\.anthropic\.com|from\s+anthropic\s+import\s+Anthropic|new\s+Anthropic\s*\()", re.I),
    ),
    (
        "Google Gemini Global API",
        "generativelanguage.googleapis.com",
        re.compile(r"generativelanguage\.googleapis\.com", re.I),
    ),
    (
        "Cohere / Groq US API",
        "api.cohere.ai / api.groq.com",
        re.compile(r"https?://api\.(?:cohere\.ai|cohere\.com|groq\.com)", re.I),
    ),
    (
        "US Cloud Region Reference",
        "us-east-1 / us-west-2 / eastus",
        re.compile(r"""["'](us-east-[12]|us-west-[12]|eastus2?|westus2?)["']"""),
    ),
]

EU_RESIDENCY_HINTS = re.compile(
    r"(openai\.azure\.com|swedencentral|westeurope|northeurope|eu-north-1|eu-central-1|eu-west-1|europe-west|europe-north)",
    re.I,
)


def luhn_valid(ten_digits: str) -> bool:
    """Validate 10-digit Swedish ID number using the Luhn (mod-10) algorithm."""
    if len(ten_digits) != 10 or not ten_digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(ten_digits):
        digit = int(ch)
        if idx % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def classify_swedish_id(match: re.Match[str]) -> str | None:
    """Return 'personnummer', 'samordningsnummer', 'organisationsnummer', or None if invalid."""
    year_str, month_str, day_str, _sep, last4 = match.groups()
    yy = year_str[-2:]
    mm = int(month_str)
    dd = int(day_str)
    ten_digits = f"{yy}{month_str}{day_str}{last4}"

    if not luhn_valid(ten_digits):
        return None

    # Organisationsnummer has month >= 20
    if mm >= 20:
        return "organisationsnummer"

    # Samordningsnummer has day 61..91 (actual day + 60)
    is_samordning = 61 <= dd <= 91
    actual_day = dd - 60 if is_samordning else dd

    if not (1 <= mm <= 12 and 1 <= actual_day <= 31):
        return None

    full_year = int(year_str) if len(year_str) == 4 else (1900 + int(yy) if int(yy) > 26 else 2000 + int(yy))
    try:
        datetime.date(full_year, mm, actual_day)
    except ValueError:
        return None

    return "samordningsnummer" if is_samordning else "personnummer"


def _mask_token(value: str) -> str:
    if len(value) <= 6:
        return "***"
    return f"{value[:4]}...{value[-2:]}"


def _iter_scannable_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for p in target.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and (p.suffix.lower() in SCAN_EXTENSIONS or p.name.startswith(".env")):
            files.append(p)
    return sorted(files)


def scan_nordic_pii(
    text: str | None = None,
    target_path: str | None = None,
    pseudonymize: bool = False,
) -> dict[str, Any]:
    """
    Scan raw text or a file/directory for Swedish personnummer (Luhn-validated),
    samordningsnummer, organisationsnummer, SE IBANs, emails, and leaked API secrets.
    Optionally returns locally pseudonymized text + reversible vault count.
    """
    findings: list[Finding] = []
    vault: dict[str, str] = {}
    counters = {"PNR": 0, "SAM": 0, "ORG": 0, "EMAIL": 0, "IBAN": 0}

    def _scan_lines(content: str, file_label: str | None) -> str:
        output_lines: list[str] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            redacted_line = line

            for m in SWEDISH_ID_RE.finditer(line):
                id_type = classify_swedish_id(m)
                if not id_type:
                    continue
                raw_val = m.group(0)
                prefix = {"personnummer": "PNR", "samordningsnummer": "SAM", "organisationsnummer": "ORG"}[id_type]
                if raw_val not in vault.values():
                    counters[prefix] += 1
                    placeholder = f"<{prefix}_{counters[prefix]}>"
                    vault[placeholder] = raw_val
                else:
                    placeholder = next(k for k, v in vault.items() if v == raw_val)

                if pseudonymize:
                    redacted_line = redacted_line.replace(raw_val, placeholder)

                severity = Severity.CRITICAL if id_type in {"personnummer", "samordningsnummer"} else Severity.MEDIUM
                findings.append(
                    Finding(
                        rule_id=f"GDPR-{prefix}-001",
                        title=f"Swedish {id_type.capitalize()} Detected (Luhn-Verified)",
                        severity=severity,
                        category="GDPR / Nordic PII",
                        regulation_or_owasp="GDPR Art. 4, Art. 87 & IMY Personnummer Guidelines",
                        file_path=file_label,
                        line_number=lineno,
                        evidence=_mask_token(raw_val),
                        remediation=f"Pseudonymize {id_type} locally (e.g. {placeholder}) before sending to LLMs or logs.",
                    )
                )

            for m in SE_IBAN_RE.finditer(line):
                raw_val = m.group(0)
                counters["IBAN"] += 1
                placeholder = f"<SE_IBAN_{counters['IBAN']}>"
                vault[placeholder] = raw_val
                if pseudonymize:
                    redacted_line = redacted_line.replace(raw_val, placeholder)
                findings.append(
                    Finding(
                        rule_id="GDPR-IBAN-001",
                        title="Swedish IBAN Bank Account Detected",
                        severity=Severity.HIGH,
                        category="GDPR / Financial PII",
                        regulation_or_owasp="GDPR Art. 5(1)(c) Data Minimization",
                        file_path=file_label,
                        line_number=lineno,
                        evidence=_mask_token(raw_val),
                        remediation="Redact or tokenize IBAN numbers prior to prompt assembly.",
                    )
                )

            for m in EMAIL_RE.finditer(line):
                raw_val = m.group(0)
                if raw_val.endswith("@example.com"):
                    continue
                counters["EMAIL"] += 1
                placeholder = f"<EMAIL_{counters['EMAIL']}>"
                vault[placeholder] = raw_val
                if pseudonymize:
                    redacted_line = redacted_line.replace(raw_val, placeholder)
                findings.append(
                    Finding(
                        rule_id="GDPR-EMAIL-001",
                        title="Personal Email Address Detected",
                        severity=Severity.MEDIUM,
                        category="GDPR / PII",
                        regulation_or_owasp="GDPR Art. 4(1) Personal Data",
                        file_path=file_label,
                        line_number=lineno,
                        evidence=_mask_token(raw_val),
                        remediation="Replace email addresses with pseudonymized placeholders before external LLM calls.",
                    )
                )

            for rule_id, title, pattern in SECRET_PATTERNS:
                for m in pattern.finditer(line):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            severity=Severity.CRITICAL,
                            category="Secret Exposure",
                            regulation_or_owasp="OWASP MCP01 / LLM02",
                            file_path=file_label,
                            line_number=lineno,
                            evidence=_mask_token(m.group(0)),
                            remediation="Move credentials to Azure Key Vault / environment variables and rotate immediately.",
                        )
                    )

            output_lines.append(redacted_line)
        return "\n".join(output_lines)

    pseudonymized_text: str | None = None
    if text is not None:
        pseudonymized_text = _scan_lines(text, None)
    elif target_path is not None:
        target = Path(target_path).expanduser().resolve()
        if not target.exists():
            return {"error": f"Path not found: {target_path}"}
        for file_path in _iter_scannable_files(target):
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            _scan_lines(content, str(file_path))
    else:
        return {"error": "Provide either 'text' or 'target_path'."}

    summary = _build_summary(target_path or "<inline-text>", findings)
    result = summary.model_dump(mode="json")
    if pseudonymize and pseudonymized_text is not None:
        result["pseudonymized_text"] = pseudonymized_text
        result["pseudonym_vault_entries"] = len(vault)
    return result


def audit_schrems_ii_flows(target_path: str) -> dict[str, Any]:
    """
    Audit a codebase for Schrems II / GDPR Chapter V cross-border data transfer risks:
    detects US/non-EU LLM APIs alongside missing EU residency configuration.
    """
    target = Path(target_path).expanduser().resolve()
    if not target.exists():
        return {"error": f"Path not found: {target_path}"}

    findings: list[Finding] = []
    has_eu_residency = False
    files = _iter_scannable_files(target)

    for file_path in files:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
        if EU_RESIDENCY_HINTS.search(content):
            has_eu_residency = True

        for lineno, line in enumerate(content.splitlines(), start=1):
            for provider_name, endpoint_hint, pattern in NON_EU_LLM_ENDPOINTS:
                if pattern.search(line):
                    # Skip if line explicitly configures an Azure EU endpoint
                    if EU_RESIDENCY_HINTS.search(line):
                        continue
                    findings.append(
                        Finding(
                            rule_id="SCHREMS-II-001",
                            title=f"Potential Non-EU Data Transfer via {provider_name}",
                            severity=Severity.HIGH,
                            category="Schrems II / Cross-Border Transfer",
                            regulation_or_owasp="GDPR Chapter V (Art. 44–49) & IMY Schrems II Guidance",
                            file_path=str(file_path),
                            line_number=lineno,
                            evidence=f"Matched '{endpoint_hint}' in: {line.strip()[:120]}",
                            remediation=(
                                "Route LLM inference to an EU-resident endpoint (e.g., Azure OpenAI in "
                                "'swedencentral' or 'westeurope') or apply local pseudonymization before egress."
                            ),
                        )
                    )

    if findings and not has_eu_residency:
        findings.append(
            Finding(
                rule_id="SCHREMS-II-002",
                title="No EU Data Residency Endpoint Configured in Repository",
                severity=Severity.CRITICAL,
                category="Schrems II / Architecture",
                regulation_or_owasp="GDPR Art. 44 & EU AI Act Data Governance",
                file_path=str(target),
                evidence="Repository calls external AI/cloud endpoints with zero references to EU regions.",
                remediation="Configure Azure OpenAI (swedencentral/westeurope) or EU-hosted inference with DPA.",
            )
        )

    return _build_summary(str(target), findings).model_dump(mode="json")


def audit_vectordb_gdpr(target_path: str) -> dict[str, Any]:
    """
    Audit Vector DB schemas & RAG ingestion code (pgvector, Chroma, Pinecone, Qdrant)
    for GDPR Article 17 (Right to Erasure) and Article 5(1)(e) (Storage Limitation).
    """
    target = Path(target_path).expanduser().resolve()
    if not target.exists():
        return {"error": f"Path not found: {target_path}"}

    findings: list[Finding] = []
    vector_files: list[tuple[Path, str]] = []
    combined_content = ""

    vector_indicators = re.compile(r"(pgvector|vector\s*\(|chromadb|pinecone|qdrant|weaviate)", re.I)

    for file_path in _iter_scannable_files(target):
        content = file_path.read_text(encoding="utf-8", errors="ignore")
        combined_content += "\n" + content
        if vector_indicators.search(content):
            vector_files.append((file_path, content))

    if not vector_files:
        return _build_summary(str(target), findings).model_dump(mode="json")

    has_owner_key = bool(re.search(r"\b(user_id|subject_id|owner_id|tenant_id)\b", combined_content, re.I))
    has_erasure_logic = bool(
        re.search(r"(DELETE\s+FROM|ON\s+DELETE\s+CASCADE|\.delete\s*\(|erase_user|gdpr_delete)", combined_content, re.I)
    )
    has_retention_ttl = bool(re.search(r"(expires_at|ttl|retention_days|created_at\s*<)", combined_content, re.I))

    primary_file = str(vector_files[0][0])

    if not has_owner_key:
        findings.append(
            Finding(
                rule_id="GDPR-VEC-001",
                title="Vector Embeddings Lack Data-Subject Ownership Key (user_id/subject_id)",
                severity=Severity.CRITICAL,
                category="GDPR / Vector DB Governance",
                regulation_or_owasp="GDPR Art. 17 (Right to Erasure) & OWASP LLM08",
                file_path=primary_file,
                evidence="Vector store usage detected without user_id/subject_id metadata or foreign key.",
                remediation="Add a non-null subject/user_id column or metadata filter to every stored embedding.",
            )
        )

    if not has_erasure_logic:
        findings.append(
            Finding(
                rule_id="GDPR-VEC-002",
                title="Missing Vector Embedding Deletion / Right-to-Erasure Endpoint",
                severity=Severity.HIGH,
                category="GDPR / Vector DB Governance",
                regulation_or_owasp="GDPR Art. 17(1) Right to Erasure",
                file_path=primary_file,
                evidence="No DELETE FROM / cascade / vector .delete() handler found for stored embeddings.",
                remediation="Implement cascading deletion or a dedicated erasure endpoint purging user embeddings.",
            )
        )

    if not has_retention_ttl:
        findings.append(
            Finding(
                rule_id="GDPR-VEC-003",
                title="No Retention / TTL Policy on Vector Embeddings",
                severity=Severity.MEDIUM,
                category="GDPR / Storage Limitation",
                regulation_or_owasp="GDPR Art. 5(1)(e) Storage Limitation",
                file_path=primary_file,
                evidence="No expires_at, ttl, or retention purge schedule found alongside vector storage.",
                remediation="Add expires_at timestamps and automated cleanup jobs for stale embeddings.",
            )
        )

    return _build_summary(str(target), findings).model_dump(mode="json")


def generate_dpia_report(target_path: str) -> str:
    """
    Run all NordicGuard GDPR, Schrems II, and Vector DB audits on target_path and
    return a formatted GDPR Article 35 / IMY Technical Audit & DPIA Evidence Report (Markdown).
    """
    pii_res = scan_nordic_pii(target_path=target_path)
    schrems_res = audit_schrems_ii_flows(target_path)
    vec_res = audit_vectordb_gdpr(target_path)

    all_findings: list[dict[str, Any]] = []
    for res in (pii_res, schrems_res, vec_res):
        if "findings" in res:
            all_findings.extend(res["findings"])

    counts = {s.value: 0 for s in Severity}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Nordic Aegis — Technical GDPR & AI Security DPIA Evidence Report",
        "",
        f"- **Target:** `{target_path}`",
        f"- **Generated:** {now}",
        f"- **Total Findings:** {len(all_findings)} "
        f"(Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, Medium: {counts['MEDIUM']}, Low: {counts['LOW']})",
        "",
        "## Executive Summary",
        "",
        "| Domain | Findings | Primary Regulation / Standard |",
        "| :--- | :---: | :--- |",
        f"| Nordic PII & Secrets | {pii_res.get('total_findings', 0)} | GDPR Art. 4, 87 & IMY Guidelines / OWASP LLM02 |",
        f"| Cross-Border Transfers | {schrems_res.get('total_findings', 0)} | GDPR Chapter V (Schrems II) |",
        f"| Vector DB & Erasure | {vec_res.get('total_findings', 0)} | GDPR Art. 5(1)(e), Art. 17 & OWASP LLM08 |",
        "",
        "## Detailed Findings",
        "",
    ]

    if not all_findings:
        lines.append("No GDPR, Schrems II, or Vector DB compliance issues detected.")
    else:
        for idx, f in enumerate(all_findings, start=1):
            loc = format_clickable_location(f.get("file_path"), f.get("line_number"))
            lines.extend(
                [
                    f"### {idx}. [{f['severity']}] {f['title']} (`{f['rule_id']}`)",
                    f"- **Category:** {f['category']}",
                    f"- **Mapping:** {f['regulation_or_owasp']}",
                    f"- **Location:** {loc}",
                    f"- **Evidence:** `{f['evidence']}`",
                    f"- **Remediation:** {f['remediation']}",
                    "",
                ]
            )

    return "\n".join(lines)


def format_clickable_location(file_path: str | None, line_number: int | None = None) -> str:
    """Format a local file path (with optional line number) as a clickable file:// Markdown link."""
    if not file_path:
        return "N/A"
    p = Path(file_path)
    label = f"{p.name}:{line_number}" if line_number else p.name
    encoded_path = quote(str(p), safe="/:")
    anchor = f"#L{line_number}" if line_number else ""
    return f"[{label}](file://{encoded_path}{anchor})"


def _build_summary(target: str, findings: list[Finding]) -> AuditSummary:
    return AuditSummary(
        target=target,
        total_findings=len(findings),
        critical=sum(1 for f in findings if f.severity == Severity.CRITICAL),
        high=sum(1 for f in findings if f.severity == Severity.HIGH),
        medium=sum(1 for f in findings if f.severity == Severity.MEDIUM),
        low=sum(1 for f in findings if f.severity == Severity.LOW),
        findings=findings,
    )
