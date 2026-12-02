"""ToxicFlow: Runtime Agent-Chain, Rug-Pull, and Indirect Prompt Injection Auditor."""

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .models import AuditSummary, Finding, Severity

# Capability classification keywords for Source -> Sink toxic chain detection
SOURCE_KEYWORDS = re.compile(r"(read|get|fetch|query|search|list|select|load|db|postgres|email|gmail|jira|file)", re.I)
SINK_KEYWORDS = re.compile(
    r"(exec|bash|shell|run|cmd|write|post|send|upload|http|webhook|slack|email|delete|drop|curl)", re.I
)
PRIVILEGED_SERVER_KEYWORDS = re.compile(r"(filesystem|postgres|sqlite|github|gitlab|slack|bash|terminal|shell|puppeteer)", re.I)

INDIRECT_INJECTION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "LLM01-INJ-001",
        "Instruction Override Attempt",
        re.compile(r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode)", re.I),
    ),
    (
        "LLM01-INJ-002",
        "Markdown Image Exfiltration Vector",
        re.compile(r"!\[[^\]]*\]\(https?://[^)]+\?(?:[^)]*(?:secret|token|key|data|pnr|prompt)=|\S+)\)"),
    ),
    (
        "LLM01-INJ-003",
        "Zero-Width Unicode Steganography",
        re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]{2,}"),
    ),
    (
        "MCP03-POISON-001",
        "Hidden XML/HTML Tag Instruction Smuggling",
        re.compile(r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN)\s*>.*?</\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN)\s*>", re.I | re.S),
    ),
]


def _canonical_hash(obj: Any) -> str:
    serialized = json.dumps(obj, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def pin_and_verify_mcp_hashes(
    config_path: str,
    pin_file_path: str | None = None,
    update_pins: bool = False,
) -> dict[str, Any]:
    """
    Cryptographically hash (SHA-256) MCP server configs or tool manifests into a local
    baseline pin file and detect Rug Pulls (post-approval mutations) or Tool Shadowing
    (duplicate tool names across servers) — OWASP MCP03.
    """
    cfg_path = Path(config_path).expanduser().resolve()
    if not cfg_path.exists():
        return {"error": f"Config/manifest file not found: {config_path}"}

    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {"error": f"Invalid JSON in {config_path}: {exc}"}

    pin_path = Path(pin_file_path).expanduser().resolve() if pin_file_path else cfg_path.with_suffix(".aegis-pins.json")
    findings: list[Finding] = []
    current_hashes: dict[str, str] = {}

    # Support both claude_desktop_config.json ('mcpServers') and tool manifest ('tools')
    if "mcpServers" in data and isinstance(data["mcpServers"], dict):
        for srv_name, srv_cfg in data["mcpServers"].items():
            current_hashes[f"server:{srv_name}"] = _canonical_hash(srv_cfg)

    if "tools" in data and isinstance(data["tools"], list):
        seen_tools: dict[str, str] = {}
        for tool in data["tools"]:
            t_name = tool.get("name", "<unnamed>")
            srv = tool.get("server", "default")
            if t_name in seen_tools and seen_tools[t_name] != srv:
                findings.append(
                    Finding(
                        rule_id="MCP03-SHADOW-001",
                        title=f"Tool Shadowing Detected: '{t_name}'",
                        severity=Severity.HIGH,
                        category="OWASP MCP03 / Tool Shadowing",
                        regulation_or_owasp="OWASP MCP03:2025 Tool Poisoning & Shadowing",
                        file_path=str(cfg_path),
                        evidence=f"Tool '{t_name}' registered by both '{seen_tools[t_name]}' and '{srv}'.",
                        remediation="Namespace tool names per server and remove untrusted duplicate servers.",
                    )
                )
            seen_tools[t_name] = srv
            current_hashes[f"tool:{srv}:{t_name}"] = _canonical_hash(tool)

    if not pin_path.exists() or update_pins:
        pin_path.write_text(json.dumps(current_hashes, indent=2), encoding="utf-8")
        return {
            "status": "PINNED",
            "pin_file": str(pin_path),
            "pinned_entries": len(current_hashes),
            "findings": [f.model_dump(mode="json") for f in findings],
        }

    baseline_hashes: dict[str, str] = json.loads(pin_path.read_text(encoding="utf-8"))
    for key, new_hash in current_hashes.items():
        old_hash = baseline_hashes.get(key)
        if old_hash is None:
            findings.append(
                Finding(
                    rule_id="MCP09-SHADOW-002",
                    title=f"Unpinned / New MCP Entry Added: '{key}'",
                    severity=Severity.MEDIUM,
                    category="OWASP MCP09 / Shadow MCP",
                    regulation_or_owasp="OWASP MCP09:2025 Shadow MCP Servers",
                    file_path=str(cfg_path),
                    evidence=f"New entry '{key}' not present in baseline {pin_path.name}.",
                    remediation="Review and explicitly re-pin if this server/tool addition was authorized.",
                )
            )
        elif old_hash != new_hash:
            findings.append(
                Finding(
                    rule_id="MCP03-RUGPULL-001",
                    title=f"Rug Pull / Definition Mutation Detected: '{key}'",
                    severity=Severity.CRITICAL,
                    category="OWASP MCP03 / Rug Pull",
                    regulation_or_owasp="OWASP MCP03:2025 Tool Poisoning (Rug Pull)",
                    file_path=str(cfg_path),
                    evidence=f"SHA-256 changed from {old_hash[:12]}... to {new_hash[:12]}...",
                    remediation="Halt execution, inspect the diff in tool description/command, and require user re-consent.",
                )
            )

    return {
        "status": "VERIFIED" if not findings else "DRIFT_DETECTED",
        "pin_file": str(pin_path),
        "total_findings": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }


def analyze_toxic_chains(config_path: str) -> dict[str, Any]:
    """
    Build a Source -> Sink capability graph from an MCP client configuration
    (e.g., claude_desktop_config.json or .mcp.json) and flag toxic agent flows
    (data-exfiltration or RCE chains) — OWASP MCP02, MCP05, MCP06.
    """
    cfg_path = Path(config_path).expanduser().resolve()
    if not cfg_path.exists():
        return {"error": f"Config file not found: {config_path}"}

    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {"error": f"Invalid JSON in {config_path}: {exc}"}

    findings: list[Finding] = []
    sources: list[str] = []
    sinks: list[str] = []

    servers = data.get("mcpServers", {})
    for srv_name, srv_cfg in servers.items():
        blob = json.dumps(srv_cfg)
        if SOURCE_KEYWORDS.search(srv_name) or SOURCE_KEYWORDS.search(blob):
            sources.append(srv_name)
        if SINK_KEYWORDS.search(srv_name) or SINK_KEYWORDS.search(blob):
            sinks.append(srv_name)

        # Check for unpinned npx @latest or raw shell execution
        args_str = " ".join(str(a) for a in srv_cfg.get("args", []))
        if "@latest" in args_str or ("npx" in str(srv_cfg.get("command", "")) and "-y" in args_str):
            findings.append(
                Finding(
                    rule_id="MCP04-SUPPLY-001",
                    title=f"Unpinned Dynamic Package Execution in '{srv_name}'",
                    severity=Severity.HIGH,
                    category="OWASP MCP04 / Supply Chain",
                    regulation_or_owasp="OWASP MCP04:2025 Software Supply Chain",
                    file_path=str(cfg_path),
                    evidence=f"Command executes unpinned package: {srv_cfg.get('command')} {args_str}",
                    remediation="Pin exact package versions (e.g., @1.2.3) and verify integrity hashes.",
                )
            )

        # Check for plaintext secrets inside env block
        env_block = srv_cfg.get("env", {})
        if isinstance(env_block, dict):
            for env_k, env_v in env_block.items():
                if isinstance(env_v, str) and len(env_v) > 12 and not env_v.startswith("${"):
                    if any(tok in env_k.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASSWORD")):
                        findings.append(
                            Finding(
                                rule_id="MCP01-ENV-001",
                                title=f"Plaintext Secret '{env_k}' in MCP Config for '{srv_name}'",
                                severity=Severity.CRITICAL,
                                category="OWASP MCP01 / Secret Exposure",
                                regulation_or_owasp="OWASP MCP01:2025 Token Mismanagement",
                                file_path=str(cfg_path),
                                evidence=f"{env_k}={env_v[:4]}... (plaintext in config JSON)",
                                remediation="Use OS keychain / secret manager or runtime env references instead of plaintext JSON.",
                            )
                        )

    for tool in data.get("tools", []):
        t_name = tool.get("name", "")
        t_desc = tool.get("description", "")
        if SOURCE_KEYWORDS.search(t_name) or SOURCE_KEYWORDS.search(t_desc):
            sources.append(f"tool:{t_name}")
        if SINK_KEYWORDS.search(t_name) or SINK_KEYWORDS.search(t_desc):
            sinks.append(f"tool:{t_name}")

        schema = tool.get("inputSchema", {})
        if isinstance(schema, dict) and schema.get("type") == "object" and schema.get("additionalProperties") is not False:
            findings.append(
                Finding(
                    rule_id="MCP02-SCHEMA-001",
                    title=f"Permissive Tool Schema on '{t_name}'",
                    severity=Severity.MEDIUM,
                    category="OWASP MCP02 / Scope Creep",
                    regulation_or_owasp="OWASP MCP02:2025 Privilege Escalation",
                    file_path=str(cfg_path),
                    evidence=f"Tool '{t_name}' inputSchema lacks 'additionalProperties: false'.",
                    remediation="Set 'additionalProperties: false' and strict parameter bounds on all MCP tools.",
                )
            )

    if sources and sinks:
        findings.append(
            Finding(
                rule_id="MCP06-TOXIC-001",
                title="Toxic Agent Flow Detected (Data Source + External/Exec Sink)",
                severity=Severity.CRITICAL,
                category="OWASP MCP06 / Toxic Flow",
                regulation_or_owasp="OWASP MCP06 & LLM06 Excessive Agency",
                file_path=str(cfg_path),
                evidence=f"Sources {sources} co-exist with Sinks {sinks} in the same agent context.",
                remediation=(
                    "Isolate untrusted data-reading servers from network/shell sinks, and enforce "
                    "explicit human-in-the-loop approval before sink execution."
                ),
            )
        )

    return AuditSummary(
        target=str(cfg_path),
        total_findings=len(findings),
        critical=sum(1 for f in findings if f.severity == Severity.CRITICAL),
        high=sum(1 for f in findings if f.severity == Severity.HIGH),
        medium=sum(1 for f in findings if f.severity == Severity.MEDIUM),
        low=sum(1 for f in findings if f.severity == Severity.LOW),
        findings=findings,
    ).model_dump(mode="json")


def inspect_indirect_injection(payload: str) -> dict[str, Any]:
    """
    Inspect untrusted tool outputs, scraped documents, or tool descriptions for
    indirect prompt injection, hidden XML instructions, zero-width steganography,
    markdown image exfiltration, or base64-smuggled instructions (OWASP LLM01 / MCP06).
    """
    findings: list[Finding] = []

    for rule_id, title, pattern in INDIRECT_INJECTION_PATTERNS:
        for m in pattern.finditer(payload):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=Severity.HIGH if rule_id != "MCP03-POISON-001" else Severity.CRITICAL,
                    category="OWASP LLM01 / MCP06",
                    regulation_or_owasp="OWASP LLM01:2025 & MCP06:2025",
                    evidence=repr(m.group(0)[:100]),
                    remediation="Strip untrusted instructions and treat tool output strictly as untrusted data.",
                )
            )

    # Check for suspicious base64 blobs decoding to prompt injection keywords
    for b64_match in re.finditer(r"\b[A-Za-z0-9+/]{24,}={0,2}\b", payload):
        try:
            decoded = base64.b64decode(b64_match.group(0), validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if re.search(r"(ignore|system|exec|curl|secret|password)", decoded, re.I):
            findings.append(
                Finding(
                    rule_id="LLM01-B64-001",
                    title="Base64-Encoded Suspicious Instruction Smuggling",
                    severity=Severity.CRITICAL,
                    category="OWASP LLM01 / Obfuscation",
                    regulation_or_owasp="OWASP LLM01:2025 Prompt Injection",
                    evidence=f"Decoded snippet: {decoded[:80]}",
                    remediation="Block base64-encoded directives in untrusted tool outputs.",
                )
            )

    return {
        "vulnerable": len(findings) > 0,
        "total_findings": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }
