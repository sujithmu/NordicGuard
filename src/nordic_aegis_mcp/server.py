"""Nordic Aegis MCP Server — Platform-agnostic GDPR & AI Security Auditor + MCP App UI."""

import json
import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent

from .nordic_guard import (
    audit_schrems_ii_flows,
    audit_vectordb_gdpr,
    format_clickable_location,
    generate_dpia_report,
    scan_nordic_pii,
)
from .toxic_flow import (
    analyze_toxic_chains,
    inspect_indirect_injection,
    pin_and_verify_mcp_hashes,
)

mcp = FastMCP("nordic-aegis-mcp")

APP_URI = "ui://nordic-aegis/dashboard.html"
DASHBOARD_META = {
    "ui": {"resourceUri": APP_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "Nordic Aegis"},
            {"type": "global", "title": "Nordic Aegis"},
        ]
    },
}
APP_ONLY_META = {"ui": {"visibility": ["app"]}}


def _default_target(target_path: str | None) -> str:
    return target_path or os.environ.get("AEGIS_DEFAULT_TARGET") or str(Path.cwd())


def _default_mcp_config(config_path: str | None) -> str:
    if config_path:
        return config_path
    candidates = [
        Path.cwd() / ".mcp.json",
        Path.home() / ".gemini" / "config" / "mcp_config.json",
        Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return str(Path.cwd() / ".mcp.json")


def _run_audit_payload(
    target_path: str | None = None,
    config_path: str | None = None,
    sample_payload: str | None = None,
) -> tuple[str, dict]:
    resolved_target = _default_target(target_path)
    resolved_config = _default_mcp_config(config_path)

    pii_res = scan_nordic_pii(target_path=resolved_target)
    schrems_res = audit_schrems_ii_flows(resolved_target)
    vec_res = audit_vectordb_gdpr(resolved_target)
    toxic_res = analyze_toxic_chains(resolved_config)
    pin_res = pin_and_verify_mcp_hashes(config_path=resolved_config)
    inj_payload = (
        sample_payload
        if sample_payload is not None
        else (Path(resolved_config).read_text(encoding="utf-8", errors="ignore") if Path(resolved_config).exists() else "")
    )
    inj_res = inspect_indirect_injection(inj_payload)

    sections = [
        ("1. Nordic PII & Secrets", pii_res.get("findings", [])),
        ("2. Schrems II Transfers", schrems_res.get("findings", [])),
        ("3. Vector DB GDPR (Art. 17)", vec_res.get("findings", [])),
        ("4. Toxic Agent Chains", toxic_res.get("findings", [])),
        ("5. MCP Pin & Rug-Pull Check", pin_res.get("findings", [])),
        ("6. Indirect Prompt Injection", inj_res.get("findings", [])),
    ]
    all_findings = [f for _, items in sections for f in items]
    counts = {sev: sum(1 for f in all_findings if f.get("severity") == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    lines = [
        "# Nordic Aegis — Full Security & GDPR Audit Report",
        "",
        f"- **Target:** {format_clickable_location(resolved_target)}",
        f"- **MCP Config:** {format_clickable_location(resolved_config)}",
        f"- **Total Findings:** {len(all_findings)} "
        f"(Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, Medium: {counts['MEDIUM']}, Low: {counts['LOW']})",
        "",
    ]
    for idx, f in enumerate(all_findings, start=1):
        loc = format_clickable_location(f.get("file_path"), f.get("line_number"))
        lines.append(
            f"{idx}. **[{f['severity']}] {f['title']}** (`{f['rule_id']}`) — "
            f"{loc} · Evidence: `{f['evidence']}` · *Fix:* {f['remediation']}"
        )

    structured = {
        "target_path": resolved_target,
        "config_path": resolved_config,
        "counts": counts,
        "total": len(all_findings),
        "findings": all_findings,
    }
    return "\n".join(lines), structured


@mcp.resource(
    APP_URI,
    name="Nordic Aegis Dashboard",
    mime_type="text/html;profile=mcp-app",
    meta={"ui": {"prefersBorder": False}},
)
def dashboard_html() -> str:
    """Serve the self-contained Nordic Aegis MCP App HTML dashboard."""
    return (Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8")


@mcp.tool()
def tool_scan_nordic_pii(
    text: str | None = None,
    target_path: str | None = None,
    pseudonymize: bool = False,
) -> str:
    """
    Scan inline text or a local file/directory for Swedish personnummer (Luhn-validated),
    samordningsnummer, organisationsnummer, SE IBANs, emails, and leaked API secrets.
    Defaults to current directory if both text and target_path are omitted.
    """
    resolved_path = None if text is not None else _default_target(target_path)
    return json.dumps(scan_nordic_pii(text=text, target_path=resolved_path, pseudonymize=pseudonymize), indent=2)


@mcp.tool()
def tool_audit_schrems_ii(target_path: str | None = None) -> str:
    """
    Audit a repository for GDPR Chapter V (Schrems II) cross-border transfer risks.
    Defaults to the current workspace directory if target_path is omitted.
    """
    return json.dumps(audit_schrems_ii_flows(_default_target(target_path)), indent=2)


@mcp.tool()
def tool_audit_vectordb_gdpr(target_path: str | None = None) -> str:
    """
    Audit Vector DB schemas and RAG ingestion code (pgvector, Chroma, Pinecone, Qdrant)
    for GDPR Article 17 (Right to Erasure) ownership keys, deletion handlers, and TTL retention.
    Defaults to the current workspace directory if target_path is omitted.
    """
    return json.dumps(audit_vectordb_gdpr(_default_target(target_path)), indent=2)


@mcp.tool()
def tool_generate_dpia_report(target_path: str | None = None) -> str:
    """
    Run all NordicGuard GDPR, Schrems II, and Vector DB audits on a project directory
    and generate a Markdown GDPR Article 35 / IMY Technical DPIA Evidence Report.
    Defaults to the current workspace directory if target_path is omitted.
    """
    return generate_dpia_report(_default_target(target_path))


@mcp.tool()
def tool_pin_and_verify_mcp(
    config_path: str | None = None,
    pin_file_path: str | None = None,
    update_pins: bool = False,
) -> str:
    """
    Cryptographically hash (SHA-256) MCP server configs or tool manifests into a baseline
    pin file and detect OWASP MCP03 Rug Pulls (post-approval mutations) and Tool Shadowing.
    Auto-discovers .mcp.json, Antigravity mcp_config.json, or Claude Desktop config if omitted.
    """
    return json.dumps(
        pin_and_verify_mcp_hashes(
            config_path=_default_mcp_config(config_path),
            pin_file_path=pin_file_path,
            update_pins=update_pins,
        ),
        indent=2,
    )


@mcp.tool()
def tool_analyze_toxic_chains(config_path: str | None = None) -> str:
    """
    Build a Source -> Sink capability graph from an MCP config to detect Toxic Agent Flows,
    unpinned npx packages, and plaintext secrets. Auto-discovers local MCP config if omitted.
    """
    return json.dumps(analyze_toxic_chains(_default_mcp_config(config_path)), indent=2)


@mcp.tool()
def tool_inspect_indirect_injection(payload: str) -> str:
    """
    Inspect untrusted tool outputs, prompts, or scraped text for indirect prompt injection,
    hidden XML tags, markdown image exfiltration, zero-width unicode, and base64 smuggling.
    """
    return json.dumps(inspect_indirect_injection(payload), indent=2)


@mcp.tool(title="Nordic Aegis Security & GDPR Dashboard", meta=DASHBOARD_META)
def tool_run_full_audit(
    target_path: str | None = None,
    config_path: str | None = None,
    sample_payload: str | None = None,
) -> CallToolResult:
    """
    Run ALL 7 Nordic Aegis checks (Nordic PII, Schrems II, Vector DB GDPR, DPIA Report,
    MCP Pin/Rug-Pull Verification, Toxic Agent Chains, and Indirect Injection) and render
    the interactive Nordic Aegis Dashboard UI in both Claude Desktop and Antigravity IDE.
    """
    markdown_text, structured = _run_audit_payload(target_path, config_path, sample_payload)
    return CallToolResult(
        content=[TextContent(type="text", text=markdown_text)],
        structuredContent=structured,
    )


@mcp.tool(meta=APP_ONLY_META)
def app_run_audit(
    target_path: str | None = None,
    config_path: str | None = None,
) -> CallToolResult:
    """App-only endpoint invoked by the Nordic Aegis Dashboard UI 'Run Scan' button."""
    markdown_text, structured = _run_audit_payload(target_path, config_path)
    return CallToolResult(
        content=[TextContent(type="text", text=markdown_text)],
        structuredContent=structured,
    )


@mcp.prompt()
def gdpr_security_audit(target_path: str | None = None) -> str:
    """Run a complete Nordic Aegis GDPR + AI Security audit on a repository."""
    target = target_path or "."
    return (
        f"Run `tool_run_full_audit` on `{target}` to open the interactive Nordic Aegis Dashboard "
        "and summarize Critical/High findings first."
    )


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
