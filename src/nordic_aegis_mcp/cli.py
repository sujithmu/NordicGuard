"""CLI runner for Nordic Aegis MCP — zero-config automated GDPR & AI security auditing."""

import argparse
import json
import sys
from pathlib import Path

from .nordic_guard import audit_schrems_ii_flows, audit_vectordb_gdpr, generate_dpia_report, scan_nordic_pii
from .toxic_flow import analyze_toxic_chains, inspect_indirect_injection, pin_and_verify_mcp_hashes


def find_mcp_configs(root: Path) -> list[Path]:
    """Auto-discover MCP config files in a repository."""
    candidates: list[Path] = []
    for pattern in (".mcp.json", "claude_desktop_config.json", "*mcp_config*.json"):
        candidates.extend(root.rglob(pattern))
    return sorted(set(candidates))


def run_all_checks(target: Path) -> dict:
    """Execute all 7 Nordic Aegis checks on target directory."""
    pii_res = scan_nordic_pii(target_path=str(target))
    schrems_res = audit_schrems_ii_flows(str(target))
    vec_res = audit_vectordb_gdpr(str(target))
    mcp_configs = find_mcp_configs(target)

    toxic_results = [analyze_toxic_chains(str(cfg)) for cfg in mcp_configs]
    pin_results = [pin_and_verify_mcp_hashes(str(cfg)) for cfg in mcp_configs]
    injection_results = [
        inspect_indirect_injection(cfg.read_text(encoding="utf-8", errors="ignore")) for cfg in mcp_configs
    ]

    all_findings = (
        pii_res.get("findings", [])
        + schrems_res.get("findings", [])
        + vec_res.get("findings", [])
        + [f for r in toxic_results for f in r.get("findings", [])]
        + [f for r in pin_results for f in r.get("findings", [])]
        + [f for r in injection_results for f in r.get("findings", [])]
    )

    total_critical = sum(1 for f in all_findings if f.get("severity") == "CRITICAL")
    return {
        "target": str(target),
        "total_findings": len(all_findings),
        "critical": total_critical,
        "checks": {
            "1_nordic_pii": pii_res.get("total_findings", 0),
            "2_schrems_ii": schrems_res.get("total_findings", 0),
            "3_vectordb_gdpr": vec_res.get("total_findings", 0),
            "4_toxic_chains": sum(r.get("total_findings", 0) for r in toxic_results),
            "5_mcp_pin_verify": sum(r.get("total_findings", 0) for r in pin_results),
            "6_indirect_injection": sum(r.get("total_findings", 0) for r in injection_results),
        },
        "mcp_configs_scanned": [str(c) for c in mcp_configs],
        "findings": all_findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="aegis-audit",
        description="Run all 7 Nordic Aegis GDPR & AI security checks in one command.",
    )
    parser.add_argument("target", nargs="?", default=".", help="Directory to audit (defaults to current directory)")
    parser.add_argument("--dpia", action="store_true", help="Print full Markdown DPIA Evidence Report")
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit with code 1 if CRITICAL findings exist")
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        sys.exit(2)

    results = run_all_checks(target)
    if args.dpia:
        print(generate_dpia_report(str(target)))
    else:
        print(json.dumps(results, indent=2))

    if args.fail_on_critical and results["critical"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
