# 🛡️ Nordic Aegis MCP (`nordic-aegis-mcp`)

**Platform-agnostic AI Security, GDPR, Schrems II & MCP ToxicFlow Auditor** built on the **Model Context Protocol (MCP)** — with a built-in **interactive MCP App Dashboard UI** (`ui://nordic-aegis/dashboard.html`).

Plugs into **Claude Desktop, Antigravity IDE, Cursor, VS Code Copilot, Windsurf, Claude Code, and Codex** — regardless of which LLM powers them.

---

## Why This Exists (Gaps in Existing Tools)

| Existing Tool | What It Misses | How Nordic Aegis Solves It |
| :--- | :--- | :--- |
| **Gitleaks / TruffleHog** | Misses GDPR personal data & Nordic national IDs | **Luhn-validated** Swedish *personnummer*, *samordningsnummer*, *organisationsnummer* + reversible local pseudonymization (`<PNR_1>`) |
| **Presidio / `philter-mcp`** | No Schrems II or Vector DB erasure checks | **Schrems II Auditor** (flags non-EU LLM endpoints vs EU Azure OpenAI) + **`pgvector` / Vector DB GDPR Art. 17** erasure & TTL audit |
| **`mcp-scan` / `mcpsec`** | Static only — blind to multi-tool chains | **ToxicFlow Graph** (detects Source → Sink exfiltration chains) + **SHA-256 Rug-Pull pinning** & Tool Shadowing detection |

---

## What This Tool Scans

Nordic Aegis scans source code, SQL/Prisma schemas, `.env`/YAML/JSON/Terraform configs (`.py`, `.ts`, `.tsx`, `.js`, `.jsx`, `.sql`, `.prisma`, `.env`, `.yaml`, `.yml`, `.json`, `.tf`, `.md`, `.txt`, `.csv`, `.log`), and MCP manifests across **6 security & compliance domains**:

1. **Nordic & EU Personal Data (GDPR Art. 4, 87 & IMY):**
   * **Swedish *personnummer*** (`YYMMDD-XXXX` / `YYYYMMDD-XXXX`), ***samordningsnummer***, and ***organisationsnummer*** — all **Luhn-checksum & calendar validated** (zero random-number false positives).
   * **Swedish IBANs** (`SE...`) and **personal email addresses**, with optional local reversible pseudonymization (`<PNR_1>`, `<EMAIL_1>`).
2. **Hardcoded AI & Cloud Secrets (OWASP MCP01 / LLM02):**
   * OpenAI keys (`sk-...`), Anthropic keys (`sk-ant-...`), GitHub tokens (`ghp_...`), AWS access keys (`AKIA...`), and Azure Storage connection strings.
3. **Schrems II Cross-Border AI Transfers (GDPR Chapter V):**
   * Detects calls to non-EU LLM endpoints (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.cohere.ai`, `api.groq.com`, US cloud regions) when EU residency (`swedencentral`, `westeurope`, `eu-north-1`) is missing.
4. **Vector DB GDPR Governance (GDPR Art. 5(1)(e) & Art. 17):**
   * Audits `pgvector`, Chroma, Pinecone, Qdrant, and Weaviate schemas/code for missing `user_id`/`subject_id` ownership keys, missing `DELETE` / `ON DELETE CASCADE` erasure handlers, and missing TTL/retention policies.
5. **MCP Server & Agentic AI Security (OWASP MCP Top 10):**
   * **Toxic Agent Flows (`MCP06`):** Source → Sink capability graphs (e.g., database/filesystem read + Slack/HTTP/shell write in the same context).
   * **Rug Pulls & Tool Shadowing (`MCP03`):** SHA-256 baseline pinning of MCP configs and tool definitions.
   * **Supply Chain & Scope Creep (`MCP01`, `MCP02`, `MCP04`):** Unpinned `npx -y ...@latest` packages, plaintext secrets in `mcpServers.env`, and missing `additionalProperties: false` in tool schemas.
6. **Indirect Prompt Injection (OWASP LLM01 / MCP06):**
   * Hidden `<IMPORTANT>` / `<SYSTEM>` XML tag smuggling, markdown image data exfiltration, zero-width unicode steganography, and base64-encoded instruction smuggling.

> [!NOTE]
> Nordic Aegis focuses on **AI, MCP, and GDPR/Schrems II** risks. For general SAST (SQLi/XSS), dependency CVEs, or git-history secret scanning, pair it in CI with **Semgrep**, **OSV-Scanner**, or **Gitleaks**.

---

## Architecture

![Nordic Aegis MCP Technical Architecture](docs/architecture.jpg)

```mermaid
flowchart LR
    subgraph Clients["Any MCP-Compatible Host / IDE"]
        CD["Claude Desktop"]
        AG["Antigravity IDE"]
        CU["Cursor / VS Code / Codex"]
    end

    subgraph Server["nordic-aegis-mcp (Python FastMCP · stdio JSON-RPC 2.0)"]
        S["server.py\n8 MCP Tools + 1 Prompt"]
        NG["NordicGuard\n(nordic_guard.py)\n• Luhn Swedish PII\n• Schrems II Flows\n• Vector DB Art. 17\n• DPIA Report"]
        TF["ToxicFlow\n(toxic_flow.py)\n• SHA-256 Pinning\n• Source→Sink Graph\n• Indirect Injection"]
        UI["MCP App UI\n(dashboard.html)\n• Run Scan Button\n• Severity Filters\n• Clickable Links"]
    end

    CD <-->|JSON-RPC 2.0| S
    AG <-->|JSON-RPC 2.0| S
    CU <-->|JSON-RPC 2.0| S
    S --> NG
    S --> TF
    S <-->|"ui:// + structuredContent"| UI
```

---

## Minimum Requirements

* **Python:** `3.10+` (tested on Python 3.12 / 3.13)
* **Dependencies:** `mcp >= 1.0.0`, `pydantic >= 2.0.0` (installed automatically via `pip`)
* **Node.js:** `18+` *(optional — only needed if you modify `ui/src/app.ts` and rebuild `dashboard.html`; the pre-built `dashboard.html` is already included)*
* **OS:** macOS, Linux, or Windows

---

## Installation (From Scratch)

### 1. Clone the Repository
```bash
git clone https://github.com/sujithmu/nordic-aegis-mcp.git
cd nordic-aegis-mcp
```

### 2. Install the Package
*(Recommended: use a virtual environment or Conda environment.)*
```bash
pip install -e .
```
*(If offline or without build isolation: `pip install -e . --no-build-isolation --no-deps` after installing `mcp` and `pydantic`.)*

### 3. Verify Installation & Run Unit Tests
```bash
python3 -m unittest discover -s tests -v
```
Expected: `Ran 7 tests ... OK`.

---

## Platform Setup Guides

> [!TIP]
> Find your exact Python path first by running `which python3` in your terminal (e.g. `/Users/yourname/miniconda3/bin/python3` or `/path/to/.venv/bin/python`). Use that exact path in `"command"` below.

### 1. Claude Desktop
Open your Claude Desktop configuration file:
* **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
* **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

Add `nordic-aegis` inside `"mcpServers"`:
```json
{
  "mcpServers": {
    "nordic-aegis": {
      "command": "/path/to/python3",
      "args": ["-m", "nordic_aegis_mcp.server"]
    }
  }
}
```
1. Save the file and **fully quit & restart** Claude Desktop (`Cmd + Q` on macOS).
2. Confirm **`nordic-aegis`** appears under **Plugins** / **Search & Tools**.
3. Run `tool_run_full_audit` in any chat to render the interactive **Nordic Aegis Dashboard**.

---

### 2. Antigravity IDE
Open (or create) `~/.gemini/config/mcp_config.json`:
```json
{
  "mcpServers": {
    "nordic-aegis": {
      "command": "/path/to/python3",
      "args": ["-m", "nordic_aegis_mcp.server"]
    }
  }
}
```
1. Restart Antigravity IDE (`Cmd + Q` and reopen).
2. In chat, run `tool_run_full_audit` to launch the interactive dashboard inline.
3. **One-Keypress Shortcut:** The repo includes `.vscode/tasks.json` — press **`Cmd + Shift + B`** anywhere in Antigravity/VS Code to run the full DPIA audit in the terminal panel.

---

### 3. Cursor, VS Code Copilot, Windsurf, Claude Code & Codex
Most MCP-compatible IDEs/CLIs read either a project-level `.mcp.json` or their global MCP settings file using the exact same JSON format:

```json
{
  "mcpServers": {
    "nordic-aegis": {
      "command": "/path/to/python3",
      "args": ["-m", "nordic_aegis_mcp.server"]
    }
  }
}
```
* **Cursor:** Settings → **MCP** → Add new global MCP server (`.cursor/mcp.json`).
* **VS Code (Copilot Chat):** `.vscode/mcp.json` (under `"servers"`).
* **Claude Code:** `claude mcp add nordic-aegis /path/to/python3 -m nordic_aegis_mcp.server`
* **Codex CLI:** Add the `nordic-aegis` server entry to `~/.codex/config.toml` or your MCP config.

---

### 4. Standalone CLI & GitHub Actions CI (No AI Chat Needed)
Run all checks directly from any terminal or CI pipeline:
```bash
aegis-audit                                  # Audit current directory (JSON summary)
aegis-audit examples/vulnerable_rag_app      # Audit a specific folder
aegis-audit --dpia                           # Output Markdown DPIA Evidence Report
aegis-audit src --fail-on-critical           # Exit code 1 if CRITICAL findings exist
```
See `.github/workflows/aegis-audit.yml` for automated GitHub Actions integration on every push/PR.

---

## Available MCP Tools (8 Tools + 1 Prompt)

| Tool | Purpose |
| :--- | :--- |
| `tool_run_full_audit` | Runs **all checks** in one call & renders the **interactive MCP App Dashboard UI** |
| `tool_scan_nordic_pii` | Detects Luhn-valid Swedish *personnummer*, *samordningsnummer*, *organisationsnummer*, SE IBANs, emails & secrets (`pseudonymize=True` masks locally) |
| `tool_audit_schrems_ii` | Flags non-EU LLM endpoints (`api.openai.com`, `api.anthropic.com`, etc.) missing EU residency (`swedencentral` / `westeurope`) |
| `tool_audit_vectordb_gdpr` | Audits `pgvector`, Chroma, Pinecone & Qdrant schemas for GDPR Art. 17 (`user_id`, `DELETE`/cascade) and Art. 5(1)(e) TTL |
| `tool_generate_dpia_report` | Generates a Markdown **GDPR Art. 35 / IMY Technical DPIA Evidence Report** with clickable `file://` links |
| `tool_pin_and_verify_mcp` | SHA-256 pins MCP configs/manifests to detect **OWASP MCP03 Rug Pulls** & **Tool Shadowing** |
| `tool_analyze_toxic_chains` | Graphs **Source → Sink** capabilities across MCP configs to catch data-exfiltration flows & plaintext secrets |
| `tool_inspect_indirect_injection` | Detects `<IMPORTANT>` XML smuggling, markdown image exfiltration, zero-width unicode & base64 injections |
| `gdpr_security_audit` *(Prompt)* | One-click prompt template to run a full audit and prioritize Critical/High fixes |

---

## Sample Output & How to Review Results

Running `tool_run_full_audit` on `examples/vulnerable_rag_app` produces both the **interactive Dashboard UI** and a structured Markdown report:

```markdown
# Nordic Aegis — Full Security & GDPR Audit Report

- Total Findings: 18 (Critical: 8, High: 5, Medium: 4, Low: 0)

1. [CRITICAL] OpenAI API Key Exposed (SEC-OPENAI-001) — app.py:7 · Evidence: sk-p...op
2. [CRITICAL] Swedish Personnummer Detected (Luhn-Verified) (GDPR-PNR-001) — app.py:11 · Evidence: 9001...17
3. [HIGH] Potential Non-EU Data Transfer via OpenAI US API (SCHREMS-II-001) — app.py:8
4. [CRITICAL] No EU Data Residency Endpoint Configured (SCHREMS-II-002)
5. [CRITICAL] Vector Embeddings Lack Data-Subject Ownership Key (GDPR-VEC-001) — schema.sql
6. [CRITICAL] Toxic Agent Flow Detected (MCP06-TOXIC-001) — sample_mcp_config.json
7. [HIGH] Tool Shadowing Detected: 'query_records' (MCP03-SHADOW-001) — sample_mcp_config.json
8. [CRITICAL] Hidden XML/HTML Tag Instruction Smuggling (MCP03-POISON-001)
```

### How to Review & Triage Findings
1. **Fix `CRITICAL` first (Immediate Breach / IMY Fine Risk):**
   * Rotate exposed keys (`SEC-*`, `MCP01-ENV-*`) and move them to Azure Key Vault / `.env`.
   * Pseudonymize Swedish *personnummer* (`GDPR-PNR-001`) locally before sending text to any LLM.
   * Route LLM calls to an EU region such as Azure OpenAI `swedencentral` (`SCHREMS-II-002`).
   * Add `user_id` + `ON DELETE CASCADE` to vector tables (`GDPR-VEC-001`).
   * Separate data-reading MCP servers from network/shell sinks or enforce human-in-the-loop approval (`MCP06-TOXIC-001`).
2. **Fix `HIGH` next:** Pin `npx` package versions (`MCP04-SUPPLY-001`), remove shadowed duplicate tools (`MCP03-SHADOW-001`), and add vector deletion handlers (`GDPR-VEC-002`).
3. **Fix `MEDIUM`:** Add `additionalProperties: false` to MCP tool schemas (`MCP02-SCHEMA-001`) and `expires_at` TTL retention to vector stores (`GDPR-VEC-003`).
4. **Interactive Dashboard Tips:** Use the **filter pills** (`GDPR & Secrets`, `Schrems II`, `Vector DB`, `ToxicFlow`) to focus by domain, click any filename to jump straight to the code in Antigravity, or click **Ask AI to Fix** to generate a patch.

---

## Rebuilding the MCP App UI (Optional)
If you edit `ui/src/app.ts` or `ui/build-html.mjs`:
```bash
cd ui
npm install
npm run build
```
This bundles `@modelcontextprotocol/ext-apps` into `src/nordic_aegis_mcp/dashboard.html`.
