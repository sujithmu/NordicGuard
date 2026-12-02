import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps";

interface Finding {
  rule_id: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  regulation_or_owasp: string;
  file_path?: string | null;
  line_number?: number | null;
  evidence: string;
  remediation: string;
}

interface AuditPayload {
  target_path: string;
  config_path: string;
  counts: { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number };
  total: number;
  findings: Finding[];
}

const app = new App({ name: "Nordic Aegis", version: "0.2.0" }, {});
let currentData: AuditPayload | null = null;
let activeFilter = "ALL";

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderLoading(message = "Running Nordic Aegis GDPR & ToxicFlow scan...") {
  const list = document.getElementById("findings-list");
  if (list) {
    list.innerHTML = `<div class="empty">${escapeHtml(message)}</div>`;
  }
}

function matchesFilter(f: Finding): boolean {
  if (activeFilter === "ALL") return true;
  if (activeFilter === "GDPR") return f.category.includes("GDPR") || f.category.includes("Secret");
  if (activeFilter === "SCHREMS") return f.category.includes("Schrems");
  if (activeFilter === "VECTOR") return f.category.includes("Vector");
  if (activeFilter === "TOXIC") return f.category.includes("OWASP");
  return true;
}

function render(data: AuditPayload | null | undefined) {
  if (!data || !Array.isArray(data.findings)) return;
  currentData = data;

  const targetInput = document.getElementById("target-input") as HTMLInputElement | null;
  const configInput = document.getElementById("config-input") as HTMLInputElement | null;
  if (targetInput && data.target_path) targetInput.value = data.target_path;
  if (configInput && data.config_path) configInput.value = data.config_path;

  const setStat = (id: string, val: number) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  };
  setStat("stat-critical", data.counts?.CRITICAL ?? 0);
  setStat("stat-high", data.counts?.HIGH ?? 0);
  setStat("stat-medium", data.counts?.MEDIUM ?? 0);
  setStat("stat-total", data.total ?? data.findings.length);

  const list = document.getElementById("findings-list");
  if (!list) return;

  const filtered = data.findings.filter(matchesFilter);
  if (filtered.length === 0) {
    list.innerHTML = `<div class="empty">No findings for this filter.</div>`;
    return;
  }

  const caps = app.getHostCapabilities();
  const canMessage = Boolean((caps as Record<string, unknown> | undefined)?.message);

  list.innerHTML = filtered
    .map((f, idx) => {
      const fileName = f.file_path ? f.file_path.split("/").pop() : null;
      const locLabel = fileName ? (f.line_number ? `${fileName}:${f.line_number}` : fileName) : "N/A";
      const fileBtn = f.file_path
        ? `<button class="link-btn" data-action="open-file" data-idx="${idx}">${escapeHtml(locLabel)}</button>`
        : `<span class="muted">N/A</span>`;
      const fixBtn = canMessage
        ? `<button class="fix-btn" data-action="ask-fix" data-idx="${idx}">Ask AI to Fix</button>`
        : "";

      return `
        <div class="card sev-${f.severity}">
          <div class="card-head">
            <span class="badge badge-${f.severity}">${f.severity}</span>
            <span class="rule-id">${escapeHtml(f.rule_id)}</span>
            <span class="title">${escapeHtml(f.title)}</span>
          </div>
          <div class="meta">
            <span><strong>Mapping:</strong> ${escapeHtml(f.regulation_or_owasp)}</span>
            <span><strong>Location:</strong> ${fileBtn}</span>
          </div>
          <div class="evidence"><code>${escapeHtml(f.evidence)}</code></div>
          <div class="remediation">
            <span><strong>Fix:</strong> ${escapeHtml(f.remediation)}</span>
            ${fixBtn}
          </div>
        </div>
      `;
    })
    .join("");

  list.querySelectorAll<HTMLButtonElement>("[data-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.dataset.action;
      const idx = Number(btn.dataset.idx);
      const finding = filtered[idx];
      if (!finding) return;

      if (action === "open-file" && finding.file_path) {
        try {
          await app.request(
            {
              method: "com.google.antigravity/toggle-aux-pane",
              params: {
                tabType: "fileView",
                uri: `file://${finding.file_path}`,
              },
            },
            { parse: (x: unknown) => x } as never
          );
        } catch {
          if (canMessage) {
            await app.sendMessage({
              role: "user",
              content: [{ type: "text", text: `Open and inspect ${finding.file_path}${finding.line_number ? `:${finding.line_number}` : ""}` }],
            });
          }
        }
      } else if (action === "ask-fix" && canMessage) {
        await app.sendMessage({
          role: "user",
          content: [
            {
              type: "text",
              text: `Fix ${finding.rule_id} (${finding.title}) in ${finding.file_path || "the project"}: ${finding.remediation}`,
            },
          ],
        });
      }
    });
  });
}

async function runAuditFromUI() {
  const targetInput = document.getElementById("target-input") as HTMLInputElement | null;
  const configInput = document.getElementById("config-input") as HTMLInputElement | null;
  const runBtn = document.getElementById("run-btn") as HTMLButtonElement | null;

  if (runBtn) runBtn.disabled = true;
  renderLoading();
  try {
    const res = await app.callServerTool({
      name: "app_run_audit",
      arguments: {
        target_path: targetInput?.value.trim() || undefined,
        config_path: configInput?.value.trim() || undefined,
      },
    });
    if (res?.structuredContent) {
      render(res.structuredContent as unknown as AuditPayload);
    }
  } catch (err) {
    renderLoading(`Scan failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    if (runBtn) runBtn.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("run-btn")?.addEventListener("click", runAuditFromUI);
  document.querySelectorAll<HTMLButtonElement>(".pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      activeFilter = pill.dataset.filter || "ALL";
      render(currentData);
    });
  });
});

app.ontoolinput = () => renderLoading();
app.ontoolresult = (result) => {
  if (result?.structuredContent) {
    render(result.structuredContent as unknown as AuditPayload);
  }
};
app.onhostcontextchanged = (ctx) => {
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

async function init() {
  await app.connect();
  const ctx = app.getHostContext();
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
}

init();
