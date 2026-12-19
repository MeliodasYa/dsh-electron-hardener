import path from "node:path";

const EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py", ".json", ".yml", ".yaml", ".sql", ".xml", ".plist", ".env"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  const base = path.basename(norm);
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js") || base === "package-lock.json" || base === "last-scan.json") return false;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext) {
  let src = String(text || "");
  const hashComment = ext === ".py" || ext === ".yml" || ext === ".yaml" || ext === ".env";
  const sqlComment = ext === ".sql";
  if (!hashComment && !sqlComment) src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => {
    if (hashComment) return line.replace(/(^|\s)#.*$/, "$1");
    if (sqlComment) return line.replace(/(^|\s)--.*$/, "$1");
    return line.replace(/(^|[^:"'\\])\/\/.*$/, "$1");
  });
}

export function scanText(rawText, fileLabel = "src/main.ts") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext);
  const full = lines.join("\n");
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;
    if (/nodeIntegration\s*:\s*true\b/.test(code)) {
      push("ELECTRON_NODE_INTEGRATION_TRUE", "CRITICAL", i, 0,
        "nodeIntegration: true lets any renderer XSS execute arbitrary OS commands via Node APIs.",
        "Set nodeIntegration: false and expose minimal IPC via contextBridge.");
    }
    if (/contextIsolation\s*:\s*false\b/.test(code)) {
      push("ELECTRON_CONTEXT_ISOLATION_FALSE", "CRITICAL", i, 0,
        "contextIsolation: false lets renderer scripts tamper with preload prototypes and invoke internal APIs.",
        "Keep contextIsolation: true on every BrowserWindow.");
    }
    if (/webSecurity\s*:\s*false\b/.test(code)) {
      push("ELECTRON_WEB_SECURITY_FALSE", "CRITICAL", i, 0,
        "webSecurity: false disables the Same-Origin Policy and allows cross-origin credential theft.",
        "Keep webSecurity: true and proxy APIs cleanly.");
    }
    if (/sandbox\s*:\s*false\b/.test(code)) {
      push("ELECTRON_SANDBOX_FALSE", "HIGH", i, 0,
        "sandbox: false disables Chromium's OS-level renderer sandbox.",
        "Enable sandbox: true for all renderer windows.");
    }
    if (/shell\.openExternal\s*\(/.test(code) && !/protocol\s*===\s*["']https:|allowedProtocols|safeOpenExternal/i.test(full)) {
      push("ELECTRON_UNVALIDATED_OPEN_EXTERNAL", "CRITICAL", i, 0,
        "Calling shell.openExternal(url) without strict https: allowlist permits file:// or OS handler RCE.",
        "Parse via new URL(url) and allow only https: URLs on approved hosts.");
    }
  }
  return findings;
}
