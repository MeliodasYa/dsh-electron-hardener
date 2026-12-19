function parseKv(input) {
  const out = {};
  for (const part of String(input || "").trim().split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

export function generate({ input = "allowedHosts=app.example.com,docs.example.com preload=./preload.cjs" } = {}) {
  const kv = parseKv(input);
  const allowedHosts = String(kv.allowedHosts || "app.example.com").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const preload = kv.preload || "./preload.cjs";
  if (allowedHosts.length === 0 || allowedHosts.includes("*")) {
    return { ok: false, error: "allowedHosts must be explicit hostnames (no wildcard '*')." };
  }
  const lines = [
    "const ALLOWED_HOSTS = new Set(" + JSON.stringify(allowedHosts) + ");",
    "export const HARDENED_WEB_PREFERENCES = {",
    "  preload: " + JSON.stringify(preload) + ",",
    "  nodeIntegration: false,",
    "  contextIsolation: true,",
    "  sandbox: true,",
    "  webSecurity: true,",
    "  allowRunningInsecureContent: false,",
    "};",
    "",
    "export function validateExternalUrl(rawUrl) {",
    "  const u = new URL(String(rawUrl || \"\"));",
    "  if (u.protocol !== \"https:\" || !ALLOWED_HOSTS.has(u.hostname.toLowerCase())) throw new Error(\"Blocked external URL\");",
    "  return u.toString();",
    "}",
  ];
  return { ok: true, allowedHosts, preload, code: lines.join("\n") + "\n" };
}
