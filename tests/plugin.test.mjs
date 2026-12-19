import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("scanner catches all 5 Electron security flaws", () => {
  const dirty = [
    "new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false, webSecurity: false, sandbox: false } });",
    "shell.openExternal(reqUrl);",
  ].join("\n");
  const rules = new Set(scanText(dirty, "main.ts").map((f) => f.ruleId));
  assert.equal(rules.size, 5);
  assert.equal(scanText("new BrowserWindow({ webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true } });\n", "ok.ts").length, 0);
});

test("generator rejects wildcard host and blocks file:// URLs", async () => {
  assert.equal(generate({ input: "allowedHosts=*" }).ok, false);
  const res = generate({ input: "allowedHosts=app.example.com preload=./preload.cjs" });
  assert.equal(res.ok, true);
  const mod = await import("data:text/javascript;base64," + Buffer.from(res.code).toString("base64"));
  assert.equal(mod.HARDENED_WEB_PREFERENCES.contextIsolation, true);
  assert.throws(() => mod.validateExternalUrl("file:///etc/passwd"));
  assert.equal(mod.validateExternalUrl("https://app.example.com/help"), "https://app.example.com/help");
});

test("Cordis plugin owner gate works", async () => {
  const routes = []; const tools = new Map();
  applyPlugin({
    inject: (deps, fn) => {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.set(t.name, t) } });
      if (deps.includes("webServer")) fn({ connection: { ownerId: "u1" }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  let status = 0;
  const resMock = { headersSent: false, writeHead: (s) => { status = s; }, end: () => {} };
  await routes[0].handler({ method: "GET", url: "/dsh-electron-hardener/api/state", headers: {} }, resMock, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ method: "GET", url: "/dsh-electron-hardener/api/state", headers: {} }, resMock, { principal: { kind: "owner" } });
  assert.equal(status, 200);
  assert.equal(tools.size, 2);
});
