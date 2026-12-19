# dsh-electron-hardener

Zero-token Electron desktop security auditor: flags nodeIntegration: true RCE, contextIsolation: false preload prototype escape, webSecurity: false SOP bypass, sandbox: false disabling OS sandbox, and unvalidated shell.openExternal(url) allowing file:// execution, with hardened BrowserWindow prefs.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `electron_hardener_scan`: Scan Electron JS/TS files for nodeIntegration:true, contextIsolation:false, webSecurity:false, sandbox:false, and unvalidated shell.openExternal calls.
- `electron_hardener_generate_window`: Generate hardened Electron BrowserWindow webPreferences & safeOpenExternalUrl helper from 'allowedHosts=app.example.com,docs.example.com preload=./preload.cjs'.

## Develop

```bash
npm run check
```

## License

MIT
