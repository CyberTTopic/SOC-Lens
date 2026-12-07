# SOC Lens · changes from v5.0

Base: the original attached file (SHA-256 7384627d575516813e0982162abe63161c6230f57746f59bc65a61c07062f7cf).

## Security

- Inline scripts moved to `js/libs.js` (library loader) and `js/app.js` (application). Same execution order, synchronous.
- Removed the inline handler `onclick="window.print()"`. The print button now uses `data-print` and a delegated listener in `js/app.js`.
- CSP: `script-src` no longer allows `'unsafe-inline'`. Only `'self'` and `https://cdn.jsdelivr.net`.
- `style-src` still allows `'unsafe-inline'`, because the app uses `style=` attributes in many templates. Pending: move these to CSS classes.

## Language (Spanish / English)

- EN / ES button at the start of the top bar. The choice is saved in this browser (`soclens.v5.lang`).
- Translates: the menu, tab titles, headings, buttons and the home page. The document title also changes.
- Still in Spanish: findings, incidents, generated reports, toast messages, KPI labels, and paragraphs that mix text and bold markup (for example, "Privacy and limits"). These come from the analysis engine and will be translated in a later release.

## Verification of this version

- Full test suite (`tests/run-all.js`) against the packaged page: all tests pass.
- Chromium (Playwright): language switch, persistence after reload, switching back to Spanish, English demo with translated tabs, no console errors.
- Escaping review: `chips()` escapes with `esc()`, and `enlaces()` only inserts URL-encoded values.

## Pending (not included in this version)

- Review the `innerHTML` insertion points that use file data (user, IP, host, process). This version's review is partial.
- Review the detection heuristics (`detectBrute`, `detectSpray`, `detectLogins`, `detectEscalation`, `detectAnomalies`).
- Field map and JSON catalog (`soclens_catalog.json`, `soclens_field_map.json`) not yet integrated.

## Tests performed

- Syntax: `node --check` on `js/libs.js` and `js/app.js`: OK.
- Headless Chromium: page loads, `loadDemo()` generates 8 KPIs, no CSP or JavaScript errors.
- Not tested: exports (XLSX, PDF, Word) and charts (Chart.js). They require `vendor/` or access to jsDelivr.

## Deployment requirement

- Keep the `vendor/` folder with `xlsx.full.min.js`, `chart.umd.min.js` and `jspdf.umd.min.js` (the files the loader looks for first), or rely on jsDelivr with SRI.
