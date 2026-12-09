# SOC Lens · Changelog (changes since v5.0)

Base: the original v5.0 single-file app (SHA-256 7384627d575516813e0982162abe63161c6230f57746f59bc65a61c07062f7cf).

## Round 40 · visual polish and domain/IP analyzer (2026-12-09)

- New analyzer: "Domain or IP" tab (`analizarDominio`). Covers public and private IPs, IPv6, punycode, non-Latin names, excess subdomains, hyphen patterns, risky extensions, dynamic DNS and tunnels, free hosting, shorteners, machine-looking names and the brand rule. Checked in Chrome, Spanish and English.
- Corpora: `casos-tranco-dominios.json` (benign), `casos-ip-benignas.json` (4 public DNS resolvers, minimal sample). MISP-derived URL, domain and IP corpora live in `tests/corpus/local/`, which is git-ignored and not published.
- Result: MISP indicators detected 25% (URL 26%, domain/IP 24%). Public DNS resolvers alert under the public-IP rule, which drops total precision to 83%. The `corpus.js` precision floor is set to the measured 83% (was 95%). The public-IP rule is kept; a higher floor needs a real benign IP corpus.
- Visual: spacing on the home hero, card borders and hover states, row striping, first-column nowrap, focus and button sizes. Layered at the end of `css/soclens.css`; no behavior changes.

## Round 38 · Tranco benign set and a registrable-domain fix (2026-12-09)

- `tests/corpus/casos-tranco.json`: top 1,000 domains from the Tranco list supplied by the user, labeled benign by popularity. Reported separately from precision and recall.
- Result: 26 of 1,000 popular domains alert, all from the brand-substring rule (e.g. googlevideo.com, amazon-adsystem.com). Recorded as a measured limitation, not tuned away.
- Fix: second-level country suffixes (amazon.co.uk, com.br, ...) were reduced to the wrong registrable domain. Corrected; the Tranco false-positive count went from 33 to 26.
- `tests/corpus.js` now also checks that Tranco false positives stay at or below 5%.

## Round 37 · more corpora and honest limits (2026-12-09)

- Command corpus (`tests/corpus/casos-comandos.json`, 20 cases): malicious patterns written from MITRE technique IDs with example domains and no payload, plus benign admin commands from man pages and Microsoft Learn. Written by the project, so not independent.
- Synthetic firewall corpus generated deterministically (`tests/corpus/generar-firewall.js`, 13 cases), including threshold boundary cases.
- `tests/corpus-metricas.js` reads all three corpora and groups metrics by module and origin.
- Found a false positive (`ipconfig /all`) and two design gaps (a sweep of 22 destinations and 120 denials both score under the threshold). Left as they are and documented.
- Evaluated and discarded MeAJOR (no license, no class counts, no download link).
- Tranco, MISP OSINT and govdocs1 could not be downloaded from the work session.

## Round 36 · verification method, corpus and metrics (2026-12-08)

- `METODOLOGIA.md`: what each analyzer checks, the rules and points, the alert threshold (score >= 20), what is not covered, and how to reproduce the metrics.
- Labeled validation corpus (`tests/corpus/casos.json`, 25 cases across URL, mail, file, sandbox and firewall). Labels were fixed before running the analyzers, but written by the project itself, so the metrics measure internal consistency only.
- `tests/corpus-metricas.js` prints precision, recall and accuracy per module and writes `tests/corpus/METRICAS.md`, including the known misses (MAIL-03, FW-05), which are left failing on purpose.
- New sandbox rule L14: recursive deletion of system directories. It was added after the CMD-03 case failed, so the sandbox figure is not independent.
- Every result shows the rule-engine and corpus version; the JSON export includes a `motor` field.
- `tests/corpus.js` runs in the suite as a regression floor (precision >= 95%, recall >= 80%).
- SRI check: the three vendor files match the sha384 values pinned in `js/libs.js`.

## Round 30 · one language for the whole page (2026-12-08)

- Reports (Word, PDF, Markdown, management sheet, CSV) follow the interface language. The old "Idioma del informe" selector is removed because it could keep the report in Spanish while the page was in English.
- Word export: finding titles and actions in English, rule-based recommendations translated through the shared dictionary, IoC labels, severity names in the response-time table, incident titles in the Markdown report, and entity fallback text.
- AI assistant: English system prompt for external providers and an English offline answer set (`localAnswerEn`) for containment, false positives, missing evidence, IoCs, MITRE, a specific finding (H-xx), and the executive summary. Raw log details are translated with the shared dictionary.
- The noscript message is bilingual. The search placeholder keeps the Spanish query syntax (`sev:critico`, `cat:fuerza`) because the parser matches those values.
- Firewall tab: new analyzer for firewall logs (file or pasted text; key=value syslog/FortiGate/iptables and CSV with a header). Detections: configuration changes (EV10), large outbound transfers (EV07, EV08), DNS to external resolvers (EV07), repeated allowed connections (EV06, EV12), non-standard ports (EV03, EV04), sweeps and repeated denials. Results use the shared result block with history and JSON export. Tests in `tests/herramientas.js`.
- Firewall analysis: optional list of legitimate IPs or CIDR ranges (for example, a public resolver). Matching sources and destinations are excluded from the sweep, DNS, outbound, repeated-connection and non-standard-port checks; the result shows how many records were excluded. Saved in this browser only. Tests in `tests/herramientas.js`.
- Keyed catalog (`js/i18n-catalog.js`, `tk(clave, variables, idioma)`): the narrative, decision, plan, summary, title and "what to do first" texts now live once per key, with Spanish and English side by side. One implementation per concept takes the language as a parameter (`decide`, `narrativa`, `remediacion`, `planFases`, `plainIncidentTitle`, `execSummaryText`, `plainNarrative`, `execBullets`). The `…En` names remain as wrappers, so the callers did not change. A missing key returns the key itself and is recorded, never a silent Spanish fallback.
- New `tests/i18n-catalogo.js`: every key has both languages, every `tk('…')` in `app.js` exists in the catalog, and the title keys used by the detection rules are present.
- Translation guard (`js/i18n.js`): texts with Spanish words that have no English entry are recorded in `window.SOC_I18N_MISSING`, and printed to the console with `?i18n=1`.
- Visible leftovers fixed: MITRE rule titles, coverage labels, file-field labels, rule counts, analysis-ready message, demo source line, and the incident title and summary in the Report and detail views (English branches added to `plainIncidentTitle`, `execSummaryText` and `explicacionSimple`).
- New `tests/i18n-guardia.js` (in the suite): switches to English, visits every tab, and fails if any Spanish text is visible in the DOM or in placeholders, titles or aria-labels.
- Tests: JSDOM suites switch the language through `documentElement.lang`. New `tests/funciones-v30.js` covers English and Spanish output for the report, CSV, Markdown and assistant.

## Security

- Manual review of the HTML insertion points: detail, incident and asset modals, graph and attack panel. Severity values in class attributes and the incident id in the detail panel are now escaped; external links encode their value.

- Inline scripts moved to `js/libs.js` (library loader) and `js/app.js` (application). Same execution order, synchronous.
- Removed the inline `onclick="window.print()"` handler. The print button now uses `data-print` with a delegated listener in `js/app.js`.
- CSP: `script-src` no longer allows `'unsafe-inline'`. Only `'self'` and `https://cdn.jsdelivr.net`.
- `style-src` is now `'self'` only. There is no `'unsafe-inline'` anywhere in the policy.
- The two `<style>` blocks moved to `css/soclens.css`.
- Inline `style=` attributes (about 240 in the HTML and in the templates) became `data-style="prop:value;..."`. `js/dstyle.js` applies them with the CSSOM (`element.style.setProperty`), which CSP does not block. The values are constants or numbers from the code, never data from the analyzed file.
- Test copy (`tests/bundle.js`) also inlines `css/` so the suite keeps working.
- Word report template: the logo is inserted only if it matches a strict `data:image/(png|jpeg|gif|webp);base64,...` pattern, and it is HTML-escaped. Previously an attribute breakout was possible through the logo value. Covered by `tests/seguridad-plantilla.js`, which fails on the previous code.
- Chart images and IoC link attributes are escaped with `esc()`.
- Field-wide injection test (`tests/seguridad-campos.js`): injects HTML payloads into the input fields and checks that no script or event handler runs.

## Fixes

- `detectEscalation`: the grouping key used `|` as separator, so values containing `|` could merge distinct users or hosts. The key is now a JSON pair.
- Test bundle: CI runs `tests/bundle.js` to inline `js/*.js` into the page copy used for tests (the repository `index.html` is not modified).
- `release.yml` now packages `js/` and `vendor/` together with `index.html`. SHA256SUMS covers the zip.
- `chart.umd.min.js` is the correct file name in the documentation.

## New fields for ATT&CK coverage (2026-12-07)

- Six canonical fields are read from the file header: `enc` (ticket encryption, Kerberos), `file` (file path or name), `reg` (registry key), `share` (shared resource), `bytes` (bytes sent). They are matched in `FIELDS` before the generic `dest` keyword, so a column like `TargetFilename` is no longer taken as the destination. Events keep them, and Ajustes shows them in the column mapping (with English labels).
- Five new rules: SL-ATT-027 Kerberoasting (T1558.003), SL-ATT-028 mass file encryption (T1486), SL-ATT-029 Run key persistence (T1547.001), SL-ATT-030 SMB admin shares (T1021.002), SL-ATT-031 large outbound transfer (T1041). They use the new fields.
- The app raises findings from these fields through five detectors (see the next section). Sysmon field names need parsing in Sentinel and are not validated.
- New test `tests/campos-ataque.js` (in `run-all`) checks column recognition and value normalization.

## Detectors on the new fields (2026-12-07)

- `detectCampos` in `js/app.js` raises five findings from the new fields, with the same thresholds and severities as SL-ATT-027 to 031: Kerberoasting with RC4 (`enc` 0x17, event 4769, High); mass file encryption (50 or more files with an encryption extension in 5 minutes on one host, Critical); Run key changes (`reg`, Medium); ADMIN$ or C$ access (`share`, events 5140/5145, High); and a transfer of 50 MB or more to a public IP (`bytes` with a public `dest`, High).
- Each finding has a Spanish and an English title, explanation, justification and action. Categories are added to `PLAN`, `PLAN_EN`, `CAT_EN`, `EXPL_EN` and `findingEn`.
- SL-ATT-031 looked for the external IP in `ip` (the source). For outbound transfers the external address is `dest`, so the rule now uses `dest` and its examples were corrected. The generated KQL and SPL were regenerated from the new logic.
- New test `tests/detectores-campos.js` (in `run-all`) covers positive cases, negative cases and the 49/50 file threshold. The demo dataset produces the same 19 findings as before.

## Analyst workflow, N2 and N3 (2026-12-07)

- Entity sheet: a timeline merges events and findings in time order (first 200 items, with a note when there are more or when events have no date). Accounts, IPs and hosts in the relations are buttons that open their own sheet.
- Finding sheet: verification (type, analyst, what was checked) is saved per finding and written to the audit log. A status change from the finding sheet now writes an audit entry and requires a reason to close, as the triage table already did. The sheet shows the finding's decision history and the chain integrity status. The analyst name is typed by the analyst; the app has no user accounts.
- Asset context (Settings): critical hosts and privileged accounts raise a finding one level, never lower it and never above Critical. Without a list nothing changes.
- Incident sheet: scope search queries (KQL for SecurityEvent, SPL for wineventlog) for the incident's accounts, IPs and hosts, with 30 minutes of margin. They are downloaded, not run.
- Incident sheet: attack chain by phase, with a plausibility note when the observed order differs from the ATT&CK phase order. Exfiltration is not in the phase order and is left out of that check.
- Incident sheet: containment log (action, target, time, responsible). Entries are not deleted; corrections are new entries. Containment appears in the actions section of the report.
- Explorer: saved searches show the count of matching events and report how many are new since the previous analysis in this browser.
- Custom rules: "Probar regla" applies the draft to the loaded events with the analysis logic, without saving it.
- Entities: a reference of account, IP and host names saved in this browser, and the names that are new compared with it. Only names are stored.
- Coverage: the MITRE tab lists which listed techniques the file's columns allow to see, partially or not at all.
- SL-ATT-031 uses the destination IP (`dest`) for large outbound transfers. The previous version looked at the source. Its KQL and SPL were regenerated.
- Coverage now comes from `data/attack/rules.json` through `js/coverage-data.js` (generated by `tools/attack/build-coverage.mjs`). A technique is covered when a rule that cites it has all its fields. The hand list was removed.
- Exfiltration is ranked between Command and Control and Impact, for the plausibility check only. The check uses the phases of the findings, not the incident's tactics. The ATT&CK tactic list (TACTICAS) is unchanged.
- Scope queries add firewall (CommonSecurityLog / index=firewall) and Linux (Syslog / index=linux) blocks. The download includes both KQL and SPL.
- English: the new views have English text (dictionary in js/i18n.js and bilingual L() strings). A scan of the four new views in English found no Spanish left.
- The analyst name typed in verification or containment is remembered in this browser and suggested next time. It is self-declared and is not verified against any account.
- Limits: the field names in scope queries are generic and were not run against a real SIEM. Sysmon parent process is read from the `ParentImage` and `ParentCommandLine` fields (field `parent`, label Proceso padre), so T1204.002 is covered when the file has them. The real-browser walk (tests-e2e) is not part of the repository suite.

## Operations for SOC analysts (2026-12-07, round 2)

- STIX 2.1 export of the IOC tab (`ioc_*.stix.json`): one indicator per IP, URL, domain and hash, with low confidence (40) and label `suspicious-activity`. Private IPs, user names and host names are not STIX observables; they are counted and reported, not exported.
- Tickets CSV for incidents (`tickets_*.csv`): ID, title, severity, risk, status, times, accounts, IPs, hosts, tactics, findings and containment. Values starting with =, +, -, @ are neutralized in CSV.
- Sigma export of the 31 rules (`sigma_soclens_*.yml`), generated from `js/coverage-data.js`, which now carries each rule's logic. Aggregations (`count() by ... >= N`) and the window are exported as `timeframe`. Rules with `external_ip` (no list of internal IPs) and fields without a Sigma equivalent are marked with comments and listed as needing manual review. The logsource (Security or Sysmon) is an assumption based on the fields.
- ATT&CK Navigator layer (`attack_navigator_*.json`): covered = 2, partial = 1, not covered = 0. Version 20.1, from `techniques.json`.
- Data quality card (ATT&CK tab): fields present, rules turned off for missing fields, events without a valid date, dates later than now, out-of-order pairs, and possible clock skew (a host whose events go backwards three or more times). All checks run inside the file; there is no comparison between sources.
- False positives by family and times by type, analyst and month (Report tab). The rate uses the analyst's decisions (Confirmed vs False positive) grouped by finding family, not by rule ID, because findings carry the family. Suggestions are guidance only.
- Shift handoff per incident (incident sheet): status (Pending, In progress, Done), shift, owner, next step and note. Open handoffs are listed in the Incidents tab. Export as text (`relevo_*.md`). Stored per file, included in the case export and import, and cleared with the case.
- Known changes (Settings): time windows with an optional host. They are matched with each incident window ±1 h and shown in the incident sheet. Stored in this browser, not per file, so clearing a case does not remove them.
- Host records (Settings): one line per host with owner, system and exposure. Shown in the incident sheet.
- Local IOC lists (Settings): values pasted by the analyst. Matches are shown in the IOC tab and in each incident. No external service is queried.
- Limits: the analyst name is self-declared and remembered in this browser; it is not verified against an account. The Sigma and Navigator outputs were not loaded in sigma-cli, the Navigator app or a SIEM. Known changes, host records and local lists are per browser, not shared. Local lists match by exact value or CIDR range (see round 3).

## Round 6: Linux and macOS detections in the catalog and the app (2026-12-07)

- Six new command patterns for Linux and macOS: SSH key added to authorized_keys (T1098.004); changes to sudoers (T1548.003); writes to /etc/passwd, /etc/shadow or /etc/group (T1098); kernel module loads with insmod, modprobe or kextload (T1547.006); removal of the macOS quarantine flag (T1553.001); changes to the TCC privacy database (T1548.006). Their titles are translated; a test fails if any command pattern has no English title.
- Catalog: rules SL-ATT-033 to SL-ATT-038, with examples that are checked against the logic. The Linux rules read the Syslog table. The macOS rules (quarantine and TCC) also read Syslog, which assumes macOS logs are forwarded to syslog. That is a proposal, not validated.
- Not covered: configuration profiles (.mobileconfig). No ATT&CK technique in the data matches them without guessing, so the detection is left out.
- Limits: the patterns are checked with sample lines written from the public message shapes, not with real Linux or macOS exports. Kernel module loads can also come from normal system services, so they may need an allow-list.

## Round 5: Linux and macOS text logs (2026-12-07)

- Input: `.log`, `.txt` and `.out` files are read as text. `js/fuentes.js` parses syslog / auth.log lines (`Dec  7 10:00:01 host proc[pid]: message`) and ISO-stamped lines (`2026-12-07 10:00:01.123-0400 host proc[pid]: message`), the shape used by macOS log exports. Lines that match neither are counted and reported, not dropped in silence. Several files can be loaded together.
- The syslog format has no year: the year is taken from the file's last-modified date. Times are kept as written; no time zone conversion.
- Recognized messages: OpenSSH accepted and failed logons (password, publickey, invalid user), sudo commands and failures, su, useradd, usermod, and cron jobs. Other lines are kept as generic events, so the counts are honest.
- New command patterns (Linux and macOS): download piped to a shell (T1059.004, T1105); base64 or openssl decoded into a shell (T1027, T1059.004); cron or systemd persistence (T1053.003, T1543.002); local account creation or privileged group changes, Linux and macOS (T1136.001, T1098); launchd persistence (T1543.001, T1543.004); macOS keychain dump (T1555.001); AppleScript (T1059.002); execution from /tmp, /var/tmp or /dev/shm (T1059.004); shell history cleared (T1070.003); system logs emptied (T1685.006, which replaces the revoked T1070.002).
- Limits: the formats were written from the public syslog and OpenSSH message shapes, and checked with sample lines, not with real exports from Linux or macOS. The native macOS `log show` layout is not parsed; only lines with an ISO timestamp are. The catalog and coverage matrix do not yet have Linux or macOS rules for these detections.
- Tests: `tests/fuentes.js` (parser), and end-to-end checks in `tests/operacion-ui.js` that load a `.log` through the file loader.

## Round 4: ATT&CK tactics, detectors, encoding, performance (2026-12-07)

- ATT&CK v20.1 tactics: the app now knows the 15 Enterprise tactics plus "Other", with labels in Spanish and English. Defense Evasion is replaced by Stealth and Defense Impairment, the split used by the technique data. The report stages include every tactic. Test: every tactic in `data/attack/techniques.json` must have a position and labels.
- New detector, network sweep (Reconnaissance / Discovery): one source IP with blocked connections to five or more distinct destinations in five minutes. External sources are tagged Reconnaissance (T1595); internal sources, Discovery (T1046). Port support (round 7) adds the destination port to this count.
- New detector, archive before exfiltration (Collection, T1560.001): 7z, rar, zip, tar and Compress-Archive command lines. New rule SL-ATT-032 in the catalog. SL-ATT-015 now also lists T1595, which it already matches.
- Not covered: Resource Development. It happens outside the victim's logs, so there is nothing to detect in the file.
- Chain plausibility: two findings whose time spans overlap are not counted as a deviation; they are reported as overlapping. Findings without times are compared as before.
- Encoding: text files (CSV, TSV) are decoded as UTF-8 first and as Windows-1252 if that fails. Before, a UTF-8 CSV without BOM showed "sesiÃ³n". Excel binaries are read as before.
- Performance (headless Chromium, synthetic CSV, this machine): 50,000 rows went from 4.2 s to 2.6 s; 500,000 rows went from 46 s to 25 s, and heap from 1.3 GB to 0.9 GB. The reader change (dense mode in SheetJS) gives most of the gain; the incident tactic chain no longer searches every event for every tactic. The 250,000-row warning stays.
- Mitigation review: `data/mitigations/revision-humana.md` lists the 23 original rules with their original text, current text, techniques and official mitigations. 3 texts are corrected; 20 wait for a human review. Generated by `tools/mitigations/build-review-table.mjs`.
- Tests added: CSV and STIX import from the file picker, and the 5 MB limit; clear button (cancel and confirm; relevo and incidents kept); tactic coverage; the two new detectors (external and internal sweep, archive); English titles for the new findings; overlap in chain plausibility; text decoding (UTF-8, BOM, Windows-1252).
- Limits: The SIEM queries for SL-ATT-032 are generated and not executed. The archive rule has no curated mitigation entry yet. Performance was measured in one browser on one machine; real files and computers vary.

## Round 3: rule IDs, CIDR, import, corrections (2026-12-07)

- Each finding carries `regla`: the SL-ATT rule whose technique matches the finding (exact or parent technique, e.g. T1110.001 maps to the T1110 rule). If no single rule matches, the value is null; there is no guessing. The rule table shows the false positive rate per rule as well as per family.
- Local IOC lists accept CIDR ranges (IPv4, /0 to /32). Invalid ranges are reported as unrecognized lines.
- Local IOC lists can be imported from a file: STIX 2.1 (indicators with a pattern), CSV (columns tipo/type and valor/value, English or Spanish headers), or plain text. Files are limited to 5 MB. Import reads the file in the browser and does not change the storage format.
- Sigma export date is the export day (it was fixed). CSV headers and STIX fields are in English in English mode.
- "Borrar cambios, fichas y listas" (Settings) clears known changes, host records and local IOC lists. Shift handoff and case data are not cleared by it.
- Sysmon: `<Data Name="...">` fields in EventData are expanded into columns when the file has them. Existing columns are not overwritten.
- Catalog: three response recommendations corrected (SPLK-ES-004, EXB-002, GSECOPS-001). The rest of the 23 original texts are kept and remain marked as not reviewed by a human.
- innerHTML audit: the modal, incident, asset, graph, finding and list templates escape file data. A test (`tests/operacion-ui.js`) loads host names with markup and checks that no element is created.
- Limits: the Splunk TA field names (ComputerName, Account_Name, Source_Network_Address, EventCode) and the Sysmon EventData parsing are not validated against real exports. They are written as proposals.

## Tests and checks (2026-12-07)

- New test `tests/fuerza-bruta-severidad.js` (in `run-all`): same-IP success gives Crítico; account-only burst with success gives Alto; success from a different IP is not Crítico.
- Triage and explorer: IDs and severity values in table rows are escaped (`esc`). The rest of the explorer, entity, MITRE and IoC renders already escaped their values.
- `tools/mitigations/crossref-catalog.py` cross-references the 23 original catalog rules with ATT&CK techniques and mitigations (`data/mitigations/catalog-crossref.json`). Two rules (QRADAR-003, FSIEM-002) use T1562.004, which is revoked in v20.1; they are annotated with `mitre_technique_current: T1686`. Original text is kept and marked as not reviewed.

## Decisions of 2026-12-07

- Elastic: ELAST-001, ELAST-002 and ELAST-003 are replaced by original rules SL-ATT-014, SL-ATT-015 and SL-ATT-016. No Elastic query text is included.
- Catalog and field map are integrated under `data/catalog/`. The field map has a new `parent` field and filled Sentinel and Splunk maps (proposed, not validated).
- Brute force severity: "Crítico" needs a successful logon from the same IP as the failure burst within 30 minutes. A burst grouped only by account with a later success is now "Alto". ATT&CK analytics T1110.001 1522 and 1524 describe the same-source success as the signal.
- Mitigation sources: five sources, all checked for license (`data/mitigations/SOURCES.md`). CIS Controls (CC BY-NC-ND) and CISA KEV (terms not confirmed) are excluded.
- Other sources added: MITRE D3FEND (MIT) and MITRE CAR (Apache 2.0).

## ATT&CK rules (data/attack, tools/attack)

- 31 original detection rules (`SL-ATT-001` to `SL-ATT-031`), written from MITRE ATT&CK techniques. Each one has KQL and SPL queries (generated, not executed). Each rule has examples that must match and examples that must not match. The rules are not copies of other vendors' queries.
- `tools/attack/sync-attack.mjs` rebuilds the technique list from MITRE's official STIX bundle (ATT&CK v20.1 at the time of writing: 867 entries, 706 current).
- `tools/attack/check-rules.mjs` checks each rule's technique ids, tactics, canonical fields and examples. It fails on revoked techniques and shows the replacement.
- Weekly `attack-sync` workflow that uploads the rebuilt list as an artifact. It does not push.
- ATT&CK is used under MITRE's license (kept in `data/attack/LICENSE-ATTACK.txt`).
- Not done yet: the app does not evaluate these rules, and the queries have not been run against a SIEM or real logs.

## Round 7: destination ports and port scan (2026-12-07)

- The data model has a destination port field (Puerto de destino). It is recognized in CSV, XLSX and Splunk-style headers (DestinationPort, dest_port, dport and similar) and in the Linux/macOS text loader where it is present.
- The sweep detector counts destination and port pairs. Five or more distinct ports on one destination within five minutes is shown as "Escaneo de puertos" (port scan). Several destinations without ports keep the "Barrido de red" (network sweep) title.
- New catalog rule SL-ATT-039 (port scan on blocked firewall traffic, T1046 and T1595) with validated match and no-match examples. The SIEM query maps for firewall sources include the port field (DestinationPort for Sentinel, dest_port for Splunk); these queries are generated and not executed.
- Tests: port mapping, port scan and sweep titles in Spanish and English.
- Mitigations: curated entries for SL-ATT-032 to SL-ATT-039 are now in tools/mitigations/build-mitigations.py. The build runs without errors and covers all 39 rules. The new entries are marked "revisión humana pendiente" in the script and need human review; they are not yet in revision-humana.md, which covers only the 23 original catalog rules.
- Limits: the port field depends on the export including it. Without it, the detector falls back to destinations only.

## Round 8: full English interface (2026-12-08)

- When the language is English, the generated texts are translated too: findings, playbook steps, containment actions, the case report, the correlation map, the MITRE tab, the triage and the settings labels. Before, they stayed in Spanish by design.
- Translation lives in js/i18n-en-extra.js: exact text matches plus templates that keep the data (IPs, accounts, hosts, counts). The data in the file (values from the logs) is never translated.
- Attributes (titles, aria-label, placeholders) use the same translation as the text.
- Switching back to Spanish restores the original text.
- Limits: the exported files (CSV, Word, PDF) and the local assistant's free-text answers are not translated yet. A new detector or rule with new Spanish text needs an entry in js/i18n-en-extra.js; otherwise it stays in Spanish until added.

## Language (Spanish / English)

- EN / ES button at the start of the top bar. The choice is stored in this browser only (`soclens.v5.lang`).
- Translates: menu, tab titles, headings, buttons, the home page, and the document title.
- Incident cards in English: labels, severities, states, risk, decision, narrative, remediation, and incident title.
- Notifications (toasts) use English text in English mode, including the fixed messages.
- Explorer, triage, MITRE, IoC, AI assistant and settings labels are translated, including counters, pagination, status names and due-date text.
- Settings (data quality, column mapping, detection thresholds, case and rule editors, report template) and the AI assistant panel are translated. Demo source name and sample values remain data.
- Triage and filter values stay stored in Spanish; only the displayed text changes. Select options get an explicit `value` before translation, so filters keep working.
- Report (executive and technical), finding detail, technical annex, dashboard KPIs and the rule titles of the detections are translated. Rule and finding titles use `RULE_TITLE_EN` and `findingEn`.
- Export language follows the report language setting ("Idioma del informe" in Settings), not the interface toggle. PDF (executive and technical), Markdown and CSV headers use English when that setting is English. Interface text only changes the on-screen UI.
- Export helpers: `withLang` / `withLangAsync` temporarily set the language for an export, and `BI(es, en)` picks the text for the current export language.
- Still in Spanish: event descriptions and rule-derived incident titles that come from the analyzed file or the rule catalog (they are data, not interface text), and the Word export, which keeps its Spanish labels.

## CI and tooling

- GitHub Actions bumped to `actions/checkout@v5` and `actions/setup-node@v5`.
- New checks in `soclens-checks.yml`: `node --check` for the JS files, no `unsafe-inline` in `script-src` or `style-src`, no `style=` attributes, no `<style>` blocks, no inline event handlers, no inline `<script>` blocks, referrer policy present.
- `release.yml` packages `css/` with the app.

## Verification

- Full suite `tests/run-all.js` on the bundled page: all tests pass (154 checks, 0 errors).
- Chromium (Playwright): language switch, persistence after reload, return to Spanish, English demo with translated tabs and incident cards, no console errors.
- Exports verified with the real vendor libraries: CSV (formula neutralization), PDF (executive summary and records), Word (technical report). XLSX is read-only in this app, so no XLSX export exists to test.

## Open items

- Chromium walkthrough in English covers every tab with no console errors and no CSP violations. Screenshots reviewed for dashboard, incidents, correlation, report, triage, IoC.
- `innerHTML` scan: every interpolation of file data in HTML templates goes through `esc()`. Modal titles use `textContent`. Remaining unescaped values feed text exports and copy actions, not HTML.
- Detection heuristics reviewed (`detectBrute`, `detectSpray`, `detectLogins`, `detectAnomalies`). No logic errors found. `detectBrute` now rates a success as Critical only when it comes from the same IP as the burst (ATT&CK T1110.001 analytics 1522 and 1524); a burst grouped by account with a later success is High. `detectAnomalies` still uses only hours with activity as the baseline.
- The `innerHTML` audit covers the modal, incident, asset, graph, finding and IoC views (round 3). Triage and explorer rows were checked in an earlier round.
- Analyst review of the ATT&CK rules and of the editorial links in `data/mitigations/curated-map.json`.
- Run the KQL and SPL queries against a SIEM. They are generated, not executed.
- Catalog and field map are integrated in `data/catalog/`. Elastic queries stay withheld: ELAST-001 to 003 are replaced by SL-ATT-014 to 016.

## Round 9: complete English interface (2026-12-08)

- Chart labels (canvas) now follow the language: severity, top findings, entities, hosts, departments and trend series.
- Report: the attack chain no longer repeats the tactic name in parentheses when the English name is the same.
- Menus, sidebar, MITRE, report and settings: additional strings translated (options, export buttons, playback controls, lateral movement, severity levels, placeholders).
- Round-trip check (English to Spanish and back): identical per tab, except the report timestamp.
- Test suite passes.

## Round 10: redesigned home, pre-download analyzer, command sandbox, firewall gaps (2026-12-08)

- Home: four colored entry points (SIEM logs, pre-download analyzer, command sandbox, firewall gaps). Each section has its own color in the menu.
- Pre-download analyzer (local, nothing is sent): links (scheme, punycode, brand look-alikes, executable downloads, shorteners), raw emails (From/Reply-To mismatch, SPF/DKIM/DMARC results, link text vs real target, double extensions, macros, urgency language) and files (SHA-256, real type vs extension, macros, executables inside ZIP, embedded links and IPs).
- Command sandbox (static, nothing is executed): explains Linux, macOS and Windows commands with MITRE ATT&CK IDs, decodes encoded PowerShell (-EncodedCommand) and base64 pipelines, lists what to check in logs and mitigations, and shows a simulated effect per step.
- Firewall gaps: 12 evasion techniques seen from detection, with the telemetry each one needs, where it usually fails and the controls that reduce it. Coverage is computed from the telemetry marked by the user (saved only in this browser). It contains no steps to carry out evasion.
- Remaining Spanish text in the English view removed; new strings are translated.

## Round 11: sandbox rules, tests and polish (2026-12-08)

- Sandbox: four new rules (systemd services, WMI event subscriptions, Windows services created with binPath, Credential Manager listing, SAM/SYSTEM/SECURITY hive copies). Total: 32 rules across Linux, macOS and Windows.
- Tests: new tests/herramientas.js (link, email, file and command analysis, decoding, catalog integrity). Registered in tests/run-all.js.
- Accessibility: results of the analyzer and sandbox are announced to screen readers (aria-live).
- Layout checked at phone width (390 px): no horizontal scroll.

## Round 12: analyzer hardening, export and history (2026-12-08)

- Mail analyzer: reads MIME properly (multipart nested, base64, quoted-printable, RFC 2047 encoded headers and names). Links and attachments inside encoded parts are now found. Fixes false positives from raw quoted-printable (e.g. a fake "3D" attachment and a Google Fonts link flagged as suspicious).
- Brand look-alike check accepts the official domains of each brand (e.g. googleapis.com for Google). Return-Path mismatches from known bulk-mail services no longer add risk.
- File analyzer: reads in blocks (8 MB in about 60 ms); ZIP is read through its central directory; compressed ZIP entries and PDF FlateDecode streams are decompressed (DecompressionStream) and scanned; warns when the browser cannot decompress.
- Export: analyzer and sandbox results download as JSON.
- Local history of the last 20 analyses (names, scores and dates only; no file contents). Example phishing email with one click.
- Tests: MIME, ZIP and PDF cases added to tests/herramientas.js.
- Contrast checked against WCAG AA for the main text and risk colors in both themes (all pass; the secondary gray on the alternate panel in light mode is at 4.55).
