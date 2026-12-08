# ATT&CK data and SOC Lens rules

- `techniques.json`: MITRE ATT&CK Enterprise techniques and sub-techniques, rebuilt by `tools/attack/sync-attack.mjs` from the official STIX bundle in MITRE's `attack-stix-data` repository. Includes the ATT&CK version, the SHA-256 of the source bundle, and `replaced_by` for revoked techniques.
- `rules.json`: detection rules written for SOC Lens from the techniques above. Each rule has its own logic over the canonical fields (`ts`, `user`, `ip`, `host`, `dest`, `eid`, `status`, `proc`, `logon`, ...), and examples that must match or must not match. They do not copy queries from other vendors.
- `LICENSE-ATTACK.txt`: MITRE's license for ATT&CK. Copies must keep MITRE's copyright notice and license.

## SIEM queries

`node tools/attack/generate-queries.mjs` writes a KQL query (Microsoft Sentinel) and an SPL query (Splunk Windows TA) into each rule (`siem`). The field maps are proposals and are stored in `data/catalog/soclens_field_map.json`. Sliding windows become fixed time bins. The queries were generated but not executed against a SIEM.

## Mitigations

`data/mitigations/` holds the mitigation sources. `attack-mitigations.json` comes from ATT&CK. `curated-map.json` links each rule to D3FEND countermeasures and NIST SP 800-53 controls. The sources and licenses are listed in `data/mitigations/SOURCES.md`.

## Update

    node tools/attack/sync-attack.mjs            # downloads the bundle and rebuilds techniques.json
    node tools/attack/check-rules.mjs            # checks ids, techniques, tactics, fields and examples

The `attack-sync` workflow runs both every week and uploads the result as an artifact. It does not push. A person reviews the diff and commits it.

If a rule points to a revoked technique, the check fails and shows the replacement. Update the rule's `technique_ids` and `tactic`, then run the check again.

## Other sources

The sync script reads one bundle. Other sources (MITRE CAR, MITRE D3FEND, CISA KEV) are not included yet. Check each license before adding its content. Sigma and Elastic detection rules are not used as a source of rule text.

## Scope

These rules are checked against their own examples only. Their KQL and SPL queries are generated, not executed. They have not been run against a SIEM or real logs. The app does not evaluate `rules.json`; the rules are for SIEM use.
