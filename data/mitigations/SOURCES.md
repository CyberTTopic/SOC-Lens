# Mitigation and detection sources

Five sources were reviewed. Each one was checked for a license that allows reuse before its content was added.

| # | Source | Used for | Version / commit | License | Notes |
|---|--------|----------|------------------|---------|-------|
| 1 | MITRE ATT&CK Enterprise (`mitre-attack/attack-stix-data`) | Official mitigations (`attack-mitigations.json`), technique names and tactics | ATT&CK v20.1 (see `techniques.json` meta) | MITRE license: royalty-free for research and commercial use if MITRE's copyright and license are kept (`LICENSE-ATTACK.txt`) | Official mitigation text is copied as published. Copyright notice kept. |
| 2 | MITRE D3FEND (`d3fend/d3fend-ontology`) | Defensive countermeasure names and definitions (`d3fend-countermeasures.json`) | commit in `d3fend-countermeasures.json` | MIT, Copyright (c) 2022 The MITRE Corporation | The repo does not include the ATT&CK-to-countermeasure table, so the links in `curated-map.json` are editorial. Each label was checked against the ontology. |
| 3 | MITRE CAR (`mitre-attack/car`) | Detection analytics that cover each technique (`car-coverage.json`) | commit in `car-coverage.json` | Apache License 2.0 | Used as a cross-check of coverage, not as rule text. |
| 4 | NIST SP 800-53 Rev. 5 (`usnistgov/oscal-content`) | Control titles and statements (`nist-800-53-controls.json`) | OSCAL content commit in `nist-800-53-controls.json` | Public domain in the US; CC0 1.0 worldwide waiver (repo LICENSE.md) | Parameter values are not resolved; placeholders are shown as `[parámetro ...]`. |
| 5 | NIST SP 800-61 Rev. 3 (Incident Response Recommendations) | Reference for response phases. Text is **not** extracted in this version. | — | NIST publications: public information; credit requested | Listed as a reference only. Needs a human reading before any text is taken from it. |

## Excluded sources

- **CIS Controls v8.1**: CC BY-NC-ND 4.0. No derivatives and no commercial use without approval. Its text cannot be copied or adapted here.
- **CISA Known Exploited Vulnerabilities (KEV)**: no reuse terms could be confirmed from the CISA pages that could be read. Excluded until the terms are confirmed.

## Status

- The curated links in `curated-map.json` are editorial and need human review. Each label and control ID was checked against its source. The meaning of each link has not been reviewed.
- The ATT&CK mitigations come from the official source. They update with `tools/attack/sync-attack.mjs`.
- The other files are rebuilt with `tools/mitigations/build-mitigations.py` from local clones of their repositories.
