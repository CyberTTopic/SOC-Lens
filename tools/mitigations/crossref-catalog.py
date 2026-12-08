"""Cross-references the original catalog rules (data/catalog/soclens_catalog.json) with ATT&CK techniques and their official mitigations.
Output: data/mitigations/catalog-crossref.json. The original response text is kept and marked as not reviewed.
Usage: python3 tools/mitigations/crossref-catalog.py
"""
import json, os, re
ROOT = os.path.join(os.path.dirname(__file__), '..', '..')
cat = json.load(open(os.path.join(ROOT, 'data/catalog/soclens_catalog.json'), encoding='utf-8'))
tech = {t['id']: t for t in json.load(open(os.path.join(ROOT, 'data/attack/techniques.json'), encoding='utf-8'))['techniques']}
mit = json.load(open(os.path.join(ROOT, 'data/mitigations/attack-mitigations.json'), encoding='utf-8'))['mitigations']
out = {'source': 'data/catalog/soclens_catalog.json + ATT&CK techniques and mitigations', 'status': 'mechanical_crossref_pending_human_review', 'rules': []}
for r in cat['rules']:
    ids = re.findall(r'T\d{4}(?:\.\d{3})?', r.get('mitre_technique') or '')
    entry = {'id': r['id'], 'name': r['name'], 'mitre_technique_raw': r.get('mitre_technique'), 'techniques': [], 'original_response_text': r.get('response_recommendation'), 'review': 'pending_human_review'}
    issues = []
    for tid in ids:
        t = tech.get(tid)
        if not t:
            issues.append(f'{tid} no existe en ATT&CK'); entry['techniques'].append({'id': tid, 'status': 'missing'}); continue
        status = 'revoked' if t['revoked'] else ('deprecated' if t['deprecated'] else 'current')
        item = {'id': tid, 'name': t['name'], 'status': status}
        if t['revoked']:
            item['replaced_by'] = t['replaced_by']; issues.append(f'{tid} revocada; reemplazada por {t["replaced_by"]}')
        item['official_mitigations'] = [{'id': m['id'], 'name': m['name']} for m in mit.get(tid, [])]
        if status == 'current' and not item['official_mitigations']:
            issues.append(f'{tid} sin mitigaciones oficiales')
        entry['techniques'].append(item)
    entry['issues'] = issues
    out['rules'].append(entry)
json.dump(out, open(os.path.join(ROOT, 'data/mitigations/catalog-crossref.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
n_issues = sum(1 for r in out['rules'] if r['issues'])
print(f"{len(out['rules'])} reglas; {n_issues} con incidencias de técnica")
for r in out['rules']:
    for i in r['issues']: print(' ', r['id'], '-', i)
