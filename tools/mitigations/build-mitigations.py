"""Builds data/mitigations from three local clones (no network calls here):
  - d3fend-ontology  (MIT)            defensive technique labels and definitions
  - car              (Apache 2.0)     analytics coverage by ATT&CK technique
  - oscal-content    (NIST, CC0/PD)   NIST SP 800-53 Rev. 5 control titles and statements
Usage: python3 tools/mitigations/build-mitigations.py <d3fend-ontology> <car> <oscal-content>
The ATT&CK mitigations come from tools/attack/sync-attack.mjs.
The curated map (rule -> countermeasures and controls) is editorial. Every label and control ID is checked against its source.
"""
import json, os, sys, glob, re
import yaml, rdflib
from rdflib import RDFS, Namespace

D3FEND_DIR, CAR_DIR, OSCAL_DIR = sys.argv[1:4]
ROOT = os.path.join(os.path.dirname(__file__), '..', '..')
OUT = os.path.join(ROOT, 'data', 'mitigations')
RULES = os.path.join(ROOT, 'data', 'attack', 'rules.json')
os.makedirs(OUT, exist_ok=True)

# Editorial map: rule -> D3FEND defensive technique labels and NIST SP 800-53 Rev. 5 controls.
CURATED = {
 'SL-ATT-001': (['Account Locking', 'Authentication Event Thresholding', 'Multi-factor Authentication'], ['AC-7', 'IA-5', 'AU-6']),
 'SL-ATT-002': (['Authentication Event Thresholding', 'Multi-factor Authentication'], ['AC-7', 'IA-2', 'SI-4']),
 'SL-ATT-003': (['Multi-factor Authentication', 'Credential Compromise Scope Analysis'], ['IA-2', 'AC-17', 'AU-6']),
 'SL-ATT-004': (['User Account Permissions', 'Local Account Monitoring'], ['AC-6', 'AC-17', 'AU-6']),
 'SL-ATT-005': (['Process Spawn Analysis', 'Process Lineage Analysis', 'Executable Allowlisting'], ['CM-7', 'SI-3', 'SI-4']),
 'SL-ATT-006': (['Executable Allowlisting', 'File Analysis'], ['CM-7', 'SI-3', 'SC-7']),
 'SL-ATT-007': (['Process Spawn Analysis'], ['CP-9', 'CP-10', 'SI-4']),
 'SL-ATT-008': (['Domain Account Monitoring', 'User Account Permissions'], ['AC-2', 'AC-6', 'AU-2']),
 'SL-ATT-009': (['Scheduled Job Analysis'], ['CM-7', 'SI-4', 'AU-12']),
 'SL-ATT-010': (['Credential Hardening', 'Credential Rotation'], ['IA-5', 'SI-3', 'SI-4']),
 'SL-ATT-011': (['File Analysis'], ['AU-9', 'AU-6', 'AU-12']),
 'SL-ATT-012': (['Process Analysis'], ['SI-3', 'SI-4', 'CM-7']),
 'SL-ATT-013': (['Local Account Monitoring', 'User Account Permissions'], ['AC-2', 'AU-2']),
 'SL-ATT-014': (['Process Lineage Analysis', 'Process Spawn Analysis'], ['CM-7', 'SI-3', 'SI-4']),
 'SL-ATT-015': (['Network Traffic Analysis', 'Network Traffic Filtering'], ['SC-7', 'SI-4', 'RA-5']),
 'SL-ATT-016': (['Scheduled Job Analysis', 'System File Analysis'], ['CM-3', 'AU-2', 'CM-5']),
 'SL-ATT-017': (['Process Spawn Analysis'], ['CM-7', 'SI-4']),
 'SL-ATT-018': (['Executable Allowlisting', 'Process Spawn Analysis'], ['CM-7', 'CM-14', 'SI-4']),
 'SL-ATT-019': (['Executable Allowlisting', 'Network Traffic Filtering'], ['CM-7', 'SC-7']),
 'SL-ATT-020': (['Network Traffic Analysis', 'Executable Allowlisting'], ['SC-7', 'CM-7']),
 'SL-ATT-021': (['Network Traffic Analysis', 'Local Account Monitoring'], ['AC-6', 'AC-17', 'AU-6']),
 'SL-ATT-022': (['Service Binary Verification', 'Service Dependency Mapping'], ['CM-7', 'CM-3', 'AU-2']),
 'SL-ATT-023': (['Credential Hardening', 'Credential Rotation'], ['IA-5', 'AC-6', 'AU-2']),
 'SL-ATT-024': (['Credential Hardening', 'Credential Rotation'], ['IA-5', 'AC-6', 'SI-4']),
 'SL-ATT-025': (['Domain Account Monitoring'], ['AC-2', 'AU-2', 'AU-6']),
 'SL-ATT-026': (['Domain Account Monitoring', 'User Account Permissions'], ['AC-2', 'AU-2', 'AU-12']),
 'SL-ATT-027': (['Credential Hardening', 'Credential Rotation'], ['IA-5', 'AC-2', 'AU-2']),
 'SL-ATT-028': (['File Analysis', 'Process Analysis'], ['CP-9', 'CP-10', 'SI-3']),
 'SL-ATT-029': (['System File Analysis', 'Process Analysis'], ['CM-3', 'CM-7', 'SI-4']),
 'SL-ATT-030': (['Network Traffic Analysis', 'Local Account Monitoring'], ['AC-6', 'AC-17', 'AU-6']),
 'SL-ATT-031': (['Network Traffic Analysis', 'Network Traffic Filtering'], ['SC-7', 'SI-4', 'AU-6']),
 'SL-ATT-039': (['Network Traffic Analysis', 'Network Traffic Filtering'], ['SC-7', 'SI-4', 'RA-5']),  # revisión humana pendiente: mismas contramedidas que SL-ATT-015 (escaneo de puertos)
 'SL-ATT-032': (['Process Spawn Analysis', 'File Analysis'], ['AU-6', 'SI-4', 'SC-7']),  # revisión humana pendiente: archivado antes de salida
 'SL-ATT-033': (['Local Account Monitoring', 'File Analysis'], ['AC-2', 'AU-6', 'SI-7']),  # revisión humana pendiente: clave SSH
 'SL-ATT-034': (['User Account Permissions', 'File Analysis'], ['AC-6', 'CM-5', 'AU-6']),  # revisión humana pendiente: sudo
 'SL-ATT-035': (['Executable Allowlisting', 'Process Spawn Analysis'], ['CM-7', 'SI-3', 'SI-4']),  # revisión humana pendiente: modulo de kernel
 'SL-ATT-036': (['Executable Allowlisting', 'File Analysis'], ['CM-7', 'SI-3', 'AU-6']),  # revisión humana pendiente: cuarentena macOS
 'SL-ATT-037': (['User Account Permissions', 'Local Account Monitoring'], ['AC-6', 'AU-6', 'CM-5']),  # revisión humana pendiente: TCC
 'SL-ATT-038': (['File Analysis', 'Local Account Monitoring'], ['AC-2', 'AU-6', 'SI-7']),  # revisión humana pendiente: passwd
}

# ---- D3FEND
g = rdflib.Graph(); g.parse(os.path.join(D3FEND_DIR, 'src/ontology/d3fend-protege.ttl'), format='turtle')
D3F = Namespace('http://d3fend.mitre.org/ontologies/d3fend.owl#')
label_def = {}
for c in g.transitive_subjects(RDFS.subClassOf, D3F['DefensiveTechnique']):
    l = g.value(c, RDFS.label)
    if l:
        d = g.value(c, D3F['definition'])
        label_def[str(l)] = {'iri': str(c), 'definition': str(d) if d else None}
d3fend_src = {'repo': 'd3fend/d3fend-ontology', 'license': 'MIT (Copyright 2022 The MITRE Corporation)', 'commit': open(os.path.join(D3FEND_DIR, '.git/HEAD')).read().strip() if os.path.exists(os.path.join(D3FEND_DIR, '.git/HEAD')) else None}

# ---- NIST SP 800-53 Rev. 5 catalog
cat = json.load(open(os.path.join(OSCAL_DIR, 'nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json'), encoding='utf-8'))['catalog']
controls = {}
def walk(node):
    for c in node.get('controls', []) or []:
        controls[c['id'].upper()] = c
        walk(c)
for grp in cat.get('groups', []):
    walk(grp)
def _all_prose(part):
    out = []
    if part.get('prose'): out.append(part['prose'])
    for sub in part.get('parts', []) or []:
        out.extend(_all_prose(sub))
    return out
def prose(c):
    out = []
    for p in c.get('parts', []) or []:
        if p.get('name') == 'statement':
            out.extend(_all_prose(p))
    text = ' '.join(out)
    # OSCAL parameter placeholders are shown as readable markers; the parameter values are not resolved.
    return re.sub(r'\{\{ insert: param, ([^}]+?) \}\}', r'[parámetro \1]', text)

# ---- CAR coverage
car = {}
for f in sorted(glob.glob(os.path.join(CAR_DIR, 'analytics', '*.yaml'))):
    y = yaml.safe_load(open(f, encoding='utf-8'))
    if not y or not y.get('id'): continue
    for cv in y.get('coverage', []) or []:
        tech = cv.get('technique')
        subs = cv.get('subtechniques') or []
        for t in [tech] + subs:
            if t: car.setdefault(t, []).append({'id': y['id'], 'title': y.get('title'), 'coverage': cv.get('coverage')})
car_src = {'repo': 'mitre-attack/car', 'license': 'Apache License 2.0', 'commit': open(os.path.join(CAR_DIR, '.git/HEAD')).read().strip() if os.path.exists(os.path.join(CAR_DIR, '.git/HEAD')) else None}

# ---- Validate and assemble
rules = {r['id']: r for r in json.load(open(RULES, encoding='utf-8'))['rules']}
errors = []
curated_out = {}
used_labels, used_controls = set(), set()
for rid, r in rules.items():
    labels, ctrls = CURATED.get(rid, ([], []))
    if not labels or not ctrls:
        errors.append(f'{rid}: sin contramedidas curadas'); continue
    for l in labels:
        if l not in label_def: errors.append(f'{rid}: etiqueta D3FEND no existe: {l}')
        used_labels.add(l)
    for c in ctrls:
        if c not in controls: errors.append(f'{rid}: control NIST no existe: {c}')
        used_controls.add(c)
    curated_out[rid] = {
        'attack_technique_ids': r['technique_ids'],
        'd3fend_countermeasures': labels,
        'nist_800_53_controls': ctrls,
        'car_analytics': sorted({a['id'] for t in r['technique_ids'] for a in car.get(t, []) + (car.get(t.split('.')[0], []) if '.' in t else [])}),
    }

d3fend_out = {'source': d3fend_src, 'countermeasures': {l: label_def[l] for l in sorted(used_labels) if l in label_def}}
nist_out = {'source': {'repo': 'usnistgov/oscal-content', 'publication': 'NIST SP 800-53 Rev. 5', 'license': 'Public domain (LICENSE.md: CC0 1.0 worldwide waiver)'},
            'controls': {c.upper(): {'id': c.upper(), 'title': controls[c]['title'], 'statement': prose(controls[c])} for c in sorted(used_controls) if c in controls}}
car_out = {'source': car_src, 'by_technique': {}}
for t in sorted({t for r in rules.values() for t in r['technique_ids']}):
    hits = car.get(t, []) + (car.get(t.split('.')[0], []) if '.' in t else [])
    car_out['by_technique'][t] = {'exact': car.get(t, []), 'parent_technique': hits if '.' in t else []}
json.dump(curated_out, open(os.path.join(OUT, 'curated-map.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
json.dump(d3fend_out, open(os.path.join(OUT, 'd3fend-countermeasures.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
json.dump(nist_out, open(os.path.join(OUT, 'nist-800-53-controls.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
json.dump(car_out, open(os.path.join(OUT, 'car-coverage.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print(f'reglas: {len(rules)}; etiquetas D3FEND usadas: {len(used_labels)}; controles NIST usados: {len(used_controls)}')
for e in errors: print('ERROR', e)
sys.exit(1 if errors else 0)
