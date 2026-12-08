// Sync MITRE ATT&CK Enterprise techniques into data/attack/techniques.json.
// Usage: node tools/attack/sync-attack.mjs [--source <path|url>] [--out <dir>]
// Source default: the official STIX bundle published by MITRE in attack-stix-data.
// Needs Node 18+ (global fetch). No dependencies.
import { createHash } from 'node:crypto';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_SOURCE = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';
const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const arg = (name, dflt) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : dflt; };
const source = arg('--source', DEFAULT_SOURCE);
const outDir = arg('--out', join(here, '..', '..', 'data', 'attack'));

async function loadBundle(src) {
  if (/^https?:\/\//.test(src)) {
    const r = await fetch(src);
    if (!r.ok) throw new Error(`HTTP ${r.status} al descargar ${src}`);
    return Buffer.from(await r.arrayBuffer());
  }
  return readFile(src);
}

const raw = await loadBundle(source);
const sha256 = createHash('sha256').update(raw).digest('hex');
const bundle = JSON.parse(raw.toString('utf8'));
const objects = bundle.objects || [];
const collection = objects.find((o) => o.type === 'x-mitre-collection');
if (!collection) throw new Error('El paquete no contiene x-mitre-collection; no es un bundle ATT&CK válido.');

// revoked-by relationships: revoked technique -> its replacement (STIX id -> ATT&CK id)
const extId = new Map(objects.filter((o) => o.type === 'attack-pattern').map((o) => {
  const r = (o.external_references || []).find((x) => x.source_name === 'mitre-attack' && x.external_id);
  return [o.id, r ? r.external_id : null];
}));
const replacedBy = new Map();
for (const o of objects) {
  if (o.type === 'relationship' && o.relationship_type === 'revoked-by' && extId.get(o.source_ref)) {
    replacedBy.set(extId.get(o.source_ref), extId.get(o.target_ref) || null);
  }
}

const techniques = [];
for (const o of objects) {
  if (o.type !== 'attack-pattern') continue;
  const ref = (o.external_references || []).find((r) => r.source_name === 'mitre-attack' && r.external_id);
  if (!ref) continue;
  const tactics = (o.kill_chain_phases || [])
    .filter((p) => p.kill_chain_name === 'mitre-attack')
    .map((p) => p.phase_name);
  techniques.push({
    id: ref.external_id,
    name: o.name,
    subtechnique: !!o.x_mitre_is_subtechnique,
    tactics,
    platforms: o.x_mitre_platforms || [],
    data_sources: o.x_mitre_data_sources || [],
    deprecated: !!o.x_mitre_deprecated,
    revoked: !!o.revoked,
    replaced_by: replacedBy.get(ref.external_id) || null,
    version: o.x_mitre_version || null,
    modified: o.modified || null,
    url: ref.url || null,
  });
}
techniques.sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));

const meta = {
  source,
  attack_version: collection.x_mitre_version || null,
  collection: collection.name || null,
  stix_sha256: sha256,
  technique_count: techniques.length,
  active_count: techniques.filter((t) => !t.deprecated && !t.revoked).length,
  license: 'MITRE ATT&CK is used under the MITRE license in data/attack/LICENSE-ATTACK.txt. Copyright The MITRE Corporation.',
  generated_utc: new Date().toISOString(),
};

// Official mitigations: course-of-action objects linked to techniques with a 'mitigates' relationship.
const coa = new Map(objects.filter((o) => o.type === 'course-of-action').map((o) => {
  const r = (o.external_references || []).find((x) => x.source_name === 'mitre-attack' && x.external_id);
  return [o.id, { id: r ? r.external_id : null, name: o.name, description: o.description || '', url: r ? r.url : null, deprecated: !!o.x_mitre_deprecated, revoked: !!o.revoked }];
}));
const attackIdByStix = new Map(objects.filter((o) => o.type === 'attack-pattern').map((o) => {
  const r = (o.external_references || []).find((x) => x.source_name === 'mitre-attack' && x.external_id);
  return [o.id, r ? r.external_id : null];
}));
const mitigations = {};
for (const o of objects) {
  if (o.type !== 'relationship' || o.relationship_type !== 'mitigates') continue;
  const m = coa.get(o.source_ref);
  const tid = attackIdByStix.get(o.target_ref);
  if (!m || !tid || !m.id || m.revoked) continue;
  (mitigations[tid] = mitigations[tid] || []).push({ id: m.id, name: m.name, description: m.description, url: m.url, deprecated: m.deprecated });
}
for (const k of Object.keys(mitigations)) mitigations[k].sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));
const mitigationDoc = { attack_version: meta.attack_version, stix_sha256: sha256, license: meta.license, count_techniques: Object.keys(mitigations).length, mitigations };

await mkdir(outDir, { recursive: true });
await writeFile(join(outDir, 'techniques.json'), JSON.stringify({ meta, techniques }, null, 2) + '\n', 'utf8');
await mkdir(join(outDir, '..', 'mitigations'), { recursive: true });
await writeFile(join(outDir, '..', 'mitigations', 'attack-mitigations.json'), JSON.stringify(mitigationDoc, null, 2) + '\n', 'utf8');
console.log(`ATT&CK ${meta.attack_version}: ${meta.technique_count} entradas (${meta.active_count} vigentes), ${mitigationDoc.count_techniques} técnicas con mitigaciones. sha256 ${sha256.slice(0, 12)}…`);
