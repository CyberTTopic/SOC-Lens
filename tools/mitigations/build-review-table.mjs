// Genera data/mitigations/revision-humana.md: tabla para la revisión humana de los textos de respuesta del catálogo original.
// Usa catalog-crossref.json (texto original, técnicas y mitigaciones oficiales) y data/catalog/soclens_catalog.json (texto actual).
// Uso: node tools/mitigations/build-review-table.mjs
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const cross = JSON.parse(await readFile(join(root, 'data', 'mitigations', 'catalog-crossref.json'), 'utf8'));
const cat = JSON.parse(await readFile(join(root, 'data', 'catalog', 'soclens_catalog.json'), 'utf8'));
const catRules = Array.isArray(cat) ? cat : (cat.rules || cat.items || Object.values(cat));
const actual = new Map(catRules.map((r) => [r.id, r.response_recommendation]));

const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const corregidos = cross.rules.filter((r) => actual.get(r.id) !== undefined && actual.get(r.id) !== r.original_response_text);
const pendientes = cross.rules.filter((r) => !corregidos.includes(r));

const out = [];
out.push('# Revisión humana de los textos de respuesta del catálogo original');
out.push('');
out.push('Generado por `tools/mitigations/build-review-table.mjs`. No editar a mano: cambia los datos y vuelve a generar.');
out.push('');
out.push(`Total de reglas originales: ${cross.rules.length}. Corregidas en esta ronda: ${corregidos.length}. Pendientes de revisión humana: ${pendientes.length}.`);
out.push('');
out.push('Qué revisar en cada texto: que la acción sea la que recomienda la técnica, que no contradiga la mitigación oficial de la lista y que se pueda ejecutar en el entorno del analista. Un texto aprobado se marca en `review` del archivo `catalog-crossref.json`.');
out.push('');
out.push('## Resumen');
out.push('');
out.push('| ID | Nombre | Estado | Técnicas | Observaciones |');
out.push('|---|---|---|---|---|');
for (const r of cross.rules) {
  const estado = corregidos.includes(r) ? 'Corregido (pendiente de aprobación)' : 'Pendiente';
  const tec = (r.techniques || []).map((t) => `${t.id}${t.status === 'revoked' ? ' (revocada)' : ''}`).join(', ') || '—';
  out.push(`| ${esc(r.id)} | ${esc(r.name)} | ${estado} | ${esc(tec)} | ${esc((r.issues || []).join('; ')) || '—'} |`);
}
out.push('');
out.push('## Detalle por regla');
for (const r of cross.rules) {
  out.push('');
  out.push(`### ${r.id} · ${r.name}`);
  out.push('');
  out.push(`- Estado: ${corregidos.includes(r) ? 'corregido en esta ronda; falta aprobación humana' : 'pendiente de revisión humana'}`);
  out.push(`- Técnica(s) original: ${r.mitre_technique_raw || '—'}`);
  for (const t of r.techniques || []) {
    const mits = (t.official_mitigations || []).map((m) => `${m.id} ${m.name}`).join('; ') || 'ninguna en la lista oficial';
    out.push(`- ${t.id} (${t.name}, ${t.status}${t.replaced_by ? ', reemplazada por ' + t.replaced_by : ''}): mitigaciones oficiales: ${mits}`);
  }
  out.push('');
  out.push(`**Texto original:** ${r.original_response_text}`);
  if (corregidos.includes(r)) out.push('', `**Texto actual:** ${actual.get(r.id)}`);
}
out.push('');
await writeFile(join(root, 'data', 'mitigations', 'revision-humana.md'), out.join('\n'), 'utf8');
console.log(`revision-humana.md: ${cross.rules.length} reglas, ${corregidos.length} corregidas, ${pendientes.length} pendientes`);
