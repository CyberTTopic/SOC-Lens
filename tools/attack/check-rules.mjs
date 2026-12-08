// Checks data/attack/rules.json against data/attack/techniques.json and runs each rule's examples.
// Usage: node tools/attack/check-rules.mjs   (exit 1 on any error)
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dataDir = join(here, '..', '..', 'data', 'attack');
const CANONICAL = ['ts', 'user', 'ip', 'host', 'dest', 'dept', 'eid', 'action', 'status', 'proc', 'logon', 'parent', 'enc', 'file', 'reg', 'share', 'bytes', 'port'];
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];
const OPS = ['eq', 'in', 'contains', 'any_contains', 'external_ip', 'gte'];

const { techniques } = JSON.parse(await readFile(join(dataDir, 'techniques.json'), 'utf8'));
const { rules } = JSON.parse(await readFile(join(dataDir, 'rules.json'), 'utf8'));
const byId = new Map(techniques.map((t) => [t.id, t]));
const errors = [];
const warnings = [];

const isExternal = (ip) => {
  if (!ip) return false;
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return false;
  if (p[0] === 10 || p[0] === 127) return false;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return false;
  if (p[0] === 192 && p[1] === 168) return false;
  return true;
};

function matchCond(e, c) {
  const v = e[c.field];
  const s = String(v ?? '').toLowerCase();
  switch (c.op) {
    case 'eq': return String(v ?? '') === String(c.value);
    case 'in': return c.value.map(String).includes(String(v ?? ''));
    case 'contains': return s.includes(String(c.value).toLowerCase());
    case 'any_contains': return c.value.some((x) => s.includes(String(x).toLowerCase()));
    case 'external_ip': return isExternal(v);
    case 'gte': return v !== undefined && v !== null && v !== '' && Number(v) >= Number(c.value);
    default: return false;
  }
}

// Returns true if the rule matches the event list (examples are small, so the window scan is direct).
function evaluate(rule, events) {
  const L = rule.logic;
  const hits = events.filter((e) => L.where.every((c) => matchCond(e, c)));
  if (!hits.length) return false;
  if (!L.window_min) return hits.length >= (L.min_count || 1);
  const ms = L.window_min * 60000;
  const key = (e) => (L.group_by || []).map((f) => String(e[f] ?? '')).join('|');
  const groups = new Map();
  for (const e of hits) {
    const k = key(e);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(e);
  }
  for (const list of groups.values()) {
    list.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
    for (let i = 0; i < list.length; i++) {
      const start = Date.parse(list[i].ts);
      const win = list.filter((e) => { const t = Date.parse(e.ts); return t >= start && t <= start + ms; });
      if (win.length < (L.min_count || 1)) continue;
      if (L.distinct_field) {
        const d = new Set(win.map((e) => String(e[L.distinct_field] ?? '')));
        if (d.size >= (L.min_distinct || 1)) return true;
      } else return true;
    }
  }
  return false;
}

const ids = new Set();
for (const r of rules) {
  const where = `regla ${r.id || '(sin id)'}`;
  if (!r.id || !/^SL-ATT-\d{3}$/.test(r.id)) errors.push(`${where}: id inválido`);
  if (ids.has(r.id)) errors.push(`${where}: id duplicado`);
  ids.add(r.id);
  if (!SEVERITIES.includes(r.severity)) errors.push(`${where}: severidad no válida (${r.severity})`);
  if (!Array.isArray(r.technique_ids) || !r.technique_ids.length) errors.push(`${where}: sin técnicas ATT&CK`);
  const tactics = new Set();
  for (const tid of r.technique_ids || []) {
    const t = byId.get(tid);
    if (!t) { errors.push(`${where}: técnica ${tid} no existe en ATT&CK ${'(ver data/attack/meta)'}`); continue; }
    if (t.revoked) errors.push(`${where}: técnica ${tid} revocada${t.replaced_by ? `; reemplazada por ${t.replaced_by}` : ''}`);
    if (t.deprecated) warnings.push(`${where}: técnica ${tid} obsoleta`);
    t.tactics.forEach((x) => tactics.add(x));
  }
  if (r.tactic && !tactics.has(r.tactic)) errors.push(`${where}: la táctica ${r.tactic} no corresponde a sus técnicas`);
  for (const f of r.fields || []) if (!CANONICAL.includes(f)) errors.push(`${where}: campo desconocido ${f}`);
  const used = new Set((r.logic?.where || []).map((c) => c.field));
  if (r.logic?.group_by) r.logic.group_by.forEach((f) => used.add(f));
  if (r.logic?.distinct_field) used.add(r.logic.distinct_field);
  for (const f of used) if (!CANONICAL.includes(f)) errors.push(`${where}: campo ${f} no es canónico`);
  for (const f of used) if (!(r.fields || []).includes(f)) errors.push(`${where}: el campo ${f} se usa pero no está declarado en fields`);
  for (const c of r.logic?.where || []) if (!OPS.includes(c.op)) errors.push(`${where}: operador ${c.op} no válido`);
  if (!r.siem?.kql || !r.siem?.spl) errors.push(`${where}: faltan consultas KQL o SPL; ejecuta tools/attack/generate-queries.mjs`);
  if (!r.examples?.match?.length || !r.examples?.nomatch?.length) errors.push(`${where}: faltan ejemplos match y nomatch`);
  else {
    if (!evaluate(r, r.examples.match)) errors.push(`${where}: los ejemplos match no disparan la regla`);
    if (evaluate(r, r.examples.nomatch)) errors.push(`${where}: los ejemplos nomatch sí disparan la regla`);
  }
}

for (const w of warnings) console.warn('AVISO ', w);
for (const e of errors) console.error('ERROR ', e);
console.log(`${rules.length} reglas revisadas; ${errors.length} error(es), ${warnings.length} aviso(s).`);
process.exit(errors.length ? 1 : 0);
