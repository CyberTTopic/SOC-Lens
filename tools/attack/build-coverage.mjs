// Genera js/coverage-data.js a partir de data/attack/rules.json.
// Para cada regla deja: id, técnicas ATT&CK, campos canónicos que necesita y títulos en español e inglés.
// Uso: node tools/attack/build-coverage.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const data = JSON.parse(readFileSync(join(root, 'data/attack/rules.json'), 'utf8'));
const rules = Array.isArray(data) ? data : data.rules;

// Títulos en inglés, por id de regla. Si falta uno, se usa el español.
const EN = {
  'SL-ATT-001': 'Password guessing: repeated failures on one account from one IP',
  'SL-ATT-002': 'Password spraying: one source fails against many accounts',
  'SL-ATT-003': 'Valid sign-in from an external IP',
  'SL-ATT-004': 'RDP lateral movement: one account logs on to several hosts',
  'SL-ATT-005': 'PowerShell with an encoded command',
  'SL-ATT-006': 'Tool download with certutil',
  'SL-ATT-007': 'Deletion of system shadow copies',
  'SL-ATT-008': 'Account added to a security group',
  'SL-ATT-009': 'Scheduled task created',
  'SL-ATT-010': 'Credential dumping tool',
  'SL-ATT-011': 'Windows event log cleared',
  'SL-ATT-012': 'Defender real-time protection disabled',
  'SL-ATT-013': 'Local account created from the command line',
  'SL-ATT-014': 'Office process launches a command interpreter',
  'SL-ATT-015': 'Network sweep: one source reaches many blocked destinations',
  'SL-ATT-016': 'Cron modification on Linux',
  'SL-ATT-017': 'WMI runs a process locally or remotely',
  'SL-ATT-018': 'Regsvr32 loads a remote script',
  'SL-ATT-019': 'Mshta runs content from a URL',
  'SL-ATT-020': 'BITS used to download a file',
  'SL-ATT-021': 'PsExec creates a remote service',
  'SL-ATT-022': 'New service installed',
  'SL-ATT-023': 'Active Directory database dump (NTDS.dit)',
  'SL-ATT-024': 'SAM or security hive dump',
  'SL-ATT-025': 'Query of privileged domain groups',
  'SL-ATT-026': 'Domain account created',
  'SL-ATT-027': 'Kerberoasting: service ticket with RC4 encryption',
  'SL-ATT-028': 'Mass file encryption: many files with an encryption extension',
  'SL-ATT-029': 'Run-key persistence in the registry',
  'SL-ATT-030': 'Administrative share access over SMB (ADMIN$ or C$)',
  'SL-ATT-031': 'Large transfer to an external IP',
};

const out = rules.map((r) => ({
  id: r.id,
  t: [...new Set(r.technique_ids)],
  campos: [...new Set(r.logic.where.map((w) => w.field))],
  es: r.title,
  en: EN[r.id] || r.title,
  tactic: r.tactic,
  severity: r.severity,
  description: r.description || '',
  fields: r.fields || [],
  logic: r.logic,
  false_positives: r.false_positives || '',
}));

const header = `/* Generado por tools/attack/build-coverage.mjs desde data/attack/rules.json. No editar a mano.
 * Cada regla: técnicas ATT&CK, campos canónicos que necesita, títulos en español e inglés, y la lógica (para exportar a Sigma). */
`;
writeFileSync(join(root, 'js/coverage-data.js'), header + 'const COBERTURA_REGLAS = ' + JSON.stringify(out, null, 1) + ';\n');
console.log(`coverage-data.js: ${out.length} reglas, ${new Set(out.flatMap((r) => r.t)).size} técnicas`);
