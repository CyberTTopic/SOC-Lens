// Generates KQL (Microsoft Sentinel) and SPL (Splunk) for every rule in data/attack/rules.json.
// Usage: node tools/attack/generate-queries.mjs
// The field maps below are proposals. Check them against your own log schema before relying on them.
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const file = join(here, '..', '..', 'data', 'attack', 'rules.json');

// Canonical field -> native field, per source.
const SENTINEL = {
  windows: { ts: 'TimeGenerated', user: 'Account', ip: 'IpAddress', host: 'Computer', dest: 'Computer', eid: 'EventID', action: 'Activity', proc: 'CommandLine', logon: 'LogonType', parent: 'ParentProcessName', enc: 'TicketEncryptionType', share: 'ShareName' },
  firewall: { ts: 'TimeGenerated', ip: 'SourceIP', dest: 'DestinationIP', action: 'DeviceAction', bytes: 'SentBytes', port: 'DestinationPort' },
  linux: { ts: 'TimeGenerated', host: 'Computer', proc: 'SyslogMessage' },
  eventlog: { ts: 'TimeGenerated', host: 'Computer', eid: 'EventID' },
  sysmon: { ts: 'TimeGenerated', host: 'Computer', eid: 'EventID', file: 'TargetFilename', reg: 'TargetObject' },
};
const SPLUNK = {
  windows: { ts: '_time', user: 'Account_Name', ip: 'Source_Network_Address', host: 'ComputerName', dest: 'ComputerName', eid: 'EventCode', proc: 'Process_Command_Line', logon: 'Logon_Type', parent: 'Creator_Process_Name', enc: 'Ticket_Encryption_Type', share: 'Share_Name' },
  firewall: { ts: '_time', ip: 'src_ip', dest: 'dest_ip', action: 'action', bytes: 'bytes_out', port: 'dest_port' },
  sysmon: { ts: '_time', host: 'host', eid: 'EventCode', file: 'TargetFilename', reg: 'TargetObject' },
  linux: { ts: '_time', host: 'host', proc: '_raw' },
  eventlog: { ts: '_time', host: 'ComputerName', eid: 'EventCode' },
};
// Windows fields added for the new rules (proposed names).
const SPL_BASE = {
  windows: 'index=wineventlog sourcetype="WinEventLog:Security"',
  firewall: 'index=firewall',
  linux: 'index=linux sourcetype="linux:syslog"',
  eventlog: 'index=wineventlog',
  sysmon: 'index=sysmon',
};
const KQL_TABLE = { windows: 'SecurityEvent', firewall: 'CommonSecurityLog', linux: 'Syslog', eventlog: 'Event', sysmon: 'Event' };

// Which data source each rule reads. Default is windows.
const SOURCE = { 'SL-ATT-033': 'linux', 'SL-ATT-034': 'linux', 'SL-ATT-035': 'linux', 'SL-ATT-036': 'linux', 'SL-ATT-037': 'linux', 'SL-ATT-038': 'linux', 'SL-ATT-039': 'firewall', 'SL-ATT-015': 'firewall', 'SL-ATT-016': 'linux', 'SL-ATT-022': 'eventlog', 'SL-ATT-028': 'sysmon', 'SL-ATT-029': 'sysmon', 'SL-ATT-031': 'firewall' };
const KQL_UNION = { 'SL-ATT-022': 'union isfuzzy=true SecurityEvent, Event' };

const kqlStr = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
const splStr = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
const splWild = (v) => String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"');

function kqlCond(c, map) {
  const f = map[c.field]; if (!f) throw new Error(`sin mapa KQL para ${c.field}`);
  switch (c.op) {
    case 'eq': return `${f} == ${typeof c.value === 'number' ? c.value : kqlStr(c.value)}`;
    case 'in': return `${f} in (${c.value.map((v) => /^\d+$/.test(String(v)) ? v : kqlStr(v)).join(', ')})`;
    case 'contains': return `${f} contains ${kqlStr(c.value)}`;
    case 'any_contains': return '(' + c.value.map((v) => `${f} contains ${kqlStr(v)}`).join(' or ') + ')';
    case 'external_ip': return `not(ipv4_is_private(${f}))`;
    case 'gte': return `${f} >= ${Number(c.value)}`;
  }
  throw new Error('operador ' + c.op);
}
function splCond(c, map) {
  const f = map[c.field]; if (!f) throw new Error(`sin mapa SPL para ${c.field}`);
  switch (c.op) {
    case 'eq': return `${f}=${splStr(c.value)}`;
    case 'in': return '(' + c.value.map((v) => `${f}=${splStr(v)}`).join(' OR ') + ')';
    case 'contains': return `${f}="*${splWild(c.value)}*"`;
    case 'any_contains': return '(' + c.value.map((v) => `${f}="*${splWild(v)}*"`).join(' OR ') + ')';
    case 'gte': return `${f}>=${Number(c.value)}`;
    case 'external_ip': return 'NOT cidrmatch("10.0.0.0/8", ' + f + ') AND NOT cidrmatch("172.16.0.0/12", ' + f + ') AND NOT cidrmatch("192.168.0.0/16", ' + f + ') AND NOT cidrmatch("127.0.0.0/8", ' + f + ')';
  }
  throw new Error('operador ' + c.op);
}

function buildKql(r) {
  const src = SOURCE[r.id] || 'windows';
  const map = SENTINEL[src];
  const table = KQL_UNION[r.id] || KQL_TABLE[src];
  const L = r.logic;
  const lines = [table, '| where TimeGenerated >= ago(24h)'];
  for (const c of L.where) lines.push('| where ' + kqlCond(c, map));
  if (!L.window_min) {
    lines.push('| project TimeGenerated, ' + ['user', 'ip', 'host', 'dest', 'proc', 'parent'].filter((k) => r.fields.includes(k) && map[k]).map((k) => map[k]).filter((v, i, a) => a.indexOf(v) === i).join(', '));
    return lines.join('\n');
  }
  const group = (L.group_by || []).map((k) => map[k]).filter(Boolean);
  const dist = L.distinct_field ? map[L.distinct_field] : null;
  const sum = [`Count = count()`];
  if (dist) sum.push(`Distinct = dcount(${dist})`);
  sum.push(`First = min(TimeGenerated)`);
  lines.push(`| summarize ${sum.join(', ')} by ${[...group, `bin(TimeGenerated, ${L.window_min}m)`].join(', ')}`);
  const cond = [`Count >= ${L.min_count}`];
  if (dist) cond.push(`Distinct >= ${L.min_distinct}`);
  lines.push('| where ' + cond.join(' and '));
  return lines.join('\n');
}

function buildSpl(r) {
  const src = SOURCE[r.id] || 'windows';
  const map = SPLUNK[src];
  const L = r.logic;
  const lines = [SPL_BASE[src] + (r.id === 'SL-ATT-022' ? ' (EventCode=4697 OR EventCode=7045)' : '')];
  for (const c of L.where) {
    if (r.id === 'SL-ATT-022') break;
    lines.push('| search ' + splCond(c, map));
  }
  if (!L.window_min) {
    lines.push('| table ' + ['_time', ...['user', 'ip', 'host', 'dest', 'proc', 'parent'].filter((k) => r.fields.includes(k) && map[k]).map((k) => map[k])].filter((v, i, a) => a.indexOf(v) === i).join(' '));
    return lines.join('\n');
  }
  const group = (L.group_by || []).map((k) => map[k]).filter(Boolean);
  const dist = L.distinct_field ? map[L.distinct_field] : null;
  lines.push(`| bin _time span=${L.window_min}m`);
  const st = ['count'];
  if (dist) st.push(`dc(${dist}) AS distinct`);
  lines.push(`| stats ${st.join(' ')} by ${[...group, '_time'].join(' ')}`);
  const cond = [`count >= ${L.min_count}`];
  if (dist) cond.push(`distinct >= ${L.min_distinct}`);
  lines.push('| where ' + cond.join(' AND '));
  return lines.join('\n');
}

const doc = JSON.parse(await readFile(file, 'utf8'));
for (const r of doc.rules) {
  r.siem = {
    kql: buildKql(r),
    spl: buildSpl(r),
    status: 'generated_not_executed',
    note: 'Generated from the neutral logic. Not run against a SIEM. Field names are proposals to verify against your schema. Sliding windows are approximated with fixed bins.' + (SOURCE[r.id] === 'sysmon' ? ' Sysmon fields (TargetFilename, TargetObject) live inside EventData in Sentinel and need parsing first; not validated.' : ''),
  };
}
await writeFile(file, JSON.stringify(doc, null, 2) + '\n', 'utf8');
console.log(`consultas generadas para ${doc.rules.length} reglas`);
