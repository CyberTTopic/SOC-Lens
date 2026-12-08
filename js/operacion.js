/* Operación de SOC: funciones puras (sin DOM) para exportar y medir.
 * Se cargan antes de app.js. No hacen llamadas de red ni escriben en almacenamiento.
 * Ver tests/operacion.js. */
(function (root) {
  'use strict';

  /* ---------- utilidades ---------- */
  // UUID determinista (no criptográfico) a partir de un texto: los mismos datos dan los mismos identificadores.
  function uuidDe(texto) {
    const h = [0x811c9dc5, 0x01000193, 0x2545f491, 0x9e3779b9].map((seed, k) => {
      let x = seed >>> 0;
      for (let i = 0; i < texto.length; i++) { x ^= texto.charCodeAt(i) + k; x = Math.imul(x, 0x01000193) >>> 0; }
      return x.toString(16).padStart(8, '0');
    }).join('');
    const hex = h.slice(0, 32);
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-${(8 + (parseInt(hex[16], 16) & 3)).toString(16)}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
  }
  const mediana = (xs) => {
    const a = xs.filter((x) => typeof x === 'number' && isFinite(x)).sort((p, q) => p - q);
    if (!a.length) return null;
    const m = Math.floor(a.length / 2);
    return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
  };
  const esIPv4 = (s) => /^(\d{1,3})(\.\d{1,3}){3}$/.test(s) && s.split('.').every((p) => +p <= 255);
  const esIPv6 = (s) => s.includes(':') && /^[0-9a-f:.]+$/i.test(s);
  const esPrivada = (s) => /^(10\.|192\.168\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(s) || /^(fc|fd|fe80)/i.test(s);
  const escStix = (v) => String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'");

  /* ---------- 1. STIX 2.1 de indicadores ---------- */
  // IOC: { IP, URL, Dominio, Hash, Usuario, Equipo }. Usuario y Equipo no son observables STIX estándar: se omiten y se cuentan.
  function iocAStix(IOC, opts) {
    const o = opts || {};
    const nombreId = o.en ? 'SOC Lens (local export)' : 'SOC Lens (exportación local)';
    const ahora = o.ahora || new Date().toISOString();
    const identidad = { type: 'identity', spec_version: '2.1', id: 'identity--' + uuidDe('soclens|identidad'), created: ahora, modified: ahora, name: nombreId, identity_class: 'system' };
    const objetos = [identidad];
    let omitidos = { usuarios: 0, equipos: 0, ipPrivadas: 0, hashNoValido: 0 };
    const ind = (tipo, valor, patron) => {
      objetos.push({
        type: 'indicator', spec_version: '2.1', id: 'indicator--' + uuidDe('ind|' + tipo + '|' + valor),
        created: ahora, modified: ahora, valid_from: ahora, created_by_ref: identidad.id,
        name: tipo + ': ' + valor, labels: ['suspicious-activity'], confidence: 40, pattern: patron, pattern_type: 'stix'
      });
    };
    (IOC.IP || []).forEach((ip) => {
      if (esPrivada(ip)) { omitidos.ipPrivadas++; return; }
      if (esIPv4(ip)) ind('IP', ip, `[ipv4-addr:value = '${escStix(ip)}']`);
      else if (esIPv6(ip)) ind('IP', ip, `[ipv6-addr:value = '${escStix(ip)}']`);
    });
    (IOC.URL || []).forEach((u) => ind('URL', u, `[url:value = '${escStix(u)}']`));
    (IOC.Dominio || []).forEach((d) => ind('Dominio', d, `[domain-name:value = '${escStix(d)}']`));
    (IOC.Hash || []).forEach((h) => {
      const clave = h.length === 64 ? 'SHA-256' : h.length === 40 ? 'SHA-1' : h.length === 32 ? 'MD5' : null;
      if (!clave) { omitidos.hashNoValido++; return; }
      ind('Hash', h, `[file:hashes.'${clave}' = '${escStix(h)}']`);
    });
    omitidos.usuarios = (IOC.Usuario || []).length;
    omitidos.equipos = (IOC.Equipo || []).length;
    const bundle = { type: 'bundle', id: 'bundle--' + uuidDe('bundle|' + (o.semilla || ahora)), objects: objetos };
    return { bundle, indicadores: objetos.length - 1, omitidos };
  }

  /* ---------- 2. Filas de tickets (una por incidente) ---------- */
  // inc: incidente de buildIncidents. estadoDe(inc) y contencionDe(inc) devuelven texto. Sin formato de CSV: lo pone app.js (toCsv).
  function ticketsFilas(incidentes, estadoDe, contencionDe, en) {
    const cab = en
      ? ['ID', 'Title', 'Severity', 'Risk', 'Status', 'Start', 'End', 'Accounts', 'IP', 'Hosts', 'Tactics', 'Findings', 'Containment recorded']
      : ['ID', 'Título', 'Severidad', 'Riesgo', 'Estado', 'Inicio', 'Fin', 'Cuentas', 'IP', 'Equipos', 'Tácticas', 'Hallazgos', 'Contención registrada'];
    const iso = (d) => (d && !isNaN(new Date(d)) ? new Date(d).toISOString() : '');
    const filas = incidentes.map((inc) => [
      inc.id, inc.title, inc.sev, inc.risk, estadoDe ? estadoDe(inc) : '', iso(inc.t0), iso(inc.t1),
      (inc.users || []).join('; '), (inc.ips || []).join('; '), (inc.hosts || []).join('; '),
      (inc.tactics || []).join('; '), (inc.findings || []).map((f) => f.id).join('; '),
      contencionDe ? contencionDe(inc) : ''
    ]);
    return [cab, ...filas];
  }

  /* ---------- 3. Sigma ---------- */
  // Campo canónico de SOC Lens -> nombre Sigma (Windows / Sysmon). null = sin equivalente directo.
  const SIGMA_CAMPO = { user: 'TargetUserName', ip: 'IpAddress', host: 'Computer', dest: 'DestinationIp', eid: 'EventID', status: 'Status', proc: 'Image', parent: 'ParentImage', logon: 'LogonType', file: 'TargetFilename', reg: 'TargetObject', share: 'ShareName', enc: 'TicketEncryptionType', action: null, bytes: null, ts: null, dept: null };
  const SIGMA_NIVEL = { Critical: 'critical', High: 'high', Medium: 'medium', Low: 'low' };
  function yamlEscalar(v) {
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    return "'" + String(v).replace(/'/g, "''") + "'";
  }
  function yaml(obj, ind) {
    const p = ' '.repeat(ind || 0);
    const lineas = [];
    Object.keys(obj).forEach((k) => {
      const v = obj[k];
      if (v === undefined) return;
      if (Array.isArray(v)) {
        if (!v.length) { lineas.push(`${p}${k}: []`); return; }
        lineas.push(`${p}${k}:`);
        v.forEach((x) => lineas.push(`${p}  - ${yamlEscalar(x)}`));
      } else if (v && typeof v === 'object') {
        lineas.push(`${p}${k}:`);
        lineas.push(yaml(v, (ind || 0) + 2));
      } else {
        lineas.push(`${p}${k}: ${yamlEscalar(v)}`);
      }
    });
    return lineas.join('\n');
  }
  // Una regla -> { texto, parcial, pendientes }. La regla de agregación usa count() by ... >= N y timeframe.
  function reglaASigma(r, opts) {
    const o = opts || {};
    const pendientes = [];
    const selecciones = {};
    const nombres = [];
    const where = (r.logic && r.logic.where) || [];
    where.forEach((w) => {
      if (w.op === 'external_ip') { pendientes.push(`${w.field}: external_ip requiere una lista de IP internas`); return; }
      const campo = SIGMA_CAMPO[w.field];
      if (!campo) { pendientes.push(`campo sin equivalente Sigma: ${w.field}`); return; }
      let sel;
      switch (w.op) {
        case 'eq': sel = { [campo]: String(w.value) }; break;
        case 'in': sel = { [campo]: (w.value || []).map(String) }; break;
        case 'contains': sel = { [campo + '|contains']: String(w.value) }; break;
        case 'any_contains': sel = { [campo + '|contains']: (w.value || []).map(String) }; break;
        case 'gte': sel = { [campo + '|gte']: Number(w.value) }; break;
        default: pendientes.push(`operador sin equivalente: ${w.op}`); return;
      }
      const nombre = 's' + nombres.length;
      selecciones[nombre] = sel; nombres.push(nombre);
    });
    if (!nombres.length) pendientes.push('sin condiciones exportables');
    let condicion = nombres.length ? nombres.join(' and ') : '';
    const L = r.logic || {};
    if (L.group_by && L.group_by.length && nombres.length) {
      const grupos = L.group_by.map((c) => SIGMA_CAMPO[c]).filter(Boolean);
      if (grupos.length < L.group_by.length) pendientes.push('agrupación sin equivalente Sigma');
      const dist = L.distinct_field ? SIGMA_CAMPO[L.distinct_field] : null;
      const cuenta = dist ? `count(${dist})` : 'count()';
      if (L.min_distinct) condicion += ` | ${cuenta} by ${grupos.join(', ')} >= ${L.min_distinct}`;
      else if (L.min_count) condicion += ` | ${cuenta} by ${grupos.join(', ')} >= ${L.min_count}`;
    }
    const usaSysmon = (r.fields || []).some((f) => ['proc', 'parent', 'file', 'reg', 'dest'].includes(f));
    const sigma = {
      title: r.title,
      id: uuidDe('sigma|' + r.id),
      status: 'experimental',
      description: r.description || '',
      author: 'SOC Lens (exportado; revisar antes de usar)',
      date: o.fecha || new Date().toISOString().slice(0, 10),
      tags: [...(r.technique_ids || []).map((t) => 'attack.' + t.toLowerCase()), 'attack.' + String(r.tactic || '').replace(/-/g, '_')],
      logsource: { product: 'windows', service: usaSysmon ? 'sysmon' : 'security' },
      detection: { ...selecciones, condition: condicion || '1 of them' },
      falsepositives: r.false_positives ? [String(r.false_positives)] : ['Sin datos'],
      level: SIGMA_NIVEL[r.severity] || 'medium'
    };
    if (L.window_min) sigma.detection.timeframe = `${L.window_min}m`;
    const cabecera = [`# SOC Lens · ${r.id}`];
    if (pendientes.length) cabecera.push('# Revisar a mano. Partes sin equivalente directo: ' + pendientes.join('; '));
    return { texto: cabecera.join('\n') + '\n' + yaml(sigma, 0), parcial: pendientes.length > 0, pendientes, id: r.id };
  }
  // Varias reglas -> un documento YAML con separador ---
  function sigmaDocumento(reglas, opts) {
    const partes = reglas.map((r) => reglaASigma(r, opts));
    return { texto: partes.map((p) => p.texto).join('\n---\n'), parciales: partes.filter((p) => p.parcial).map((p) => p.id), total: partes.length };
  }

  /* ---------- 4. Capa de ATT&CK Navigator ---------- */
  // filas: [{ t, estado, reglas }] (de coberturaCon). Puntuación: Cubierta 2, Parcial 1, No cubierta 0.
  function capaNavigator(filas, opts) {
    const o = opts || {};
    const puntuacion = { 'Cubierta': 2, 'Parcial': 1, 'No cubierta': 0 };
    const color = { 'Cubierta': '#6ac37c', 'Parcial': '#ffe766', 'No cubierta': '#f85a5a' };
    const tecnicas = filas.map((f) => ({
      techniqueID: f.t,
      score: puntuacion[f.estado] ?? 0,
      color: color[f.estado] || '',
      comment: f.estado + (f.reglas && f.reglas.length ? ' · reglas: ' + f.reglas.join(', ') : ''),
      enabled: true
    }));
    return {
      name: o.nombre || 'SOC Lens · cobertura',
      versions: { attack: o.versionAttack || '20.1', navigator: '4.9.1', layer: '4.5' },
      domain: 'enterprise-attack',
      description: o.en
        ? 'Rule coverage from SOC Lens based on the file columns. Covered = 2, partial = 1, not covered = 0.'
        : 'Cobertura de las reglas de SOC Lens según las columnas del archivo. Cubierta = 2, parcial = 1, no cubierta = 0.',
      sorting: 0,
      hideDisabled: false,
      techniques: tecnicas,
      gradient: { colors: ['#f85a5a', '#ffe766', '#6ac37c'], minValue: 0, maxValue: 2 },
      legendItems: [{ label: 'Cubierta', color: color['Cubierta'] }, { label: 'Parcial', color: color['Parcial'] }, { label: 'No cubierta', color: color['No cubierta'] }]
    };
  }

  /* ---------- 5. Calidad de datos ---------- */
  // eventos: en orden de archivo: [{ ts: Date|null, aprox: bool, host, ... }]
  // campos: { canonico: { label, presente } } ; reglas: COBERTURA_REGLAS ; ahora: Date
  function calidadDatos(o) {
    const eventos = o.eventos || [];
    const ahora = o.ahora || new Date();
    const sinFecha = eventos.filter((e) => !e.ts || e.aprox).length;
    const conFecha = eventos.filter((e) => e.ts && !e.aprox);
    const futuros = conFecha.filter((e) => e.ts > new Date(ahora.getTime() + 5 * 60000)).length;
    // Orden: pares consecutivos con fecha que retroceden.
    let fueraOrden = 0, pares = 0;
    for (let i = 1; i < conFecha.length; i++) { pares++; if (conFecha[i].ts < conFecha[i - 1].ts) fueraOrden++; }
    // Desfase dentro del archivo: equipos cuya secuencia retrocede al menos 3 veces.
    const porEquipo = new Map();
    let prev = new Map();
    conFecha.forEach((e) => {
      const h = e.host || '(sin equipo)';
      const p = prev.get(h);
      if (p && e.ts < p) porEquipo.set(h, (porEquipo.get(h) || 0) + 1);
      prev.set(h, e.ts);
    });
    const posiblesDesfases = [...porEquipo.entries()].filter(([, n]) => n >= 3).map(([h, n]) => ({ equipo: h, retrocesos: n })).sort((a, b) => b.retrocesos - a.retrocesos);
    const campos = Object.keys(o.campos || {}).map((k) => ({ campo: k, etiqueta: o.campos[k].label || k, presente: !!o.campos[k].presente }));
    const faltan = new Set(campos.filter((c) => !c.presente).map((c) => c.campo));
    const reglas = (o.reglas || []).map((r) => {
      const falta = r.campos.filter((c) => faltan.has(c));
      return { id: r.id, titulo: r.es, desactivada: falta.length > 0, faltan: falta };
    });
    return {
      total: eventos.length,
      conFecha: conFecha.length,
      sinFecha,
      futuros,
      fueraOrden,
      pares,
      porcentajeFueraOrden: pares ? fueraOrden / pares : 0,
      posiblesDesfases,
      campos,
      reglas,
      reglasDesactivadas: reglas.filter((r) => r.desactivada).length
    };
  }

  /* ---------- 6. Falsos positivos por familia de hallazgo ---------- */
  // Los hallazgos llevan la familia (cat), no el id de regla: la tasa es por familia.
  // estadoDe(f) devuelve el estado de triage. Decididos = Confirmado o Falso positivo (también Cerrado sin decisión explícita no cuenta).
  function tasaFalsosPositivos(hallazgos, estadoDe, en, claveDe) {
    const grupos = new Map();
    hallazgos.forEach((f) => {
      const k = (claveDe ? claveDe(f) : f.cat) || '(sin familia)';
      if (!grupos.has(k)) grupos.set(k, { familia: k, total: 0, falsos: 0, confirmados: 0, abiertos: 0 });
      const g = grupos.get(k);
      g.total++;
      const est = estadoDe(f);
      if (est === 'Falso positivo') g.falsos++;
      else if (est === 'Confirmado') g.confirmados++;
      else g.abiertos++;
    });
    return [...grupos.values()].map((g) => {
      const decididos = g.falsos + g.confirmados;
      const tasa = decididos ? g.falsos / decididos : null;
      const T = en
        ? { pocas: 'Not enough decisions yet', alta: 'High false-positive rate: review thresholds or exclusions for this family', baja: 'Few false positives: the family adds signal', sinPatron: 'No clear pattern yet' }
        : { pocas: 'Sin decisiones suficientes', alta: 'Tasa alta de falsos positivos: revisar umbrales o exclusiones de esta familia', baja: 'Pocos falsos positivos: la familia aporta señal', sinPatron: 'Sin patrón claro todavía' };
      let sugerencia = T.pocas;
      if (decididos >= 5 && tasa >= 0.7) sugerencia = T.alta;
      else if (decididos >= 5 && tasa <= 0.2) sugerencia = T.baja;
      else if (decididos > 0) sugerencia = T.sinPatron;
      return { ...g, decididos, tasa, sugerencia };
    }).sort((a, b) => b.total - a.total);
  }

  /* ---------- 6b. Regla SL-ATT de un hallazgo ---------- */
  // Los detectores no citan reglas: se deduce por técnica ATT&CK. Solo si todas las técnicas del hallazgo apuntan a la misma regla.
  // reglas: COBERTURA_REGLAS (cada una con t: técnicas). Devuelve el id de regla o null (ambiguo o sin técnica).
  function reglaParaHallazgo(f, reglas) {
    const tecnicas = (f && f.mitre) || [];
    if (!tecnicas.length || !reglas) return null;
    const ids = new Set();
    tecnicas.forEach((tec) => {
      reglas.forEach((r) => { if (r.t.some((t) => t === tec || t.startsWith(tec + '.'))) ids.add(r.id); });
    });
    return ids.size === 1 ? [...ids][0] : null;
  }

  /* ---------- 6c. EventData de Sysmon / Windows en XML ---------- */
  // Si una columna trae XML de evento (<Event>…<Data Name="X">…</Data>), separa sus datos en columnas propias.
  // Campos del sistema: EventID, Computer, TimeCreated, Channel. Campos de EventData: su nombre tal cual.
  // Solo añade columnas que la fila no tenga ya con valor. Devuelve las mismas filas (copias).
  const desescapaXml = (t) => String(t).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  function expandirEventData(filas) {
    if (!Array.isArray(filas) || !filas.length) return filas;
    const muestra = filas.slice(0, 50);
    const cols = new Set();
    muestra.forEach((r) => Object.keys(r || {}).forEach((h) => {
      const v = r[h];
      if (typeof v === 'string' && (v.indexOf('<Event') >= 0 || v.indexOf('<Data Name=') >= 0)) cols.add(h);
    }));
    if (!cols.size) return filas;
    return filas.map((r) => {
      const salida = { ...r };
      cols.forEach((h) => {
        const xml = typeof r[h] === 'string' ? r[h] : '';
        if (!xml) return;
        const sistema = {
          EventID: (/<EventID[^>]*>\s*([^<]*?)\s*<\/EventID>/.exec(xml) || [])[1],
          Computer: (/<Computer>\s*([^<]*?)\s*<\/Computer>/.exec(xml) || [])[1],
          TimeCreated: (/<TimeCreated[^>]*SystemTime=["']([^"']+)["']/.exec(xml) || [])[1],
          Channel: (/<Channel>\s*([^<]*?)\s*<\/Channel>/.exec(xml) || [])[1]
        };
        Object.keys(sistema).forEach((k) => { if (sistema[k] && !salida[k]) salida[k] = desescapaXml(sistema[k]); });
        const reData = new RegExp('<Data\\s+Name=["\']([^"\']+)["\'][^>]*?(?:/>|>([\\s\\S]*?)</Data>)', 'g');
        let m;
        while ((m = reData.exec(xml))) {
          const nombre = m[1], valor = desescapaXml(m[2] || '');
          if (!salida[nombre]) salida[nombre] = valor;
        }
      });
      return salida;
    });
  }

  /* ---------- 7. Relevo de turno ---------- */
  // entrada: { t: ISO, por, turno, nota, estado: 'Pendiente'|'En curso'|'Listo', proximo }
  const RELEVO_ESTADOS = ['Pendiente', 'En curso', 'Listo'];
  // Estado vigente de un incidente = el de su última entrada. Pendientes = todos los incidentes no listos.
  function relevoResumen(relevo, incidentes) {
    return incidentes.map((inc) => {
      const es = (relevo[inc.key] || []).slice().sort((a, b) => (a.t < b.t ? -1 : 1));
      const ult = es[es.length - 1] || null;
      return { id: inc.id, titulo: inc.title, sev: inc.sev, estado: ult ? ult.estado : '', ultima: ult, entradas: es.length, abierto: !!ult && ult.estado !== 'Listo' };
    }).filter((r) => r.entradas > 0);
  }
  // Texto para pasar el turno de un incidente (Markdown simple, sin datos de otros incidentes).
  function relevoTexto(inc, entradas, en) {
    const es = (entradas || []).slice().sort((a, b) => (a.t < b.t ? -1 : 1));
    const T = en
      ? { titulo: 'Shift handoff', sev: 'Severity', risk: 'Risk', cuentas: 'Accounts', ip: 'IP', equipos: 'Hosts', sin: 'No handoff notes.', estado: 'Current status', pend: 'Pending:', ninguno: '- (none)', hist: 'History:', ninguna: 'none' }
      : { titulo: 'Relevo de turno', sev: 'Severidad', risk: 'Riesgo', cuentas: 'Cuentas', ip: 'IP', equipos: 'Equipos', sin: 'Sin notas de relevo.', estado: 'Estado actual', pend: 'Pendientes:', ninguno: '- (ninguno)', hist: 'Historial:', ninguna: '' };
    const l = [`# ${T.titulo} · ${inc.id} ${inc.title}`, `${T.sev}: ${inc.sev} · ${T.risk}: ${inc.risk}/100`, `${T.cuentas}: ${(inc.users || []).join(', ') || '—'} · ${T.ip}: ${(inc.ips || []).join(', ') || '—'} · ${T.equipos}: ${(inc.hosts || []).join(', ') || '—'}`, ''];
    if (!es.length) { l.push(T.sin); return l.join('\n'); }
    const ult = es[es.length - 1];
    l.push(`${T.estado}: ${ult.estado}`, '', T.pend);
    const pend = es.filter((e) => e.estado !== 'Listo' && e.proximo);
    if (!pend.length) l.push(T.ninguno); else pend.forEach((e) => l.push(`- ${e.proximo} (${e.estado}${e.por ? ', ' + e.por : ''})`));
    l.push('', T.hist);
    es.forEach((e) => l.push(`- ${e.t} · ${e.turno || '—'} · ${e.por || '—'} · ${e.estado}: ${e.nota || ''}`));
    return l.join('\n');
  }

  /* ---------- 8. Fichas de activos, cambios conocidos y listas IOC ---------- */
  // Una línea por equipo: equipo;dueño;sistema;expuesto (sí/no). Líneas vacías y # se ignoran.
  function parseFichas(texto) {
    const fichas = {}, errores = [];
    String(texto || '').split(/\r?\n/).forEach((linea, i) => {
      const s = linea.trim();
      if (!s || s.startsWith('#')) return;
      const p = s.split(';').map((x) => x.trim());
      if (!p[0]) { errores.push(i + 1); return; }
      const exp = (p[3] || '').toLowerCase();
      fichas[p[0].toLowerCase()] = { equipo: p[0], dueno: p[1] || '', sistema: p[2] || '', expuesto: /^(s[ií]|yes|y|1)$/.test(exp) };
    });
    return { fichas, errores };
  }
  // Cambios conocidos: { id, ini: ISO, fin: ISO, equipo, descripcion, por }. Equipo vacío = aplica a cualquiera.
  function cruceCambios(inc, cambios, margenMin) {
    if (!inc.t0 || !inc.t1) return [];
    const m = (margenMin == null ? 60 : margenMin) * 60000;
    const ini = +new Date(inc.t0) - m, fin = +new Date(inc.t1) + m;
    const hosts = (inc.hosts || []).map((h) => String(h).toLowerCase());
    return (cambios || []).filter((c) => {
      const a = +new Date(c.ini), b = +new Date(c.fin || c.ini);
      if (isNaN(a) || isNaN(b)) return false;
      if (b < ini || a > fin) return false;
      return !c.equipo || hosts.includes(String(c.equipo).toLowerCase());
    });
  }
  // Listas locales: una por línea. "valor", "tipo,valor" o un rango CIDR (IPv4, p. ej. 198.51.100.0/24).
  // Devuelve { mapa, cidrs, errores, total }. mapa: valor en minúsculas -> tipo. cidrs: [{ red, bits, texto }].
  function ipv4ANumero(ip) {
    const p = String(ip).split('.').map((x) => +x);
    return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
  }
  function parseListasIOC(texto) {
    const mapa = new Map(), cidrs = [], errores = [];
    String(texto || '').split(/\r?\n/).forEach((linea, i) => {
      const s = linea.trim();
      if (!s || s.startsWith('#')) return;
      let tipo = null, valor = s;
      const c = s.indexOf(',');
      if (c > 0 && /^(IP|URL|Dominio|Hash)$/i.test(s.slice(0, c).trim())) { tipo = s.slice(0, c).trim().toUpperCase(); valor = s.slice(c + 1).trim(); }
      const cid = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(valor);
      if (cid) {
        const bits = +cid[2];
        if (bits > 32 || !esIPv4(cid[1])) { errores.push(i + 1); return; }
        const mascara = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
        cidrs.push({ red: (ipv4ANumero(cid[1]) & mascara) >>> 0, mascara, bits, texto: valor });
        mapa.set(valor.toLowerCase(), 'IP');
        return;
      }
      if (!tipo) {
        if (esIPv4(valor) || esIPv6(valor)) tipo = 'IP';
        else if (/^https?:\/\//i.test(valor)) tipo = 'URL';
        else if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(valor)) tipo = 'Hash';
        else if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(valor)) tipo = 'Dominio';
      }
      if (!tipo || !valor) { errores.push(i + 1); return; }
      mapa.set(valor.toLowerCase(), tipo);
    });
    return { mapa, cidrs, errores, total: mapa.size + 0 };
  }
  // Lista (objeto de parseListasIOC) o mapa suelto. Devuelve el tipo si el valor está en la lista, o null.
  function contieneValor(lista, valor) {
    if (!lista || !valor) return null;
    const mapa = lista.mapa || lista;
    const v = String(valor).toLowerCase();
    if (mapa.has(v)) return mapa.get(v);
    if (esIPv4(String(valor)) && lista.cidrs && lista.cidrs.length) {
      const n = ipv4ANumero(valor);
      if (lista.cidrs.some((r) => ((n & r.mascara) >>> 0) === r.red)) return 'IP';
    }
    return null;
  }
  // Valores de un texto que aparecen en la lista (exactos o dentro de un CIDR). Trocea por caracteres de valor.
  function coincidenciasEnTexto(texto, lista) {
    if (!lista || !(lista.mapa || lista).size) return [];
    const salida = [], vistos = new Set();
    const añadir = (k) => { if (vistos.has(k)) return; const tipo = contieneValor(lista, k); if (tipo) { vistos.add(k); salida.push({ valor: k, tipo }); } };
    (String(texto || '').match(/https?:\/\/[^\s'"<>]+/gi) || []).forEach((u) => añadir(u.replace(/[),.;]+$/, '').toLowerCase()));
    (String(texto || '').match(/[a-z0-9._:\-\/]+/gi) || []).forEach((t) => añadir(t.replace(/^[.:\-]+|[.:\-]+$/g, '').toLowerCase()));
    (String(texto || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).forEach((ip) => añadir(ip));
    return salida;
  }
  // Importa una lista desde texto. Detecta STIX 2.1 (JSON con indicadores), CSV con encabezado tipo/valor o texto plano.
  // Devuelve { texto (líneas "tipo,valor" o el texto original), origen, n }.
  function importarIOC(contenido) {
    const txt = String(contenido || '');
    let json = null;
    try { json = JSON.parse(txt); } catch (_) { json = null; }
    if (json && json.type === 'bundle' && Array.isArray(json.objects)) {
      const lineas = [];
      const re = /\[\s*(ipv4-addr|ipv6-addr|url|domain-name|file)\s*:\s*(?:value|hashes\.'[^']+')\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]/g;
      json.objects.forEach((o) => {
        if (!o || o.type !== 'indicator' || typeof o.pattern !== 'string') return;
        let m; re.lastIndex = 0;
        while ((m = re.exec(o.pattern))) {
          const tipo = m[1].startsWith('ipv') ? 'IP' : m[1] === 'url' ? 'URL' : m[1] === 'domain-name' ? 'Dominio' : 'Hash';
          lineas.push(tipo + ',' + m[2].replace(/\\(.)/g, '$1'));
        }
      });
      return { texto: lineas.join('\n'), origen: 'STIX 2.1', n: lineas.length };
    }
    const primera = (txt.split(/\r?\n/).find((l) => l.trim()) || '').toLowerCase();
    if (/(^|,)\s*(tipo|type)\s*,\s*(valor|value)\s*$/.test(primera)) {
      const cab = primera.split(',').map((x) => x.trim());
      const iT = cab.findIndex((x) => x === 'tipo' || x === 'type'), iV = cab.findIndex((x) => x === 'valor' || x === 'value');
      const lineas = [];
      txt.split(/\r?\n/).slice(1).forEach((l) => {
        const p = l.split(',');
        const t = (p[iT] || '').trim(), v = (p[iV] || '').trim().replace(/^"|"$/g, '');
        if (!v) return;
        const tipo = /ip/i.test(t) ? 'IP' : /url/i.test(t) ? 'URL' : /dom/i.test(t) ? 'Dominio' : /hash/i.test(t) ? 'Hash' : '';
        lineas.push((tipo ? tipo + ',' : '') + v);
      });
      return { texto: lineas.join('\n'), origen: 'CSV', n: lineas.length };
    }
    return { texto: txt, origen: 'texto', n: txt.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#')).length };
  }

  /* ---------- 9. Métricas por tipo, analista y periodo ---------- */
  // hallazgos: FINDINGS. TRI: { [key]: { detectado, cerrado, verif: { por } } }. estadoDe(f): estado de triage.
  function metricasOperacion(hallazgos, TRI, estadoDe) {
    const horas = (a, b) => (a && b ? (+new Date(b) - +new Date(a)) / 36e5 : null);
    const filas = hallazgos.map((f) => {
      const t = TRI[f.key] || {};
      return { f, cat: f.cat || '(sin familia)', est: estadoDe(f), h: horas(t.detectado, t.cerrado), mes: t.detectado ? String(t.detectado).slice(0, 7) : null, por: (t.verif && t.verif.por) || '' };
    }).filter((x) => x.h == null || x.h >= 0);
    const porTipo = new Map();
    filas.forEach((x) => { if (!porTipo.has(x.cat)) porTipo.set(x.cat, { tipo: x.cat, total: 0, cerrados: 0, horas: [] }); const g = porTipo.get(x.cat); g.total++; if (x.h != null) { g.cerrados++; g.horas.push(x.h); } });
    const porAnalista = new Map();
    filas.forEach((x) => {
      const nombre = x.por || '(sin nombre)';
      if (!porAnalista.has(nombre)) porAnalista.set(nombre, { analista: nombre, verificados: 0, cerrados: 0, horas: [] });
      const g = porAnalista.get(nombre);
      if (x.por) g.verificados++;
      if (x.h != null) { g.cerrados++; g.horas.push(x.h); }
    });
    const porMes = new Map();
    filas.forEach((x) => { if (!x.mes) return; if (!porMes.has(x.mes)) porMes.set(x.mes, { mes: x.mes, detectados: 0, cerrados: 0, horas: [] }); const g = porMes.get(x.mes); g.detectados++; if (x.h != null) { g.cerrados++; g.horas.push(x.h); } });
    const resumir = (g) => ({ ...g, mediaCierreH: g.horas.length ? g.horas.reduce((a, b) => a + b, 0) / g.horas.length : null, medianaCierreH: mediana(g.horas) });
    const quitar = (g) => { const { horas: _h, ...rest } = resumir(g); return rest; };
    return {
      porTipo: [...porTipo.values()].map(quitar).sort((a, b) => b.total - a.total),
      porAnalista: [...porAnalista.values()].map(quitar).sort((a, b) => b.cerrados - a.cerrados),
      porMes: [...porMes.values()].map(quitar).sort((a, b) => (a.mes < b.mes ? -1 : 1)),
      total: filas.length,
      medianaGlobalH: mediana(filas.filter((x) => x.h != null).map((x) => x.h))
    };
  }

  const API = {
    uuidDe, mediana, esPrivada,
    iocAStix, ticketsFilas,
    reglaASigma, sigmaDocumento, SIGMA_CAMPO,
    reglaParaHallazgo, expandirEventData,
    capaNavigator,
    calidadDatos,
    tasaFalsosPositivos,
    RELEVO_ESTADOS, relevoResumen, relevoTexto,
    parseFichas, cruceCambios, parseListasIOC, coincidenciasEnTexto, contieneValor, importarIOC,
    metricasOperacion
  };
  root.SOCOP = API;
})(typeof window !== 'undefined' ? window : globalThis);
