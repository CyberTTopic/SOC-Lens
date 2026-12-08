// Operación de SOC (funciones puras de js/operacion.js): STIX, tickets, Sigma, Navigator, calidad, falsos positivos, relevo, fichas, cambios, listas IOC y métricas.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const results = [];
const check = (n, ok, x = '') => results.push((ok ? 'PASS ' : 'FAIL ') + n + (x ? ' — ' + x : ''));
const root = path.join(__dirname, '..');
vm.runInThisContext(fs.readFileSync(path.join(root, 'js/operacion.js'), 'utf8'));
const O = globalThis.SOCOP;
const rules = JSON.parse(fs.readFileSync(path.join(root, 'data/attack/rules.json'), 'utf8')).rules;

// STIX
const ahora = '2026-12-07T00:00:00.000Z';
const ioc = { IP: ['203.0.113.9', '10.1.1.2', '2001:db8::1'], URL: ["http://evil.example/a'b"], Dominio: ['evil.example'], Hash: ['a'.repeat(64), 'b'.repeat(40), 'c'.repeat(32), 'd'.repeat(10)], Usuario: ['ana'], Equipo: ['SRV-01'] };
const st = O.iocAStix(ioc, { ahora, semilla: 'x' });
const pat = st.bundle.objects.map((o) => o.pattern).filter(Boolean);
check('STIX: bundle con identidad e indicadores', st.bundle.type === 'bundle' && st.bundle.objects[0].type === 'identity' && st.indicadores === pat.length);
check('STIX: IP pública como ipv4-addr', pat.includes("[ipv4-addr:value = '203.0.113.9']"));
check('STIX: IP privada omitida y contada', st.omitidos.ipPrivadas === 1 && !pat.some((p) => p.includes('10.1.1.2')));
check('STIX: IPv6 como ipv6-addr', pat.some((p) => p.startsWith("[ipv6-addr:value = '2001:db8::1'")));
check('STIX: comilla escapada en URL', pat.includes("[url:value = 'http://evil.example/a\\'b']"));
check('STIX: hashes SHA-256, SHA-1, MD5; longitud inválida omitida', pat.includes(`[file:hashes.'SHA-256' = '${'a'.repeat(64)}']`) && pat.some((p) => p.includes("'SHA-1'")) && pat.some((p) => p.includes("'MD5'")) && st.omitidos.hashNoValido === 1);
check('STIX: usuarios y equipos no son observables: se cuentan', st.omitidos.usuarios === 1 && st.omitidos.equipos === 1);
check('STIX: identificadores estables para los mismos datos', O.iocAStix(ioc, { ahora, semilla: 'x' }).bundle.objects[1].id === st.bundle.objects[1].id);
check('STIX: confianza baja y etiqueta suspicious-activity', st.bundle.objects[1].confidence === 40 && st.bundle.objects[1].labels[0] === 'suspicious-activity');

// Tickets
const inc = { id: 'INC-01', title: 'Acceso sospechoso', sev: 'Alto', risk: 72, key: 'k1', t0: new Date('2026-10-20T09:00:00Z'), t1: new Date('2026-10-20T10:00:00Z'), users: ['ana', 'bob'], ips: ['203.0.113.9'], hosts: ['SRV-01'], tactics: ['Initial Access'], findings: [{ id: 'H-01' }, { id: 'H-02' }] };
const tk = O.ticketsFilas([inc], () => 'En investigación', () => 'Bloquear IP · 2026-10-20 09:30');
check('tickets: cabecera y una fila por incidente', tk.length === 2 && tk[0][0] === 'ID' && tk[1][0] === 'INC-01');
check('tickets: fechas en ISO, listas separadas por ;', tk[1][5] === '2026-10-20T09:00:00.000Z' && tk[1][7] === 'ana; bob' && tk[1][11] === 'H-01; H-02');
check('tickets: estado y contención vienen del llamador', tk[1][4] === 'En investigación' && /Bloquear/.test(tk[1][12]));

// Sigma
const reglaFuerza = rules.find((r) => r.id === 'SL-ATT-001');
const sg = O.reglaASigma(reglaFuerza);
check('Sigma: agregación count() by usuario/IP >= min_count', /count\(\) by TargetUserName, IpAddress >= 5/.test(sg.texto));
check('Sigma: timeframe de la ventana', /timeframe: '10m'/.test(sg.texto));
check('Sigma: etiquetas ATT&CK en minúsculas', /attack\.t1110\.001/.test(sg.texto) && /attack\.credential_access/.test(sg.texto));
check('Sigma: nivel mapeado (High -> high)', /level: 'high'/.test(sg.texto));
check('Sigma: regla completa no marcada como parcial', sg.parcial === false);
const reglaExt = rules.find((r) => r.logic.where.some((w) => w.op === 'external_ip'));
const sgExt = O.reglaASigma(reglaExt);
check('Sigma: external_ip queda marcada para revisar a mano', sgExt.parcial && /external_ip requiere/.test(sgExt.texto));
check('Sigma: documento múltiple separado con ---', O.sigmaDocumento(rules.slice(0, 3)).texto.split('\n---\n').length === 3);
check('Sigma: todas las reglas generan documento', O.sigmaDocumento(rules).total === rules.length);
check('Sigma: id determinista por regla', O.reglaASigma(reglaFuerza).texto === O.reglaASigma(reglaFuerza).texto);

// Navigator
const nav = O.capaNavigator([{ t: 'T1110.001', estado: 'Cubierta', reglas: ['SL-ATT-001'] }, { t: 'T1041', estado: 'Parcial', reglas: ['SL-ATT-031'] }, { t: 'T1204.002', estado: 'No cubierta', reglas: ['SL-ATT-014'] }], { nombre: 'Prueba', versionAttack: '20.1' });
check('Navigator: domain, versiones y leyenda', nav.domain === 'enterprise-attack' && nav.versions.attack === '20.1' && nav.legendItems.length === 3);
check('Navigator: puntuaciones 2/1/0 y subtécnicas', nav.techniques[0].score === 2 && nav.techniques[1].score === 1 && nav.techniques[2].score === 0 && nav.techniques[0].techniqueID === 'T1110.001');
check('Navigator: comentario con reglas', /SL-ATT-001/.test(nav.techniques[0].comment));

// Calidad de datos
const d = (s) => new Date(s);
const ev = [
  { ts: d('2026-10-20T09:00:00Z'), aprox: false, host: 'A' },
  { ts: d('2026-10-20T09:05:00Z'), aprox: false, host: 'B' },
  { ts: d('2026-10-20T08:59:00Z'), aprox: false, host: 'A' },
  { ts: d('2026-10-20T08:00:00Z'), aprox: false, host: 'A' },
  { ts: d('2026-10-20T07:00:00Z'), aprox: false, host: 'A' },
  { ts: null, aprox: true, host: 'C' },
  { ts: d('2030-01-01T00:00:00Z'), aprox: false, host: 'B' }
];
const cal = O.calidadDatos({ eventos: ev, ahora: d('2026-12-07T00:00:00Z'), campos: { eid: { label: 'ID', presente: true }, file: { label: 'Archivo', presente: false } }, reglas: [{ id: 'R1', es: 'uno', campos: ['eid'] }, { id: 'R2', es: 'dos', campos: ['file'] }] });
check('calidad: cuenta eventos sin fecha válida', cal.sinFecha === 1 && cal.total === 7);
check('calidad: detecta fechas futuras', cal.futuros === 1);
check('calidad: cuenta retrocesos de orden', cal.fueraOrden >= 3 && cal.porcentajeFueraOrden > 0);
check('calidad: equipo con 3+ retrocesos = posible desfase', cal.posiblesDesfases.some((x) => x.equipo === 'A' && x.retrocesos >= 3));
check('calidad: regla con campo ausente queda desactivada', cal.reglas.find((r) => r.id === 'R2').desactivada && !cal.reglas.find((r) => r.id === 'R1').desactivada);
check('calidad: campos presentes/ausentes con etiqueta', cal.campos.find((c) => c.campo === 'file').presente === false && cal.campos.find((c) => c.campo === 'eid').etiqueta === 'ID');

// Falsos positivos
const fs2 = [];
for (let i = 0; i < 6; i++) fs2.push({ key: 'fp' + i, cat: 'Fuerza bruta', est: 'Falso positivo' });
for (let i = 0; i < 2; i++) fs2.push({ key: 'ok' + i, cat: 'Fuerza bruta', est: 'Confirmado' });
fs2.push({ key: 'x', cat: 'Fuerza bruta', est: 'Nuevo' });
for (let i = 0; i < 5; i++) fs2.push({ key: 'c' + i, cat: 'Malware', est: 'Confirmado' });
const tasa = O.tasaFalsosPositivos(fs2, (f) => f.est);
const fb = tasa.find((t) => t.familia === 'Fuerza bruta');
check('falsos positivos: tasa sobre decididos (6 de 8)', fb.decididos === 8 && Math.abs(fb.tasa - 0.75) < 1e-9, String(fb.tasa));
check('falsos positivos: sugerencia de revisar con tasa alta', /revisar umbrales/.test(fb.sugerencia));
check('falsos positivos: sugerencia en inglés cuando se pide', /review thresholds/.test(O.tasaFalsosPositivos(fs2, (f) => f.est, true).find((t) => t.familia === 'Fuerza bruta').sugerencia));
check('falsos positivos: familia con 0 falsos positivos aporta señal', /aporta señal/.test(tasa.find((t) => t.familia === 'Malware').sugerencia));
// Caso intermedio: tasa 0.4 con 5 decididos no debe sugerir cambios
const mid = [];
for (let i = 0; i < 2; i++) mid.push({ key: 'm' + i, cat: 'Mixta', est: 'Falso positivo' });
for (let i = 0; i < 3; i++) mid.push({ key: 'n' + i, cat: 'Mixta', est: 'Confirmado' });
const tm = O.tasaFalsosPositivos(mid, (x) => x.est).find((t) => t.familia === 'Mixta');
check('falsos positivos: tasa intermedia (40%) no sugiere cambios', /Sin patrón claro/.test(tm.sugerencia) && Math.abs(tm.tasa - 0.4) < 1e-9, tm.sugerencia);
check('falsos positivos: abiertos no cuentan como decididos', fb.abiertos === 1 && fb.total === 9);

// Relevo
const rel = { k1: [{ t: '2026-10-20T09:00:00Z', por: 'ana', turno: 'Mañana', nota: 'Bloqueada la IP', estado: 'En curso', proximo: 'Revisar correo' }, { t: '2026-10-20T14:00:00Z', por: 'bob', turno: 'Tarde', nota: 'Correo revisado', estado: 'Pendiente', proximo: 'Cambiar contraseña' }] };
const res = O.relevoResumen(rel, [inc, { id: 'INC-02', title: 'Otro', key: 'k2', sev: 'Bajo' }]);
check('relevo: resumen usa la última entrada del incidente', res.length === 1 && res[0].estado === 'Pendiente' && res[0].entradas === 2 && res[0].abierto);
const txt = O.relevoTexto(inc, rel.k1);
check('relevo: texto lista pendientes y el historial en orden', /Cambiar contraseña/.test(txt) && txt.indexOf('Revisar correo') < txt.indexOf('Cambiar contraseña') && /Estado actual: Pendiente/.test(txt));
check('relevo: incidente sin notas se indica', /Sin notas de relevo/.test(O.relevoTexto(inc, [])));
check('relevo: incidente listo no aparece como abierto', !O.relevoResumen({ k1: [{ t: '2026-10-20T09:00:00Z', estado: 'Listo', proximo: 'x' }] }, [inc])[0].abierto);

// Fichas, cambios
const fichas = O.parseFichas('# equipo;dueño;sistema;expuesto\nSRV-01;TI;Windows Server 2022;sí\nWS-02;Finanzas;Windows 11;no\n;sin equipo\nDB-03;DBA;Linux;yes');
check('fichas: parsea dueño, sistema y exposición', fichas.fichas['srv-01'].dueno === 'TI' && fichas.fichas['srv-01'].expuesto === true && fichas.fichas['ws-02'].expuesto === false && fichas.fichas['db-03'].expuesto === true);
check('fichas: línea sin equipo se reporta', fichas.errores.length === 1);
const cambios = [
  { id: 'C1', ini: '2026-10-20T08:45:00Z', fin: '2026-10-20T09:15:00Z', equipo: 'SRV-01', descripcion: 'Parche' },
  { id: 'C2', ini: '2026-10-20T08:45:00Z', fin: '2026-10-20T08:50:00Z', equipo: 'OTRO', descripcion: 'Otro equipo' },
  { id: 'C3', ini: '2026-10-19T08:00:00Z', fin: '2026-10-19T09:00:00Z', equipo: '', descripcion: 'Día anterior' },
  { id: 'C4', ini: '2026-10-20T09:30:00Z', fin: '2026-10-20T09:40:00Z', equipo: '', descripcion: 'Global dentro de margen' }
];
const cruce = O.cruceCambios(inc, cambios, 60).map((c) => c.id);
check('cambios: cruza por equipo o cambio global dentro de la ventana con margen', cruce.includes('C1') && cruce.includes('C4') && !cruce.includes('C2') && !cruce.includes('C3'), cruce.join(','));
check('cambios: sin fechas en el incidente no hay cruce', O.cruceCambios({ hosts: [] }, cambios).length === 0);

// Listas IOC
const li = O.parseListasIOC('203.0.113.9\nIP,198.51.100.7\nhttp://mal.example/x\nevil.example\n' + 'e'.repeat(64) + '\nDominio,\nnada que sirva!!\n# comentario');
check('listas IOC: detecta tipo por formato y acepta tipo explícito', li.mapa.get('203.0.113.9') === 'IP' && li.mapa.get('198.51.100.7') === 'IP' && li.mapa.get('evil.example') === 'Dominio' && li.mapa.get('e'.repeat(64)) === 'Hash');
check('listas IOC: líneas sin valor o no reconocibles se reportan', li.errores.length >= 2);
const coin = O.coincidenciasEnTexto('conexión a 203.0.113.9 desde http://mal.example/x y evil.example.', li.mapa);
const vals = coin.map((c) => c.valor);
check('listas IOC: encuentra IP, URL y dominio en el texto', vals.includes('203.0.113.9') && vals.includes('http://mal.example/x') && vals.includes('evil.example'), vals.join(','));
check('listas IOC: no coincide por subcadena (203.0.113.90 no es 203.0.113.9)', O.coincidenciasEnTexto('203.0.113.90', li.mapa).length === 0);
check('listas IOC: sin lista no hay coincidencias', O.coincidenciasEnTexto('203.0.113.9', new Map()).length === 0);

// Métricas
const H = [
  { key: 'h1', cat: 'Fuerza bruta' }, { key: 'h2', cat: 'Fuerza bruta' }, { key: 'h3', cat: 'Malware' }
];
const TRI = {
  h1: { detectado: '2026-09-01T08:00:00Z', cerrado: '2026-09-01T10:00:00Z', verif: { por: 'ana' } },
  h2: { detectado: '2026-09-02T08:00:00Z', cerrado: '2026-09-02T14:00:00Z', verif: { por: 'ana' } },
  h3: { detectado: '2026-10-05T08:00:00Z', verif: { por: '' } }
};
const me = O.metricasOperacion(H, TRI, (f) => (TRI[f.key].cerrado ? 'Cerrado' : 'Nuevo'));
const fbm = me.porTipo.find((t) => t.tipo === 'Fuerza bruta');
check('métricas: mediana y media de cierre por tipo', fbm.cerrados === 2 && fbm.medianaCierreH === 4 && fbm.mediaCierreH === 4);
check('métricas: por analista, verificados y cerrados', me.porAnalista.find((a) => a.analista === 'ana').verificados === 2 && me.porAnalista.find((a) => a.analista === '(sin nombre)').cerrados === 0);
check('métricas: tendencia mensual en orden', me.porMes.map((m) => m.mes).join(',') === '2026-09,2026-10' && me.porMes[0].detectados === 2);
check('métricas: mediana global', me.medianaGlobalH === 4);

// Regla SL-ATT por hallazgo (por técnica ATT&CK; ambiguo = null)
vm.runInThisContext(fs.readFileSync(path.join(root, 'js/coverage-data.js'), 'utf8').replace('const COBERTURA_REGLAS', 'globalThis.CR'));
check('regla: técnica con una sola regla la identifica', O.reglaParaHallazgo({ mitre: ['T1078'] }, globalThis.CR) === 'SL-ATT-003');
check('regla: subtécnica exacta', O.reglaParaHallazgo({ mitre: ['T1110.001'] }, globalThis.CR) === 'SL-ATT-001');
check('regla: técnica padre con varias reglas queda sin regla (no se adivina)', O.reglaParaHallazgo({ mitre: ['T1110'] }, globalThis.CR) === null);
check('regla: sin técnicas no hay regla', O.reglaParaHallazgo({ mitre: [] }, globalThis.CR) === null && O.reglaParaHallazgo({}, globalThis.CR) === null);
check('regla: técnica sin regla en el catálogo', O.reglaParaHallazgo({ mitre: ['T9999'] }, globalThis.CR) === null);
const porRegla = O.tasaFalsosPositivos([{ key: 'a', cat: 'X', regla: 'SL-ATT-001', est: 'Falso positivo' }, { key: 'b', cat: 'X', regla: 'SL-ATT-001', est: 'Confirmado' }, { key: 'c', cat: 'Y', regla: null, est: 'Nuevo' }], (x) => x.est, false, (x) => x.regla || '(sin regla SL-ATT)');
check('regla: la tasa se agrupa por regla cuando se pide', porRegla.find((g) => g.familia === 'SL-ATT-001').tasa === 0.5 && porRegla.find((g) => g.familia === '(sin regla SL-ATT)').total === 1);
// Fecha de Sigma y encabezados en inglés
check('sigma: la fecha por defecto es la de hoy', O.reglaASigma(reglaFuerza).texto.includes("date: '" + new Date().toISOString().slice(0, 10) + "'"));
check('tickets: encabezados en inglés cuando se pide', O.ticketsFilas([inc], () => '', () => '', true)[0][1] === 'Title');
check('STIX: nombre de identidad en inglés cuando se pide', O.iocAStix(ioc, { ahora, en: true }).bundle.objects[0].name === 'SOC Lens (local export)');
check('Navigator: descripción en inglés cuando se pide', /Rule coverage/.test(O.capaNavigator([], { en: true }).description));
check('relevo: texto en inglés cuando se pide', /Shift handoff/.test(O.relevoTexto(inc, rel.k1, true)) && /Current status/.test(O.relevoTexto(inc, rel.k1, true)));

// Listas: CIDR, importación STIX y CSV
const lc = O.parseListasIOC('198.51.100.0/24\n10.20.0.0/16\n203.0.113.9\n198.51.100.0/33');
check('CIDR: dirección dentro del rango coincide', O.contieneValor(lc, '198.51.100.77') === 'IP');
check('CIDR: dirección fuera del rango no coincide', O.contieneValor(lc, '198.51.101.1') === null);
check('CIDR: prefijo /16 coincide con la red', O.contieneValor(lc, '10.20.255.1') === 'IP' && O.contieneValor(lc, '10.21.0.1') === null);
check('CIDR: IP exacta sigue funcionando', O.contieneValor(lc, '203.0.113.9') === 'IP');
check('CIDR: prefijo inválido (/33) se reporta', lc.errores.length === 1 && lc.errores[0] === 4);
check('CIDR: en texto se encuentra una IP dentro del rango', O.coincidenciasEnTexto('acceso desde 198.51.100.9', lc).some((c) => c.valor === '198.51.100.9'));
check('CIDR: IP fuera del rango no aparece en texto', O.coincidenciasEnTexto('acceso desde 198.51.200.9', lc).length === 0);
const stix = JSON.stringify({ type: 'bundle', objects: [
  { type: 'identity', name: 'x' },
  { type: 'indicator', pattern: "[ipv4-addr:value = '203.0.113.9']" },
  { type: 'indicator', pattern: "[url:value = 'http://evil.example/a\\'b']" },
  { type: 'indicator', pattern: "[domain-name:value = 'evil.example']" },
  { type: 'indicator', pattern: "[file:hashes.'SHA-256' = '" + 'a'.repeat(64) + "']" }
] });
const imp1 = O.importarIOC(stix);
check('STIX import: origen y número de valores', imp1.origen === 'STIX 2.1' && imp1.n === 4, imp1.origen + ' ' + imp1.n);
check('STIX import: tipos correctos y comilla desescapada', /IP,203\.0\.113\.9/.test(imp1.texto) && /URL,http:\/\/evil\.example\/a'b/.test(imp1.texto) && /Dominio,evil\.example/.test(imp1.texto) && /Hash,a{64}/.test(imp1.texto));
const imp2 = O.importarIOC('tipo,valor\nipv4,198.51.100.5\ndomain,evil.example\n,\nhash,' + 'b'.repeat(40));
check('CSV import: encabezado en inglés y tipos abreviados', imp2.origen === 'CSV' && imp2.texto.split('\n')[0] === 'IP,198.51.100.5' && imp2.texto.split('\n')[1] === 'Dominio,evil.example');
check('CSV import: filas vacías se omiten', imp2.n === 3, String(imp2.n));
const imp3 = O.importarIOC('203.0.113.9\nevil.example');
check('texto plano se devuelve tal cual', imp3.origen === 'texto' && imp3.texto === '203.0.113.9\nevil.example' && imp3.n === 2);
check('STIX import reconocido aunque sea JSON sin indicadores', O.importarIOC('{"type":"bundle","objects":[]}').origen === 'STIX 2.1' && O.importarIOC('{"type":"bundle","objects":[]}').n === 0);

const bad = results.filter((r) => r.startsWith('FAIL')).length;
results.forEach((r) => console.log(r));
console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
process.exit(bad ? 1 : 0);
