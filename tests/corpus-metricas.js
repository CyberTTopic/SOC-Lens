// Mide los analizadores contra tests/corpus/casos.json.
// Regla de alerta fija (documentada en METODOLOGIA.md):
//   url, correo, archivo, firewall: alerta si la puntuación es >= 20.
//   sandbox: alerta si coincide al menos una regla.
// Uso: node tests/corpus-metricas.js [--escribir]   (con --escribir actualiza tests/corpus/METRICAS.md)
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.join(__dirname, '..');
const UMBRAL = 20;

const stubEl = () => ({ addEventListener() {}, style: {}, dataset: {}, innerHTML: '', value: '' });
const ctx = {
  console, TextDecoder, TextEncoder, DecompressionStream, URL, Uint8Array, Promise,
  atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  localStorage: { getItem: () => null, setItem() {} },
  isUiEn: () => false,
  document: { addEventListener() {}, getElementById: () => null, querySelectorAll: () => [], createElement: stubEl },
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(root, 'js/herramientas-data.js'), 'utf8'), ctx);
vm.runInContext(fs.readFileSync(path.join(root, 'js/herramientas.js'), 'utf8'), ctx);
const UI = ctx.SOC_HERR_UI;

// Cada archivo de corpus declara su origen. Las métricas se agrupan por módulo y origen para no mezclar etiquetas distintas.
// Los archivos de tests/corpus/local/ provienen del feed MISP y no se publican en el repo; si faltan, se omiten y se avisa.
const ARCHIVOS = ['casos.json', 'casos-comandos.json', 'casos-firewall-sintetico.json', 'casos-tranco.json', 'casos-tranco-dominios.json', 'casos-ip-benignas.json', 'local/casos-misp-urls.json', 'local/casos-misp-dominios.json'];
const AUSENTES = ARCHIVOS.filter((a) => !require('fs').existsSync(path.join(__dirname, 'corpus', a)));
const ORIGEN = { 'casos.json': 'escritos por el proyecto', 'casos-comandos.json': 'redactados por el proyecto (MITRE y docs)', 'casos-firewall-sintetico.json': 'sintético (generador)', 'casos-tranco.json': 'Tranco top 1.000 (benignos por popularidad)', 'casos-tranco-dominios.json': 'Tranco top 1.000 como dominio (benignos)', 'casos-ip-benignas.json': 'resolutores DNS públicos (benignos, muestra mínima)', 'local/casos-misp-urls.json': 'MISP CIRCL OSINT (maliciosos, TLP:CLEAR/WHITE)', 'local/casos-misp-dominios.json': 'MISP CIRCL OSINT (maliciosos, TLP:CLEAR/WHITE)' };
const corpus = { version_corpus: ARCHIVOS.filter((x) => !AUSENTES.includes(x)).map((a) => JSON.parse(fs.readFileSync(path.join(__dirname, 'corpus', a), 'utf8')).version_corpus).join(' + '), nota: 'Ver tests/corpus/*.json: cada archivo declara su origen y su nota.', casos: [] };
for (const a of ARCHIVOS.filter((x) => !AUSENTES.includes(x))) {
  const d = JSON.parse(fs.readFileSync(path.join(__dirname, 'corpus', a), 'utf8'));
  d.casos.forEach((c) => { c.origen = ORIGEN[a]; corpus.casos.push(c); });
}

function bytesDe(c) { return new Uint8Array(Buffer.from(c, 'latin1')); }

async function ejecutar(caso) {
  if (caso.modulo === 'url') return UI._analizarUrl(caso.entrada);
  if (caso.modulo === 'correo') return UI._analizarCorreo(caso.entrada);
  if (caso.modulo === 'archivo') return UI._analizarArchivo(bytesDe(caso.contenido), caso.nombre);
  if (caso.modulo === 'sandbox') return UI._analizarComandos(caso.entrada, caso.so);
  if (caso.modulo === 'dominio') return UI._analizarDominio(caso.entrada);
  if (caso.modulo === 'firewall') return UI._analizarFw(caso.entrada, caso.lista || '');
  throw new Error('módulo desconocido: ' + caso.modulo);
}

function veredicto(caso, r) {
  if (caso.modulo === 'sandbox') return r.hallazgos.length > 0 ? 'alerta' : 'limpio';
  return (r.score || 0) >= UMBRAL ? 'alerta' : 'limpio';
}

(async () => {
  const filas = [];
  const errores = [];
  for (const caso of corpus.casos) {
    try {
      const r = await ejecutar(caso);
      filas.push({ caso, obtenido: veredicto(caso, r), puntos: caso.modulo === 'sandbox' ? r.hallazgos.length : r.score });
    } catch (e) {
      errores.push(caso.id + ': ' + e.message);
    }
  }
  const mods = {};
  for (const f of filas) {
    const clave = f.caso.modulo + ' · ' + f.caso.origen;
    const m = (mods[clave] = mods[clave] || { tp: 0, fp: 0, tn: 0, fn: 0 });
    const pos = f.caso.esperado === 'alerta', det = f.obtenido === 'alerta';
    if (pos && det) m.tp++; else if (!pos && det) m.fp++; else if (!pos && !det) m.tn++; else m.fn++;
  }
  const pct = (a, b) => (b === 0 ? 'n/a' : Math.round((a / b) * 100) + '%');
  let total = { tp: 0, fp: 0, tn: 0, fn: 0 };
  console.log('modulo · origen                           | casos | VP | FP | VN | FN | precisión | recall | exactitud');
  for (const [nombre, m] of Object.entries(mods)) {
    total.tp += m.tp; total.fp += m.fp; total.tn += m.tn; total.fn += m.fn;
    const n = m.tp + m.fp + m.tn + m.fn;
    console.log([nombre.padEnd(38), String(n).padStart(5), m.tp, m.fp, m.tn, m.fn, pct(m.tp, m.tp + m.fp).padStart(9), pct(m.tp, m.tp + m.fn).padStart(6), pct(m.tp + m.tn, n).padStart(9)].join(' | '));
  }
  // El corpus de Tranco solo tiene benignos: se reporta aparte para no distorsionar precisión y recall del total.
  const trancoKeys = Object.keys(mods).filter((k) => k.indexOf('Tranco') > -1);
  const tr = trancoKeys.length ? trancoKeys.reduce((a, k) => ({ tp: a.tp + mods[k].tp, fp: a.fp + mods[k].fp, tn: a.tn + mods[k].tn, fn: a.fn + mods[k].fn }), { tp: 0, fp: 0, tn: 0, fn: 0 }) : null;
  if (tr) { total.tp -= tr.tp; total.fp -= tr.fp; total.tn -= tr.tn; total.fn -= tr.fn; }
  // Los resolutores DNS (benignos IP) siguen dentro del total: son una muestra benigna real aunque pequeña.
  // El corpus MISP solo tiene maliciosos: su recall se reporta aparte, igual que Tranco, para no mezclar una clase sola con el total.
  const mispKeys = Object.keys(mods).filter((k) => k.indexOf('MISP') > -1);
  const mi = mispKeys.length ? mispKeys.reduce((a, k) => ({ tp: a.tp + mods[k].tp, fp: a.fp + mods[k].fp, tn: a.tn + mods[k].tn, fn: a.fn + mods[k].fn }), { tp: 0, fp: 0, tn: 0, fn: 0 }) : null;
  if (mi) { total.tp -= mi.tp; total.fp -= mi.fp; total.tn -= mi.tn; total.fn -= mi.fn; }
  if (AUSENTES.length) console.log('Corpus local no presente (se omite): ' + AUSENTES.join(', ') + '\n');
  const nT = total.tp + total.fp + total.tn + total.fn;
  console.log(`TOTAL      | ${nT} | VP ${total.tp} FP ${total.fp} VN ${total.tn} FN ${total.fn} | precisión ${pct(total.tp, total.tp + total.fp)} | recall ${pct(total.tp, total.tp + total.fn)} | exactitud ${pct(total.tp + total.tn, nT)}`);
  if (mi) console.log(`MISP       | ${mi.tp + mi.fn} indicadores maliciosos (URL, dominio e IP; feed CIRCL, TLP:CLEAR/WHITE) | detectados ${mi.tp} (${pct(mi.tp, mi.tp + mi.fn)}) | recall aparte del total, solo maliciosos`);
  if (tr) console.log(`TRANCO     | ${tr.tp + tr.fp + tr.tn + tr.fn} dominios populares benignos | falsos positivos ${tr.fp} (${pct(tr.fp, tr.tp + tr.fp + tr.tn + tr.fn)}) | tasa de falsos positivos aparte del total`);
  const malos = filas.filter((f) => f.obtenido !== f.caso.esperado);
  console.log('\nDiscrepancias:');
  if (!malos.length) console.log('  ninguna');
  malos.forEach((f) => console.log(`  ${f.caso.id}: esperado ${f.caso.esperado}, obtenido ${f.obtenido} (puntos ${f.puntos})${f.caso.nota ? ' · ' + f.caso.nota : ''}`));
  if (errores.length) console.log('\nErrores de ejecución:\n  ' + errores.join('\n  '));

  if (process.argv.includes('--escribir')) {
    const fecha = new Date().toISOString().slice(0, 10);
    let md = `# Métricas del corpus de verificación\n\n`;
    md += `Versión del corpus: ${corpus.version_corpus} · Regla de alerta: puntuación >= ${UMBRAL} (sandbox: al menos una regla) · Fecha: ${fecha}\n\n`;
    md += `${corpus.nota}\n\n`;
    md += `| Módulo · origen | Casos | VP | FP | VN | FN | Precisión | Recall | Exactitud |\n|---|---|---|---|---|---|---|---|---|\n`;
    for (const [nombre, m] of Object.entries(mods)) {
      const n = m.tp + m.fp + m.tn + m.fn;
      md += `| ${nombre} | ${n} | ${m.tp} | ${m.fp} | ${m.tn} | ${m.fn} | ${pct(m.tp, m.tp + m.fp)} | ${pct(m.tp, m.tp + m.fn)} | ${pct(m.tp + m.tn, n)} |\n`;
    }
    md += `| **Total** | ${nT} | ${total.tp} | ${total.fp} | ${total.tn} | ${total.fn} | ${pct(total.tp, total.tp + total.fp)} | ${pct(total.tp, total.tp + total.fn)} | ${pct(total.tp + total.tn, nT)} |\n\n`;
    md += `## Casos\n\n| ID | Módulo | Esperado | Obtenido | Puntos | Nota |\n|---|---|---|---|---|---|\n`;
    for (const f of filas) md += `| ${f.caso.id} | ${f.caso.modulo} | ${f.caso.esperado} | ${f.obtenido} | ${f.puntos} | ${f.caso.nota || ''} |\n`;
    md += `\n## Cómo leer estas cifras\n\n`;
    md += `- Las etiquetas se fijaron antes de ejecutar los analizadores, pero las etiquetas las escribió el mismo proyecto. Mide coherencia con las reglas documentadas, no precisión frente al mundo real.\n`;
    md += `- La regla L14 (borrado recursivo de directorios del sistema) se añadió después de que el caso CMD-03 fallara. Por eso la cifra del módulo sandbox no es una medición independiente.\n`;
    md += `- Los casos MAIL-03 y FW-05 siguen fallando a propósito: no se cambiaron umbrales para ajustar cifras a las etiquetas. Son decisiones de diseño pendientes de revisión humana.\n`;
    md += `- Comandos (origen: redactados por el proyecto): la regla de alerta del sandbox es \"coincide cualquier regla\", así que un solo punto basta. CM-BEN-08 (ipconfig /all) es un falso positivo con esa regla. No se cambió la regla para no ajustar cifras.\n`;
    md += `- Firewall sintético: FWA-05 y FWA-06 son decisiones de diseño. Un barrido de 22 destinos (15 puntos) y 120 denegaciones (10 puntos) quedan bajo el umbral 20. La etiqueta es de la documentación, no del analizador.\n`;
    md += `- Firewall sintético: los casos de frontera (29 y 30 repeticiones; 40 MB frente a 60 MB) prueban la implementación del umbral. No miden su calidad en tráfico real.\n`;
    md += `- Tranco (dominios populares, benignos): 26 de 1.000 se marcan como alerta, por la regla de marca. Los casos son dominios de Google, Amazon, Microsoft y Apple que la lista de dueños no incluye (p. ej. googlevideo.com, amazon-adsystem.com). Se dejan como limitación medida: añadir dueños a la lista para bajar la cifra sería ajustarse al propio test.\n`;
    md += `- Corrección de un error: el dominio raíz de sufijos de dos niveles (amazon.co.uk) se calculaba mal. Ya está corregido, y por eso el número de falsos positivos bajó de 33 a 26.\n`;
    md += `- MISP CIRCL OSINT (origen externo, solo maliciosos): el analizador de URL detecta 255 de 1.000 (26%). Esta es la cifra más importante del archivo: la app avisa de forma muy limitada sobre URL reales de campañas de malware. Las URL no contienen señales estructurales suficientes (dominios recién registrados, reputación, contenido) que el analizador no consulta. Se reporta aparte del total y no se ajusta. Las URL de feed se analizan solo como texto; no se visitan.\n`;
    md += `- Un corpus externo con etiquetas de terceros sigue siendo el siguiente paso para una medición independiente. MeAJOR se descartó: sin licencia, sin conteos por clase y sin enlace de descarga.\n`;
    md += `\n## Discrepancias\n\n${malos.length ? malos.map((f) => `- ${f.caso.id}: esperado ${f.caso.esperado}, obtenido ${f.obtenido}`).join('\n') : 'Ninguna.'}\n`;
    fs.writeFileSync(path.join(__dirname, 'corpus/METRICAS.md'), md);
    console.log('\nescrito tests/corpus/METRICAS.md');
  }
  process.exitCode = errores.length ? 1 : 0;
  global.TRANCO_FP_PCT = tr ? Math.round((tr.fp / (tr.tp + tr.fp + tr.tn + tr.fn)) * 100) : null;
})();
