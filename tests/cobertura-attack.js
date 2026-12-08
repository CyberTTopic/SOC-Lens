// Cobertura ATT&CK: calculada por regla (COBERTURA_REGLAS, generada desde data/attack/rules.json).
// Una técnica está cubierta si alguna regla que la cita tiene todos sus campos disponibles.
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const results = [];
const check = (n, ok, x = '') => results.push((ok ? 'PASS ' : 'FAIL ') + n + (x ? ' — ' + x : ''));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const vc = new VirtualConsole();
  const stubChart = function () { this.destroy = () => {}; this.toBase64Image = () => 'data:image/png;base64,AA=='; this.update = () => {}; };
  stubChart.getChart = () => null; stubChart.defaults = { plugins: {}, scales: {}, color: '', borderColor: '' };
  const dom = new JSDOM(html.replace(/<script src="(https:\/\/cdnjs|https:\/\/cdn\.jsdelivr|vendor\/)[^"]+"><\/script>/g, ''), {
    url: 'http://localhost/', runScripts: 'dangerously', pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(win) {
      win.XLSX = { read: () => ({}), utils: { sheet_to_json: () => [] }, SSF: {} };
      win.Chart = stubChart; win.jspdf = { jsPDF: function () { return new Proxy({}, { get: () => () => {} }); } };
      win.alert = () => {}; win.confirm = () => true;
    },
  });
  const w = dom.window, d = w.document;
  await wait(300);
  await w.loadDemo(); await wait(400);
  const cob = (m) => w.eval('coberturaCon(' + JSON.stringify(m) + ')');
  const todas = { ts: 'Fecha', user: 'Usuario', ip: 'IP', host: 'Equipo', dest: 'Destino', eid: 'ID', action: 'Acción', proc: 'Proceso', enc: 'Cifrado', file: 'Archivo', reg: 'Reg', share: 'Recurso', bytes: 'Bytes', logon: 'Tipo de logon', parent: 'Proceso padre' };
  const reglas = w.eval('COBERTURA_REGLAS');
  const tecnicas = [...new Set(reglas.flatMap((r) => r.t))];
  const c1 = cob(todas);
  check('hay una fila por técnica citada en las reglas', c1.length === tecnicas.length, c1.length + ' vs ' + tecnicas.length);
  const noCub = c1.filter((x) => x.estado !== 'Cubierta').map((x) => x.t);
  check('con todas las columnas, todas las técnicas quedan cubiertas (incluido el proceso padre)', noCub.length === 0, noCub.join(','));
  check('sin columnas, ninguna técnica queda cubierta', cob({}).every((x) => x.estado !== 'Cubierta'));
  const multi = reglas.find((r) => r.campos.length >= 2 && r.t.every((t) => reglas.filter((q) => q.t.includes(t)).length === 1));
  const fila = (t, m) => cob(m).find((x) => x.t === multi.t[0]);
  check('una técnica con solo una de las columnas de su regla queda parcial', fila(multi.t[0], { [multi.campos[0]]: 'x' }).estado === 'Parcial', multi.id);
  check('con todas las columnas de la regla queda cubierta', fila(multi.t[0], Object.fromEntries(multi.campos.map((c) => [c, 'x']))).estado === 'Cubierta', multi.id);
  const simple = reglas.find((r) => r.campos.length === 1);
  check('una regla de un solo campo cubre su técnica con ese campo', cob({ [simple.campos[0]]: 'x' }).find((x) => x.t === simple.t[0]).estado === 'Cubierta', simple.id);
  const sinParent = cob({ ...todas });
  check('cada fila trae reglas y títulos', sinParent.every((x) => Array.isArray(x.reglas) && x.reglas.length > 0));
  const tabla = d.getElementById('cobertura').textContent;
  check('la tabla muestra el recuento de técnicas', new RegExp('de ' + tecnicas.length + ' técnicas').test(tabla), tabla.slice(0, 80));
  check('la tabla nombra las columnas que faltan con su etiqueta', /Cifrado del ticket|Archivo|Clave de registro|Recurso compartido/.test(tabla));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
