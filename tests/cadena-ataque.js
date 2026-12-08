// Cadena de ataque por incidente: plausibilidad del orden de fases y hallazgos agrupados por fase en la ficha.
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
  const p = (t) => w.eval('plausibilidadCadena(' + JSON.stringify(t) + ')');
  check('la fase de exfiltración va tras C2 y antes de impacto', p(['Command and Control', 'Exfiltration', 'Impact']).ok === true && p(['Exfiltration', 'Command and Control']).ok === false);
  check('orden habitual es coherente', p(['Initial Access', 'Execution', 'Credential Access', 'Lateral Movement', 'Impact']).ok === true);
  check('impacto antes que acceso se marca como atípico', p(['Impact', 'Initial Access']).ok === false, p(['Impact', 'Initial Access']).texto.slice(0, 40));
  check('una sola fase no se evalúa como atípica', p(['Discovery']).ok === true);
  check('sin fases no hay secuencia que evaluar', p([]).ok === true && /Sin fases/.test(p([]).texto));
  check('Other y tácticas fuera del orden se omiten', p(['Other', 'Initial Access', 'Other']).ok === true);
  // Solapamiento temporal: fases que ocurren a la vez no son un desvío; desvíos claros sí
  const hallazgo = (t, a, b) => ({ tactic: t, t0: a, t1: b });
  const m = (h, mi) => Date.parse('2026-12-07T' + h + ':' + String(mi).padStart(2, '0') + ':00');
  const conTiempo = (lista) => w.eval('plausibilidadCadena(' + JSON.stringify(lista) + ')');
  const solape = conTiempo([hallazgo('Impact', m('10', 0), m('10', 30)), hallazgo('Initial Access', m('10', 10), m('10', 20))]);
  check('fases solapadas en el tiempo no cuentan como desvío', solape.ok === true && /solapad/.test(solape.texto), solape.texto.slice(0, 60));
  const claro = conTiempo([hallazgo('Impact', m('10', 0), m('10', 5)), hallazgo('Initial Access', m('11', 0), m('11', 5))]);
  check('desvío claro sin solapamiento sigue marcándose', claro.ok === false && /Orden atípico/.test(claro.texto));
  const mixto = conTiempo([hallazgo('Impact', m('09', 0), m('09', 5)), hallazgo('Initial Access', m('09', 3), m('09', 8)), hallazgo('Impact', m('12', 0), m('12', 1)), hallazgo('Initial Access', m('13', 0), m('13', 1))]);
  check('mezcla: el par solapado no cuenta y los dos desvíos claros sí', mixto.ok === false && /\(2 desvío/.test(mixto.texto) && /1 par\(es\) de fases solapadas/.test(mixto.texto), mixto.texto.slice(0, 80));
  check('una lista de nombres sigue funcionando sin tiempos', p(['Impact', 'Initial Access']).ok === false);
  check('el orden incluye todas las fases de la cadena (ATT&CK v20.1: 15 + Otras)', w.eval('TACTICAS').length === 16 && w.eval('TAC_ORDER')['Reconnaissance'] === 0 && w.eval('TAC_ORDER')['Initial Access'] === 2 && w.eval('TAC_ORDER')['Other'] === 15);
  const inc = w.eval('INCIDENTS')[0];
  w.openIncident(inc.id); await wait(150);
  const txt = d.getElementById('modal').textContent;
  check('la ficha del incidente muestra la cadena por fase', /Cadena de ataque por fase/.test(txt));
  check('la ficha lista los hallazgos con su fase', inc.findings.length === 0 || txt.includes(inc.findings[0].id));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
