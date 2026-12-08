// Editor de reglas: "Probar regla" cuenta coincidencias con la misma lógica del análisis, avisa si la regla es amplia y no guarda nada.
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
  w.renderExtras(); await wait(100);
  const reglasAntes = w.eval('rulesGet().length');
  const probar = (cond, min) => {
    w.eval('xDraft.conds = ' + JSON.stringify([cond]));
    d.getElementById('xrName').value = 'Prueba';
    d.getElementById('xrMin').value = String(min || 1);
    d.getElementById('xrTest').click();
    return d.getElementById('xrOut').textContent;
  };
  const t1 = probar({ field: 'proc', op: 'contiene', value: 'powershell' });
  check('la prueba muestra coincidencias y porcentaje', /Coinciden [\d.,]+ evento\(s\) de/.test(t1), t1.split('\n')[0]);
  const t2 = probar({ field: 'proc', op: 'contiene', value: 'zz-no-existe-zz' });
  check('sin coincidencias lo dice', /Sin coincidencias/.test(t2));
  const t3 = probar({ field: 'proc', op: 'contiene', value: 'powershell' }, 2);
  check('con mínimo por grupo muestra el resultado agrupado', /Tras agrupar/.test(t3), t3.split('\n')[0]);
  const t4 = probar({ field: 'user', op: 'regex', value: '.' });
  check('una regla que casi siempre coincide avisa de falsos positivos', /Aviso: la regla es amplia/.test(t4));
  check('la prueba no guarda la regla', w.eval('rulesGet().length') === reglasAntes && /no guarda/.test(t1));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
