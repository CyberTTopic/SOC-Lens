// Ficha de hallazgo: verificación registrada, cierre con motivo obligatorio desde la ficha e historial en la bitácora.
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
  const f = w.eval('FINDINGS')[0];
  const label = w.eval('findingLabel(' + JSON.stringify(f.key) + ')');
  w.openFinding(f.key); await wait(150);
  const sel = (id) => d.getElementById(id);
  check('la ficha muestra la sección de verificación e historial', /Verificación y decisiones/.test(d.getElementById('modal').textContent) && /Historial de decisiones/.test(d.getElementById('modal').textContent));
  // Verificación registrada
  sel('vTipo').value = 'Revisión de logs'; sel('vTipo').dispatchEvent(new w.Event('change'));
  sel('vPor').value = 'Ana'; sel('vPor').dispatchEvent(new w.Event('change'));
  sel('vDet').value = 'Sesión confirmada con el usuario'; sel('vDet').dispatchEvent(new w.Event('change'));
  await wait(250);
  const v = w.eval('TRI')[f.key] && w.eval('TRI')[f.key].verif;
  check('la verificación se guarda en el hallazgo', !!v && v.tipo === 'Revisión de logs' && v.por === 'Ana' && /confirmada/.test(v.detalle), JSON.stringify(v));
  const aud = w.eval('AUDIT');
  check('la verificación queda en la bitácora', aud.some((a) => a.acc === 'Verificación de hallazgo' && a.det.includes(label)));
  // Cierre sin motivo: se revierte
  w.prompt = () => '';
  sel('fEstado').value = 'Cerrado'; sel('fEstado').dispatchEvent(new w.Event('change')); await wait(150);
  check('cerrar sin motivo desde la ficha se revierte', (w.eval('TRI')[f.key] || {}).estado !== 'Cerrado', 'estado: ' + (w.eval('TRI')[f.key] || {}).estado);
  // Cierre con motivo: se guarda y se registra
  w.prompt = () => 'Falso positivo confirmado por el dueño';
  sel('fEstado').value = 'Cerrado'; sel('fEstado').dispatchEvent(new w.Event('change')); await wait(250);
  check('cerrar con motivo desde la ficha se guarda', (w.eval('TRI')[f.key] || {}).estado === 'Cerrado' && /dueño/.test((w.eval('TRI')[f.key] || {}).motivo || ''));
  check('el cierre queda en la bitácora con su motivo', w.eval('AUDIT').some((a) => a.acc === 'Estado de triage' && a.det.includes('Cerrado') && a.det.includes('motivo')));
  const integridad = await w.auditVerify();
  check('la bitácora conserva la cadena de hash íntegra', integridad.ok === true, 'incidencias: ' + integridad.issues);
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
