// Línea base por nombres: guarda cuentas, IP y equipos de un análisis y muestra los nuevos frente a esa referencia.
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
  const demo = w.generarDemo();
  w.generarDemo = () => demo;
  await w.loadDemo(); await wait(400);
  check('sin referencia, el panel lo dice', /Sin referencia guardada/.test(d.getElementById('baseInfo').textContent));
  d.getElementById('baseSave').click(); await wait(150);
  const ref = w.eval('lsGet("baseRef", null)');
  check('guardar referencia guarda nombres de cuentas, IP y equipos', !!ref && ref.users.length > 0 && ref.hosts.length > 0);
  check('con la misma data no hay entidades nuevas', /Cuentas nuevas \(0\)/.test(d.getElementById('baseNuevas').textContent));
  // Archivo actual con una cuenta, un equipo y una IP nuevos
  w.generarDemo = () => [...demo, { Timestamp: new Date(2026, 9, 21, 9, 0), User: 'cuenta-nueva', SourceIP: '10.9.9.9', Host: 'EQUIPO-NUEVO', EventID: '4624', Action: 'Inicio de sesión', Status: 'Success', Process: '', LogonType: '3' }];
  await w.loadDemo(); await wait(400);
  const txt = d.getElementById('baseNuevas').textContent;
  check('muestra la cuenta nueva', /Cuentas nuevas \(1\)/.test(txt) && txt.includes('cuenta-nueva'));
  check('muestra la IP y el equipo nuevos', txt.includes('10.9.9.9') && txt.includes('EQUIPO-NUEVO'));
  check('solo cuenta una cuenta, una IP y un equipo nuevos (el resto es referencia)', /Cuentas nuevas \(1\)/.test(txt) && /IP nuevas \(1\)/.test(txt) && /Equipos nuevos \(1\)/.test(txt), txt.replace(/\s+/g, ' ').slice(0, 160));
  // Borrar referencia
  d.getElementById('baseClear').click(); await wait(100);
  check('borrar referencia devuelve el estado sin referencia', /Sin referencia guardada/.test(d.getElementById('baseInfo').textContent));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
