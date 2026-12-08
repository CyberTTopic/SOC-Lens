// Búsquedas guardadas: cuenta coincidencias en cada análisis y avisa de los eventos nuevos desde el análisis anterior.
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
  w.eval('lsSet("savedQ", [{ name: "PowerShell", q: "powershell", rel: "", from: "", to: "", sev: "" }])');
  const demo = w.generarDemo();
  w.generarDemo = () => demo;
  await w.loadDemo(); await wait(400);
  const primera = w.eval('SAVED_DELTA[0]');
  check('primer análisis: cuenta coincidencias y no hay diferencia previa', !!primera && primera.n > 0 && primera.d === null, JSON.stringify(primera));
  check('la lista de búsquedas guardadas muestra el conteo', /PowerShell \(/.test(d.getElementById('qSaved').textContent));
  // Segundo archivo: tres eventos nuevos con powershell
  const extra = [0, 1, 2].map((m) => ({ Timestamp: new Date(2026, 9, 21, 9, m), User: 'nuevo' + m, SourceIP: '10.1.1.9' + m, Host: 'WS-NEW', EventID: '4688', Action: 'Proceso creado', Status: 'Success', Process: 'powershell.exe -nop', LogonType: '' }));
  w.generarDemo = () => [...demo, ...extra];
  await w.loadDemo(); await wait(400);
  const segunda = w.eval('SAVED_DELTA[0]');
  check('segundo análisis: informa los eventos nuevos', !!segunda && segunda.d === 3, JSON.stringify(segunda));
  check('el conteo guardado se actualiza', w.eval('lsGet("sqCounts", {})')['PowerShell|powershell'] === primera.n + 3);
  // Mismo archivo otra vez: sin nuevos
  await w.loadDemo(); await wait(400);
  const tercera = w.eval('SAVED_DELTA[0]');
  check('sin cambios no informa eventos nuevos', !!tercera && tercera.d === 0, JSON.stringify(tercera));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
