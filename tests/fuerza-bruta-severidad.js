// Severidad de la detección de fuerza bruta (ATT&CK T1110.001, analíticas 1522 y 1524).
// Crítico solo si hay un inicio exitoso desde la misma IP que la ráfaga.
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
  const w = dom.window;
  await wait(300);
  const demoGen = w.generarDemo;
  const base = new Date(2026, 9, 20, 9, 0, 0);
  const at = (min) => new Date(base.getTime() + min * 60000);
  const fail = (min, user, ip) => ({ Timestamp: at(min), User: user, SourceIP: ip, Host: 'SRV-AD-01', EventID: '4625', Action: 'Fallo de inicio de sesión', Status: 'Failure', Process: '', LogonType: '3' });
  const ok = (min, user, ip) => ({ Timestamp: at(min), User: user, SourceIP: ip, Host: 'SRV-AD-01', EventID: '4624', Action: 'Inicio de sesión', Status: 'Success', Process: '', LogonType: '3' });
  const run = async (rows) => { w.generarDemo = () => rows; await w.loadDemo(); await wait(250); return w.eval('FINDINGS').filter((f) => f.cat === 'Fuerza bruta'); };

  // Caso 1: ráfaga desde una IP y éxito desde la misma IP -> Crítico
  const rows1 = [];
  for (let m = 0; m < 8; m++) rows1.push(fail(m, 'victima', '198.51.100.9'));
  rows1.push(ok(12, 'victima', '198.51.100.9'));
  const c1 = await run(rows1);
  const f1 = c1.find((f) => /198\.51\.100\.9/.test(f.title));
  check('misma IP: hay hallazgo de fuerza bruta', !!f1);
  check('misma IP: el éxito desde la misma IP da Crítico', !!f1 && f1.sev === 'Crítico', f1 ? f1.sev : 'sin hallazgo');

  // Caso 2: ráfaga agrupada solo por cuenta (sin IP) y éxito de la cuenta -> Alto, no Crítico
  const rows2 = [];
  for (let m = 0; m < 8; m++) rows2.push(fail(m, 'solo-cuenta', ''));
  rows2.push(ok(12, 'solo-cuenta', '10.1.1.50'));
  const c2 = await run(rows2);
  const f2 = c2.find((f) => /solo-cuenta/.test(f.title));
  check('solo cuenta: hay hallazgo', !!f2);
  check('solo cuenta: el éxito da Alto, no Crítico', !!f2 && f2.sev === 'Alto', f2 ? f2.sev : 'sin hallazgo');

  // Caso 3: ráfaga desde una IP y éxito de la misma cuenta desde OTRA IP -> no Crítico
  const rows3 = [];
  for (let m = 0; m < 8; m++) rows3.push(fail(m, 'otra-ip', '203.0.113.20'));
  rows3.push(ok(12, 'otra-ip', '10.1.1.60'));
  const c3 = await run(rows3);
  const f3 = c3.find((f) => /203\.0\.113\.20/.test(f.title));
  check('otra IP: hay hallazgo', !!f3);
  check('otra IP: sin éxito desde la misma IP, no es Crítico', !!f3 && f3.sev !== 'Crítico' && f3.exito === false, f3 ? f3.sev + ' exito=' + f3.exito : 'sin hallazgo');

  w.generarDemo = demoGen;
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
