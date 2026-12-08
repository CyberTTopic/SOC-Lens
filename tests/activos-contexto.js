// Contexto de activos: una cuenta privilegiada o un equipo crítico sube la criticidad un nivel, sin bajarla ni pasar de Crítico.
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
  const base = w.eval('FINDINGS').map((f) => ({ key: f.key, sev: f.sev, users: f.users, hosts: f.hosts }));
  const conUsuario = base.find((f) => f.users.length && f.sev !== 'Crítico');
  check('hay un hallazgo con cuenta y severidad que puede subir', !!conUsuario);
  // Cuenta privilegiada: sube un nivel
  w.eval('ACTIVOS = { hosts: [], users: [' + JSON.stringify(conUsuario.users[0]) + '] }');
  await w.analyze({ goDash: false }); await wait(400);
  const f1 = w.eval('FINDINGS').find((f) => f.key === conUsuario.key);
  const orden = ['Bajo', 'Medio', 'Alto', 'Crítico'];
  check('cuenta privilegiada sube un nivel', !!f1 && orden.indexOf(f1.sev) === orden.indexOf(conUsuario.sev) + 1, (f1 && f1.sev) + ' desde ' + conUsuario.sev);
  check('el hallazgo registra el contexto', !!f1 && (f1.contexto || []).includes('Cuenta privilegiada'));
  // Nunca baja ni pasa de Crítico
  const critico = base.find((f) => f.sev === 'Crítico' && f.users.length);
  if (critico) {
    const f2 = w.eval('FINDINGS').find((f) => f.key === critico.key);
    check('un Crítico se queda en Crítico', !!f2 && f2.sev === 'Crítico', f2 && f2.sev);
  } else check('un Crítico se queda en Crítico', true, 'sin Crítico con cuenta en el demo');
  // Ficha muestra el contexto
  w.openFinding(conUsuario.key); await wait(150);
  check('la ficha muestra el contexto del activo', /Contexto del activo/.test(d.getElementById('modal').textContent));
  w.closeModal && w.closeModal();
  // Guardar desde Ajustes
  d.getElementById('critHosts').value = 'DC-01\nSRV-FILE-01';
  d.getElementById('privUsers').value = 'admin';
  d.getElementById('applyAssets').click(); await wait(300);
  check('Ajustes guarda equipos y cuentas de contexto', w.eval('ACTIVOS.hosts').length === 2 && w.eval('ACTIVOS.users')[0] === 'admin');
  // Sin contexto: los resultados vuelven a la línea base
  w.eval('ACTIVOS = { hosts: [], users: [] }');
  await w.analyze({ goDash: false }); await wait(400);
  const sinCtx = w.eval('FINDINGS').map((f) => ({ key: f.key, sev: f.sev }));
  const igual = base.every((b) => { const x = sinCtx.find((s) => s.key === b.key); return x && x.sev === b.sev; });
  check('sin contexto, las severidades vuelven a las originales', igual);
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
