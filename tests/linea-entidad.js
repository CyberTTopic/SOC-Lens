// Ficha de entidad: línea de tiempo cronológica y pivotes clicables entre cuentas, IP y equipos.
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
  const cuenta = w.eval('EVT').find((e) => e.user && !e.aprox && !e.ignored).user;
  w.openEntity('Usuario', cuenta); await wait(150);
  const modal = d.getElementById('modal');
  check('la ficha de la cuenta muestra la sección de línea de tiempo', /Línea de tiempo/.test(modal.textContent));
  const tl = [...modal.querySelectorAll('table')].find((t) => t.querySelector('caption') && /Línea de tiempo/.test(t.querySelector('caption').textContent));
  const ts = tl ? [...tl.querySelectorAll('tbody tr')].map((tr) => tr.querySelector('td').textContent) : [];
  check('la línea de tiempo tiene filas', ts.length > 0, 'filas: ' + ts.length);
  // Primera fila = elemento más antiguo; última fila = el más reciente (eventos con fecha y hallazgos)
  const extremos = w.eval('(() => { const t = [...EVT.filter((e) => e.user === ' + JSON.stringify(cuenta) + ' && !e.aprox && !e.ignored).map((e) => e.ts), ...FINDINGS.filter((f) => f.users.includes(' + JSON.stringify(cuenta) + ') && f.t0).map((f) => f.t0)]; return t.length ? [fmt(new Date(Math.min(...t))), fmt(new Date(Math.max(...t)))] : null; })()');
  check('primer y último elemento son la fecha más antigua y la más reciente', !!extremos && ts[0] === extremos[0] && ts[ts.length - 1] === extremos[1], extremos ? extremos.join(' / ') + ' vs ' + ts[0] + ' / ' + ts[ts.length - 1] : 'sin datos');
  const pivotes = [...modal.querySelectorAll('button[data-open-entity]')];
  check('hay pivotes clicables a otras entidades', pivotes.length > 0, 'pivotes: ' + pivotes.length);
  const ip = pivotes.find((b) => b.dataset.openEntity === 'IP');
  if (ip) {
    const valor = ip.dataset.entityVal;
    ip.click(); await wait(150);
    const texto = d.getElementById('modal').textContent;
    check('pivote de IP abre la ficha de esa IP', /IP: /.test(texto) && texto.includes(valor));
  } else check('pivote de IP abre la ficha de esa IP', false, 'no hay pivote de IP');
  w.openEntity('IP', '198.51.100.250'); await wait(100);
  check('entidad sin actividad muestra mensaje y no falla', /Sin eventos|línea de tiempo/i.test(d.getElementById('modal').textContent));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
