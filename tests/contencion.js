// Registro de contención: acciones con hora, auditoría, sin borrado y presencia en el informe del incidente.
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
  const inc = w.eval('INCIDENTS')[0];
  w.openIncident(inc.id); await wait(150);
  // Sin objetivo: no registra
  d.getElementById('cObj').value = ''; d.querySelector('[data-cont-add]').click(); await wait(80);
  check('sin objetivo no registra nada', !(w.eval('CONT')[inc.key] || []).length);
  // Registro válido
  w.openIncident(inc.id); await wait(150);
  d.getElementById('cAcc').value = 'Deshabilitar cuenta';
  d.getElementById('cObj').value = 'jperez';
  d.getElementById('cPor').value = 'Ana';
  d.getElementById('cHora').value = '2026-12-07T10:15';
  d.querySelector('[data-cont-add]').click(); await wait(150);
  const lista = w.eval('CONT')[inc.key] || [];
  check('la acción queda registrada con su objetivo y responsable', lista.length === 1 && lista[0].accion === 'Deshabilitar cuenta' && lista[0].objetivo === 'jperez' && lista[0].por === 'Ana', JSON.stringify(lista[0]));
  check('la hora de la acción es la indicada', lista.length === 1 && new Date(lista[0].t).getTime() === new Date(2026, 11, 7, 10, 15).getTime());
  check('la ficha muestra la acción en la tabla', /Deshabilitar cuenta/.test(d.getElementById('modal').textContent));
  check('queda en la bitácora', w.eval('AUDIT').some((a) => a.acc === 'Contención registrada' && a.det.includes('jperez')));
  check('se guarda por archivo para que sobreviva a recargas', (w.eval('lsGet("cont:" + DS_KEY, {})')[inc.key] || []).length === 1);
  // Se acumula, no se borra
  w.openIncident(inc.id); await wait(100);
  d.getElementById('cAcc').value = 'Bloquear IP'; d.getElementById('cObj').value = '203.0.113.9';
  d.querySelector('[data-cont-add]').click(); await wait(150);
  check('una segunda acción se suma a la primera', (w.eval('CONT')[inc.key] || []).length === 2);
  // Informe: aparece en las acciones realizadas del incidente
  const texto = w.eval('accionesRealizadas')(inc);
  check('el texto de acciones del informe incluye la contención', /Contención registrada: Deshabilitar cuenta en jperez/.test(texto), texto.slice(-160));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
