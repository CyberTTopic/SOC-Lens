// Consultas de alcance por incidente: escapado, ventana con margen, sin entidades y descarga desde la ficha.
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
  const c = w.eval('consultasAlcance')(inc);
  check('genera KQL y SPL para un incidente real', !!c && /SecurityEvent/.test(c.kql) && /index=wineventlog/.test(c.spl));
  check('la ventana de KQL usa datetime y between', !!c && /datetime\(/.test(c.kql) && /between \(inicio \.\. fin\)/.test(c.kql));
  check('SPL usa earliest y latest en segundos', !!c && /earliest=\d+ latest=\d+/.test(c.spl));
  // Escapado: comillas y barras invertidas en nombres
  const esc = w.eval('consultasAlcance')({ users: ['jo"se', 'CORP\\svc'], ips: [], hosts: ['SRV-01'], t0: new Date(2026, 9, 20, 9), t1: new Date(2026, 9, 20, 10) });
  check('KQL escapa comillas en los valores', esc.kql.includes('"jo\\"se"'), esc.kql.split('\n')[3]);
  check('KQL escapa barras invertidas', esc.kql.includes('"CORP\\\\svc"'));
  check('SPL escapa comillas', esc.spl.includes('Account_Name="jo\\"se"'));
  check('sin IP no hay cláusula de IP vacía', !/IpAddress has_any \(\)/.test(esc.kql) && !/Source_Network_Address=""/.test(esc.spl));
  const iniEsperado = new Date(2026, 9, 20, 8, 30).toISOString(), finEsperado = new Date(2026, 9, 20, 10, 30).toISOString();
  check('ventana con 30 minutos de margen (hora local, independiente de la zona)', esc.ventana === iniEsperado + ' a ' + finEsperado, esc.ventana);
  check('sin entidades devuelve null', w.eval('consultasAlcance')({ users: [], ips: [], hosts: [] }) === null);
  // Descarga desde la ficha del incidente
  let nombre = '', contenido = '';
  w.download = (n, t) => { nombre = n; contenido = t; };
  w.openIncident(inc.id); await wait(150);
  d.querySelector('[data-inc-scope]').click();
  check('el botón de la ficha descarga un archivo con KQL y SPL', /^alcance_/.test(nombre) && /## KQL/.test(contenido) && /## SPL/.test(contenido) && /No se han ejecutado/.test(contenido), nombre);
  // Firewall y Linux
  const base = { users: ['ana'], ips: ['10.1.1.20'], hosts: ['SRV-01'], t0: new Date(2026, 9, 20, 9), t1: new Date(2026, 9, 20, 10) };
  const todo = w.eval('consultasAlcance')(base);
  const nombres = todo.bloques.map((b) => b.titulo);
  check('con IP añade bloque de firewall en KQL y en SPL', nombres.includes('KQL · Firewall (CommonSecurityLog)') && nombres.includes('SPL · Firewall (index=firewall)'));
  check('el bloque de firewall busca IP de origen y destino', /SourceIP has_any .*DestinationIP has_any/.test(todo.kql) && /src_ip=.*dest_ip=/.test(todo.spl));
  check('con cuenta o equipo añade bloque Linux en KQL y en SPL', nombres.includes('KQL · Linux (Syslog)') && nombres.includes('SPL · Linux (index=linux)'));
  check('el bloque Linux filtra por equipo y por usuario', /Computer has_any/.test(todo.kql) && /host="SRV-01"/.test(todo.spl) && /user="ana"/.test(todo.spl));
  const sinIp = w.eval('consultasAlcance')({ users: ['ana'], ips: [], hosts: [], t0: base.t0, t1: base.t1 });
  check('sin IP no hay bloque de firewall', !sinIp.bloques.some((b) => /Firewall/.test(b.titulo)));
  check('sin cuenta ni equipo no hay bloque Linux', !w.eval('consultasAlcance')({ users: [], ips: ['10.1.1.20'], hosts: [], t0: base.t0, t1: base.t1 }).bloques.some((b) => /Linux/.test(b.titulo)));
  check('cada bloque tiene su texto y tipo', todo.bloques.every((b) => b.texto && (b.tipo === 'KQL' || b.tipo === 'SPL')));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
