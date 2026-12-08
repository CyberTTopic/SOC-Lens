// Campos nuevos para reglas ATT&CK: la app reconoce las columnas y normaliza sus valores.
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
  const headers = ['Timestamp', 'User', 'SourceIP', 'Host', 'EventID', 'Action', 'Status', 'TicketEncryptionType', 'TargetFilename', 'TargetObject', 'ShareName', 'SentBytes'];
  w.eval(`HEADERS = ${JSON.stringify(headers)}; autoMap();`);
  const m = JSON.parse(w.eval('JSON.stringify(map)'));
  check('reconoce TicketEncryptionType como enc', m.enc === 'TicketEncryptionType', String(m.enc));
  check('reconoce TargetFilename como file', m.file === 'TargetFilename', String(m.file));
  check('reconoce TargetObject como reg', m.reg === 'TargetObject', String(m.reg));
  check('reconoce ShareName como share', m.share === 'ShareName', String(m.share));
  check('reconoce SentBytes como bytes', m.bytes === 'SentBytes', String(m.bytes));
  check('las columnas originales siguen mapeadas', m.user === 'User' && m.eid === 'EventID' && m.ip === 'SourceIP');
  const e = w.eval(`normalize({ Timestamp: '2026-12-07 10:00:00', User: 'svc', SourceIP: '10.0.0.5', Host: 'WS', EventID: '4769', Action: 'x', Status: 'Success', TicketEncryptionType: '0x17', TargetFilename: 'C:\\\\a.locked', ShareName: '\\\\\\\\*\\\\ADMIN$', SentBytes: '1,234,567' }, 0)`);
  check('normaliza el cifrado', e.enc === '0x17', String(e.enc));
  check('normaliza el archivo', e.file === 'C:\\a.locked', String(e.file));
  check('normaliza el recurso compartido', /ADMIN\$/.test(e.share), String(e.share));
  check('convierte los bytes a número', e.bytes === 1234567, String(e.bytes));
  const e2 = w.eval(`normalize({ Timestamp: '2026-12-07 10:00:00', User: 'svc', SourceIP: '10.0.0.5', Host: 'WS', EventID: '4624', Action: 'x', Status: 'Success', SentBytes: '' }, 0)`);
  check('bytes vacíos quedan como null', e2.bytes === null, String(e2.bytes));
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
