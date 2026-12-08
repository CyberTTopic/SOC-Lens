// Detectores con los campos enc, file, reg, share y bytes (mismos criterios que SL-ATT-027 a 031).
// Cada caso positivo tiene su par negativo para comprobar que el umbral y el filtro funcionan.
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const results = [];
const check = (n, ok, x = '') => results.push((ok ? 'PASS ' : 'FAIL ') + n + (x ? ' — ' + x : ''));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const NUEVAS = ['Kerberoasting', 'Cifrado masivo de archivos', 'Persistencia por clave Run', 'Acceso a recurso administrativo', 'Transferencia grande de salida'];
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
  const run = async (rows) => { w.generarDemo = () => rows; await w.loadDemo(); await wait(250); return w.eval('FINDINGS'); };
  const cat = (fs, c) => fs.filter((f) => f.cat === c);

  // Caso positivo: un evento de cada tipo
  const pos = [];
  for (let m = 0; m < 5; m++) pos.push({ Timestamp: at(m), User: 'CORP\\svc-sql', SourceIP: '10.1.1.30', Host: 'DC-01', EventID: '4769', Action: 'Solicitud de ticket de servicio', Status: 'Success', Process: '', LogonType: '3', TicketEncryptionType: '0x17', DestinationIP: '' });
  for (let m = 0; m < 50; m++) pos.push({ Timestamp: at(10 + m * 0.05), User: 'jperez', SourceIP: '10.1.1.40', Host: 'FS-01', EventID: '11', Action: 'Archivo creado', Status: 'Success', Process: 'ransom.exe', LogonType: '', TargetFilename: `C:\\datos\\doc${m}.locked` });
  pos.push({ Timestamp: at(20), User: 'admin', SourceIP: '10.1.1.41', Host: 'WS-07', EventID: '13', Action: 'Valor de registro establecido', Status: 'Success', Process: 'upd.exe', LogonType: '', TargetObject: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater' });
  pos.push({ Timestamp: at(21), User: 'admin', SourceIP: '10.1.1.42', Host: 'SRV-02', EventID: '5145', Action: 'Acceso a recurso compartido', Status: 'Success', Process: '', LogonType: '3', ShareName: '\\\\*\\ADMIN$' });
  pos.push({ Timestamp: at(22), User: 'jperez', SourceIP: '10.1.1.43', Host: 'WS-09', EventID: '3', Action: 'Conexión de red', Status: 'Success', Process: '', LogonType: '', DestinationIP: '203.0.113.9', BytesOut: 60000000 });
  const fp = await run(pos);
  const kr = cat(fp, 'Kerberoasting'), mz = cat(fp, 'Cifrado masivo de archivos'), rk = cat(fp, 'Persistencia por clave Run'), ad = cat(fp, 'Acceso a recurso administrativo'), sl = cat(fp, 'Transferencia grande de salida');
  check('Kerberoasting: hay hallazgo con 5 solicitudes RC4', kr.length === 1 && kr[0].evidenceTotal === 5, kr.length ? 'eventos: ' + kr[0].evidenceTotal : 'sin hallazgo');
  check('Kerberoasting: severidad Alto', kr.length === 1 && kr[0].sev === 'Alto', kr.length ? kr[0].sev : '');
  check('Cifrado masivo: 50 archivos en 5 minutos dan Crítico', mz.length === 1 && mz[0].sev === 'Crítico' && mz[0].evidenceTotal === 50, mz.length ? mz[0].sev + ' ' + mz[0].evidenceTotal : 'sin hallazgo');
  check('Clave Run: hay hallazgo con severidad Medio', rk.length === 1 && rk[0].sev === 'Medio', rk.length ? rk[0].sev : 'sin hallazgo');
  check('ADMIN$: hay hallazgo con severidad Alto', ad.length === 1 && ad[0].sev === 'Alto', ad.length ? ad[0].sev : 'sin hallazgo');
  check('Transferencia: 60 MB a IP pública da Alto', sl.length === 1 && sl[0].sev === 'Alto', sl.length ? sl[0].sev : 'sin hallazgo');

  // Caso negativo: mismos tipos de evento, pero por debajo del umbral o fuera del criterio
  const neg = [];
  for (let m = 0; m < 5; m++) neg.push({ Timestamp: at(m), User: 'CORP\\svc-sql', SourceIP: '10.1.1.30', Host: 'DC-01', EventID: '4769', Action: 'Solicitud de ticket de servicio', Status: 'Success', Process: '', LogonType: '3', TicketEncryptionType: '0x12', DestinationIP: '' });
  for (let m = 0; m < 49; m++) neg.push({ Timestamp: at(10 + m * 0.05), User: 'jperez', SourceIP: '10.1.1.40', Host: 'FS-01', EventID: '11', Action: 'Archivo creado', Status: 'Success', Process: 'ransom.exe', LogonType: '', TargetFilename: `C:\\datos\\doc${m}.locked` });
  neg.push({ Timestamp: at(20), User: 'admin', SourceIP: '10.1.1.41', Host: 'WS-07', EventID: '13', Action: 'Valor de registro establecido', Status: 'Success', Process: 'upd.exe', LogonType: '', TargetObject: 'HKLM\\Software\\Vendor\\Setting' });
  neg.push({ Timestamp: at(21), User: 'admin', SourceIP: '10.1.1.42', Host: 'SRV-02', EventID: '5145', Action: 'Acceso a recurso compartido', Status: 'Success', Process: '', LogonType: '3', ShareName: '\\\\SRV-02\\IPC$' });
  neg.push({ Timestamp: at(22), User: 'jperez', SourceIP: '10.1.1.43', Host: 'WS-09', EventID: '3', Action: 'Conexión de red', Status: 'Success', Process: '', LogonType: '', DestinationIP: '10.1.1.20', BytesOut: 60000000 });
  neg.push({ Timestamp: at(23), User: 'jperez', SourceIP: '10.1.1.43', Host: 'WS-09', EventID: '3', Action: 'Conexión de red', Status: 'Success', Process: '', LogonType: '', DestinationIP: '203.0.113.9', BytesOut: 1200 });
  const fn = await run(neg);
  const hallazgosNuevos = fn.filter((f) => NUEVAS.includes(f.cat)).map((f) => f.cat);
  check('negativos: 49 archivos, RC4 0x12, HKLM, IPC$, IP privada y 1,2 KB no generan hallazgos nuevos', hallazgosNuevos.length === 0, hallazgosNuevos.join(', ') || 'ninguno');

  // Cuenta de evidencia: 50 archivos repartidos entre dos equipos no llegan al umbral por equipo
  const dos = [];
  for (let m = 0; m < 50; m++) dos.push({ Timestamp: at(m * 0.05), User: 'jperez', SourceIP: '10.1.1.40', Host: m % 2 ? 'FS-01' : 'FS-02', EventID: '11', Action: 'Archivo creado', Status: 'Success', Process: '', LogonType: '', TargetFilename: `C:\\datos\\x${m}.encrypted` });
  const fd = await run(dos);
  check('50 archivos repartidos entre dos equipos no dan Crítico', cat(fd, 'Cifrado masivo de archivos').length === 0);

  w.generarDemo = demoGen;
  const bad = results.filter((r) => r.startsWith('FAIL')).length;
  results.forEach((r) => console.log(r));
  console.log(bad ? `FALLOS: ${bad}` : 'Todas las comprobaciones pasaron.');
  dom.window.close();
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
