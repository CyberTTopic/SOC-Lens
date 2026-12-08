// Plantilla con logo malicioso (importable desde JSON): el informe Word no debe
// contener un atributo ejecutable ni un <img> con el payload.
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const PAYLOAD = 'data:image/png;base64,AA" onerror="window.__pwn=(window.__pwn||0)+1';
const vc = new VirtualConsole();
const stubChart = function () { this.destroy = () => {}; this.toBase64Image = () => 'data:image/png;base64,AA=='; this.update = () => {}; }; stubChart.getChart = () => null;
const ctx = new Proxy({}, { get: (t, k) => (k in t ? t[k] : () => ({ width: 10 })) });
const dom = new JSDOM(html.replace(/<script src="(https:\/\/cdnjs|vendor\/)[^"]+"><\/script>/g, ''), { url: 'http://localhost/', runScripts: 'dangerously', pretendToBeVisual: true, virtualConsole: vc,
  beforeParse(win) {
    win.XLSX = { read: () => ({}), utils: { sheet_to_json: () => [] }, SSF: {} }; win.Chart = stubChart;
    win.jspdf = { jsPDF: function () { return new Proxy({}, { get: (t, k) => k === 'internal' ? { pageSize: { getWidth: () => 210, getHeight: () => 297 } } : k === 'splitTextToSize' ? (x) => [String(x)] : k === 'getNumberOfPages' ? () => 1 : (() => {}) }); } };
    win.alert = () => {}; win.confirm = () => true; win.prompt = () => null; win.scrollTo = () => {};
    win.matchMedia = () => ({ matches: false, addListener() {}, addEventListener() {}, removeListener() {}, removeEventListener() {} });
    win.requestAnimationFrame = cb => setTimeout(cb, 0); win.HTMLCanvasElement.prototype.getContext = () => ctx; win.HTMLCanvasElement.prototype.toDataURL = () => 'data:image/png;base64,AA==';
    win.URL.createObjectURL = () => 'blob:x'; win.URL.revokeObjectURL = () => {}; win.navigator.clipboard = { writeText: async () => {} }; win.HTMLAnchorElement.prototype.click = function () {};
  } });
const w = dom.window; const wait = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  await wait(300);
  let fail = 0;
  w.tplSet({ logo: PAYLOAD });
  const out = w.buildWordHtml();
  const executable = /\sonerror\s*=/i.test(out);
  if (executable) fail++;
  console.log('atributo onerror en el informe Word:', executable ? 'SÍ (FAIL)' : 'no');
  const leaked = /src="data:image\/png;base64,AA" onerror/.test(out);
  if (leaked) fail++;
  console.log('logo inválido omitido:', leaked ? 'NO (FAIL)' : 'sí');
  w.tplSet({ logo: 'data:image/png;base64,iVBORw0KGgo=' });
  const ok = w.buildWordHtml();
  const included = /<img src="data:image\/png;base64,iVBORw0KGgo="/.test(ok);
  if (!included) fail++;
  console.log('logo válido se incluye:', included ? 'sí' : 'NO (FAIL)');
  const pwn = w.__pwn || 0;
  if (pwn > 0) fail++;
  console.log('PAYLOAD EJECUTADO VECES:', pwn);
  process.exit(fail ? 1 : 0);
})();
