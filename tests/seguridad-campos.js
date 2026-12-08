// Inyección en TODOS los campos del modelo (usuario, IP, equipo, destino, departamento,
// ID de evento, acción, estado, proceso y tipo de logon), con dos payloads distintos
// (uno de atributo y uno de etiqueta). Ningún payload debe ejecutarse ni crear elementos.
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const P1 = "<img src=x onerror=\"window.__pwn=(window.__pwn||0)+1\">";
const P2 = "\"'><svg onload=\"window.__pwn=(window.__pwn||0)+1\"></svg>";
const FIELDS = ['User', 'SourceIP', 'Host', 'Destination', 'Department', 'EventID', 'Action', 'Status', 'Process', 'LogonType'];
const errors = []; const vc = new VirtualConsole(); vc.on('jsdomError', e => errors.push(String(e.message || e)));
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
const w = dom.window, d = w.document; const wait = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  await wait(300);
  const base = w.generarDemo();
  let touched = 0;
  const evil = base.map((r, i) => {
    const x = { ...r };
    if (i % 3 === 0) {
      const f = FIELDS[i % FIELDS.length];
      x[f] = (i % 2 === 0) ? P1 : P2;
      touched++;
    }
    return x;
  });
  w.generarDemo = () => evil;
  d.getElementById('btnDemo').click(); await wait(500);
  for (const t of ['dash', 'inc', 'grafo', 'explo', 'ent', 'mitre', 'ioc', 'triage', 'rep', 'ia', 'ajustes', 'inicio']) { try { w.showTab(t); } catch (e) {} await wait(80); }
  try { w.showTab('inc'); const f = d.querySelector('[data-inc]'); if (f) f.click(); await wait(150); } catch (e) {}
  try { w.showTab('explo'); const r = d.querySelector('#expBody tr[data-id]'); if (r) r.click(); await wait(150); } catch (e) {}
  try { w.showTab('ent'); const r = d.querySelector('[data-ent], [data-entity], #entBody tr'); if (r) r.click(); await wait(150); } catch (e) {}
  try { w.showTab('mitre'); const n = d.querySelector('#sbMap [data-node]'); if (n) n.dispatchEvent(new w.MouseEvent('click', { bubbles: true })); await wait(100); } catch (e) {}
  console.log('filas con payload:', touched);
  console.log('PAYLOAD EJECUTADO VECES:', w.__pwn || 0);
  const bad = [...d.querySelectorAll('img[onerror], svg[onload]')];
  console.log('elementos creados desde los datos:', bad.length);
  const hitsText = d.body.textContent.includes('onerror') || d.body.textContent.includes('onload');
  console.log('texto visible con el payload (escapado):', hitsText ? 'sí' : 'no');
  console.log('ERRORES:', [...new Set(errors)].slice(0, 3));
  process.exit(0);
})();
