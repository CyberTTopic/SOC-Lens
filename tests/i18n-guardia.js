// Guardia de traducción: con la interfaz en inglés, ningún texto en español sin traducir debe aparecer
// en las pestañas auditadas (ronda 30). Usa window.SOC_I18N_MISSING, que llena js/i18n.js.
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const errors = []; const results = [];
const vc = new VirtualConsole(); vc.on('jsdomError', e => errors.push('jsdomError: ' + (e.message || e))); vc.on('error', e => errors.push('console.error: ' + e));
const stubChart = function(){ this.destroy=()=>{}; this.toBase64Image=()=>'data:image/png;base64,AA=='; this.update=()=>{}; }; stubChart.getChart=()=>null; stubChart.defaults={plugins:{},scales:{},color:'',borderColor:''};
const ctx = new Proxy({}, {get:(t,k)=>(k in t?t[k]:()=>({width:10}))});
const dom = new JSDOM(html.replace(/<script src="(https:\/\/cdnjs|vendor\/)[^"]+"><\/script>/g,''), { url:'http://localhost/', runScripts:'dangerously', pretendToBeVisual:true, virtualConsole:vc,
  beforeParse(win){
    win.XLSX={read:()=>({}),utils:{sheet_to_json:()=>[]},SSF:{}}; win.Chart=stubChart;
    win.jspdf={jsPDF:function(){return new Proxy({},{get:(t,k)=>k==='internal'?{pageSize:{getWidth:()=>210,getHeight:()=>297}}:k==='splitTextToSize'?(x)=>[String(x)]:k==='getNumberOfPages'?()=>1:(()=>{})})}};
    win.alert=()=>{}; win.confirm=()=>true; win.scrollTo=()=>{};
    win.matchMedia=()=>({matches:false,addListener(){},addEventListener(){},removeListener(){},removeEventListener(){}});
    win.requestAnimationFrame=cb=>setTimeout(cb,0); win.HTMLCanvasElement.prototype.getContext=()=>ctx; win.HTMLCanvasElement.prototype.toDataURL=()=>'data:image/png;base64,AA==';
    win.URL.createObjectURL=()=>'blob:x'; win.URL.revokeObjectURL=()=>{}; win.HTMLAnchorElement.prototype.click=function(){};
  }});
const w=dom.window; const wait=ms=>new Promise(r=>setTimeout(r,ms));
const check=(n,ok,x='')=>results.push((ok?'PASS ':'FAIL ')+n+(x?' — '+x:''));
// Textos que son parte de <noscript> (solo se ven sin JavaScript) o datos de ejemplo permitidos.
const PERMITIDOS = [/SOC Lens necesita JavaScript/];
(async()=>{
  await wait(300); await w.loadDemo(); await wait(400);
  const btn = w.document.getElementById('btnLang');
  check('el botón de idioma existe', !!btn);
  btn.click(); await wait(200);
  check('la interfaz quedó en inglés', w.document.documentElement.lang === 'en');
  const tabs = ['inicio','analiza','sandbox','fw','dash','inc','grafo','explo','ent','mitre','ioc','triage','rep','ia','ajustes'];
  for (const t of tabs) { try { w.showTab(t); } catch (e) { errors.push('showTab '+t+': '+e.message); } await wait(120); }
  // Lo que de verdad ve la persona: textos del DOM (incluidas pestañas ocultas) y atributos visibles.
  const RX = /[áéíóúñ¿¡]|\b(el|los|las|para|con|sin|que|una|por|según|hallazgos?|usuarios?|equipos?|incidentes?|cuentas?|resumen|informe|nivel|acciones?|evidencia|riesgo|archivos?|servicios?|registros?|hay|mostrar|carga|cargar|filas|datos|aún|marcan|sí|técnicas?|columnas?|reglas?|fuente)\b/i;
  const hallazgos = [];
  const walker = w.document.createTreeWalker(w.document.body, 4 /* SHOW_TEXT */);
  let n; while ((n = walker.nextNode())) {
    const par = n.parentNode && n.parentNode.nodeName;
    if (['SCRIPT','STYLE','NOSCRIPT','TEXTAREA'].includes(par)) continue;
    const t = n.nodeValue.trim();
    if (t && RX.test(t)) hallazgos.push(t);
  }
  for (const el of w.document.querySelectorAll('[placeholder],[title],[aria-label]')) {
    for (const a of ['placeholder','title','aria-label']) { const v = el.getAttribute(a); if (v && RX.test(v)) hallazgos.push('['+a+'] '+v.trim()); }
  }
  const miss = [...new Set(hallazgos)].filter(m => !PERMITIDOS.some(rx => rx.test(m)));
  check('ningún texto en español visible con la interfaz en inglés', miss.length === 0, miss.length + ': ' + miss.slice(0, 6).map(m => m.slice(0, 70)).join(" | "));
  console.log(results.join('\n'));
  console.log('ERRORES: '+(errors.length? errors.slice(0,6).join(' | ') : 'ninguno'));
  process.exit(0);
})().catch(e => { console.log('EXCEPCIÓN: ' + e.message); process.exit(0); });
