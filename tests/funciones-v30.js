// Idioma de la interfaz = idioma de informes, CSV, Markdown y asistente (ronda 30).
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
const ES = /\b(de|la|el|los|las|para|que|con|una|por|sin|incidente|hallazgo|riesgo|cuenta|equipo|fuente|resumen|informe|nivel|acción|evidencia|alto|medio|bajo|crítico|usuario|servicio|intento|inicio|hay|ráfaga|revisar|validar)\b/i;
const strip = (h) => h.replace(/<style[\s\S]*?<\/style>/g,' ').replace(/<[^>]+>/g,'\n');
(async()=>{
  await wait(300); await w.loadDemo(); await wait(600);
  w.document.documentElement.lang='en';
  const md = w.reportMarkdown();
  check('el Markdown en inglés usa títulos de incidente en inglés', md.includes('Incident: ') || /### INC-01 · (Repeated|Incident)/.test(md), '');
  const mdEs = md.match(/\b(Ráfaga|Cuenta de servicio|Picos de actividad)\b/g) || [];
  check('el Markdown en inglés no usa títulos de incidente en español', mdEs.length === 0, mdEs.join(', '));
  check('la hoja de dirección en inglés no tiene texto en español (fuera de datos)', !/Resumen para dirección|Qué hacer ahora|Quién decide/.test(w.hojaDirectivosHtml()));
  check('el CSV en inglés tiene encabezados en inglés', w.eval("csvHead(['ID','Criticidad','Categoría'])").join('|') === 'ID|Severity|Category');
  const ioc = strip(w.buildWordHtml());
  check('el Word en inglés etiqueta los IoC en inglés', !/Usuario:|Equipo:/.test(ioc));
  w.document.documentElement.lang='es';
  check('en español el Markdown sigue en español', w.reportMarkdown().includes('## Incidentes') );
  check('en español el CSV sigue en español', w.eval("csvHead(['Criticidad'])")[0] === 'Criticidad');
  w.document.documentElement.lang='en';
  const r = w.localAnswer('What should we contain first?');
  check('el asistente local responde en inglés', /Suggested containment order/.test(r) && !/Orden sugerido/.test(r));
  check('el asistente local explica un hallazgo en inglés', /What happened:/.test(w.localAnswer('Explain H-03')));
  check('el asistente local responde el resumen general en inglés', /Overall risk:/.test(w.localAnswer('hola')) && !/Puedo responder/.test(w.localAnswer('hola')));
  w.document.documentElement.lang='es';
  check('el asistente local sigue en español con la interfaz en español', /Orden sugerido de contención/.test(w.localAnswer('qué contener primero')));
  console.log(results.join('\n'));
  console.log('ERRORES: '+(errors.length? errors.slice(0,6).join(' | ') : 'ninguno'));
  process.exit(0);
})().catch(e => { console.log('EXCEPCIÓN: ' + e.message); process.exit(0); });
