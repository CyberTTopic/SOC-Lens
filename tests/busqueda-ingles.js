// Búsqueda con nombres en inglés (ronda 31): alias de campos y de severidad, y categorías en inglés.
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const results = []; const errors = [];
const check = (n, ok, x = '') => results.push((ok ? 'PASS ' : 'FAIL ') + n + (x ? ' — ' + x : ''));
const vc = new VirtualConsole(); vc.on('jsdomError', e => errors.push('jsdomError: ' + (e.message || e)));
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
const w = dom.window; const wait = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  await wait(300); await w.loadDemo(); await wait(400);
  const pq = (q) => w.eval('parseQuery(' + JSON.stringify(q) + ')');
  check('sev:critical equivale a sev:critico', pq('sev:critical').fields.sev === pq('sev:critico').fields.sev, pq('sev:critical').fields.sev);
  check('severity:high se lee como sev', pq('severity:high').fields.sev === 'alto');
  check('category:brute se lee como cat', pq('category:brute').fields.cat === 'brute');
  check('eventid:4625 se lee como eid', pq('eventid:4625').fields.eid === '4625');
  check('account:jperez se lee como user', pq('account:jperez').fields.user === 'jperez');
  check('la búsqueda en español sigue igual', pq('sev:medio cat:fuerza').fields.sev === 'medio' && pq('sev:medio cat:fuerza').fields.cat === 'fuerza');
  const n1 = w.eval("EVT.filter(e => evMatch(e, parseQuery('sev:critical'))).length");
  const n2 = w.eval("EVT.filter(e => evMatch(e, parseQuery('sev:critico'))).length");
  check('sev:critical devuelve los mismos registros que sev:critico', n1 === n2 && n1 > 0, n1 + ' / ' + n2);
  const c1 = w.eval("EVT.filter(e => evMatch(e, parseQuery('category:brute'))).length");
  const c2 = w.eval("EVT.filter(e => evMatch(e, parseQuery('cat:fuerza'))).length");
  check('category:brute devuelve los mismos registros que cat:fuerza', c1 === c2 && c1 > 0, c1 + ' / ' + c2);
  console.log(results.join('\n'));
  console.log('ERRORES: ' + (errors.length ? errors.slice(0, 3).join(' | ') : 'ninguno'));
  process.exit(0);
})().catch(e => { console.log('EXCEPCIÓN: ' + e.message); process.exit(0); });
