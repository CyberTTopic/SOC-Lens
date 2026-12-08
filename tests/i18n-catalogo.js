// Catálogo de textos (ronda 31): cada clave tiene español e inglés, y cada tk('clave') del código existe.
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(process.argv[2], 'utf8');
const root = path.resolve(__dirname, '..');
const results = []; const errors = [];
const check = (n, ok, x = '') => results.push((ok ? 'PASS ' : 'FAIL ') + n + (x ? ' — ' + x : ''));
const vc = new VirtualConsole(); vc.on('jsdomError', e => errors.push('jsdomError: ' + (e.message || e)));
const dom = new JSDOM('<!doctype html><html><body></body></html>', { runScripts: 'outside-only', virtualConsole: vc });
const w = dom.window;
w.isUiEn = () => false; w.SOC_I18N_MISSING = new Set();
try { w.eval(fs.readFileSync(path.join(root, 'js', 'i18n-catalog.js'), 'utf8')); } catch (e) { errors.push('catalogo: ' + e.message); }
const MSG = w.SOC_MSG || {};
const vacias = Object.keys(MSG).filter(k => !MSG[k] || !MSG[k][0] || !MSG[k][1]);
check('todas las claves tienen español e inglés', vacias.length === 0, vacias.join(', '));
check('el catálogo tiene claves', Object.keys(MSG).length > 50, String(Object.keys(MSG).length));
const src = fs.readFileSync(path.join(root, 'js', 'app.js'), 'utf8');
const usadas = new Set([...src.matchAll(/\btk\(\s*'([^']+)'/g)].map(m => m[1]));
const faltan = [...usadas].filter(k => !k.endsWith('.') && !MSG[k]);
check('cada tk(\'clave\') del código existe en el catálogo', faltan.length === 0, faltan.join(', '));
const dinamicas = [...src.matchAll(/'(title\.[a-z_]+)'/g)].map(m => m[1]);
const faltanT = [...new Set(dinamicas)].filter(k => !MSG[k]);
check('las claves de título usadas por reglas existen', faltanT.length === 0, faltanT.join(', '));
// tk devuelve la clave si no existe, y nunca mezcla idiomas
check('clave inexistente se devuelve tal cual', w.tk('no.existe', null, 'en') === 'no.existe');
check('tk en inglés devuelve inglés', w.tk('decide.bajo.nivel', null, 'en') === 'Monitor and validate');
check('tk en español devuelve español', w.tk('decide.bajo.nivel', null, 'es') === 'Monitorear y validar');
check('tk sustituye variables', w.tk('narr.range', { from: 'A', to: 'B' }, 'en') === 'Between A and B');
console.log(results.join('\n'));
console.log('ERRORES: ' + (errors.length ? errors.slice(0, 4).join(' | ') : 'ninguno'));
process.exit(0);
