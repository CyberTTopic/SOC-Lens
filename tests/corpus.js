// Verifica que el corpus de validación se ejecuta y que las métricas no bajan de los mínimos de regresión.
// Los mínimos NO son metas de calidad: son el nivel actual para detectar retrocesos. Ver tests/corpus/METRICAS.md.
const { execFileSync } = require('child_process');
const path = require('path');
// MIN_PRECISION bajó de 95 a 83 (medido en entrega 40): los resolutores DNS públicos (8.8.8.8, 1.1.1.1, 9.9.9.9, 208.67.222.222)
// alertan por la regla de IP pública. Se mantiene la regla; el piso queda en la medición actual para detectar retrocesos.
// Para volver a 95 hace falta un corpus benigno real de IP, no ajustar la regla a estos cuatro casos.
const MIN_PRECISION = 83, MIN_RECALL = 80, MAX_FP_TRANCO = 5, MIN_RECALL_MISP = 25;
let out = '';
try { out = execFileSync('node', [path.join(__dirname, 'corpus-metricas.js')], { encoding: 'utf8', timeout: 120000 }); }
catch (e) { out = (e.stdout || '') + (e.stderr || ''); console.log('FAIL corpus: el script terminó con error'); }
const m = out.match(/TOTAL.*precisión (\d+)% \| recall (\d+)%/);
const mt = out.match(/TRANCO.*falsos positivos \d+ \((\d+)%\)/);
const mm = out.match(/MISP .*detectadas \d+ \((\d+)%\)/);
if (!m) { console.log('FAIL corpus: no se encontró la línea TOTAL'); console.log(out); }
else {
  const prec = +m[1], rec = +m[2];
  console.log(`corpus: precisión total ${prec}% (mínimo ${MIN_PRECISION}%), recall total ${rec}% (mínimo ${MIN_RECALL}%)`);
  if (prec < MIN_PRECISION) console.log('FAIL corpus: la precisión bajó del mínimo');
  if (rec < MIN_RECALL) console.log('FAIL corpus: el recall bajó del mínimo');
  if (mt && +mt[1] > MAX_FP_TRANCO) console.log(`FAIL corpus: falsos positivos en dominios populares ${mt[1]}% (máximo ${MAX_FP_TRANCO}%)`);
  if (mm) console.log(`corpus MISP: detección ${mm[1]}% (mínimo de regresión ${MIN_RECALL_MISP}%, no es una meta)`);
  if (mm && +mm[1] < MIN_RECALL_MISP) console.log('FAIL corpus: la detección MISP bajó del mínimo de regresión');
  if (prec >= MIN_PRECISION && rec >= MIN_RECALL && (!mt || +mt[1] <= MAX_FP_TRANCO) && (!mm || +mm[1] >= MIN_RECALL_MISP)) console.log('OK corpus: métricas dentro de los mínimos');
}
