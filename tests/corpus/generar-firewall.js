// Genera tests/corpus/casos-firewall-sintetico.json de forma determinista.
// La etiqueta de cada caso sale del escenario (verdad por construcción) y de los umbrales documentados
// en METODOLOGIA.md §2.5. Los casos de frontera prueban el umbral, no la realidad de un SOC.
// Uso: node tests/corpus/generar-firewall.js
const fs = require('fs');
const path = require('path');

const linea = (r) => Object.entries(r).map(([k, v]) => `${k}=${/\s/.test(String(v)) ? '"' + v + '"' : v}`).join(' ');
const reg = (hora, src, dst, puerto, bytes, accion = 'allow', proto = 6) =>
  ({ time: hora, action: accion, srcip: src, dstip: dst, dstport: puerto, proto, sentbyte: bytes });
const repetir = (n, fn) => Array.from({ length: n }, (_, i) => fn(i));
const hora = (i) => `10:${String(Math.floor(i / 60) % 60).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}`;

const casos = [];
const add = (id, esperado, nota, registros, lista = '') =>
  casos.push({ id, modulo: 'firewall', esperado, nota, lista, entrada: registros.map(linea).join('\n') });

// Escenarios benignos
add('FWB-01', 'limpio', 'navegación web: pocas conexiones pequeñas a un mismo sitio',
  repetir(12, (i) => reg(hora(i), '10.0.1.10', '203.0.113.20', 443, 2000 + i * 100)));
add('FWB-02', 'limpio', 'DNS a resolutor interno (IP privada): no es DNS externo',
  repetir(40, (i) => reg(hora(i), '10.0.1.11', '10.0.0.53', 53, 80, 'allow', 17)));
add('FWB-03', 'limpio', 'respaldo interno de 900 MB hacia otra IP privada: no es salida externa',
  [reg('02:00:00', '10.0.2.5', '10.0.5.20', 445, 900 * 1048576), reg('02:10:00', '10.0.2.5', '10.0.5.20', 445, 900 * 1048576)]);
add('FWB-04', 'limpio', 'DNS a resolutor público que la organización declara legítimo',
  repetir(30, (i) => reg(hora(i), '10.0.1.12', '1.1.1.1', 53, 80, 'allow', 17)), '1.1.1.1');
add('FWB-05', 'limpio', 'salida de 40 MB, por debajo del umbral de 50 MB',
  [reg('11:00:00', '10.0.3.4', '198.51.100.44', 443, 40 * 1048576)]);
add('FWB-06', 'limpio', 'frontera: 29 conexiones repetidas, por debajo de 30',
  repetir(29, (i) => reg(hora(i), '10.0.4.9', '203.0.113.50', 443, 500)));
add('FWB-07', 'limpio', 'barrido de 19 destinos, por debajo de 20',
  repetir(19, (i) => reg(hora(i), '198.51.100.80', `10.0.0.${i + 2}`, 22, 0, 'deny')));

// Escenarios de ataque
add('FWA-01', 'alerta', 'salida de 60 MB hacia un destino externo',
  [reg('11:00:00', '10.0.0.20', '198.51.100.44', 443, 60 * 1048576)]);
add('FWA-02', 'alerta', 'DNS a resolutor externo no declarado',
  repetir(2, (i) => reg(hora(i), '10.0.0.5', '198.51.100.7', 53, 90, 'allow', 17)));
add('FWA-03', 'alerta', 'frontera: 30 conexiones repetidas permitidas a un destino externo en puerto no estándar',
  repetir(30, (i) => reg(hora(i), '10.0.0.9', '203.0.113.99', 8443, 300)));
add('FWA-04', 'alerta', 'cambio de configuración registrado en el log',
  [{ time: '09:00:00', action: 'config', msg: 'policy modified by admin', user: 'admin01' }]);
add('FWA-05', 'alerta', 'barrido de 22 destinos desde un origen externo (puntuación 15: sin alerta con umbral 20)',
  repetir(22, (i) => reg(hora(i), '198.51.100.77', `10.0.0.${i + 2}`, 22, 0, 'deny')));
add('FWA-06', 'alerta', '120 denegaciones desde un origen (puntuación 10: sin alerta con umbral 20)',
  repetir(120, (i) => reg(hora(i), '198.51.100.88', '10.0.0.10', 3389, 0, 'deny')));

const salida = {
  version_corpus: '1.0-firewall-sintetico',
  fuente: 'generador determinista (tests/corpus/generar-firewall.js)',
  nota: 'Datos sintéticos. La etiqueta se fija por construcción del escenario. Mide que el analizador aplica sus umbrales, no que detecte ataques reales.',
  casos
};
fs.writeFileSync(path.join(__dirname, 'casos-firewall-sintetico.json'), JSON.stringify(salida, null, 2));
console.log('casos generados: ' + casos.length);
