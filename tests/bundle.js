// Empaqueta index.html para las pruebas: inserta en línea los scripts (js/...) y hojas (css/...) locales.
// Uso: node tests/bundle.js <entrada.html> <salida.html>
// En CI se usa sobre la copia del repositorio que se clona en el runner; no modifica el repositorio.
const fs = require('fs');
const path = require('path');

const [, , src, out] = process.argv;
if (!src || !out) {
  console.error('Uso: node tests/bundle.js <entrada.html> <salida.html>');
  process.exit(2);
}

const dir = path.dirname(src);
const html = fs.readFileSync(src, 'utf8');
let count = 0;
const withCss = html.replace(/<link rel="stylesheet" href="(css\/[^"]+)">/g, (m, rel) => {
  count++;
  const css = fs.readFileSync(path.join(dir, rel), 'utf8');
  if (/<\/style/i.test(css)) throw new Error('El archivo ' + rel + ' contiene "</style" y no puede insertarse en línea');
  return '<style>' + css + '</style>';
});
const bundled = withCss.replace(/<script src="(js\/[^"]+)"><\/script>/g, (m, rel) => {
  count++;
  const code = fs.readFileSync(path.join(dir, rel), 'utf8');
  if (/<\/script/i.test(code)) throw new Error('El archivo ' + rel + ' contiene "</script" y no puede insertarse en línea');
  return '<script>' + code + '</script>';
});
if (count === 0) throw new Error('No se encontraron scripts js/ en ' + src);
fs.writeFileSync(out, bundled, 'utf8');
console.log('bundle escrito en ' + out + ' (' + count + ' scripts en línea)');
