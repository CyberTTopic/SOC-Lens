# SOC Lens · cambios respecto a v5.0

Base: el archivo adjunto (SHA-256 7384627d575516813e0982162abe63161c6230f57746f59bc65a61c07062f7cf).

## Seguridad

- Scripts inline movidos a `js/libs.js` (cargador de librerías) y `js/app.js` (aplicación). Mismo orden de ejecución, síncronos.
- Eliminado el manejador en línea `onclick="window.print()"`. Ahora es un botón con `data-print` y un listener delegado en `js/app.js`.
- CSP: `script-src` ya no permite `'unsafe-inline'`. Solo `'self'` y `https://cdn.jsdelivr.net`.
- `style-src` mantiene `'unsafe-inline'`: la app usa atributos `style=` en muchas plantillas. Pendiente: migrar a clases CSS.

## Pendiente (no incluido en esta versión)

- Revisar los puntos de inserción `innerHTML` que usan datos del archivo (usuario, IP, equipo, proceso). La revisión de esta versión fue parcial.
- Revisar las heurísticas de detección (`detectBrute`, `detectSpray`, `detectLogins`, `detectEscalation`, `detectAnomalies`).
- Mapa de campos y catálogo JSON (`soclens_catalog.json`, `soclens_field_map.json`) aún no integrados.

## Pruebas realizadas

- Sintaxis: `node --check` sobre `js/libs.js` y `js/app.js`: OK.
- Navegador headless (Chromium): carga de la página, `loadDemo()` genera 8 KPIs, sin errores de CSP ni de JavaScript.
- No probado: exportaciones (XLSX, PDF, Word), gráficos (Chart.js). Requieren `vendor/` o acceso a jsDelivr.

## Requisito de despliegue

- Mantener la carpeta `vendor/` con `xlsx.full.min.js`, `chart.umd.min.js` y `jspdf.umd.min.js` (los archivos que el cargador busca primero), o confiar en jsDelivr con SRI.
