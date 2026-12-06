# Requisitos de seguridad – OpenSOC Intelligence / Soclens (web app en GitHub)

Propósito: detectar y contrarrestar ataques y comportamientos sospechosos. Uso defensivo únicamente.

## Requisitos heredados del código revisado (Soclens v5.0)

1. Procesamiento 100 % en el navegador. Los archivos del SIEM no salen del equipo del analista.
2. Content-Security-Policy en `<meta>` con `default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`. Cualquier dominio nuevo debe añadirse explícitamente y justificarse.
3. Dependencias de terceros con `integrity` (SRI, sha384) y `crossorigin`. Cada versión fijada. Sin `latest`.
4. Escapado de HTML con `esc()` en toda interpolación de datos no confiables en `innerHTML` o plantillas.
5. Exportación CSV neutralizada contra inyección de fórmulas (prefijo `'` a celdas que empiezan con `= + - @` o tab/CR).
6. Claves de API del usuario solo en memoria o `localStorage` con espacio de nombres; nunca en el código ni en el repositorio.
7. Sin `eval`, `new Function`, `document.write` ni cadenas en `setTimeout`.

## Requisitos nuevos para la versión GitHub

8. Ninguna clave, token o secreto en el repositorio. Verificar con un escáner de secretos antes de cada commit.
9. El catálogo (`soclens_catalog.json`) se carga desde el mismo origen (`fetch` relativo). Validar su esquema antes de usarlo.
10. Contenido de mitigación: solo defensivo, solo con fuente oficial o aprobada, y marcado con revisión humana. No incluir técnicas ofensivas ni instrucciones de explotación.
11. Si el catálogo o los datos del caso se envían a un proveedor de IA, avisar al usuario antes de enviar y permitir desactivarlo. Elastic License 2.0 pendiente de decisión antes de incluir consultas de Elastic.
12. Revisión de `innerHTML`: los modales y tablas revisados usan `esc()`. `inc.id` (INC-NN) y `f.id` (H-NN) se generan internamente y no vienen del archivo. Antes de publicar hay que revisar el resto de los puntos de inserción que usan datos del archivo (usuario, IP, equipo, proceso). Esta nota corrige una afirmación anterior que era incorrecta.
13. Sin analítica de terceros ni recursos externos no declarados.
14. Cada cambio de seguridad debe registrarse en la bitácora de cambios del proyecto.

## Pendiente de revisión

- Auditoría completa de los puntos de inserción HTML que usan datos del archivo.
- Revisión de las heurísticas (`detectBrute`, `detectSpray`, `detectLogins`, `detectEscalation`, `detectAnomalies`) que aún no se han leído.
- Pruebas de CSP y SRI en el sitio publicado de GitHub Pages.


## Estado en la versión 5.1 (copia de trabajo)

- Scripts en `js/libs.js` y `js/app.js`, sin scripts inline.
- Sin manejadores `on*=` en línea.
- `script-src 'self' https://cdn.jsdelivr.net` (sin `unsafe-inline`).
- `style-src` mantiene `unsafe-inline` porque la app usa atributos `style=` en muchas plantillas. Riesgo menor, documentado.
- `referrer` no-referrer (ya existía en la versión original).
