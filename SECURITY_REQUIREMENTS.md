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

- Revisión visual de todas las vistas tras la migración de estilos (comprobadas: dashboard, incidentes, correlación, informe).
- Auditoría de los puntos de inserción HTML: escaneo automático hecho, sin sumideros nuevos; falta revisión manual de cada modal nuevo.
- Heurísticas revisadas (`detectBrute`, `detectSpray`, `detectLogins`, `detectAnomalies`): sin errores de lógica. `detectBrute` ahora califica como Crítico solo el inicio exitoso desde la misma IP de la ráfaga (ATT&CK T1110.001, analíticas 1522 y 1524).
- Campos nuevos de ATT&CK en la app: `enc` (cifrado del ticket Kerberos), `file` (archivo), `reg` (clave de registro), `share` (recurso compartido) y `bytes` (bytes enviados). Se leen desde el mapeo de columnas y se guardan en cada evento. El campo `parent` solo lo usan las reglas SIEM (SL-ATT-014), no la app. Pruebas en `tests/campos-ataque.js`.
- Detectores con esos campos (`detectCampos` en `js/app.js`): Kerberoasting RC4 (SL-ATT-027), cifrado masivo de archivos con 50 o más archivos en 5 minutos por equipo (SL-ATT-028), clave Run (SL-ATT-029), acceso a ADMIN$ o C$ (SL-ATT-030) y transferencia de 50 MB o más hacia IP pública (SL-ATT-031). Los umbrales y severidades coinciden con las reglas. Pruebas en `tests/detectores-campos.js`. Revisión humana pendiente: las detecciones dependen de que el archivo exportado traiga esas columnas.
- Reglas ATT&CK (`data/attack/rules.json`): 31 reglas (SL-ATT-001 a 031). En SL-ATT-031 la IP externa se busca en el destino (`dest`), no en el origen; la versión anterior no detectaba salidas. Revisión humana pendiente de la lógica, los falsos positivos y los enlaces de `data/mitigations/curated-map.json`.
- Consultas KQL y SPL generadas, no ejecutadas contra un SIEM.
- Pruebas de CSP y SRI en el sitio publicado de GitHub Pages.
- Exportaciones (PDF, Markdown, CSV) siguen el idioma del informe; la revisión de textos traducidos no altera la lógica de escape de los campos.


## Estado en la versión 5.1 (copia de trabajo)

- Scripts en `js/libs.js` y `js/app.js`, sin scripts inline.
- Sin manejadores `on*=` en línea.
- `script-src 'self' https://cdn.jsdelivr.net` (sin `unsafe-inline`).
- `style-src 'self'` (sin `unsafe-inline`). Los `<style>` están en `css/soclens.css`; los estilos de las plantillas usan `data-style` y se aplican con CSSOM (`js/dstyle.js`).
- CI bloquea de nuevo `style=` y `<style>` en el HTML y en `js/*.js`.
- `referrer` no-referrer (ya existía en la versión original).

## Fuentes de terceros y licencias

| Fuente | Uso | Licencia |
|---|---|---|
| MITRE ATT&CK (v20.1) | Técnicas y mitigaciones oficiales | Licencia de MITRE: uso gratuito con aviso de copyright (`data/attack/LICENSE-ATTACK.txt`) |
| MITRE D3FEND | Nombres y definiciones de contramedidas | MIT (`data/mitigations/LICENSE-D3FEND.md`) |
| MITRE CAR | Cobertura de analíticas | Apache 2.0 (`data/mitigations/LICENSE-CAR.txt`) |
| NIST SP 800-53 Rev. 5 | Textos de controles | Dominio público; CC0 (`data/mitigations/LICENSE-NIST-OSCAL.md`) |
| NIST SP 800-61 Rev. 3 | Solo referencia; sin texto extraído | Información pública de NIST |

Excluidas: CIS Controls (CC BY-NC-ND 4.0, sin derivados) y CISA KEV (términos no confirmados).

