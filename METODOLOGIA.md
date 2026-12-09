# Metodología de verificación de SOC Lens

Este documento explica qué hace cada analizador, con qué reglas decide, qué no cubre y cómo reproducir las métricas. Versión del motor de reglas: **2026-12-08**. Versión del corpus: **1.0**.

## 1. Principios

- **Determinista:** la misma entrada y la misma versión dan siempre el mismo resultado. Ninguna decisión depende de un modelo de IA ni de un servicio externo.
- **Local:** el análisis corre en el navegador. Ningún contenido analizado sale del equipo.
- **Auditable:** cada puntuación se descompone en reglas con su puntaje, y cada resultado muestra la versión del motor.
- **Sin veredicto final:** un resultado prioriza y explica señales. No prueba que algo sea malicioso ni que sea seguro.

## 2. Analizadores

### 2.1 Enlaces (URL)
Reglas por puntos: esquema `javascript:`, `data:`, `file:` o `vbscript:` (40); IP en lugar de dominio (25); punycode (25); caracteres no latinos (20); `@` antes del host (25); HTTP sin cifrado (10); más de 4 subdominios (10). La puntuación es la suma, con tope en 100.

### 2.2 Correos (.eml)
Analiza cabeceras y partes MIME, incluidas codificaciones quoted-printable, base64 y RFC 2047. Reglas: respuestas a un dominio distinto del remitente (25); Return-Path de otro dominio, salvo proveedores de envío masivo conocidos (puntos según caso); SPF, DKIM o DMARC en fallo (20 cada uno); ausencia de resultados de autenticación (8); enlaces y dominios extraídos del cuerpo y analizados con las reglas de URL.

### 2.3 Archivos
Lee la cabecera binaria (magic bytes) y compara con la extensión. Detecta extensiones dobles con cabecera de ejecutable, ZIP con contenido comprimido sospechoso (límite de descompresión de 16 MB), PDF con flujos FlateDecode y patrones de texto. Calcula el SHA-256 del archivo para que se pueda comparar con otras herramientas.

### 2.4 Sandbox de comandos
Coincide cada línea con reglas de comandos por sistema operativo (Linux y Windows), con su severidad y su técnica MITRE ATT&CK. Decodifica bloques Base64 cuando aparecen. Cada regla tiene texto en español e inglés. La regla L14 cubre el borrado recursivo de directorios del sistema.

### 2.5 Logs de firewall
Lee pares clave=valor y CSV con cabecera reconocida. Reglas: cambio de configuración (25); salida de 50 MB o más hacia destinos externos (30); DNS a resolutores externos por el puerto 53 (25); conexiones repetidas permitidas al mismo destino y puerto, 30 o más (20); puertos no estándar hacia afuera (15); barrido de 20 o más destinos, o 15 o más puertos, desde un origen (15); 100 o más denegaciones desde un origen (10).

La **lista de IPs legítimas** excluye orígenes y destinos declarados por la organización. Admite IPs y rangos CIDR. Las exclusiones se cuentan en el resumen para que nunca sean invisibles.

## 3. Regla de alerta y umbral

Para medir, una muestra cuenta como **alerta** si:
- url, correo, archivo y firewall: puntuación >= 20;
- sandbox: coincide al menos una regla.

El umbral 20 es una decisión de diseño, no un valor estadístico. Cambiarlo altera todas las métricas y debe documentarse aquí.

## 4. Corpus de validación

Tres archivos en `tests/corpus/`, cada uno con su origen declarado:

| Archivo | Casos | Origen de las etiquetas |
|---|---|---|
| `casos.json` | 25 (URL, correo, archivo, sandbox, firewall) | Redactados y etiquetados por el proyecto |
| `casos-comandos.json` | 20 (sandbox) | Redactados por el proyecto a partir de IDs MITRE ATT&CK (maliciosos, sin carga útil) y de man pages y Microsoft Learn (benignos) |
| `casos-firewall-sintetico.json` | 13 (firewall) | Generados por `generar-firewall.js`; la etiqueta sale del escenario |
| `casos-tranco.json` | 1.000 (URL, solo benignos) | Ranking público Tranco: los 1.000 dominios más populares. Se reporta aparte; no entra en precisión ni recall. |
| `casos-tranco-dominios.json` | 1.000 (dominio, solo benignos) | Los mismos 1.000 dominios de Tranco, evaluados como nombre de dominio. Se reporta junto a Tranco (falsos positivos 26 de 1.000). |
| `casos-ip-benignas.json` | 4 (IP, solo benignos) | Resolutores DNS públicos conocidos. Muestra mínima: no hay corpus de IP benignas. La regla de IP pública los marca. |
| `local/casos-misp-urls.json` | 1.000 (URL, solo maliciosos) | Feed MISP (CIRCL), eventos TLP:CLEAR o TLP:WHITE (1.505 de 1.606). Muestra de 1.000 URL de 14.192 únicas, máximo 2 por evento. Detección 26%. Solo se analiza el texto; nada se visita. **No se publica en el repo** (indicadores de malware en bruto). |
| `local/casos-misp-dominios.json` | 1.000 (dominio e IP, solo maliciosos) | Muestra de 800 dominios de 50.901 y 200 IP de 32.016 únicas, del mismo feed y con el mismo criterio. Detección 24%. **No se publica en el repo.** |

Scripts: `tests/corpus-metricas.js` (ejecuta y calcula métricas), `tests/corpus/generar-firewall.js` (regenera el sintético), `tests/corpus/METRICAS.md` (último resultado).

Reproducir:
```
node tests/corpus-metricas.js            # tabla en consola
node tests/corpus-metricas.js --escribir # actualiza tests/corpus/METRICAS.md
node tests/corpus/generar-firewall.js    # regenera el corpus sintético de firewall
node tests/run-all.js <html>             # incluye tests/corpus.js como regresión
```

**Qué mide y qué no:**
- Ninguno de los tres corpus es independiente. Las etiquetas las escribió el proyecto, aunque en comandos se apoyan en IDs MITRE y en documentación oficial.
- Los casos de firewall en el corpus sintético prueban que el analizador aplica sus umbrales. No miden detección en tráfico real.
- La regla L14 se añadió después de que el caso CMD-03 fallara. La cifra del sandbox no es independiente por ese motivo.
- Los casos que fallan se dejan fallando: MAIL-03, FW-05 y FWA-05 (barrido bajo el umbral), FWA-06 (denegaciones bajo el umbral), y CM-BEN-08 (falso positivo de `ipconfig /all`, porque la regla de alerta del sandbox basta con un solo punto).
- `tests/corpus.js` solo vigila retrocesos: precisión total >= 95 % y recall total >= 80 %. No son metas de calidad.

**Fuentes externas evaluadas:**
- **MeAJOR (arXiv 2507.17978):** descartada. No tiene licencia, no publica conteos por clase, no tiene enlace de descarga y su clase benigna viene de corpus de TREC de 2005 a 2007.
- **Comandos LOLBin (arXiv 2111.15039):** descartada. Su conjunto etiquetado de 1.987 líneas es propietario de Microsoft.
- **CIC-IDS2017:** no contiene logs de firewall, solo flujos y PCAP de julio de 2017, con licencia poco clara.
- **Tranco:** usado con el archivo que subió el usuario. Resultado: 26 de 1.000 dominios populares marcados por la regla de marca (ver METRICAS.md).
- **Feed OSINT de MISP (CIRCL):** usado con el zip que subió el usuario (cifrado con AES). Solo se usaron eventos TLP:CLEAR o TLP:WHITE. Resultados: el analizador de URL detecta 26 % de las URL del feed y el de dominio/IP detecta 24 % de los dominios e IP. Es la limitación más importante medida hasta ahora. Los hashes no entran en ningún corpus, porque estos analizadores no reciben archivos. Los corpus derivados del feed se quedan en `tests/corpus/local/` (ignorado por git): el repo público solo tiene los conteos y los resultados.
- **govdocs1:** descartada como benigno. Su README indica que contiene malware real.

## 5. Integridad y verificación de la entrega

- **Dependencias externas:** los respaldos desde jsDelivr de xlsx, chart.js y jsPDF tienen `integrity` (SRI sha384) en `js/libs.js`. Los archivos de `vendor/` coinciden byte a byte con esos hashes; se comprobó con `openssl dgst -sha384`.
- **Política de contenido:** `index.html` declara una CSP que no permite `unsafe-inline` en scripts ni orígenes fuera de la lista.
- **Versión en cada resultado:** el pie de cada análisis muestra la versión del motor y del corpus. La exportación JSON incluye el campo `motor`.

## 6. Lo que no hace

- No consulta reputación de IPs, dominios ni hashes. Eso requiere un servicio externo que el usuario configure con su propia clave.
- No ejecuta archivos ni abre enlaces.
- El análisis de PDF, ZIP y macros es por firmas básicas. Un archivo bien ofuscado puede pasar.
- No reemplaza a un SIEM, a un sandbox dinámico ni a un analista.
- Las cifras del corpus no son una medición externa. Hasta que exista un corpus con etiquetas de terceros, deben leerse como coherencia interna.

## 7. Pendiente

- **Piso de precisión:** `tests/corpus.js` exige 83 % de precisión total (antes 95 %). Se bajó porque la regla de IP pública marca los resolutores DNS públicos (4 casos), y la regla se mantuvo a propósito. Para subir el piso se necesita un corpus benigno real de IP, no un ajuste a estos casos.
- Corpus malicioso externo: feed OSINT de MISP (CIRCL) incorporado para URL, dominio e IP. Pendiente: corpus de hashes (no aplica a estos analizadores) y un corpus benigno de IP real. Los resolutores DNS públicos fallan con la regla de IP pública: decisión pendiente (ver METRICAS.md).
- Lista de dueños de marcas verificada por una persona, para reducir los falsos positivos de la regla de marca.
- Contraste de resultados con VirusTotal y MXToolbox, con clave de API para VirusTotal.
- Huella SHA-256 de la entrada en los análisis de texto (URL, correo, comandos y logs).
- Revisión independiente de umbrales y reglas por una persona con experiencia en SOC.
- Decidir si un barrido o un volumen alto de denegaciones deben alertar por sí solos, o solo sumar al contexto.
