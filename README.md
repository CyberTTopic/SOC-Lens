# SOC Lens

Análisis de logs de seguridad en el navegador. Carga un Excel o CSV exportado de tu SIEM, detecta patrones de ataque, agrupa los hallazgos en incidentes y genera informes.

## Privacidad

Los datos se procesan dentro del navegador de quien usa la herramienta. Nada se envía a un servidor, salvo que actives el asistente de IA (envía fragmentos del análisis a la API que elijas) o los enlaces de consulta de IOC (VirusTotal, AbuseIPDB, Shodan).

**Nunca subas al repositorio archivos de logs, casos exportados, informes ni claves de API.** El `.gitignore` ayuda, pero la revisión es tuya.

## Uso

1. Descarga el `.zip` de la última versión desde *Releases* y descomprímelo. Debe contener `index.html` y la carpeta `vendor/`: la app necesita ambos.
2. Ábrelo en Edge o Chrome. Pulsa **Usar demo** para probarla con datos sintéticos.

## Desarrollo

    npm install
    npm run vendor      # descarga las librerías a vendor/ (una vez)
    npm test            # ejecuta las pruebas

Antes de publicar, `vendor/` debe estar commiteado en el repositorio: el flujo de Release lo comprueba.

## Publicar una versión

Crea una etiqueta con el formato `v1.0.0`. El flujo de GitHub Actions ejecuta las pruebas y, si pasan, publica un `.zip` con `index.html` y `vendor/`, junto con los hashes SHA-256. Quien descargue el archivo puede comparar el hash del `.zip` con `SHA256SUMS.txt` para confirmar que no fue modificado.

    git tag v1.0.0
    git push origin v1.0.0

## Reglas ATT&CK y fuentes de mitigación

- `data/attack/rules.json`: 31 reglas originales escritas a partir de técnicas de MITRE ATT&CK. Cada una incluye ejemplos que deben coincidir y ejemplos que no deben coincidir, además de consultas KQL (Microsoft Sentinel) y SPL (Splunk) generadas.
- `data/attack/techniques.json` y `data/mitigations/attack-mitigations.json`: técnicas y mitigaciones oficiales de ATT&CK, reconstruidas con `node tools/attack/sync-attack.mjs`.
- `data/mitigations/`: contramedidas de MITRE D3FEND (MIT), cobertura de analíticas de MITRE CAR (Apache 2.0) y controles de NIST SP 800-53 Rev. 5 (dominio público). Las fuentes y sus licencias están en `data/mitigations/SOURCES.md`.
- `data/catalog/`: catálogo de reglas y mapa de campos.

Verificar las reglas: `node tools/attack/check-rules.mjs`. Regenerar consultas: `node tools/attack/generate-queries.mjs`. Regenerar mitigaciones: `python3 tools/mitigations/build-mitigations.py <d3fend> <car> <oscal>`, con los tres repositorios clonados.

## Limitaciones

- Los hallazgos son indicadores que deben validarse contra los registros originales.
- Los umbrales de detección y los plazos del triage son valores de partida, ajustables en Ajustes. Puedes exportar esa configuración y tus reglas a un archivo JSON para compartirlas con tu equipo; el archivo no incluye casos, listas de cuentas ni la plantilla.
- Algunos textos de los hallazgos individuales se generan en español aunque el informe esté en inglés.
- La app no evalúa el archivo `data/attack/rules.json`; esas reglas son para usar en un SIEM. Sus consultas KQL y SPL están generadas pero no se han ejecutado contra un SIEM real. La app tiene cinco detectores propios con los mismos criterios para SL-ATT-027 a 031, que solo se activan si el archivo trae las columnas `enc`, `file`, `reg`, `share` o `bytes`.

## Licencia

Pendiente de definir.
