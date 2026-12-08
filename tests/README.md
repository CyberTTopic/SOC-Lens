# Pruebas de SOC Lens

Estas pruebas abren la página en un navegador simulado (jsdom), cargan datos de demostración y revisan:

- **funcional-recorrido.js**: todas las pestañas, el mapa de ataque, el explorador, el informe y las exportaciones.
- **seguridad-campos.js**: injects HTML payloads into the input fields and checks that nothing runs and no injected elements appear.
- **seguridad-plantilla.js**: injects a malicious logo value into the Word template and checks that the output stays escaped. Fails on the old code.
- **seguridad-inyeccion.js**: intenta inyectar HTML en usuarios, equipos, comandos y acciones, y confirma que no se ejecuta.
- **beacon-destino.js**: actividad periódica hacia dos destinos distintos.
- **funciones-v14.js**: reglas personalizadas (Sigma y KQL), actividad periódica, exfiltración con línea base, bitácora, casos (guardar e importar) y plantilla Word.
- **rendimiento.js**: tiempo de análisis con 30.000 filas.
- **fuerza-bruta-severidad.js**: severidad de fuerza bruta. Crítico solo si el inicio exitoso viene de la misma IP de la ráfaga; si solo coincide la cuenta, Alto.
- **campos-ataque.js**: reconocimiento de las columnas `enc`, `file`, `reg`, `share` y `bytes` y su normalización (cifrado vacío, bytes con separadores).
- **linea-entidad.js**: ficha de entidad con línea de tiempo (eventos y hallazgos en orden) y pivotes clicables entre cuentas, IP y equipos.
- **decisiones-hallazgo.js**: verificación registrada en la ficha, cierre sin motivo revertido desde la ficha, cierre con motivo en la bitácora e integridad de la cadena de hash.
- **activos-contexto.js**: cuenta privilegiada o equipo crítico sube la criticidad un nivel, nunca baja ni pasa de Crítico; sin contexto vuelve a la línea base.
- **alcance-incidente.js**: consultas KQL y SPL de alcance por incidente (Windows, firewall si hay IP y Linux si hay cuenta o equipo), con escape de comillas y barras, ventana con margen y descarga desde la ficha.
- **probar-regla.js**: "Probar regla" cuenta coincidencias con la misma lógica del análisis, avisa de reglas amplias y no guarda la regla.
- **busqueda-nuevos.js**: búsquedas guardadas con conteo y eventos nuevos desde el análisis anterior.
- **operacion.js**: funciones puras de operación: STIX 2.1, tickets CSV, Sigma, capa de Navigator, calidad de datos, falsos positivos, relevo, cambios, fichas, listas IOC y métricas.
- **operacion-ui.js**: las mismas funciones en la interfaz: exportaciones, relevo desde la ficha, cambios, fichas y listas IOC.
- **cadena-ataque.js**: plausibilidad del orden de fases de ATT&CK (Exfiltración entre C2 e Impacto) y hallazgos agrupados por fase en la ficha.
- **linea-base-nombres.js**: referencia de cuentas, IP y equipos guardada en el navegador y entidades nuevas frente a ella.
- **cobertura-attack.js**: cobertura calculada por regla desde `COBERTURA_REGLAS` (cubierta si una regla tiene todos sus campos, parcial si solo tiene algunos).
- **contencion.js**: registro de acciones de contención con hora, responsable, bitácora e inclusión en el texto de acciones del informe.
- **detectores-campos.js**: detectores de Kerberoasting RC4, cifrado masivo (umbral de 50 archivos: 49 no alcanzan Crítico), clave Run, ADMIN$/C$ y transferencias de 50 MB hacia IP pública, con casos negativos.

## Cómo ejecutarlas

```
npm install jsdom
node tests/run-all.js ../index_v14.html
```

Verificación de reglas ATT&CK (fuera de `npm test`):

```
node tools/attack/check-rules.mjs
```

Comprueba los identificadores, las técnicas vigentes, las tácticas, los campos canónicos y los ejemplos de cada regla en `data/attack/rules.json`. Sale con código 1 si algo falla. También corre en el flujo `attack-sync` y en `soclens-checks`.

Limitaciones: las librerías de cdnjs (SheetJS, Chart.js, jsPDF) se simulan porque el entorno de prueba no tiene acceso a internet. Las pruebas no reemplazan una revisión visual en Edge o Chrome ni la política de seguridad (CSP) aplicada por el navegador.
