/* SOC Lens · textos de la interfaz en inglés.
 * Clave = texto en español tal como aparece en el código; valor = inglés.
 * tr(texto) devuelve la traducción cuando el idioma de la página es inglés.
 * Se carga antes de app.js para que el idioma guardado se aplique desde el primer render. */
(function () {
  'use strict';
  var STORE_KEY = 'soclens.v5.lang';
  var UI_EN = {
    "Sin resultados para exportar.": "No results to export.",
    "Primero carga un archivo o usa la demo.": "Load a file or use the demo first.",
    "Primero analiza un archivo.": "Analyze a file first.",
    "Primero analiza datos.": "Analyze data first.",
    "La librería XLSX no está disponible. Revisa la conexión a internet.": "The XLSX library is not available. Check your internet connection.",
    "Copiado al portapapeles": "Copied to clipboard",
    "jsPDF no está disponible.": "jsPDF is not available.",
    "jsPDF no está disponible. Revisa la conexión.": "jsPDF is not available. Check the connection.",
    "XLSX no se cargó: revisa la conexión a internet antes de importar archivos.": "XLSX did not load: check your internet connection before importing files.",
    "Sin resultados para copiar.": "No results to copy.",
    "Selecciona al menos un hallazgo.": "Select at least one finding.",
    "Umbrales aplicados": "Thresholds applied",
    "Resumen ejecutivo generado": "Executive summary generated",
    "Regla guardada.": "Rule saved.",
    "Primero genera el grafo.": "Generate the graph first.",
    "Primero carga el archivo fuente del caso.": "Load the case source file first.",
    "Playbook actualizado": "Playbook updated",
    "PDF generado": "PDF generated",
    "PDF ejecutivo generado": "Executive PDF generated",
    "PDF de registros generado": "Records PDF generated",
    "No se pudo guardar el triage en este navegador (almacenamiento lleno o privado).": "Triage could not be saved in this browser (storage full or private mode).",
    "No se pudo generar la imagen en este navegador.": "The image could not be generated in this browser.",
    "No se pudo copiar": "Copy failed",
    "No se pudo cargar la demo.": "The demo could not be loaded.",
    "No se pudieron guardar las notas en este navegador.": "Notes could not be saved in this browser.",
    "No hay un caso activo.": "There is no active case.",
    "Markdown descargado": "Markdown downloaded",
    "Marca la casilla de consentimiento en el Asistente IA.": "Tick the consent box in the AI assistant.",
    "Mapeo automático restablecido": "Automatic mapping restored",
    "Mapeo actualizado; re-analizando…": "Mapping updated; re-analyzing…",
    "Los archivos no contienen filas de datos.": "The files have no data rows.",
    "Logo guardado en la plantilla.": "Logo saved in the template.",
    "Listas de exclusión guardadas": "Exclusion lists saved",
    "La entidad no tiene valor.": "The entity has no value.",
    "La contraseña del caso debe tener al menos 8 caracteres.": "The case password must be at least 8 characters.",
    "Key eliminada de esta pestaña": "Key removed from this tab",
    "IoC exportados": "IoCs exported",
    "Informe Word generado.": "Word report generated.",
    "Imagen descargada": "Image downloaded",
    "Formato de configuración no reconocido.": "Unrecognized configuration format.",
    "Formato de caso no reconocido.": "Unrecognized case format.",
    "Este navegador no permite cifrar el caso. Se exportará sin cifrar.": "This browser cannot encrypt the case. It will be exported unencrypted.",
    "Este caso pertenece a otro archivo. Carga el mismo archivo fuente para importarlo.": "This case belongs to another file. Load the same source file to import it.",
    "Estado actualizado": "Status updated",
    "Escribe un nombre para la regla.": "Enter a name for the rule.",
    "Elige un proveedor de IA en el Asistente IA o usa el resumen automático.": "Choose an AI provider in the AI assistant or use the automatic summary.",
    "El logo supera 300 KB. Usa una imagen más pequeña.": "The logo exceeds 300 KB. Use a smaller image.",
    "El cierre requiere un motivo. No se aplicó ningún cambio.": "Closing requires a reason. No change was applied.",
    "El archivo no es una configuración válida (JSON).": "The file is not a valid configuration (JSON).",
    "El archivo no es un caso válido (JSON).": "The file is not a valid case (JSON).",
    "El archivo no contiene filas de datos después de los encabezados.": "The file has no data rows after the headers.",
    "Datos del caso borrados": "Case data deleted",
    "Conversación limpiada": "Conversation cleared",
    "Contraseña incorrecta o archivo dañado.": "Wrong password or damaged file.",
    "Consulta guardada.": "Query saved.",
    "Configuración exportada. No incluye casos, listas de cuentas ni la plantilla.": "Configuration exported. It does not include cases, account lists or the template.",
    "Caso importado. Triage, playbook, notas y bitácora están actualizados.": "Case imported. Triage, playbook, notes and log are up to date.",
    "Caso guardado. Compártelo junto con el archivo fuente.": "Case saved. Share it together with the source file.",
    "Caso cifrado guardado. Comparte la contraseña por un canal distinto al archivo.": "Encrypted case saved. Share the password through a different channel than the file.",
    "Carga primero el mismo archivo fuente y después importa el caso.": "Load the same source file first, then import the case.",
    "CSV exportado": "CSV exported",
    "Agrega al menos una condición con valor.": "Add at least one condition with a value.",
    "Error de la API": "API error",
    'Crítico': 'Critical',
    'Alto': 'High',
    'Medio': 'Medium',
    'Bajo': 'Low',
    'Abierto': 'Open',
    'Cerrado': 'Closed',
    'hallazgo(s)': 'finding(s)',
    'evento(s)': 'event(s)',
    'Riesgo': 'Risk',
    'Acceso exitoso observado': 'Successful sign-in observed',
    'Cadena:': 'Chain:',
    'Usuarios': 'Users',
    'Origen / equipos': 'Source / hosts',
    'Decisión sugerida': 'Suggested decision',
    'Confianza': 'Confidence',
    'Playbook y notas': 'Playbook and notes',
    'Ver': 'View',
    'Abrir mapa': 'Open map',
    'Hallazgos (de mayor a menor criticidad)': 'Findings (highest to lowest severity)',
    'Qué pasó:': 'What happened:',
    'Por qué esta criticidad:': 'Why this severity:',
    'Remediación:': 'Remediation:',
    'Ver ficha completa y evidencias': 'View full record and evidence',
    'Copiar resumen': 'Copy summary',
    'Remediación del incidente': 'Incident remediation',
    'Contener ahora': 'Contain now',
    'Investigar': 'Investigate',
    'Prevenir': 'Prevent'
  };
  // Prefijos de mensajes con datos al final: se traduce solo el texto fijo.
  var UI_EN_PREFIX = {
    "Organización: ": "Organization: ",
    "Generado: ": "Generated: ",
    "Riesgo general: ": "Overall risk: ",
    "Triage: ": "Triage: ",
    "Página ": "Page ",
    "Qué pasó: ": "What happened: ",
    "Por qué: ": "Why: ",
    "Mapa de ataque · ": "Attack map · ",
    "Cadena de ataque · ": "Attack chain · ",
    "Archivo: ": "File: ",
    "Casos abiertos ": "Open cases ",
    "Error durante el análisis: ": "Error during analysis: ",
    "No se pudo leer el archivo: ": "The file could not be read: ",
    "No se pudo generar el PDF: ": "The PDF could not be generated: ",
    "No se pudieron combinar los archivos: ": "The files could not be combined: ",
  };
  function readSaved() {
    try { return localStorage.getItem(STORE_KEY) === 'en' ? 'en' : 'es'; } catch (e) { return 'es'; }
  }
  // Idioma inicial antes de que app.js pinte la interfaz.
  document.documentElement.lang = readSaved();
  // window.__soclensLang permite generar un informe en otro idioma sin cambiar la interfaz (ver withLang en app.js).
  window.isUiEn = function () {
    var o = window.__soclensLang;
    if (o) return o === 'en';
    return document.documentElement.lang === 'en';
  };
  window.tr = function (s) {
    if (!window.isUiEn() || typeof s !== 'string') return s;
    if (Object.prototype.hasOwnProperty.call(UI_EN, s)) return UI_EN[s];
    var shared = window.SOC_I18N_DICT;
    if (shared && Object.prototype.hasOwnProperty.call(shared, s)) return shared[s];
    for (var k in UI_EN_PREFIX) {
      if (Object.prototype.hasOwnProperty.call(UI_EN_PREFIX, k) && s.indexOf(k) === 0) return UI_EN_PREFIX[k] + s.slice(k.length);
    }
    return s;
  };
})();
