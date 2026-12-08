/* SOC Lens · idioma de la interfaz (español por defecto, English disponible).
 * Traduce los textos de la interfaz: menús, encabezados, botones, paneles, hallazgos, playbook e informes.
 * Los textos generados se traducen con js/i18n-en-extra.js (coincidencia exacta y plantillas con datos).
 * Los datos del archivo (IP, usuarios, equipos, valores de los registros) no se traducen.
 * Sin dependencias. El idioma elegido se guarda solo en este navegador. */
(function () {
  'use strict';

  var STORE_KEY = 'soclens.v5.lang';
  var DICT = {
    // Vistas nuevas (triage, entidad, incidente, contención, referencia)
    'Hallazgos asociados': 'Associated findings',
    '⬇ Capa ATT&CK Navigator (JSON)': '⬇ ATT&CK Navigator layer (JSON)',
    '⬇ Reglas Sigma (YAML)': '⬇ Sigma rules (YAML)',
    'Qué campos trae el archivo, qué reglas quedan desactivadas por falta de campos y si hay señales de relojes desfasados. Todo se calcula dentro del archivo.': 'Which fields the file has, which rules are turned off for missing fields, and whether there are signs of clock skew. Everything is calculated within the file.',
    'Fichas de equipo': 'Host records',
    'Una línea por equipo:': 'One line per host:',
    '(expuesto: sí o no). Se muestran en la ficha de cada incidente.': '(exposed: yes or no). Shown in each incident sheet.',
    'Fichas': 'Records',
    'Guardar fichas': 'Save records',
    'Cambios conocidos': 'Known changes',
    '(mantenimientos y despliegues)': '(maintenance and deployments)',
    'Se cruzan con la ventana de cada incidente (±1 h). Sin equipo = aplica a todos. Se guardan solo en este navegador.': 'They are matched with each incident window (±1 h). No host = applies to all. Saved only in this browser.',
    'Fin (opcional)': 'End (optional)',
    'Equipo (opcional)': 'Host (optional)',
    'Descripción': 'Description',
    'Añadir cambio': 'Add change',
    'Listas IOC locales': 'Local IOC lists',
    'Una por línea: el valor (IP, URL, dominio o hash) o': 'One per line: the value (IP, URL, domain or hash) or',
    'Las coincidencias se marcan en la pestaña de indicadores y en cada incidente. No se consulta ningún servicio externo.': 'Matches are flagged in the indicators tab and in each incident. No external service is queried.',
    'Valores': 'Values',
    'Guardar listas': 'Save lists',
    'Parche mensual del servidor de archivos': 'Monthly patch of the file server',
    'Relevo de turno': 'Shift handoff',
    'Falsos positivos y métricas': 'False positives and metrics',
    'Equipos y contexto': 'Hosts and context',
    'Cambios conocidos cerca de la ventana': 'Known changes near the window',
    'Relevos de este incidente': 'Handoffs for this incident',
    'Acción de contención registrada': 'Containment action recorded',
    'Escribe el objetivo (equipo, cuenta o IP).': 'Enter the target (host, account or IP).',
    'Indica la hora de la acción.': 'Enter the time of the action.',
    'Verificación registrada': 'Verification recorded',
    'El cierre requiere un motivo. No se aplicó ningún cambio.': 'Closing requires a reason. No change was applied.',
    'Referencia guardada.': 'Baseline saved.',
    'Referencia borrada.': 'Baseline cleared.',
    'Analiza un archivo antes de guardar la referencia.': 'Analyze a file before saving the baseline.',
    'Analiza un archivo antes de probar la regla.': 'Analyze a file before testing the rule.',
    'Escribe un nombre para la regla.': 'Enter a name for the rule.',
    'Regla guardada.': 'Rule saved.',
    'Consulta guardada.': 'Search saved.',
    'Listas de exclusión guardadas': 'Exclusion lists saved',
    'Línea de tiempo': 'Timeline',
    'Línea de tiempo de la entidad': 'Entity timeline',
    'Hallazgos': 'Findings',
    'Hallazgos relacionados': 'Related findings',
    'Verificación y decisiones': 'Verification and decisions',
    'Tipo de verificación': 'Verification type',
    'Sin verificar': 'Not verified',
    'Revisión de logs': 'Log review',
    'Contacto con el usuario': 'Contact with the user',
    'Contacto con el dueño del activo': 'Contact with the asset owner',
    'Consulta en el SIEM': 'SIEM query',
    'Otro': 'Other',
    'Analista': 'Analyst',
    'Nombre (lo escribe el analista)': 'Name (typed by the analyst)',
    'Nombre': 'Name',
    'Historial de decisiones': 'Decision history',
    'Historial de decisiones del hallazgo': 'Decision history for the finding',
    'Sin decisiones registradas para este hallazgo.': 'No decisions recorded for this finding.',
    '⬇ Consultas de alcance (KQL/SPL)': '⬇ Scope queries (KQL/SPL)',
    'Consultas de alcance': 'Scope queries',
    'Cadena de ataque por fase': 'Attack chain by phase',
    'Contención registrada': 'Containment recorded',
    'Sin acciones de contención registradas.': 'No containment actions recorded.',
    'Acciones de contención': 'Containment actions',
    'Registrar acción': 'Record action',
    'Hora de la acción': 'Action time',
    'Acción': 'Action',
    'Objetivo': 'Target',
    'Objetivo de la acción': 'Action target',
    'Equipo, cuenta o IP': 'Host, account or IP',
    'Registrado': 'Recorded',
    'Sin referencia guardada.': 'No baseline saved.',
    'Historial para alertar por hora inusual': 'History to alert on unusual hour',
    'Saltar al contenido': 'Skip to content',
    'Navegación principal': 'Main navigation',
    'v5 · Correlación de logs': 'v5 · Log correlation',
    'Sin datos cargados.': 'No data loaded.',
    'Todo se procesa en tu navegador.': 'Everything is processed in your browser.',
    '? Guía rápida': '? Quick guide',
    'Los archivos no se suben. La IA y los enlaces externos son opcionales.': 'Files are never uploaded. AI and external links are optional.',
    'Abrir menú': 'Open menu',
    'Sin datos cargados': 'No data loaded',
    'Cambiar tema': 'Change theme',
    'Cargar archivo': 'Load file',
    'Inicio': 'Home',
    'Dashboard': 'Dashboard',
    'Incidentes': 'Incidents',
    'Correlación': 'Correlation',
    'Explorador': 'Explorer',
    'Riesgo por entidad': 'Risk by entity',
    'Informe': 'Report',
    'Asistente IA': 'AI assistant',
    'Ajustes': 'Settings',
    'De una exportación de SIEM a una decisión en minutos': 'From a SIEM export to a decision in minutes',
    'Carga el Excel o CSV de tu SIEM. SOC Lens revisa todas las hojas y filas, agrupa la evidencia en incidentes, reconstruye cómo se movió el ataque y propone qué contener, investigar y prevenir.':
      'Load the Excel or CSV from your SIEM. SOC Lens reviews every sheet and row, groups the evidence into incidents, rebuilds how the attack moved, and proposes what to contain, investigate and prevent.',
    '🔒 100% en el navegador': '🔒 100% in the browser',
    '🧩 Reglas + MITRE ATT&CK': '🧩 Rules + MITRE ATT&CK',
    '🧬 IoC y mapa de ataque': '🧬 IoC and attack map',
    '📄 Informe listo para el caso': '📄 Report ready for the case',
    'Arrastra tu archivo aquí o haz clic': 'Drag your file here or click',
    '.xlsx, .xls o .csv exportado de tu SIEM · se analiza localmente': '.xlsx, .xls or .csv exported from your SIEM · analyzed locally',
    'Carga y mapea': 'Load and map',
    'Detecta encabezados, fechas y columnas clave. Puedes corregir el mapeo en Ajustes.': 'Detects headers, dates and key columns. You can correct the mapping in Settings.',
    'Correlaciona': 'Correlate',
    'Fuerza bruta, accesos, privilegios, comandos y movimiento lateral agrupados por entidad y tiempo.': 'Brute force, access, privileges, commands and lateral movement grouped by entity and time.',
    'Decide y documenta': 'Decide and document',
    'Triage, playbook, IoC y un informe técnico exportable con hash de evidencia.': 'Triage, playbook, IoC and an exportable technical report with evidence hash.',
    'Privacidad y límites': 'Privacy and limits',
    'Riesgo general': 'Overall risk',
    'Incidentes por severidad': 'Incidents by severity',
    'Top tipos de hallazgo': 'Top finding types',
    'Incidentes prioritarios': 'Priority incidents',
    'Ver todos': 'View all',
    "NIVEL DE RIESGO": "RISK LEVEL",
    "DISTRIBUCIÓN DE CASOS": "CASE DISTRIBUTION",
    "NARRATIVA DEL INCIDENTE": "INCIDENT NARRATIVE",
    "Ruta crítica · solo señales críticas y altas": "Critical path · critical and high signals only",
    "EQUIPOS": "HOSTS",
    "ABIERTOS": "OPEN",
    "SOC Lens v5 · Informe generado localmente · Confidencial": "SOC Lens v5 · Generated locally · Confidential",
    "Análisis local basado en reglas y en los registros disponibles. Las fechas usan la hora local del navegador. No consulta reputación externa automáticamente y no sustituye la validación de un analista.": "Local rule-based analysis using the available records. Dates use the browser's local time. External reputation is not queried automatically and this does not replace an analyst's validation.",
    "sin incidentes": "no incidents",
    "El caso prioritario es": "The priority case is",
    "con riesgo": "with risk",
    "caso(s) permanecen abiertos": "case(s) remain open",
    "señales y": "signals and",
    "eventos entre": "events between",
    "Secuencia": "Sequence",
    "Página": "Page",
    "Mapa de ataque": "Attack map",
    "Cadena de ataque": "Attack chain",
    "Asunto": "Subject",
    "Descripción": "Description",
    "Activos afectados": "Affected assets",
    "Riesgo calculado": "Calculated risk",
    "Impacto estimado": "Estimated impact",
    "Fecha y hora del incidente": "Incident date and time",
    "Fecha y hora de detección": "Detection date and time",
    "Acciones realizadas": "Actions taken",
    "Notas del incidente": "Incident notes",
    "Evidencia": "Evidence",
    "No identificado": "Not identified",
    "No disponible": "Not available",
    "No disponible en el archivo": "Not available in the file",
    "Sin impacto apreciable": "No significant impact",
    "Entrada": "Entry",
    "Ejecución": "Execution",
    "Acceso": "Access",
    "Movimiento": "Movement",
    "Impacto": "Impact",
    "Otros": "Other",
    "Otro": "Other",
    "Entidad": "Entity",
    "no identificados": "not identified",
    "no identificadas": "not identified",
    "Archivo de logs": "Log file",
    "Interna": "Internal",
    "Externa": "External",
    "CONFIDENCIAL · USO INTERNO": "CONFIDENTIAL · INTERNAL USE",
    "Informe técnico de seguridad": "Security technical report",
    "Informe ejecutivo de seguridad": "Security executive report",
    "1. Resumen para decisión": "1. Summary for decision",
    "2. Qué necesita saber": "2. What you need to know",
    "3. Nivel de riesgo": "3. Risk level",
    "4. Cómo ocurrió": "4. How it happened",
    "5. Qué está afectado": "5. What is affected",
    "6. Recomendaciones": "6. Recommendations",
    "7. Estado del caso": "7. Case status",
    "8. Detalle técnico": "8. Technical detail",
    "Metadatos y calidad": "Metadata and quality",
    "Plan:": "Plan:",
    "Lectura ejecutiva": "Executive reading",
    "Lo que necesita saber": "What you need to know",
    "RESUMEN PARA DECISIÓN": "SUMMARY FOR DECISION",
    "RIESGO GENERAL": "OVERALL RISK",
    "FACTORES DE RIESGO": "RISK FACTORS",
    "INFORME EJECUTIVO": "EXECUTIVE REPORT",
    "INFORME": "REPORT",
    "EJECUTIVO DE SEGURIDAD": "SECURITY EXECUTIVE",
    "INFORME EJECUTIVO DE SEGURIDAD": "SECURITY EXECUTIVE REPORT",
    "EVENTOS": "EVENTS",
    "CUENTAS": "ACCOUNTS",
    "INCIDENTES": "INCIDENTS",
    "SEÑALES": "SIGNALS",
    "Generado localmente por SOC Lens. Este informe resume señales correlacionadas y no sustituye la validación de un analista.": "Generated locally by SOC Lens. This report summarizes correlated signals and does not replace an analyst's validation.",
    "Generando PDF": "Generating PDF",
    "Preparando el informe y los diagramas…": "Preparing the report and diagrams…",
    "PDF ejecutivo generado": "Executive PDF generated",
    "PDF generado": "PDF generated",
    "Incidentes por gravedad": "Incidents by severity",
    "Top tipos de señal": "Top signal types",
    "Entidades con mayor riesgo": "Highest-risk entities",
    "Activos más afectados": "Most affected assets",
    "Anexo · indicadores y limitaciones": "Annex · indicators and limitations",
    "Qué pasó": "What happened",
    "Por qué esta criticidad": "Why this severity",
    "Remediación": "Remediation",
    "Qué hacer primero": "What to do first",
    "A quién afecta": "Who is affected",
    "¿Hubo acceso?": "Was there access?",
    "No se confirmó acceso exitoso en los registros; validar con el usuario y el propietario del equipo.": "No successful access was confirmed in the logs; validate with the user and the host owner.",
    "Sí, hay evidencia de al menos un inicio de sesión exitoso. Revocar sesiones y restablecer credenciales.": "Yes, there is evidence of at least one successful sign-in. Revoke sessions and reset credentials.",
    "Sin táctica asignada": "No tactic assigned",
    "sin fechas": "no dates",
    "sin secuencia": "no sequence",
    "Metadatos": "Metadata",
    "Abierto": "Open",
    "Categoría": "Category",
    "Título": "Title",
    "Evidencias": "Evidence",
    "Nota": "Note",
    "MITRE": "MITRE",
    "Recomendaciones": "Recommendations",
    "Anexo técnico": "Technical annex",
    "Cómo ocurrió": "How it happened",
    "Resumen para decisión": "Summary for decision",
    "Limitaciones": "Limitations",
    "Ahora": "Now",
    "Hojas": "Sheets",
    "Rango": "Range",
    "Registros": "Records",
    "Triage": "Triage",
    "Casos": "Cases",
    "Señales": "Signals",
    "Cuentas": "Accounts",
    "Archivo": "File",
    "Generado": "Generated",
    "Huella del archivo": "File fingerprint",
    "Por qué": "Why",
    "riesgo": "risk",
    "señales": "signals",
    "casos": "cases",
    "no disponible": "not available",
    "señal(es)": "signal(s)",
    "sin evidencia": "no evidence",
    "Filtrar valores…": "Filter values…",
    "IP privada · sin consulta externa": "Private IP · no external lookup",
    "Extraídos solo de eventos con hallazgo. Los enlaces abren servicios externos; se pueden mostrar “desactivados” (defang).": "Extracted only from events with a finding. Links open external services; they can be shown as “disabled” (defang).",
    "Críticos": "Critical",
    "Abiertos": "Open",
    "Pasos pendientes": "Pending steps",
    "Hallazgos": "Findings",
    "Usuarios afectados": "Affected users",
    "Eventos marcados": "Flagged events",
    "Detección / respuesta": "Detection / response",
    "Sin reglas todavía.": "No rules yet.",
    "Cada incidente explica qué pasó, en qué orden y con qué evidencia. Abre un hallazgo para ver su justificación y remediación; el título abre el playbook y las notas.": "Each incident explains what happened, in what order and with which evidence. Open a finding to see its justification and remediation; the title opens the playbook and notes.",
    "SOC Lens v5 · análisis local basado en reglas · no sustituye la validación de un analista.": "SOC Lens v5 · local rule-based analysis · does not replace an analyst's validation.",
    "Binario del sistema usado para descargar o ejecutar": "System binary used to download or execute",
    "Borrado de registros de eventos": "Event log cleared",
    "Copia de bases de credenciales (SAM/NTDS)": "Credential database copy (SAM/NTDS)",
    "Creación de cuenta o adición a administradores": "Account creation or addition to administrators",
    "Desactivación de defensas del sistema": "System defenses disabled",
    "Descarga o ejecución remota desde PowerShell": "Remote download or execution from PowerShell",
    "Ejecución remota de comandos": "Remote command execution",
    "Eliminación de copias de respaldo o recuperación": "Backup or recovery copies deleted",
    "Enumeración de dominio o directorio activo": "Domain or Active Directory enumeration",
    "Herramienta de sincronización o exfiltración": "Synchronization or exfiltration tool",
    "Instalación o modificación de servicio": "Service installation or modification",
    "Intento de detener servicios de seguridad": "Attempt to stop security services",
    "Posible persistencia (tarea programada o clave Run)": "Possible persistence (scheduled task or Run key)",
    "Posible volcado de credenciales": "Possible credential dumping",
    "PowerShell con comando codificado": "PowerShell with encoded command",
    "Reconocimiento del sistema": "System reconnaissance",
    "Anexo técnico · evidencia, hallazgos y metodología": "Technical annex · evidence, findings and methodology",
    "Metadatos y calidad de datos": "Metadata and data quality",
    "Incidentes y hallazgos": "Incidents and findings",
    "Cadena:": "Chain:",
    "evidencia(s)": "evidence item(s)",
    "Qué pasó:": "What happened:",
    "Por qué esta criticidad:": "Why this severity:",
    "Remediación:": "Remediation:",
    "Plan de acción": "Action plan",
    "RUTA CRÍTICA · SOLO SEÑALES CRÍTICAS Y ALTAS": "CRITICAL PATH · CRITICAL AND HIGH SIGNALS ONLY",
    "Solo el hallazgo de lateralidad con más evidencia; no se dibujan todas las conexiones.": "Only the lateral movement finding with the most evidence; not every connection is drawn.",
    "Informe ejecutivo · uso interno · confidencial": "Executive report · internal use · confidential",
    "Informe técnico · uso interno · confidencial": "Technical report · internal use · confidential",
    "Incidente de seguridad:": "Security incident:",
    "Nombre técnico:": "Technical name:",
    "Informe ejecutivo": "Executive report",
    "Sin incidentes relevantes": "No relevant incidents",
    "1. Qué necesita saber": "1. What you need to know",
    "2. Nivel de riesgo": "2. Risk level",
    "Distribución de señales por gravedad": "Signal distribution by severity",
    "3. Cómo ocurrió": "3. How it happened",
    "La ruta crítica muestra solo las señales críticas y altas. El movimiento lateral se resume en una sola línea con los destinos esenciales, no en todas las conexiones.": "The critical path shows only critical and high signals. Lateral movement is summarized in one line with the essential targets, not every connection.",
    "🗺️ Ver mapa de ataque interactivo": "🗺️ View interactive attack map",
    "4. Qué está afectado y qué prioridad tiene": "4. What is affected and its priority",
    "Eventos analizados": "Events analyzed",
    "Cuentas afectadas": "Accounts affected",
    "Equipos destino": "Target hosts",
    "Casos abiertos": "Open cases",
    "5. Qué recomendamos hacer": "5. What we recommend",
    "6. Estado del caso": "6. Case status",
    "Informe de incidente:": "Incident report:",
    "1. Resumen y decisión": "1. Summary and decision",
    "Ruta crítica: solo señales críticas y altas, más la lateralidad esencial.": "Critical path: only critical and high signals, plus essential lateral movement.",
    "3. Secuencia del ataque": "3. Attack sequence",
    "4. Flujo de respuesta": "4. Response flow",
    "Organización": "Organization",
    "Fecha del informe": "Report date",
    "Casos / señales": "Cases / signals",
    "Ahora · contención": "Now · containment",
    "24–72 h · investigación": "24–72 h · investigation",
    "Prevención": "Prevention",
    "Pasos de playbook pendientes": "Pending playbook steps",
    "No se formaron incidentes.": "No incidents were formed.",
    "Caso": "Case",
    "Gravedad": "Severity",
    "Qué se observó": "What was observed",
    "Acción sugerida": "Suggested action",
    "No identificada (escríbela en el campo Entidad)": "Not identified (enter it in the Entity field)",
    "Sin hallazgos": "No findings",
    "Sin cambios registrados todavía.": "No changes recorded yet.",
    "Fecha y hora": "Date and time",
    "Acción": "Action",
    "Detalle": "Detail",
    "Activar": "Enable",
    "Desactivar": "Disable",
    "Ver movimientos": "View movements",
    "Resultado / Estado": "Result / Status",
    "IP origen": "Source IP",
    "Departamento": "Department",
    "Cifrado del ticket (Kerberos)": "Ticket encryption (Kerberos)",
    "Archivo (ruta o nombre)": "File (path or name)",
    "Clave de registro": "Registry key",
    "Recurso compartido": "Shared resource",
    "Bytes enviados": "Bytes sent",
    ". La key queda solo en esta pestaña y se expone al navegador: para producción usa un proxy.": ". The key stays only in this tab and is exposed to the browser: for production use a proxy.",
    "Event ID / Código": "Event ID / Code",
    "Fuente": "Source",
    "Responde con base en el análisis cargado. Elige un proveedor o usa el": "Answers based on the loaded analysis. Choose a provider or use",
    "Entidades conocidas y legítimas (cuentas de servicio, escáneres, servidores de salto). Sus eventos se excluyen de las detecciones, no del explorador. Una por línea.": "Known and legitimate entities (service accounts, scanners, jump servers). Their events are excluded from detections, not from the explorer. One per line.",
    "Entiendo que, si uso la IA, se enviarán hallazgos e indicadores a": "I understand that if I use AI, findings and indicators will be sent to",
    "La key queda solo en esta pestaña y se expone al navegador: para producción usa un proxy.": "The key stays only in this tab and is exposed to the browser: for production use a proxy.",
    "Hojas procesadas": "Sheets processed",
    "DEMO (99 filas, encabezado en fila 1)": "DEMO (99 rows, header on row 1)",
    "Rango temporal": "Time range",
    "Calidad": "Quality",
    "Todas las columnas clave presentes": "All key columns present",
    "· 0 sin fecha · 0 sin usuario/IP · 0 vacías": "· 0 without date · 0 without user/IP · 0 empty",
    "99 · 65 evento(s) con hallazgo · 0 excluido(s)": "99 · 65 event(s) with a finding · 0 excluded",
    "Los eventos sin fecha válida se excluyen de las detecciones que dependen del tiempo (fuerza bruta, lateralidad, anomalías) pero se conservan en el explorador y en los patrones de comandos.": "Events without a valid date are excluded from time-based detections (brute force, lateral movement, anomalies) but kept in the explorer and in command patterns.",
    "(opcional)": "(optional)",
    "El análisis usa las columnas detectadas automáticamente. Corrige solo si una detección no coincide con tu archivo. Al cambiar una columna se re-analiza.": "Analysis uses the automatically detected columns. Change one only if a detection does not match your file. Changing a column re-runs the analysis.",
    "Fecha/hora del evento": "Event date/time",
    "Equipo de origen": "Source host",
    "Equipo de destino": "Destination host",
    "Acción / Descripción": "Action / Description",
    "Proceso / Comando": "Process / Command",
    "Tipo de logon": "Logon type",
    "Fecha de detección (opcional)": "Detection date (optional)",
    "Fecha de respuesta/cierre (opcional)": "Response/closure date (optional)",
    "12 columna(s) detectada(s) en el archivo.": "12 column(s) detected in the file.",
    "Son supuestos de partida; ajústalos a tu entorno. Se guardan en este navegador.": "These are starting assumptions; adjust them to your environment. They are saved in this browser.",
    "Detección": "Detection",
    "Ventana de fuerza bruta (min)": "Brute-force window (min)",
    "Ventana para contar fallos consecutivos.": "Window for counting consecutive failures.",
    "Fallos para alerta": "Failures to alert",
    "Mínimo de fallos en la ventana.": "Minimum failures in the window.",
    "Fallos para criticidad Alta": "Failures for High severity",
    "Pico de fallos que eleva a Alto.": "Failure spike that raises to High.",
    "Cuentas por IP": "Accounts per IP",
    "IP con varias cuentas autenticadas.": "IP with several authenticated accounts.",
    "Equipos para movimiento lateral": "Hosts for lateral movement",
    "Equipos distintos por usuario en 1 hora.": "Distinct hosts per user in 1 hour.",
    "Equipos para criticidad Alta": "Hosts for High severity",
    "Umbral de movimiento lateral Alto.": "High lateral-movement threshold.",
    "Factor de anomalía": "Anomaly factor",
    "Veces por encima del promedio.": "Times above the average.",
    "Mínimo de eventos (anomalía)": "Minimum events (anomaly)",
    "Piso para considerar un pico.": "Floor for treating a spike as an anomaly.",
    "Eventos mínimos por IP": "Minimum events per IP",
    "Piso para actividad repetida de una IP.": "Floor for repeated activity from an IP.",
    "Factor de IP repetida": "Repeated-IP factor",
    "Veces por encima del promedio entre IP.": "Times above the average across IPs.",
    "Hora local de cierre (1–24).": "Local closing hour (1–24).",
    "Ventana de correlación (min)": "Correlation window (min)",
    "Máximo de separación para unir hallazgos.": "Maximum gap for joining findings.",
    "Máximo de evidencias por hallazgo": "Maximum evidence per finding",
    "Se muestran y guardan como muestra; el conteo total se conserva.": "Shown and saved as a sample; the total count is kept.",
    "Línea base": "Baseline",
    "Horas de historial para la línea base": "History hours for the baseline",
    "Horas distintas con inicios de sesión antes de comparar una cuenta.": "Distinct hours with sign-ins before comparing an account.",
    "Inicios de sesión mínimos en el historial": "Minimum sign-ins in history",
    "Inicios de sesión que debe tener el historial para comparar.": "Sign-ins the history must contain before comparing.",
    "Historial para alertar por hora inusual": "History for alerting on unusual hours",
    "Horas de historial necesarias para marcar una hora nunca usada.": "History hours needed to flag an hour never used before.",
    "Plazo para Crítico (horas)": "Deadline for Critical (hours)",
    "Tiempo máximo abierto antes de marcar vencido.": "Maximum open time before marking as overdue.",
    "Plazo para Alto (horas)": "Deadline for High (hours)",
    "Plazo para Medio (horas)": "Deadline for Medium (hours)",
    "Plazo para Bajo (horas)": "Deadline for Low (hours)",
    "Cambios sin aplicar.": "Unsaved changes.",
    "Datos guardados en este navegador:": "Data saved in this browser:",
    "Se guardan por archivo (hash). El archivo de logs y los resultados completos no se almacenan: solo el triage, las notas y la configuración.": "Saved per file (hash). The log file and full results are not stored: only triage, notes and settings.",
    "Modo": "Mode",
    "local · sin backend · datos en memoria": "local · no backend · data in memory",
    "Exporta umbrales y reglas para usarlos en otro equipo o compartirlos con tu grupo. No incluye casos, listas de cuentas ni la plantilla.": "Exports thresholds and rules to use on another computer or share with your group. Does not include cases, account lists or the template.",
    "Casos: guardar, compartir y bitácora": "Cases: save, share and log",
    "El caso incluye triage, playbook, notas, marcas y la bitácora de cambios. Se vincula al hash del archivo fuente, así que solo se puede importar sobre el mismo archivo.": "The case includes triage, playbook, notes, marks and the change log. It is linked to the source file hash, so it can only be imported over the same file.",
    "Bitácora (últimos 200 cambios)": "Log (last 200 changes)",
    "Define condiciones sencillas. Cada regla crea sus propios hallazgos y se puede exportar a Sigma o KQL para usarla en otra herramienta.": "Define simple conditions. Each rule creates its own findings and can be exported to Sigma or KQL for use in another tool.",
    "Mínimo de eventos": "Minimum events",
    "Agrupar por": "Group by",
    "Condiciones (todas deben cumplirse)": "Conditions (all must match)",
    "+ Condición": "+ Condition",
    "Plantilla del informe (Word)": "Report template (Word)",
    "Personaliza el informe que se descarga en Word (.doc). Se guarda en este navegador.": "Customize the report downloaded as Word (.doc). Saved in this browser.",
    "Nombre de la entidad": "Organization name",
    "Idioma del informe": "Report language",
    "Logo (opcional, máx. 300 KB)": "Logo (optional, max 300 KB)",
    "Gráficas": "Charts",
    "Contraseña (opcional, mín. 8)": "Password (optional, min 8)",
    "Contraseña para cifrar el caso": "Password to encrypt the case",
    "Campo de la condición 1": "Field for condition 1",
    "Operador de la condición 1": "Operator for condition 1",
    "Valor de la condición 1": "Value for condition 1",
    "Ej.: nombre de tu institución": "E.g.: your institution's name",
    "modo local": "local mode",
    ", que no envía nada. La clave se guarda solo en esta pestaña.": ", which sends nothing. The key is stored only in this tab.",
    "Modo local: respuestas deterministas sin enviar datos. Elige un proveedor para preguntas libres. Modelos actualizados a octubre de 2026.": "Local mode: deterministic answers, no data sent. Choose a provider for free questions. Models updated to October 2026.",
    "Modo local: no se envía nada.": "Local mode: nothing is sent.",
    "No se usa en modo local": "Not used in local mode",
    "Conversación con el asistente": "Conversation with the assistant",
    "Pregunta sobre los incidentes, IoC o hallazgos…": "Ask about incidents, IoCs or findings…",
    "Pregunta": "Question",
    "SHA-256 del archivo": "File SHA-256",
    "Cambiar a español": "Switch to Spanish",
    "Indicador de riesgo general": "Overall risk indicator",
    "🕵️ Ver movimientos": "🕵️ View movements",
    "🌌 Ver constelación": "🌌 View constellation",
    "Ver incidente": "View incident",
    "Sin hallazgo": "No finding",
    "Ver mapa": "View map",
    "Sin cambios": "No changes",
    "Sin reglas": "No rules",
    "Sin técnicas": "No techniques",
    "Direcciones IP": "IP addresses",
    "Usuarios implicados": "Users involved",
    "URLs": "URLs",
    "Dominios": "Domains",
    "Hashes": "Hashes",
    "Valor": "Value",
    "Eventos": "Events",
    "sin fecha": "no date",
    "Sin resultados con estos filtros.": "No results for these filters.",
    "Sin hallazgos para este filtro.": "No findings for this filter.",
    "Nota…": "Note…",
    "Responsable…": "Owner…",
    "🤖 Explicar": "🤖 Explain",
    "Ver": "View",
    "Hipótesis, validaciones, contacto…": "Hypothesis, validations, contact…",
    'Período': 'Period',
    'Personalizado': 'Custom',
    'Últimas 24 horas': 'Last 24 hours',
    'Últimos 7 días': 'Last 7 days',
    'Últimos 30 días': 'Last 30 days',
    'Consulta guardada': 'Saved query',
    'Guardar consulta': 'Save query',
    'Borrar': 'Delete',
    'Desde': 'From',
    'Hasta': 'To',
    'Criticidad': 'Severity',
    'Todas': 'All',
    'Crítico': 'Critical',
    'Alto': 'High',
    'Medio': 'Medium',
    'Bajo': 'Low',
    'Solo con hallazgo': 'Only with finding',
    'Limpiar': 'Clear',
    'Sintaxis de búsqueda': 'Search syntax',
    'Campos:': 'Fields:',
    '⧉ Copiar': '⧉ Copy',
    '⬇ CSV': '⬇ CSV',
    '📄 PDF': '📄 PDF',
    'Eventos filtrados': 'Filtered events',
    'Fecha/hora': 'Date/time',
    'Usuario': 'User',
    'IP': 'IP',
    'Origen': 'Source',
    'Destino': 'Destination',
    'Depto.': 'Dept.',
    'Event ID': 'Event ID',
    'Acción / Proceso': 'Action / Process',
    'Riesgo': 'Risk',
    'Filas': 'Rows',
    'Cola de triage': 'Triage queue',
    'Estado': 'Status',
    'Todos': 'All',
    'Nuevo': 'New',
    'En investigación': 'Under investigation',
    'Confirmado': 'Confirmed',
    'Falso positivo': 'False positive',
    'Cerrado': 'Closed',
    'Buscar': 'Search',
    'Seleccionar visibles': 'Select visible',
    'Aplicar': 'Apply',
    'Hallazgos para triage': 'Findings for triage',
    'ID': 'ID',
    'Hallazgo': 'Finding',
    'Nota del analista': 'Analyst note',
    'Responsable': 'Owner',
    'Plazo': 'Due',
    'Mostrar más hallazgos': 'Show more findings',
    'MITRE ATT&CK y mapa de ataque': 'MITRE ATT&CK and attack map',
    'Reproducir secuencia': 'Play sequence',
    'Incidente': 'Incident',
    'Indicadores de compromiso': 'Indicators of compromise',
    'Defang': 'Defang',
    'Solo IP externas': 'External IPs only',
    'Asistente de análisis': 'Analysis assistant',
    'Proveedor': 'Provider',
    'Local (sin IA externa)': 'Local (no external AI)',
    'Modelo': 'Model',
    'Quitar key': 'Remove key',
    'Resumen ejecutivo': 'Executive summary',
    '¿Qué contener primero?': 'What to contain first?',
    'Posibles falsos positivos': 'Possible false positives',
    'Evidencia faltante': 'Missing evidence',
    'Enviar': 'Send',
    'Limpiar conversación': 'Clear conversation',
    'Calidad de datos': 'Data quality',
    'Carga un archivo para ver el resumen.': 'Load a file to see the summary.',
    'Mapeo de columnas': 'Column mapping',
    'Restablecer mapeo automático': 'Reset automatic mapping',
    'Umbrales de detección': 'Detection thresholds',
    'Perfil': 'Profile',
    'Conservador (menos ruido)': 'Conservative (less noise)',
    'Equilibrado': 'Balanced',
    'Sensible (más cobertura)': 'Sensitive (more coverage)',
    'Valores por defecto': 'Default values',
    'Aplicar y re-analizar': 'Apply and re-analyze',
    'Listas de exclusión': 'Exclusion lists',
    'Usuarios': 'Users',
    'IPs': 'IPs',
    'Equipos': 'Hosts',
    'Guardar y re-analizar': 'Save and re-analyze',
    'Datos, privacidad y dependencias': 'Data, privacy and dependencies',
    'Borrar datos guardados del caso': 'Delete saved case data',
    'Borrar cambios, fichas y listas': 'Delete changes, records and lists',
    'Importar archivo (STIX 2.1, CSV o texto)': 'Import file (STIX 2.1, CSV or text)',
    'Lectura': 'Reading',
    'Tamaño del texto': 'Text size',
    'Normal': 'Normal',
    'Grande': 'Large',
    'Muy grande': 'Very large',
    'Alto contraste': 'High contrast',
    'Configuración compartida': 'Shared configuration',
    '⬇ Exportar configuración': '⬇ Export configuration',
    '⬆ Importar configuración': '⬆ Import configuration',
    '⬇ JSON': '⬇ JSON',
    'Extraídos solo de eventos con hallazgo.': 'Extracted only from events with a finding.'
  };
  // Textos generados (hallazgos, playbook, informe, paneles) y plantillas con datos: js/i18n-en-extra.js.
  var EXTRA = window.SOC_I18N_EXTRA || { exact: {}, translate: function () { return null; } };
  Object.keys(EXTRA.exact).forEach(function (k) { if (DICT[k] === undefined) DICT[k] = EXTRA.exact[k]; });
  function patternEn(text) { return EXTRA.translate(text); }
  // Diccionario compartido: tr() de i18n-strings.js lo usa como respaldo para textos de la interfaz.
  window.SOC_I18N_DICT = DICT;
  var EN_TO_ES = {};
  Object.keys(DICT).forEach(function (k) { EN_TO_ES[DICT[k]] = k; });
  var ATTRS = ['aria-label', 'title', 'placeholder'];
  var TITLE_ES = 'SOC Lens · Correlación de logs';
  var TITLE_EN = 'SOC Lens · Log correlation';

  var lang = 'es';
  var originals = new WeakMap(); // nodo de texto o elemento -> texto original en español
  var attrOriginals = new WeakMap(); // elemento -> { atributo: valor original }
  var applying = false;

  function readSaved() {
    try { var v = localStorage.getItem(STORE_KEY); return v === 'en' ? 'en' : 'es'; } catch (e) { return 'es'; }
  }
  function saveLang(v) {
    try { localStorage.setItem(STORE_KEY, v); } catch (e) { /* almacenamiento bloqueado: se ignora */ }
  }

  /* Guardia: textos en español que salen con la interfaz en inglés y no tienen traducción.
     Se registran en window.SOC_I18N_MISSING (Set) y, en modo depuración (?i18n=1), aparecen en consola. */
  var SPANISH_RX = /[áéíóúñ¿¡]|\b(el|los|las|para|con|sin|que|una|por|según|hallazgos?|usuarios?|equipos?|incidentes?|cuentas?|resumen|informe|nivel|acciones?|evidencia|riesgo|archivos?|servicios?|registros?|hay|mostrar|carga|cargar|filas|datos|aún|marcan|analizando|normalizando|correlacionando|agrupando)\b/i;
  window.SOC_I18N_MISSING = window.SOC_I18N_MISSING || new Set();
  var DEBUG_I18N = /[?&]i18n=1\b/.test(location.search);
  function reportMissing(text) {
    if (!SPANISH_RX.test(text)) return;
    if (window.SOC_I18N_MISSING.has(text)) return;
    window.SOC_I18N_MISSING.add(text);
    if (DEBUG_I18N && window.console) console.warn('[i18n] sin traducción al inglés:', text);
  }

  function translateText(node) {
    var raw = node.nodeValue;
    if (raw == null) return;
    var trimmed = raw.trim();
    if (!trimmed) return;
    // Una opción sin value usa su texto como valor: se fija el valor original antes de traducir el texto,
    // para que los filtros y el triage sigan leyendo los valores en español.
    var parent = node.parentNode;
    if (lang === 'en' && parent && parent.nodeName === 'OPTION' && !parent.hasAttribute('value')) {
      parent.setAttribute('value', trimmed);
    }
    if (lang === 'en') {
      var en = DICT[trimmed];
      if (en === undefined) en = patternEn(trimmed);
      if (en === undefined || en === null) { reportMissing(trimmed); return; }
      if (!originals.has(node)) originals.set(node, trimmed);
      var next = raw.replace(trimmed, en);
      if (next !== raw) node.nodeValue = next;
    } else if (originals.has(node)) {
      var es = originals.get(node);
      var back = raw.replace(trimmed, es);
      if (back !== raw) node.nodeValue = back;
      originals.delete(node);
    }
  }

  function translateAttrs(el) {
    var saved = attrOriginals.get(el) || {};
    ATTRS.forEach(function (name) {
      var val = el.getAttribute(name);
      if (val == null) return;
      if (lang === 'en') {
        var en = DICT[val.trim()];
        if (en === undefined) en = patternEn(val.trim());
        if (en === undefined || en === null) { reportMissing(val.trim()); return; }
        if (saved[name] === undefined) saved[name] = val;
        el.setAttribute(name, en);
      } else if (saved[name] !== undefined) {
        el.setAttribute(name, saved[name]);
        delete saved[name];
      }
    });
    attrOriginals.set(el, saved);
  }

  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { translateText(root); return; }
    if (root.nodeType === 1) translateAttrs(root);
    if (root.nodeType !== 1 && root.nodeType !== 9 && root.nodeType !== 11) return;
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    var n;
    while ((n = walker.nextNode())) {
      if (n.nodeType === 3) {
        var p = n.parentNode;
        if (p && (p.nodeName === 'SCRIPT' || p.nodeName === 'STYLE')) continue;
        translateText(n);
      } else {
        translateAttrs(n);
      }
    }
  }

  function setTitle() {
    document.title = lang === 'en' ? TITLE_EN : TITLE_ES;
  }

  function updateToggle() {
    var btn = document.getElementById('btnLang');
    if (!btn) return;
    btn.textContent = lang === 'en' ? 'ES' : 'EN';
    var label = lang === 'en' ? 'Cambiar a español' : 'Switch to English';
    btn.setAttribute('aria-label', label);
    btn.setAttribute('title', label);
    btn.setAttribute('lang', lang === 'en' ? 'es' : 'en');
  }

  function setLang(next) {
    lang = next === 'en' ? 'en' : 'es';
    document.documentElement.lang = lang;
    saveLang(lang);
    setTitle();
    updateToggle();
    if (typeof window.socRerender === 'function') window.socRerender();
    applying = true;
    try { walk(document.body); } finally { applying = false; }
  }

  function onMutations(list) {
    if (applying) return;
    applying = true;
    try {
      list.forEach(function (m) {
        if (m.type === 'childList') {
          m.addedNodes.forEach(function (node) { walk(node); });
        } else if (m.type === 'characterData') {
          translateText(m.target);
        } else if (m.type === 'attributes' && m.target.nodeType === 1) {
          translateAttrs(m.target);
        }
      });
    } finally { applying = false; }
  }

  function init() {
    var btn = document.getElementById('btnLang');
    if (btn) {
      btn.addEventListener('click', function () { setLang(lang === 'en' ? 'es' : 'en'); });
    }
    lang = readSaved();
    document.documentElement.lang = lang;
    setTitle();
    updateToggle();
    if (lang === 'en') { applying = true; try { walk(document.body); } finally { applying = false; } }
    try {
      var obs = new MutationObserver(onMutations);
      obs.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
    } catch (e) { /* sin MutationObserver: la traducción solo se aplica al cambiar de idioma */ }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
