/* SOC Lens · catálogo de textos por clave (ronda 31).
 * Cada texto de la narrativa, las decisiones, el plan, el resumen y los títulos vive aquí una sola vez,
 * con su versión en español [0] e inglés [1]. Se usa con tk(clave, variables, idioma).
 * Las variables se escriben como {nombre}. Si una clave no existe se devuelve la clave y se registra. */
(function () {
  'use strict';
  var MSG = {
    'conf.alta': ['Alta', 'High'],
    'conf.media': ['Media', 'Medium'],
    'conf.baja': ['Baja', 'Low'],

    'decide.crit.nivel': ['Escalar a respuesta a incidentes', 'Escalate to incident response'],
    'decide.crit.accion': ['Aislar los equipos afectados, deshabilitar las cuentas comprometidas, preservar evidencia y restablecer credenciales.', 'Isolate the affected hosts, disable compromised accounts, preserve evidence and reset credentials.'],
    'decide.lat.nivel': ['Contener', 'Contain'],
    'decide.lat.accion': ['Restringir las cuentas usadas para moverse y validar sesiones en equipos sensibles.', 'Restrict the accounts used to move and validate sessions on sensitive hosts.'],
    'decide.alto.nivel': ['Investigar con prioridad', 'Investigate with priority'],
    'decide.alto.accion': ['Validar con el propietario del activo y revisar la actividad posterior.', 'Validate with the asset owner and review subsequent activity.'],
    'decide.bajo.nivel': ['Monitorear y validar', 'Monitor and validate'],
    'decide.bajo.accion': ['Confirmar que la actividad es legítima y documentar si es falso positivo.', 'Confirm the activity is legitimate and document it if it is a false positive.'],

    'narr.range': ['Entre {from} y {to}', 'Between {from} and {to}'],
    'narr.nodates': ['Sin fechas válidas', 'With no valid dates'],
    'narr.ext': ['desde el exterior ({ips})', 'from outside the network ({ips})'],
    'narr.int': ['desde la red interna ({ips})', 'from inside the network ({ips})'],
    'narr.noorigin': ['sin origen identificado', 'with no identified source'],
    'narr.users_none': ['usuarios no identificados', 'unidentified accounts'],
    'narr.hosts_none': ['equipos no identificados', 'unidentified hosts'],
    'narr.tac_none': ['sin táctica asignada', 'no tactic assigned'],
    'narr.es.main': ['{range} se registraron {findings} hallazgo(s) y {events} evento(s) que involucran a {users} {origin}, con actividad sobre {hosts}. ', '{range} {findings} finding(s) and {events} event(s) were recorded involving {users} {origin}, with activity on {hosts}. '],
    'narr.en.main': ['{range} se registraron {findings} hallazgo(s) y {events} evento(s) que involucran a {users} {origin}, con actividad sobre {hosts}. ', '{range}, {findings} finding(s) were recorded involving {users} {origin}, with activity on {hosts}. '],
    'narr.seq': ['La secuencia observada fue: {seq}. ', 'The observed sequence was: {seq}. '],
    'narr.success': ['Hubo al menos un inicio de sesión exitoso asociado a intentos fallidos o actividad sospechosa, por lo que el acceso debe considerarse potencialmente comprometido.', 'At least one successful sign-in was associated with failed attempts or suspicious activity, so the access must be treated as potentially compromised.'],
    'narr.nosuccess': ['No se observó un acceso exitoso asociado en los registros; la evidencia sugiere actividad sospechosa que debe confirmarse.', 'No successful access was linked to this incident in the records; the evidence suggests suspicious activity that must be confirmed.'],

    'rem.revoke': ['Revocar sesiones activas y restablecer las credenciales de las cuentas implicadas.', 'Revoke active sessions and reset the credentials of the implicated accounts.'],
    'rem.preserve': ['Preservar los logs originales como evidencia antes de cualquier cambio.', 'Preserve the original logs as evidence before any change.'],

    'phase.contain': ['Contención', 'Containment'],
    'phase.evidence': ['Preservación de evidencia', 'Evidence preservation'],
    'phase.invest': ['Investigación', 'Investigation'],
    'phase.recover': ['Recuperación', 'Recovery'],
    'phase.prevent': ['Prevención y documentación', 'Prevention and documentation'],
    'ph.ev1': ['Conservar los logs originales sin modificarlos.', 'Keep the original logs unmodified.'],
    'ph.ev2': ['Registrar el hash SHA-256 del archivo y quién lo recibió.', 'Record the SHA-256 hash of the file and who received it.'],
    'ph.ev3': ['Capturar memoria volátil de los equipos comprometidos antes de apagarlos, si el proceso lo requiere.', 'Capture volatile memory from compromised hosts before shutdown, if the process requires it.'],
    'ph.rec1': ['Restaurar los sistemas afectados desde un respaldo previo al incidente, una vez cerrado el vector de entrada.', 'Restore affected systems from a backup taken before the incident, once the entry vector is closed.'],
    'ph.rec2': ['Verificar la integridad de los sistemas restaurados antes de volver a producción.', 'Verify the integrity of restored systems before returning them to production.'],
    'ph.doc': ['Documentar la línea de tiempo, las herramientas usadas y las lecciones aprendidas.', 'Document the timeline, the tools used and the lessons learned.'],

    'title.rafaga_ip': ['Intentos repetidos de inicio de sesión desde una IP', 'Repeated sign-in attempts from one IP'],
    'title.rafaga_cuenta': ['Intentos repetidos de inicio de sesión contra una cuenta', 'Repeated sign-in attempts against one account'],
    'title.spray': ['Prueba de contraseñas desde un mismo origen', 'Password spraying from one source'],
    'title.origen': ['Un mismo origen usado por varias cuentas', 'One source used by several accounts'],
    'title.horario': ['Accesos fuera del horario laboral', 'Sign-ins outside business hours'],
    'title.privilegios': ['Cambios de privilegios para revisar', 'Privilege changes to review'],
    'title.usuario': ['Una cuenta con sesiones en varios equipos', 'One account with sessions on several hosts'],
    'title.ip_repetida': ['Actividad repetida desde una misma IP', 'Repeated activity from one IP'],
    'title.picos': ['Actividad concentrada fuera del horario laboral', 'Activity concentrated outside business hours'],
    'title.volumen': ['Volumen inusual de actividad', 'Unusual activity volume'],
    'title.fallback': ['Actividad de seguridad', 'Security activity'],

    'pn.none': ['Sin incidentes.', 'No incidents.'],
    'pn.range': ['Entre {from} y {to}', 'Between {from} and {to}'],
    'pn.period': ['En el periodo analizado', 'In the analyzed period'],
    'pn.nochain': ['sin una secuencia clara', 'no clear sequence'],
    'pn.success': ['Se observó un inicio de sesión exitoso, lo que aumenta la probabilidad de acceso no autorizado.', 'A successful sign-in was observed, which raises the likelihood of unauthorized access.'],
    'pn.nosuccess': ['No se observó un inicio de sesión exitoso asociado en los registros.', 'No successful sign-in was linked to this incident in the records.'],

    'sum.none': ['Se analizaron {events} eventos y no se formaron incidentes con las reglas actuales. El riesgo general es {risk}.', '{events} events were analyzed and no incidents were formed with the current rules. Overall risk is {risk}.'],
    'sum.es': ['Se analizaron {events} eventos y se identificaron {cases} de seguridad; {open} siguen abiertos. El caso más relevante es «{title}», ocurrió {when}, involucra a {users} y afecta a {hosts}. {access} El nivel de riesgo asignado es {sev}.', '{events} events were analyzed and {cases} were identified; {open} still open. The most relevant case is {title}, occurred {when}, involves {users} and affects {hosts}. {access} The assigned risk level is {sev}.'],
    'sum.en': ['{events} eventos se analizaron. {incidents} incidente(s) identificado(s), {open} abiertos. El incidente de mayor prioridad es {title}, observado {when}. El riesgo general es {risk}.', '{events} events were analyzed. {incidents} incident(s) were identified, {open} still open. The highest-priority incident is {title}, observed {when}. Overall risk is {risk}.'],
    'sum.when_range': ['entre {from} y {to}', 'between {from} and {to}'],
    'sum.when_period': ['en el periodo analizado', 'in the analyzed period'],
    'sum.noacc': ['cuentas no identificadas', 'not identified'],
    'sum.nohost': ['equipos no identificados', 'not identified'],
    'sum.acc_yes': ['Hay evidencia de un inicio de sesión exitoso asociado a la actividad sospechosa, por lo que el acceso debe tratarse como potencialmente comprometido.', 'There is evidence of a successful sign-in linked to the suspicious activity, so access must be treated as potentially compromised.'],
    'sum.acc_no': ['No se confirmó un acceso exitoso en los registros, pero la actividad debe validarse.', 'No successful access was confirmed in the logs, but the activity must be validated.'],

    'eb.result': ['Resultado', 'Result'],
    'eb.none': ['No se formaron incidentes con las reglas actuales.', 'No incidents were formed with the current rules.'],
    'eb.what': ['Qué pasó', 'What happened'],
    'eb.who': ['A quién afecta', 'Who is affected'],
    'eb.accounts': ['Cuentas', 'Accounts'],
    'eb.hosts': ['Equipos', 'Hosts'],
    'eb.notid_acc': ['no identificadas', 'not identified'],
    'eb.notid_host': ['no identificados', 'not identified'],
    'eb.access_q': ['¿Hubo acceso?', 'Was there access?'],
    'eb.access_yes': ['Sí, hay evidencia de al menos un inicio de sesión exitoso. Se recomienda revocar sesiones y restablecer credenciales.', 'Yes, there is evidence of at least one successful sign-in. Revoke sessions and reset the credentials.'],
    'eb.access_no': ['No se confirmó acceso exitoso en los registros; hay que validar con el usuario y el propietario del equipo.', 'No successful access was confirmed in the logs; validate with the user and the asset owner.'],
    'eb.first': ['Qué hacer primero', 'What to do first']
  };

  window.SOC_MSG = MSG;
  /* tk(clave, variables, idioma): idioma 'es' | 'en'. Sin idioma usa el de la interfaz. */
  window.tk = function (key, vars, lang) {
    var entry = MSG[key];
    var en = lang ? lang === 'en' : !!(window.isUiEn && window.isUiEn());
    if (!entry) {
      if (window.SOC_I18N_MISSING) window.SOC_I18N_MISSING.add('[clave] ' + key);
      return key;
    }
    var txt = en ? entry[1] : entry[0];
    if (!txt) { if (window.SOC_I18N_MISSING) window.SOC_I18N_MISSING.add('[sin idioma] ' + key); return key; }
    if (vars) txt = txt.replace(/\{(\w+)\}/g, function (_, k) { return vars[k] !== undefined ? String(vars[k]) : ''; });
    return txt;
  };
})();
