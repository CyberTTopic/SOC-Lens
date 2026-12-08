/* Entrada de logs de texto de Linux y macOS (syslog / auth.log y líneas con marca ISO).
 * Funciones puras, sin DOM. Convierten cada línea en una fila con los mismos campos que el CSV de demostración:
 * Timestamp, User, SourceIP, Host, EventID, Action, Status, Process, LogonType, Department.
 * Ver tests/fuentes.js. Las marcas de tiempo se toman tal como vienen (sin cambiar de zona horaria).
 * Las líneas sin formato reconocido se cuentan como omitidas y no se pierden en silencio. */
(function (root) {
  'use strict';
  const MESES = { Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6, Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12 };
  const p2 = (n) => String(n).padStart(2, '0');
  const RX_RFC = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/;
  const RX_ISO = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(\S+)\s+(.*)$/;
  const RX_PROC = /^([\w.\/-]+)(?:\[\d+\])?:\s?(.*)$/;

  // Convierte la parte de mensaje en campos canónicos. Devuelve null si el proceso no es de interés: se conserva como evento genérico.
  function interpretar(proc, cuerpo) {
    let m;
    if (proc === 'sshd') {
      if ((m = cuerpo.match(/^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port/))) return { user: m[2], ip: m[3], action: `Inicio de sesión fallido (SSH, ${m[1]})`, status: 'Failure' };
      if ((m = cuerpo.match(/^Accepted (\S+) for (\S+) from (\S+) port/))) return { user: m[2], ip: m[3], action: `Inicio de sesión correcto (SSH, ${m[1]})`, status: 'Success' };
      if ((m = cuerpo.match(/^Invalid user (\S+) from (\S+)/))) return { user: m[1], ip: m[2], action: 'Fallo de inicio de sesión: usuario no válido (SSH)', status: 'Failure' };
      return null;
    }
    if (proc === 'sudo') {
      if ((m = cuerpo.match(/^\s*(\S+)\s*:.*TTY=.*USER=(\S+)\s*;\s*COMMAND=(.*)$/))) return { user: m[1], action: `Ejecución con sudo como ${m[2]}`, status: 'Success', command: m[3] };
      if ((m = cuerpo.match(/authentication failure.*user=(\S+)/))) return { user: m[1], action: 'Fallo de autenticación con sudo', status: 'Failure' };
      if ((m = cuerpo.match(/^\s*(\S+)\s*:.*incorrect password/))) return { user: m[1], action: 'Contraseña incorrecta con sudo', status: 'Failure' };
      return null;
    }
    if (proc === 'su') {
      if ((m = cuerpo.match(/session opened for user (\S+) by (\S+?)\(uid=/))) return { user: m[2], action: `Cambio de usuario con su a ${m[1]}`, status: 'Success', command: 'su' };
      return null;
    }
    if (proc === 'useradd' || proc === 'adduser') {
      if ((m = cuerpo.match(/new user: name=([^,\s]+)/))) return { user: m[1], action: 'Cuenta local creada', status: 'Success' };
      return null;
    }
    if (proc === 'usermod') {
      if ((m = cuerpo.match(/add '([^']+)' to group '([^']+)'/))) return { user: m[1], action: `Usuario añadido al grupo ${m[2]}`, status: 'Success' };
      return null;
    }
    if (proc === 'CRON' || proc === 'cron') {
      if ((m = cuerpo.match(/^\((\S+)\) CMD \((.*)\)$/))) return { user: m[1], action: 'Tarea programada ejecutada', status: 'Success', command: m[2] };
      return null;
    }
    return null;
  }

  function parsear(texto, opciones) {
    const anio = (opciones && opciones.anio) || new Date().getFullYear();
    const filas = []; let omitidas = 0, formato = null;
    String(texto || '').split(/\r?\n/).forEach((linea) => {
      const l = linea.trim();
      if (!l) return;
      let ts = null, host = '', resto = '', m;
      if ((m = l.match(RX_ISO))) { ts = `${m[1]}-${m[2]}-${m[3]} ${m[4]}`; host = m[5]; resto = m[6]; formato = formato || 'iso'; }
      else if ((m = l.match(RX_RFC))) {
        const mes = MESES[m[1]]; const dia = +m[2];
        const valida = mes && dia >= 1 && dia <= new Date(anio, mes, 0).getDate();
        if (!valida) { omitidas++; return; }
        ts = `${anio}-${p2(mes)}-${p2(+m[2])} ${m[3]}`; host = m[4]; resto = m[5]; formato = formato || 'syslog';
      } else { omitidas++; return; }
      const pm = resto.match(RX_PROC);
      const proc = pm ? pm[1] : '';
      const cuerpo = pm ? pm[2] : resto;
      const det = proc ? interpretar(proc, cuerpo) : null;
      const fila = { Timestamp: ts, User: '', SourceIP: '', Host: host, EventID: '', Action: cuerpo, Status: '', Process: proc, LogonType: '', Department: '' };
      if (det) {
        fila.User = det.user || ''; fila.SourceIP = det.ip || ''; fila.Action = det.action; fila.Status = det.status;
        if (det.command) fila.Process = det.command;
      }
      filas.push(fila);
    });
    return { filas, omitidas, formato: formato || 'desconocido' };
  }

  root.SOCFUENTES = { parsear, interpretar };
})(typeof window !== 'undefined' ? window : globalThis);
