/* SOC Lens · idioma de la interfaz (español por defecto, English disponible).
 * Traduce los textos fijos de la interfaz (menú, encabezados, botones, página de inicio).
 * El análisis, los hallazgos, los mensajes generados y los informes conservan su idioma actual.
 * Sin dependencias. El idioma elegido se guarda solo en este navegador. */
(function () {
  'use strict';

  var STORE_KEY = 'soclens.v5.lang';
  var DICT = {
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
    'Ver todos': 'View all'
  };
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

  function translateText(node) {
    var raw = node.nodeValue;
    if (raw == null) return;
    var trimmed = raw.trim();
    if (!trimmed) return;
    if (lang === 'en') {
      var en = DICT[trimmed];
      if (en === undefined) return;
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
        if (en === undefined) return;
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
