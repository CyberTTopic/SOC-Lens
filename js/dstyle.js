/* SOC Lens · estilos en línea sin 'unsafe-inline'.
 * Las plantillas usan data-style="prop:valor;..." en lugar del atributo de estilo en línea, porque la CSP
 * bloquea los atributos style en el HTML insertado. Este script copia esos valores con la
 * API CSSOM (element.style.setProperty), que la CSP no restringe.
 * Los valores son constantes del código o números; nunca texto del archivo analizado. */
(function () {
  'use strict';

  function applyEl(el) {
    var spec = el.getAttribute('data-style');
    if (spec == null) return;
    el.removeAttribute('data-style');
    spec.split(';').forEach(function (decl) {
      var i = decl.indexOf(':');
      if (i < 0) return;
      var prop = decl.slice(0, i).trim();
      var val = decl.slice(i + 1).trim();
      if (!prop || !val) return;
      try { el.style.setProperty(prop, val); } catch (e) { /* propiedad no válida: se ignora */ }
    });
  }

  function applyTree(root) {
    if (!root) return;
    if (root.nodeType === 1) {
      applyEl(root);
    }
    if (root.querySelectorAll) {
      var list = root.querySelectorAll('[data-style]');
      for (var i = 0; i < list.length; i++) applyEl(list[i]);
    }
  }

  window.applyDataStyles = function () { applyTree(document.documentElement); };

  try {
    var obs = new MutationObserver(function (muts) {
      muts.forEach(function (m) {
        m.addedNodes.forEach(function (n) { applyTree(n); });
      });
    });
    obs.observe(document.documentElement, { childList: true, subtree: true });
  } catch (e) { /* sin MutationObserver: los estilos se aplican solo al cargar */ }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', window.applyDataStyles);
  else window.applyDataStyles();
})();
