/* Cargador de librerías: vendor/ primero; si falla, jsDelivr (mismos archivos de npm, verificados con SRI). */
const LIBS = [
  { name: 'XLSX', check: () => typeof XLSX !== 'undefined', sources: [
      { src: 'vendor/xlsx.full.min.js' },
      { src: 'https://cdn.jsdelivr.net/npm/xlsx@0.18.5/dist/xlsx.full.min.js', integrity: 'sha384-vtjasyidUo0kW94K5MXDXntzOJpQgBKXmE7e2Ga4LG0skTTLeBi97eFAXsqewJjw' } ] },
  { name: 'Chart.js', check: () => typeof Chart !== 'undefined', sources: [
      { src: 'vendor/chart.umd.min.js' },
      { src: 'https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js', integrity: 'sha384-dug+JxfBvklEQdJ4AYuBBAIScUz0bVN73xpy273gcAwHjb3qI0fXmuYNaNfdyYJG' } ] },
  { name: 'jsPDF', check: () => !!(window.jspdf && window.jspdf.jsPDF), sources: [
      { src: 'vendor/jspdf.umd.min.js' },
      { src: 'https://cdn.jsdelivr.net/npm/jspdf@2.5.1/dist/jspdf.umd.min.js', integrity: 'sha384-JcnsjUPPylna1s1fvi1u12X5qjY5OL56iySh75FdtrwhO/SWXgMjoVqcKyIIWOLk' } ] }
];
function cargarScript(src, integrity) {
  return new Promise((resolve, reject) => {
    const el = document.createElement('script');
    el.src = src; el.async = false;
    if (integrity) { el.integrity = integrity; el.crossOrigin = 'anonymous'; }
    el.onload = () => resolve();
    el.onerror = () => reject(new Error(src));
    document.head.appendChild(el);
  });
}
const LIB_RESULTS = {};
const LIBS_READY = (async () => {
  for (const lib of LIBS) {
    if (lib.check()) { LIB_RESULTS[lib.name] = 'ya cargada'; continue; }
    LIB_RESULTS[lib.name] = 'no cargada';
    for (const fuente of lib.sources) {
      try { await cargarScript(fuente.src, fuente.integrity); if (lib.check()) { LIB_RESULTS[lib.name] = fuente.integrity ? 'desde jsDelivr (verificada)' : 'desde vendor/'; break; } }
      catch (_) { /* siguiente fuente */ }
    }
  }
  window.LIB_RESULTS = LIB_RESULTS;
  return LIB_RESULTS;
})();
