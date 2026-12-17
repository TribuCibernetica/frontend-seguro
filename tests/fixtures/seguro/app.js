const params = new URLSearchParams(location.search);
document.getElementById('saludo').textContent = 'Hola ' + params.get('nombre');
contenedor.innerHTML = '';
vista.innerHTML = DOMPurify.sanitize(html);
setTimeout(() => actualizar(), 1000);
const datos = JSON.parse(texto);
const id = crypto.randomUUID();
function irA(destino) {
  const url = new URL(destino, location.origin);
  if (url.origin !== location.origin) return;
  location.assign(url.pathname);
}
window.addEventListener('message', (e) => {
  if (e.origin !== 'https://pagos.ejemplo.com') return;
  procesar(e.data);
});
parent.postMessage(datos, 'https://app.ejemplo.com');
fetch('https://api.ejemplo.com/v1/ventas', { credentials: 'include' });
const pk = 'pk_live_EJEMPLOpublica00'; // fs-ignore: clave publicable de Stripe
const RUTA_INICIO = '/';
location.assign(RUTA_INICIO);
const ORIGENES = new Set(['https://pagos.ejemplo.com']);
function alMensaje(ev) { if (!ORIGENES.has(ev.origin)) return; }
window.addEventListener('message', alMensaje);
const id = params.get('id');
fetch(`/api/clientes/${encodeURIComponent(id)}`);
$('#resultado').text('Gracias ' + n);
