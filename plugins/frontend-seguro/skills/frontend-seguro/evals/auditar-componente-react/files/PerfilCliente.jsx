import { useEffect, useState } from 'react';

const API = 'http://api.mitienda.mx/v1';
const ADMIN_KEY = 'sk_live_EJEMPLOfalso1234';

export default function PerfilCliente() {
  const [cliente, setCliente] = useState(null);
  const params = new URLSearchParams(window.location.search);

  useEffect(() => {
    const token = localStorage.getItem('token');
    fetch(`${API}/clientes/${params.get('id')}`, {
      headers: { Authorization: `Bearer ${token}`, 'X-Admin-Key': ADMIN_KEY },
    })
      .then(r => r.json())
      .then(data => {
        console.log('cliente cargado', data, token);
        setCliente(data);
      });
  }, []);

  useEffect(() => {
    window.addEventListener('message', (e) => {
      if (e.data.tipo === 'actualizar') setCliente(e.data.cliente);
    });
  }, []);

  if (!cliente) return <p>Cargando...</p>;

  return (
    <section>
      <h1>{cliente.nombre}</h1>
      <div dangerouslySetInnerHTML={{ __html: cliente.notas }} />
      <a href={cliente.sitioWeb} target="_blank">Sitio web</a>
      {cliente.rol === 'admin' && <button onClick={() => fetch(`${API}/clientes/${cliente.id}`, { method: 'DELETE' })}>Eliminar</button>}
      <button onClick={() => (window.location.href = params.get('volver'))}>Volver</button>
    </section>
  );
}
