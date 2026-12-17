// Comportamiento base seguro: sin innerHTML, sin handlers inline, sin tokens en storage.
'use strict';

(() => {
  const $ = (sel, raiz = document) => raiz.querySelector(sel);

  // --- Tema (solo preferencia visual; no es dato sensible) ---
  const TEMAS = new Set(['auto', 'claro', 'oscuro']);
  const guardado = localStorage.getItem('tema');
  if (TEMAS.has(guardado)) document.documentElement.dataset.theme = guardado;

  document.addEventListener('click', (e) => {
    const boton = e.target.closest('[data-accion]');
    if (!boton) return;
    const accion = boton.dataset.accion;

    if (accion === 'tema') {
      const actual = document.documentElement.dataset.theme;
      const siguiente = actual === 'oscuro' ? 'claro' : 'oscuro';
      document.documentElement.dataset.theme = siguiente;
      localStorage.setItem('tema', siguiente);
      boton.setAttribute('aria-pressed', String(siguiente === 'oscuro'));
    }

    if (accion === 'ver-clave') {
      const campo = document.getElementById(boton.getAttribute('aria-controls'));
      const visible = campo.type === 'text';
      campo.type = visible ? 'password' : 'text';
      boton.textContent = visible ? 'Mostrar' : 'Ocultar';
      boton.setAttribute('aria-pressed', String(!visible));
    }
  });

  // --- Formulario: validación de UX; la validación real ocurre en el servidor ---
  const form = $('#formulario');
  if (!form) return;
  const estado = $('#estado');

  function marcarError(campo, mensaje) {
    const error = document.getElementById(`${campo.id}-error`);
    campo.setAttribute('aria-invalid', mensaje ? 'true' : 'false');
    if (error) {
      error.textContent = mensaje; // textContent: nunca interpreta HTML
      error.hidden = !mensaje;
    }
  }

  function validar() {
    let primerError = null;
    for (const campo of form.querySelectorAll('input[required]')) {
      let msg = '';
      if (campo.validity.valueMissing) msg = 'Este campo es obligatorio.';
      else if (campo.validity.typeMismatch) msg = 'Revisa el formato (ejemplo: nombre@dominio.com).';
      else if (campo.validity.tooShort) msg = `Debe tener al menos ${campo.minLength} caracteres.`;
      marcarError(campo, msg);
      if (msg && !primerError) primerError = campo;
    }
    primerError?.focus();
    return !primerError;
  }

  function mostrarEstado(tipo, texto) {
    estado.dataset.tipo = tipo;
    estado.textContent = texto;
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!validar()) return;
    const boton = form.querySelector('[type="submit"]');
    boton.disabled = true; // evita envíos dobles
    mostrarEstado('info', 'Verificando…');
    try {
      const resp = await fetch('/api/sesion', {
        method: 'POST',
        credentials: 'include', // la sesión vive en una cookie HttpOnly emitida por el servidor
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: form.email.value.trim(), password: form.password.value }),
      });
      if (resp.status === 429) return mostrarEstado('error', 'Demasiados intentos. Espera un minuto e inténtalo de nuevo.');
      if (!resp.ok) return mostrarEstado('error', 'Correo o contraseña incorrectos.');
      mostrarEstado('exito', 'Listo, entrando…');
      location.assign('/'); // destino fijo del mismo origen
    } catch {
      mostrarEstado('error', 'No pudimos conectar. Revisa tu conexión y reintenta.');
    } finally {
      boton.disabled = false;
      form.password.value = '';
    }
  });
})();
