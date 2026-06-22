# AUREON Dashboard

Frontend React + Vite para visualizar salud del sistema, eventos recientes y línea de tiempo por entidad.

## NEURAITH — probe público (RC-001)

Landing autónoma desplegada en Vercel. Registra visitas y clics verificados vía
`/api/reality-response` sin cuentas personales ni redes sociales.

**URL:** [https://neuraith-probe.vercel.app](https://neuraith-probe.vercel.app)

Sincronizar ledger local tras tráfico externo:

```bash
npm run rc001c:sync-ledger
```

## Requisitos

- Backend FastAPI ejecutándose en `http://localhost:8000`
- Node.js y npm

## Instalación

```bash
npm install
```

## Desarrollo

```bash
npm run dev
```

Abrir `http://localhost:5173`.

## Venture Command Center (Web UI)

Centro de mando de ventures — oportunidades, decisiones del fundador y pipeline:

```bash
npm run dev:vcc
```

Abrir `http://localhost:5173/venture-command-center.html` (requiere API en `:8000` para aprobar/pausar/rechazar).

Si necesitas cambiar la URL del backend:

```bash
VITE_AUREON_API_URL=http://localhost:8000 npm run dev
```

## Modo prueba — señales atómicas (stress test)

Para validar la UI con cargas controladas de señales (1 identidad, 5 dispositivos, 3/12/35/62/95 señales) sin las 15 identidades demo:

```bash
VITE_AUREON_SIGNAL_STRESS_TEST=true npm run dev
```

Con este flag activo el dashboard **no** carga el dataset demo del Command Center ni el catálogo de participantes anterior. Solo existe `identity_signal_test_01` (usuario `ccastillo_test`).

Variables relacionadas:

| Variable | Efecto |
|----------|--------|
| `VITE_AUREON_SIGNAL_STRESS_TEST=true` | Escenario aislado de prueba visual |
| `VITE_AUREON_DEMO_MODE=true` | Señales demo en Session Detail cuando no hay backend (modo normal) |
