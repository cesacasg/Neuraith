# AUREON

AUREON es un sistema de inmunidad cognitiva digital. La prioridad actual es
construir Aureon Telemetry Core v0.1.

## NEURAITH — probe público

Superficie autónoma de contacto con la realidad (RC-001). Cualquier visitante
externo puede interactuar; las respuestas verificadas se registran en el ledger
sin identidad de fundador ni outreach.

**Probe en vivo:** [https://neuraith-probe.vercel.app](https://neuraith-probe.vercel.app)

## Identidad local

Los eventos nuevos emitidos en una ejecución local propagan el `device_id` activo
hacia telemetría de runtime, sesión, riesgo, mutación, reflejo, degradación y
supresión cuando el evento no trae una entidad explícita.

Los registros SQLite antiguos con `entity_id` tipo `unknown:*` son históricos.
No se borran ni se migran automáticamente para preservar auditoría.

## Reset de desarrollo

Para pruebas locales se puede limpiar el aprendizaje y el historial runtime sin
borrar código ni configuración:

```bash
python3 main.py --reset
```

El reset conserva el esquema SQLite y elimina datos aprendidos/runtime:
continuidad, rupturas, novedad, memoria inmune, telemetría cacheada y métricas
históricas del dashboard derivadas de eventos persistidos.

Para revisar el estado antes o después del reset:

```bash
python3 main.py --status
```
