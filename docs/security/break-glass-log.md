# Registro Auditado de Break-Glass (Excepciones de Emergencia)

Este archivo mantiene el **registro inmutable en historial Git** de cualquier uso del procedimiento *break-glass* en el pipeline DevSecOps de FleetSec S.A.S.

## Política Obligatoria de Break-Glass

Un *break-glass* únicamente procede ante incidentes productivos P0/P1 donde un bloqueo del pipeline impide mitigar una afectación crítica del servicio de telemetría (+60,000 vehículos). Todo *break-glass* exige simultáneamente:

1. **Doble aprobación obligatoria (`>= 2` aprobadores vía `.github/CODEOWNERS`):** un aprobador de Ciberseguridad + un aprobador de Ingeniería/Plataforma (nunca auto-aprobación).
2. **Etiqueta `break-glass` en el Pull Request:** dispara automáticamente `.github/workflows/break-glass-audit.yml`, que:
   - Crea un **Issue `CRITICAL`** en GitHub con etiquetas `severity/critical` y `break-glass-audit` asignado a Ciberseguridad con SLA de remediación máximo de **48 horas**.
   - Verifica que este archivo (`docs/security/break-glass-log.md`) haya sido actualizado en el mismo PR con justificación técnica, riesgo aceptado, controles compensatorios y fecha límite de reversión.
   - Valida en API de GitHub la existencia de al menos **2 aprobaciones distintas** antes de permitir el merge.
3. **Trazabilidad en historial Git:** prohibido `git push --force` o `squash` que elimine evidencia; los commits y el Issue CRITICAL conforman la evidencia auditable para **ISO 27001:2022 (A.8.32 Gestión de Cambios)**.

---

## Bitácora Histórica de Eventos Break-Glass

| ID Evento | Fecha UTC | PR / Commit | Solicitante | Aprobador 1 (SecOps) | Aprobador 2 (Eng Lead) | Gate Omitido | Justificación y Control Compensatorio | Issue CRITICAL | SLA Cierre | Estado |
|---|---|---|---|---|---|---|---|---|---|---|
| `BG-2026-000` | `2026-12-02T00:00:00Z` | `baseline-init` | `@nicoceron` | `@fleetsec/security-approvers` | `@fleetsec/platform-lead` | N/A (Simulacro de inicialización) | Registro inicial de auditoría para habilitar verificación automática del workflow `break-glass-audit.yml`. | N/A | N/A | `BASELINE` |
