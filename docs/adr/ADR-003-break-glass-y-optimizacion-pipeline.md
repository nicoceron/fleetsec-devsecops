# ADR-003: Gobierno de Break-Glass y Optimización del Pipeline DevSecOps (<= 15 min)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Autor:** Nicolas Ceron (Ingeniería de Ciberseguridad — FleetSec S.A.S.)

## Contexto

Un pipeline DevSecOps demasiado lento (>20 min) incentiva a los equipos a evadir controles; por otro lado, un pipeline sin mecanismo formal de emergencia (*break-glass*) paraliza la respuesta ante caídas productivas de telemetría. Se exige un tiempo total `<= 15 minutos` y un procedimiento break-glass auditable con doble aprobación.

## Decisión 1 — Mecanismo Formal de Break-Glass

- **CODEOWNERS (`.github/CODEOWNERS`):** Protege workflows, reglas Semgrep/Gitleaks, IaC Terraform y `docs/security/break-glass-log.md` con mínimo **2 aprobadores** (Seguridad + Líder de Plataforma).
- **Auditoría Automatizada (`.github/workflows/break-glass-audit.yml`):** Cualquier PR etiquetado `break-glass`:
  1. Falla si no actualiza `docs/security/break-glass-log.md` dentro del mismo diff de Git.
  2. Crea automáticamente un **GitHub Issue `CRITICAL`** (`severity/critical`, `break-glass-audit`) con SLA de cierre de 48 horas.
  3. Verifica vía GitHub API al menos **2 aprobaciones distintas** de usuarios diferentes al autor del PR.

## Decisión 2 — Optimizaciones de Rendimiento del Pipeline (Objetivo <= 15 min)

| Técnica de Optimización | Implementación en `.github/workflows/devsecops.yml` | Ahorro Estimado |
|---|---|---|
| **Paralelización (Fan-out)** | 5 jobs independientes corren simultáneamente (`secrets-gitleaks`, `sast-semgrep`, `sca-trivy-sbom`, `iac-terraform-checkov`, `unit-security-tests`), seguidos en paralelo por `container-trivy` y `dast-owasp-zap`. | Reduce ejecución secuencial de ~18 min a **~4–6 min wall-clock**. |
| **Escaneo Incremental en PRs** | Job `detect-changes` inspecciona `git diff --name-only` en Pull Requests: si solo cambia `modules/` o `terraform/`, omite SAST/DAST de app; si solo cambia `app/`, omite Terraform/Checkov. En `main` y `workflow_dispatch` siempre corre el 100%. | -45% a -60% en PRs enfocados. |
| **Caché Multicapa** | Caché de `pip` (`actions/setup-python`), caché de base de vulnerabilidades Trivy (`~/.cache/trivy` vía `actions/cache@v4`) y caché de capas Docker Buildx (`type=gha`). | -2 a -3 min por corrida recurrente. |
| **Concurrencia Cancelable** | `concurrency: { group: devsecops-${{ github.ref }}, cancel-in-progress: true }` evita acumulación de corridas obsoletas en push rápidos. | Evita colas de runners y desperdicio de minutos CI. |
| **DAST Focalizado en OpenAPI** | OWASP ZAP importa directamente `/openapi.json` en lugar de usar spider tradicional lento, limitando `maxRuleDurationInMins: 1` y `maxScanDurationInMins: 4` con `threadPerHost: 4`. | Escaneo autenticado >=80% cobertura en ~1.5–2.5 min. |
