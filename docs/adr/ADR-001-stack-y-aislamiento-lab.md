# ADR-001: Selección de Stack (Python/FastAPI) y Aislamiento del Entorno VAPT

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Autor:** Nicolas Ceron (Ingeniería de Ciberseguridad — FleetSec S.A.S.)

## Contexto

FleetSec S.A.S. requiere una API mínima de telemetría sobre la cual ejecutar el pipeline DevSecOps completo (SAST, SCA, SBOM, Container, DAST autenticado con OpenAPI >= 80%) y, al mismo tiempo, demostrar hallazgos VAPT reproducibles (V-01 a V-10 + bonus) y sus remediaciones verificadas con pruebas automatizadas.

## Decisión

1. **Stack de aplicación productiva (`app/`):** **Python 3.12 + FastAPI + Pydantic v2 + PyJWT + defusedxml**.
   - Genera automáticamente `/openapi.json` (OpenAPI 3.1) con esquema `HTTPBearer`, permitiendo a OWASP ZAP Automation Framework descubrir y escanear el 100% de los endpoints autenticados.
   - Permite demostrar remediaciones idiomáticas (consultas SQL parametrizadas, DTOs con `extra="forbid"`, `defusedxml`, filtro global de sanitización PII Ley 1581).
2. **Aislamiento del objetivo vulnerable (`docker-compose.yml`):** Desplegar **OWASP Juice Shop (`bkimminich/juice-shop:v20.5.0`, tag pinneado)** únicamente en interfaz `127.0.0.1:3000` junto a nuestra API endurecida `fleetsec-api` en `127.0.0.1:8000`.
   - Mantiene el código productivo en `app/` 100% limpio para los quality gates de Semgrep, Gitleaks y Trivy en CI/CD sin introducir vulnerabilidades deliberadas en artefactos desplegables.
   - Permite levantar todo el laboratorio de demostración con un único comando (`docker compose up --build`).

## Consecuencias

- **Positivas:** Separación nítida entre entorno de evaluación (Juice Shop) y código productivo endurecido (`app/`); pruebas de regresión `pytest` rápidas (~1 s) y deterministas; 0 falsos positivos en escáneres de CI.
- **Compromisos:** La evidencia del informe VAPT correlaciona cada clase de vulnerabilidad auditada en OWASP Juice Shop con la implementación remediada y verificada en `app/` + `tests/test_security_remediations.py`.
