# Guión de Video de Sustentación (Máx. 10 minutos — Cámara Activa Obligatoria)

> **Regla obligatoria de la prueba:** Grabar en YouTube como **No listado (Unlisted)**, duración máxima **10 minutos** (objetivo óptimo: **8:30–9:00 min**), con tu **rostro visible en cámara durante toda la grabación** (Loom / OBS / QuickTime + webcam en esquina).

---

## Checklist Pre-Grabación (2 minutos antes)
- [ ] Abrir terminal en la raíz del repo `fleetsec-devsecops` y tener corriendo `docker compose up -d` (`http://127.0.0.1:8000/docs` y `http://127.0.0.1:3000`).
- [ ] Tener pestañas abiertas en el navegador:
  1. Repositorio GitHub `https://github.com/nicoceron/fleetsec-devsecops` (pestaña `README.md` mostrando el diagrama de arquitectura).
  2. Pestaña `Actions` mostrando la corrida **verde** de `FleetSec DevSecOps Pipeline` + artefacto `sbom-cyclonedx-and-sca`.
  3. Archivo `reports/VAPT_Report_FleetSec.pdf` abierto.
  4. Archivos `ir/playbook-contencion.md` y `ir/sigma/` abiertos en el editor.
- [ ] Verificar cámara encendida, buena luz y micrófono claro.

---

## Estructura y Tiempos Exactos (Total: 8 min 45 s)

### Bloque 1 — Introducción y Arquitectura de Seguridad General (`0:00 – 2:00`)
- **En pantalla:** `README.md` (diagrama *Estado Actual vs. Arquitectura Objetivo*) + `modules/security-baseline/`.
- **Qué decir:**
  - *"Hola, soy Nicolás Cerón. Presento la solución integral para FleetSec S.A.S., diseñada bajo el principio de defensa en profundidad y gestión de riesgo regulatorio (Ley 1581 e ISO 27001)."*
  - Explicar el problema inicial: cuentas estáticas sin MFA, exfiltración de 45.7 GB, ausencia de pipeline de seguridad y visibilidad tardía (2 h de dwell time).
  - Mostrar en el diagrama el **Estado Objetivo**: CloudFront + ALB con WAFv2 (Geo `CO/PE/US` con excepciones VPN, rate limit `1,000 req/5min` en auth, reglas SQLi/KnownBad/Common), VPC de 3 capas (`public/app/data`) Multi-AZ, NACLs restrictivos en datos, RDS PostgreSQL privado con `ssl=1` y CMK dedicada, 4 CMKs KMS sin `Principal *`, Secrets Manager con rotación 30d, S3 Object Lock `COMPLIANCE` para logs inmutables, CloudTrail + 4 alarmas CIS + GuardDuty + Security Hub (FSBP + CIS v1.4).
  - Mencionar brevemente la validación real: **`terraform plan` con 126 recursos sin errores** y **Checkov con 252 checks aprobados y 0 fallidos**.

### Bloque 2 — Demo del Pipeline DevSecOps en Ejecución (`2:00 – 4:15`)
- **En pantalla:** GitHub Actions (`FleetSec DevSecOps Pipeline` en verde) + `.github/workflows/devsecops.yml` + `.semgrep/rules/fleetsec-python-security.yml`.
- **Qué decir:**
  - Mostrar los 7 stages en paralelo y el tiempo total real (~4–6 min, muy por debajo del tope de 15 min) gracias a caché (`pip`, Trivy DB, Buildx GHA), fan-out paralelo y detección incremental (`detect-changes`).
  - Destacar cada control:
    1. **Gitleaks**: pre-commit + CI + self-test automático validando AWS keys, JWT y DB passwords.
    2. **Semgrep SAST**: `p/python` + `p/owasp-top-ten` + **3 reglas custom propias** validadas con `semgrep --test` + script `check_semgrep_gate.py` que bloquea CRITICAL/HIGH y exige `razón · fecha · responsable` en cualquier `nosemgrep`.
    3. **Trivy SCA + CycloneDX SBOM**: script `check_trivy_gate.py` con doble umbral (directas `>= 8.0`, indirectas `>= 9.0`) y mostrar el artefacto descargable `sbom-cyclonedx.json`.
    4. **Container + IaC**: `check_dockerfile_pinned.py` prohibiendo `:latest` (usando digest SHA-256), Trivy Image bloqueando CRITICAL y Checkov sobre `modules/security-baseline`.
    5. **DAST Autenticado OWASP ZAP**: levanta la app staging, obtiene Bearer JWT real, importa `/openapi.json` logrando **>= 80% de cobertura**, bloquea HIGH/CRITICAL y abre Issue automático `security/medium` si hay MEDIUM.
    6. **Break-glass**: mostrar `.github/CODEOWNERS`, `docs/security/break-glass-log.md` y `.github/workflows/break-glass-audit.yml` (2 aprobadores + Issue CRITICAL automático + registro auditable en Git).

### Bloque 3 — Walkthrough de 2 Vulnerabilidades Explotadas y Parcheadas (`4:15 – 6:45`)
- **En pantalla:** Terminal corriendo `PYTHONPATH=. .venv/bin/pytest -v` + código en `app/db.py` / `app/auth.py` / `app/logging_sanitizer.py` + `reports/VAPT_Report_FleetSec.pdf`.
- **Qué decir (elegir 2 de alto impacto — sugeridas: V-01 SQL Injection y V-02 JWT `alg:none` o V-08 Logging PII Ley 1581):**
  1. **V-01 — SQL Injection (CWE-89, CVSS 9.8 CRITICAL):**
     - Mostrar en el informe VAPT el hallazgo y la evidencia de extracción vía parámetro GET (`?q=` en Juice Shop / consulta sin parametrizar).
     - Mostrar el parche en `app/db.py` (`search_vehicles_by_plate` con binding `?`) + validación estricta de regex en `app/routes.py` + regla Semgrep custom `fleetsec-python-raw-sql-format` que impide regresiones.
     - Mostrar el test `test_v01_sqli_rejected_and_legitimate_search_ok` pasando en `pytest`: payload `' OR '1'='1` -> rechazado (`422` y `[]` en capa DB); placa legítima `FLT-101` -> `200 OK`.
  2. **V-02 — Broken Auth / JWT `alg:none` (CWE-345, CVSS 9.1 CRITICAL)** *(o mencionar también V-08 PII Sanitizer Ley 1581)*:
     - Explicar cómo aceptar tokens sin firma (`alg:none`) permite forjar sesión de administrador.
     - Mostrar el parche en `app/auth.py` (`ALLOWED_JWT_ALGORITHMS = ["HS256"]`, verificación explícita de header, firma, `exp`, `iss`, `aud`) + regla Semgrep `fleetsec-python-insecure-jwt-decode` + secreto cargado únicamente por entorno/Secrets Manager (V-10).
     - Mostrar el test `test_v02_jwt_alg_none_rejected_and_valid_jwt_ok`: token forjado con `alg:none` -> `401 Unauthorized`; token válido -> `200 OK`.

### Bloque 4 — Respuesta al Breach de la Línea de Tiempo (`6:45 – 8:45`)
- **En pantalla:** `ir/threat-intel/iocs-enrichment.md`, `ir/playbook-contencion.md`, `ir/sigma/`, `ir/resumen-ejecutivo-ceo.md`.
- **Qué decir:**
  - **Enriquecimiento real del IOC `185.220.101.22`:** Destacar el hallazgo forense: la alerta menciona `AS 213151`, pero la verificación cruzada en vivo contra RIPE RDAP, IPinfo y Tor Onionoo confirma que hoy es anunciado por **`AS60729` (Stiftung Erneuerbare Freiheit, Berlín)**, relay Tor activo `artikel10ber88`, 100% AbuseIPDB y 50 pulsos en AlienVault OTX. Por eso bloquear solo esa IP en GuardDuty ThreatIntelSet es táctico, no erradicación.
  - **Contención exacta en orden forense (sin destruir evidencia):** (1) desactivar Access Keys y borrar `LoginProfile` de `svc-monitoring`, (2) desadjuntar `AdministratorAccess` + adjuntar `DenyAll`, (3) revocar sesiones vía `aws:TokenIssueTime` y desregistrar la Task Definition `docker.io/attacker/exfil:latest`, (4) mover `i-0abc1234def56789` a SG de cuarentena sin terminarla (preservando RAM/EBS) y desasociar Instance Profile, (5) snapshots EBS + exportación de CloudTrail/GuardDuty con manifiesto SHA-256 al bucket WORM Object Lock `COMPLIANCE` — cada paso con su rollback explícito.
  - **Detección preventiva y visión ejecutiva:** Mostrar las 4 reglas Sigma YAML (incluyendo el bonus de `>100 s3:GetObject / 5 min`), el mapeo de 9 técnicas MITRE ATT&CK v14, y el **Resumen Ejecutivo para CEO** destacando el plazo legal perentorio de **15 días hábiles ante la SIC (Ley 1581)** y las 3 decisiones inmediatas.
  - **Cierre (`8:30–8:45`):** Resumir brevemente el uso responsable de IA (sección Reporte de IA en README) y agradecer la oportunidad.
