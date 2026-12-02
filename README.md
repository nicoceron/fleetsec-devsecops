# FleetSec S.A.S. — Programa DevSecOps, Hardening AWS IaC, VAPT y Respuesta a Incidentes

> **Prueba Técnica — Ingeniero de Ciberseguridad** (Finanzauto / Simon Movilidad · Quantum Data Processing de Colombia S.A.S.)  
> **Candidato:** Santiago Nicolás Cerón Dimaté (`nicolasceron.d@gmail.com`)  
> **Escenario:** FleetSec S.A.S. (+60,000 vehículos de telemetría · cumplimiento **Ley 1581 de 2012** e **ISO 27001:2022** en curso)

---

## Video de Sustentación (YouTube No Listado — Cámara Activa)

- **Enlace al video:** `[PENDIENTE: insertar URL de YouTube No Listado tras grabación con cámara activa]`
- **Guión estructurado (8:45 min):** [`docs/video-guion-sustentacion.md`](docs/video-guion-sustentacion.md)

---

## Índice de Entregables

| Entregable | Ubicación en el Repositorio | Estado de Verificación |
|---|---|---|
| **01 — Pipeline DevSecOps (GitHub Actions)** | [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml), [`.github/workflows/break-glass-audit.yml`](.github/workflows/break-glass-audit.yml), [`.github/CODEOWNERS`](.github/CODEOWNERS), [`.semgrep/`](.semgrep/), [`.gitleaks.toml`](.gitleaks.toml), [`dast/`](dast/) | Activo en GitHub Actions (`<= 15 min`), SBOM CycloneDX JSON, 3 reglas Semgrep custom, ZAP DAST Bearer JWT >= 80% OpenAPI |
| **02 — Análisis VAPT y Remediación (12/10)** | [`reports/VAPT_Report_FleetSec.pdf`](reports/VAPT_Report_FleetSec.pdf), [`app/`](app/), [`tests/`](tests/) | 10 hallazgos base + 2 bonus documentados; **10/12 controles verificados** (supera `>= 8/10`) + 2 residuales transparentados (V-03 parcial, V-10 demo bootstrap) · **18/18 pruebas `pytest` aprobadas** |
| **03 — Hardening AWS IaC (Terraform)** | [`modules/security-baseline/`](modules/security-baseline/), [`terraform/environments/prod/`](terraform/environments/prod/), [`terraform/outputs/`](terraform/outputs/) | `terraform validate` válido · `terraform plan` **126 recursos / 0 errores** · Checkov **252 PASS / 0 FAIL** |
| **04 — Detección de Amenazas e IR** | [`ir/threat-intel/`](ir/threat-intel/), [`ir/sigma/`](ir/sigma/), [`ir/playbook-contencion.md`](ir/playbook-contencion.md), [`ir/mitre-attack-mapping.md`](ir/mitre-attack-mapping.md), [`ir/rca.md`](ir/rca.md), [`reports/Resumen_Ejecutivo_CEO_Breach.pdf`](reports/Resumen_Ejecutivo_CEO_Breach.pdf), [`ir/plan-remediacion.md`](ir/plan-remediacion.md) | IOC `185.220.101.22` enriquecido en vivo · 4 reglas Sigma YAML válidas · Playbook AWS CLI + rollback · 9 técnicas ATT&CK v14 |
| **05 — Documentación y Bonus** | [`README.md`](README.md), [`docs/adr/`](docs/adr/), [`docker-compose.yml`](docker-compose.yml) | Commits atómicos Conventional Commits · 4 ADRs · Entorno completo en 1 comando (`docker compose up --build`) |

---

## 1. Instrucciones de Setup (Un Comando)

### Requisitos Previos
- Docker Engine / Docker Desktop con Compose v2
- Python 3.12+ (para ejecutar pruebas locales) y Terraform `>= 1.6` (para validar IaC)

### Levantar el Entorno Completo de Demostración (Bonus `docker-compose`)
```bash
git clone https://github.com/nicoceron/fleetsec-devsecops.git
cd fleetsec-devsecops
cp .env.example .env
docker compose up -d --build
```

Servicios disponibles en loopback local:
- **API FleetSec Endurecida (FastAPI + OpenAPI 3.1):** `http://127.0.0.1:8000/docs` · Health: `http://127.0.0.1:8000/api/v1/health`
- **Objetivo VAPT Aislado (OWASP Juice Shop v20.5.0):** `http://127.0.0.1:3000`

### Ejecutar Pruebas de Seguridad Locales (`V-01` a `V-12` + PII Ley 1581)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r app/requirements.txt pytest==9.2.0 httpx==0.29.0 pyyaml==6.0.4
PYTHONPATH=. pytest -v
```

### Validar Infraestructura AWS (Terraform + Checkov sin cuenta AWS real)
```bash
cd terraform/environments/prod
terraform init -input=false
terraform validate
terraform plan -input=false
```

### Activar Pre-Commit Hook de Gitleaks
```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

---

## 2. Arquitectura de Seguridad — Estado Actual vs. Estado Objetivo

```mermaid
flowchart TB
    subgraph BEFORE["Estado Actual — Post-Breach (Riesgo CRÍTICO)"]
        direction LR
        B_ATK["Actor Externo / Tor<br/>185.220.101.22"] -->|"Sin MFA ni Geo-bloqueo"| B_IAM["Usuario IAM Estático<br/>svc-monitoring + Admin"]
        B_IAM -->|"s3:GetObject x387<br/>45.7 GB"| B_S3["S3 fleetpay-prod-drivers<br/>KMS laxo"]
        B_EC2["EC2 i-0abc1234def56789<br/>Egress irrestricto + DNS"] -->|"~49 GB TCP/443 + DNS"| B_ATK
        B_CI["Repo sin SAST/SCA/Gitleaks<br/>Imagen :latest"] --> B_ECS["ECS Prod<br/>Sin restricción de registro"]
    end

    subgraph TARGET["Estado Objetivo — Arquitectura Endurecida FleetSec (Riesgo BAJO)"]
        direction TB
        T_EDGE["CloudFront + WAFv2 Edge<br/>Geo CO/PE/US + VPN IPSet<br/>SQLi/KnownBad/Common + 1000 req/5m Auth"]
        T_ALB["Public Subnets (2+ AZs)<br/>ALB + WAFv2 Regional<br/>Solo 80->443 y 443"]
        T_APP["Private App Subnets (2+ AZs)<br/>ECS Fargate Hardened API<br/>IAM Role mínimo + Imagen SHA-256 + Secrets Manager 30d"]
        T_DATA["Isolated Data Subnets (2+ AZs)<br/>RDS PostgreSQL Multi-AZ Privado<br/>NACL 5432 + ssl=1 + CMK rds"]
        T_S3["S3 Telemetry (SSE-KMS CMK s3, Glacier 180d)<br/>+ S3 Security Logs (Object Lock COMPLIANCE)"]
        T_SEC["Gobierno y Monitoreo Continuo<br/>IAM Identity Center SSO + SCPs + CloudTrail Multi-Region (4 Alarmas)<br/>AWS Config (7 Reglas) + GuardDuty (S3/Malware/ThreatIntelSet -> SNS HIGH+)<br/>Security Hub (FSBP + CIS v1.4 >= 80%) + 4 Reglas Sigma SIEM"]

        T_EDGE --> T_ALB --> T_APP --> T_DATA
        T_APP --> T_S3
        T_APP -.-> T_SEC
        T_DATA -.-> T_SEC
        T_S3 -.-> T_SEC
    end

    BEFORE ==>|"Programa DevSecOps + Terraform Baseline + IR"| TARGET
```

---

## 3. Matriz de Cumplimiento — CIS AWS v1.4 · ISO 27001:2022 · Ley 1581

| # | Control Implementado en `modules/security-baseline` | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 (CO) | Estado | Evidencia / Recurso |
|---|---|---|---|---|---|---|
| 01 | Sin claves activas de Root + MFA Root verificado | 1.4, 1.5 | A.5.15, A.8.5 | Art. 17(d) | **PASS** | `aws_config_config_rule.baseline["root-account-mfa-enabled"]`, `iam-root-access-key-check`, Alarma `root_login` |
| 02 | Política de contraseñas IAM (14 chars, 90d, historial 24) | 1.8, 1.9 | A.5.17 | Art. 17(d) | **PASS** | `aws_iam_account_password_policy.strict` + Config `IAM_PASSWORD_POLICY` |
| 03 | Roles ECS con mínimo privilegio (sin `AdministratorAccess` ni `*`) | 1.16, 1.22 | A.5.15, A.8.2 | Art. 4(g) | **PASS** | `aws_iam_role_policy.ecs_telemetry_least_privilege`, `ecs_task_execution_least_privilege` |
| 04 | S3 Block Public Access a nivel de cuenta y buckets + TLS obligatorio | 2.1.2, 2.1.5 | A.8.20, A.8.24 | Art. 4(g), 17(d) | **PASS** | `aws_s3_account_public_access_block.account` + `EnforceTLSOnly` + Config `S3_BUCKET_PUBLIC_READ_PROHIBITED` |
| 05 | Cifrado SSE-KMS con CMKs dedicadas por servicio (rotación anual, sin `Principal *`) | 2.1.1, 3.7 | A.8.24 | Art. 4(g), 17(d) | **PASS** | `aws_kms_key.service["rds"|"s3"|"ecs"|"monitoring"]` (`enable_key_rotation=true`) |
| 06 | Logs inmutables WORM con S3 Object Lock `COMPLIANCE` y Glacier 180d | 3.6 | A.8.15, A.5.28 | Art. 17(k), Cir. 002 SIC | **PASS** | `aws_s3_bucket_object_lock_configuration.security_logs` (`COMPLIANCE`, 365d) |
| 07 | RDS PostgreSQL Multi-AZ privado, cifrado CMK, `rds.force_ssl=1`, `log_connections=1`, backups 7d | 2.3.1, 2.3.2 | A.8.13, A.8.24 | Art. 4(g), 17(d) | **PASS** | `aws_db_instance.fleetpay` + `aws_db_parameter_group.postgres_hardened` |
| 08 | Rotación automática de credenciales RDS cada 30 días en Secrets Manager | 1.12 | A.5.17, A.8.24 | Art. 17(d) | **PASS** | `aws_secretsmanager_secret_rotation.rds_credentials` (`automatically_after_days=30`) |
| 09 | VPC 3 capas Multi-AZ + NACLs restrictivos en datos + SG sin `0.0.0.0/0` en 22/3389 | 5.1, 5.2, 5.3, 5.4 | A.8.20, A.8.22 | Art. 17(d) | **PASS** | `vpc.tf` + Checkov **252 PASS / 0 FAIL** (`CKV_AWS_24`, `CKV_AWS_25`) |
| 10 | VPC Flow Logs duales (S3 + CloudWatch Logs KMS) | 3.9 | A.8.15, A.8.16 | Art. 17(d) | **PASS** | `aws_flow_log.to_cloudwatch` + `aws_flow_log.to_s3` |
| 11 | CloudTrail Multi-Region + validación de logs + 4 alarmas CIS (Root, IAM, SG, KMS) | 3.1, 3.2, 4.3, 4.4, 4.7, 4.10 | A.8.15, A.8.16 | Art. 17(k) | **PASS** | `aws_cloudtrail.org_audit` + `aws_cloudwatch_metric_alarm.security` |
| 12 | GuardDuty con S3 Protection, Malware Protection, ThreatIntelSet y SNS HIGH+ | 3.x (FSBP GuardDuty.1) | A.5.7, A.8.16 | Art. 17(k) | **PASS** | `aws_guardduty_detector.main` + `aws_guardduty_detector_feature` + EventBridge `severity>=7` |
| 13 | Security Hub habilitado con estándares FSBP y CIS AWS v1.4 (objetivo >= 80%) | FSBP / CIS v1.4 | A.5.36 | Art. 17(d) | **PASS** | `aws_securityhub_standards_subscription.fsbp` & `.cis_v1_4` |
| 14 | WAFv2 en CloudFront y ALB (SQLi, KnownBad, Common, Rate Limit Auth, Geo CO/PE/US) | FSBP WAF.2/WAF.10 | A.8.20, A.8.26 | Art. 17(d) | **PASS** | `waf.tf` + logging CloudWatch + `ADR-002` |
| 15 | Redacción obligatoria de PII en todos los niveles de log de aplicación | N/A (AppSec) | A.8.15, A.5.34 | Art. 4(g), 17(d) | **PASS** | `app/logging_sanitizer.py` + `tests/test_pii_sanitizer.py` |
| 16 | Replicación cross-region S3 (DR multirregión) | N/A (DR) | A.8.14 | Art. 17(d) | **N/A** | Fuera de alcance baseline single-region; planificado en fase P3 (`ir/plan-remediacion.md`) |

---

## 4. Decisiones de Arquitectura (ADRs)

- **[ADR-001](docs/adr/ADR-001-stack-y-aislamiento-lab.md):** Selección de stack Python 3.12 / FastAPI y aislamiento del objetivo vulnerable (OWASP Juice Shop v20.5.0) respecto al código productivo `app/`.
- **[ADR-002](docs/adr/ADR-002-waf-common-ruleset-y-geobloqueo.md):** Justificación regla por regla (`COUNT` vs `BLOCK`) de `AWSManagedRulesCommonRuleSet` e impacto/estrategia de excepciones para usuarios detrás de VPN ante el geo-bloqueo `CO/PE/US`.
- **[ADR-003](docs/adr/ADR-003-break-glass-y-optimizacion-pipeline.md):** Procedimiento formal de *break-glass* (2 aprobadores CODEOWNERS + Issue CRITICAL automático + bitácora auditada en Git) y optimizaciones del pipeline CI para mantener ejecución total `<= 15 minutos`.
- **[ADR-004](docs/adr/ADR-004-kms-multi-cmk-y-evidencia-worm.md):** Separación criptográfica con 4 CMKs KMS dedicadas sin `Principal *` y preservación forense inmutable WORM (S3 Object Lock `COMPLIANCE`).

---

## 5. Reporte de IA — Obligatorio

### 9. Herramientas y tareas específicas donde se aplicó IA
- **Asistente de código LLM (Gemini / Antigravity en T3 Code):**
  1. **Scaffolding de la API endurecida (`app/`) y suite de regresión (`tests/`):** Generación inicial de endpoints FastAPI, esquemas Pydantic v2 (`extra="forbid"`), utilidades de validación SSRF/XXE/Path Traversal y pruebas unitarias parametrizadas.
  2. **Generación de módulos Terraform (`modules/security-baseline/*.tf`):** Estructuración de los 126 recursos AWS (VPC 3 capas, 4 CMKs KMS, RDS Multi-AZ, CloudTrail con 4 filtros CIS, AWS Config, GuardDuty, Security Hub y WAFv2 ALB + CloudFront).
  3. **Reglas de detección y scripts de quality gate:** Redacción de las 3 reglas custom Semgrep (`.semgrep/rules/`), las 4 reglas Sigma YAML (`ir/sigma/`), los evaluadores Python de gates (`check_semgrep_gate.py`, `check_trivy_gate.py`, `evaluate_zap_report.py`) y la maquetación HTML->PDF de los reportes ejecutivos.
- **Verificación determinista externa (NO delegada a IA):** Toda afirmación de seguridad se validó contra herramientas reales en vivo: `pytest`, `terraform validate/plan`, `Checkov 3.2.400`, `Gitleaks`, `Semgrep`, `Trivy`, `OWASP ZAP` y consultas en vivo de threat intelligence (`RIPE RDAP`, `IPinfo`, `Shodan InternetDB`, `Tor Onionoo`, `AlienVault OTX`).

### 10. Alucinación o error de seguridad generado por la IA y cómo mi criterio lo detectó y corrigió
Durante la implementación se detectaron y corrigieron **tres errores concretos** generados en los primeros borradores de la IA:
1. **Error de ordenamiento en el sanitizador PII (`app/logging_sanitizer.py`) — V-08 / Ley 1581:** La IA encadenó expresiones regulares donde la regla genérica `key=value` se ejecutaba después de la redacción específica de teléfono (`[REDACTED-PHONE]`), sobrescribiendo parcialmente el token redactado y produciendo salida corrupta (`phone=[REDACTED-PII]]`). Lo detecté al ejecutar pruebas parametrizadas sobre los 5 niveles de log (`DEBUG`..`CRITICAL`) y lo corregí añadiendo un *negative lookahead* `(?!\[REDACTED-)` que preserva los marcadores ya redactados.
2. **Omisiones de hardening IaC detectadas por validación determinista:** El primer borrador Terraform omitió la configuración de logging para el WAFv2 de CloudFront (`CKV2_AWS_31`), la integración SNS en CloudTrail (`CKV_AWS_252`) y usó `subnet_ids` inline en el NACL en lugar de `aws_network_acl_association`. Al correr Checkov en modo estricto se detectaron y remediaron, llevando el resultado a **252 PASS / 0 FAIL**.
3. **Verificación de ASN en Threat Intel (`185.220.101.22`):** En lugar de aceptar acríticamente el ASN mencionado en el texto del incidente (`AS 213151`), validé el indicador en vivo contra RIPE RDAP, IPinfo y Tor Onionoo, descubriendo que actualmente es anunciado por **`AS60729` (Stiftung Erneuerbare Freiheit)** (relay Tor `artikel10ber88`) — evidencia clave para evitar reglas de bloqueo basadas en un ASN desactualizado.

### 11. Qué tareas de ciberseguridad no delegaría a IA sin supervisión y por qué
No delegaría sin supervisión humana: **(1) Acciones destructivas o de contención en producción** (revocar accesos globales, aislar instancias críticas o modificar SCPs), porque una alucinación o falso positivo puede provocar indisponibilidad masiva en los +60,000 vehículos monitoreados. **(2) Aprobación de excepciones de seguridad (*break-glass*), supresiones SAST/IaC y políticas IAM/KMS productivas**, ya que un wildcard o permiso mal acotado introduce escalación de privilegios silenciosa y el riesgo legal recae sobre un responsable humano. **(3) Clasificación regulatoria y notificaciones legales ante la SIC (Ley 1581)** o comunicaciones al CEO/clientes durante una brecha, porque exigen validación jurídica, contexto de negocio y responsabilidad fiduciaria que un modelo probabilístico no puede asumir. *(114 palabras)*

---

## 6. Desafíos y Próximos Pasos

### Desafíos Identificados
1. **Fricción operativa del geo-bloqueo y reglas WAF estrictas:** Los dispositivos de telemetría envían lotes JSON/XML que superan los 8 KB por defecto de `SizeRestrictions_BODY`, y clientes corporativos en roaming usan VPNs fuera de `CO/PE/US`. Se mitigó desde el diseño con overrides `COUNT` compensados en aplicación (`ADR-002`) e `IPSet` formal de excepciones.
2. **Equilibrio entre profundidad DAST y tiempo de CI (`<= 15 min`):** Un escaneo activo completo de OWASP ZAP con spider tradicional puede superar 20 minutos. Importar `/openapi.json` directamente con Bearer JWT y paralelizar los stages redujo el pipeline completo a ~4–6 minutos manteniendo `>= 80%` de cobertura real.
3. **Cobertura multi-cuenta y multi-región en AWS:** El módulo `modules/security-baseline` blinda una cuenta/región base; detener ataques de persistencia multirregión y aislar logs forenses del administrador productivo requiere separación física en AWS Organizations.

### Próximos Pasos (Roadmap 30 / 60 / 90 días)
- **30 días:** Desplegar `modules/security-baseline` en cuenta productiva, activar AWS IAM Identity Center (SSO + FIDO2), cargar `guardduty-threat-intel-set.txt` y activar **Route 53 Resolver DNS Firewall** para cortar túneles DNS como `Trojan:EC2/DNSDataExfiltration`.
- **60 días:** Integrar automatización SOAR (EventBridge -> Lambda) para cuarentena automática de instancias ante hallazgos GuardDuty `CRITICAL` en `< 60 segundos` y firmar imágenes ECR con **Cosign / AWS Signer**.
- **90 días:** Migrar a arquitectura multi-cuenta (AWS Control Tower: `Log-Archive`, `Security-Tooling`, `Prod`, `Staging`), habilitar replicación cross-region S3 para DR y completar auditoría interna de pre-certificación **ISO 27001:2022**.
