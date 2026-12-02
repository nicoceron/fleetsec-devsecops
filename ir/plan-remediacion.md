# Plan de Remediación Post-Incidente — FleetSec S.A.S.

Plan estructurado por prioridad de riesgo (P1/P2/P3) para erradicar la causa raíz del incidente `INC-2026-1202-001`, cumplir con la notificación **Ley 1581 (SIC)** y acelerar la madurez hacia **ISO 27001:2022** y **CIS AWS Foundations v1.4**.

---

## Prioridad P1 — Contención Total, Erradicación y Cumplimiento Inmediato (0 a 72 horas)

| ID | Acción de Remediación | Esfuerzo Estimado | Área Responsable | Criterio de Cierre |
|---|---|---|---|---|
| **P1-01** | Rotación total del 100% de Access Keys IAM, contraseñas de consola, secretos de BD (`fleetpay`) y llaves de API; eliminación definitiva de `svc-monitoring` tras migración a IAM Role temporal. | 8 horas (1 día) | Ciberseguridad + Cloud/DevOps | 0 claves estáticas previas al incidente activas en `IAM Credential Report`. |
| **P1-02** | Reconstrucción limpia de instancia `i-0abc1234def56789` desde AMI dorada (tras confirmar snapshots forenses) y auditoría del clúster ECS verificando 0 tareas/imágenes ajenas a ECR privado. | 6 horas | Cloud/DevOps + Ciberseguridad | Instancia comprometida aislada/retirada; 100% tareas ECS corriendo desde ECR con digest pinneado. |
| **P1-03** | Inventario forense de los 387 objetos descargados de `fleetpay-prod-drivers` y radicación de reporte oficial ante la **SIC (RNBD — Ley 1581)** antes de 15 días hábiles. | 16 horas (2 días) | Legal / DPO + Ciberseguridad + Data | Expediente forense con cadena de custodia SHA-256 + radicado SIC confirmado. |
| **P1-04** | Carga inmediata del GuardDuty Threat Intel Set (`185.220.101.22`), activación de SNS/PagerDuty 24/7 para alertas GuardDuty HIGH+ y alarmas CloudTrail (`AttachUserPolicy`, `CreateLoginProfile`, `DeleteTrail`). | 4 horas | Ciberseguridad (SecOps) | Alertas de prueba entregadas en < 2 min a guardia on-call. |
| **P1-05** | Despliegue de SCPs de emergencia en AWS Organizations: bloquear acceso a consola sin MFA, prohibir `iam:CreateLoginProfile` en cuentas `svc-*`, restringir `ecs:RegisterTaskDefinition` solo a ECR privado. | 6 horas | Cloud/DevOps + Ciberseguridad | Pruebas negativas verificando `AccessDenied` por SCP. |

---

## Prioridad P2 — Hardening Arquitectónico y Automatización DevSecOps (1 a 4 semanas)

| ID | Acción de Remediación | Esfuerzo Estimado | Área Responsable | Criterio de Cierre |
|---|---|---|---|---|
| **P2-01** | Desplegar el módulo Terraform `modules/security-baseline` en producción: VPC 3 capas, NACLs restrictivos en datos, KMS CMK por servicio con políticas estrictas, S3 Object Lock COMPLIANCE, RDS Multi-AZ privado con `ssl=1` y rotación Secrets Manager cada 30 días. | 10 días-persona | Cloud/DevOps + Ciberseguridad | `terraform apply` exitoso + Security Hub score >= 80% en FSBP y CIS v1.4. |
| **P2-02** | Migrar 100% de accesos humanos a **AWS IAM Identity Center (SSO)** con MFA phishing-resistant (FIDO2/WebAuthn) y sesiones temporales máximo 4 horas; eliminar usuarios IAM locales. | 5 días-persona | Ciberseguridad + IT/Infraestructura | 0 usuarios IAM con contraseña de consola en cuentas productivas. |
| **P2-03** | Activar **Route 53 Resolver DNS Firewall** + **AWS Network Firewall** (egress allowlist estricta bloqueando nodos Tor y tráfico saliente masivo no autorizado) + WAFv2 en CloudFront y ALB. | 5 días-persona | Cloud/DevOps + Ciberseguridad | Bloqueo verificado de tráfico a exit nodes Tor y exfiltración DNS en pruebas controladas. |
| **P2-04** | Integrar el pipeline DevSecOps en GitHub Actions (`devsecops.yml`) en el 100% de repositorios críticos (Gitleaks pre-commit + CI, Semgrep con reglas custom, Trivy SCA/Image, Checkov IaC, OWASP ZAP DAST autenticado y flujo break-glass). | 7 días-persona | Ingeniería de Software + Ciberseguridad | Branch protection activo exigiendo status checks verdes en `main`. |
| **P2-05** | Implementar las 4 reglas Sigma (incluyendo `S3 bulk GetObject >100/5m` y `AttachUserPolicy` fuera de horario) en el SIEM corporativo y crear respuesta automática SOAR (aislamiento de IAM/EC2 en < 60 segundos). | 5 días-persona | Ciberseguridad (SOC) | Reglas validadas con simulación controlada (purple team) y MTTR < 5 min. |

---

## Prioridad P3 — Madurez de Programa, Gobierno e ISO 27001:2022 (1 a 3 meses)

| ID | Acción de Remediación | Esfuerzo Estimado | Área Responsable | Criterio de Cierre |
|---|---|---|---|---|
| **P3-01** | Segmentación multi-cuenta con AWS Organizations (cuentas separadas: `Management`, `Security-Tooling`, `Log-Archive` inmutable, `Prod`, `Staging`, `Dev`) aislando el radio de explosión. | 15 días-persona | Cloud/DevOps + Arquitectura + Ciberseguridad | Cargas productivas y logs forenses aislados en cuentas independientes. |
| **P3-02** | Programa formal de Threat Intelligence + monitoreo continuo de credenciales filtradas en dark web/GitHub con SLA de revocación automática < 15 minutos. | 5 días-persona | Ciberseguridad | Integración webhook de feed TI -> ticket P0 + revocación automática. |
| **P3-03** | Cierre de brechas de controles Anexo A de **ISO 27001:2022** (A.5.24–A.5.28 Gestión de Incidentes, A.8.15 Logging, A.8.25 SDLC Seguro) + simulacro trimestral *Tabletop Exercise* con Comité Directivo y Legal. | 12 días-persona | Ciberseguridad + Legal/Compliance + Gerencia | Auditoría interna pre-certificación sin No Conformidades Mayores. |
| **P3-04** | Programa de capacitación en desarrollo seguro (OWASP Top 10, manejo de PII Ley 1581, uso seguro de asistentes de IA) y pentesting semestral independiente sobre APIs de telemetría. | 6 días-persona (continuo) | Ciberseguridad + Talento Humano + Ingeniería | >= 95% de desarrolladores certificados internamente y reporte VAPT externo semestral. |
