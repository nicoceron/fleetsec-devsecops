# Análisis de Causa Raíz (RCA) — Brecha de Seguridad FleetSec S.A.S.

**Incidente:** `INC-2026-1202-001`  
**Ventana observada:** `T+00:00` a `T+02:00` UTC (detección y escalamiento a las 2 horas del inicio)  
**Severidad:** **CRÍTICA (P0)** — Exfiltración confirmada de `45.7 GB` de datos S3 (`fleetpay-prod-drivers`) + `~49 GB` de tráfico saliente + compromiso de instancia EC2 (`i-0abc1234def56789`).

---

## 1. Vector Inicial (Hipótesis Justificada)

**Hipótesis principal (confianza ALTA — 85%):** **Compromiso previo de credenciales estáticas AWS sin MFA** (relacionado directamente con la alerta de *threat intelligence* recibida hace **48 horas** sobre credenciales AWS posiblemente comprometidas que no fueron revocadas a tiempo).

**Evidencia que sustenta la hipótesis:**
1. **Correlación temporal de 48 horas:** El proveedor de threat intelligence notificó exposición potencial de credenciales AWS 48 horas antes del breach. Sin un programa de seguridad maduro ni rotación automatizada, esas credenciales permanecieron activas.
2. **Ingreso directo por consola desde Tor (`T+00:00`):** `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` desde `185.220.101.22` confirma autenticación exitosa sin bloqueo por MFA ni restricción geográfica/VPN.
3. **Abuso inmediato de permisos IAM excesivos (`T+00:15`–`T+00:22`):** La identidad inicial ya contaba con permisos IAM de escritura (`iam:CreateLoginProfile`, `iam:AttachUserPolicy`) que le permitieron convertir la cuenta de servicio `svc-monitoring` en un administrador interactivo persistente.

**Hipótesis secundaria (confianza MEDIA — 15%):** Credenciales filtradas en un repositorio Git o imagen/configuración expuesta (similar a V-10 CWE-798) que posteriormente aparecieron en el feed del proveedor de threat intelligence; o compromiso inicial de la instancia EC2 `i-0abc1234def56789` (vía vulnerabilidad web como SSRF/IMDSv1) que permitió robar credenciales y pivotar. La investigación forense de los snapshots EBS y del historial Git confirmará el punto exacto de fuga.

---

## 2. Ruta Completa del Ataque (Attack Path Cronológico)

```
[T-48:00] Threat Intel alerta posible exposición de credenciales AWS (sin acción preventiva ejecutada)
    │
    ▼
[T+00:00] Acceso Inicial — Login exitoso a Consola AWS desde nodo Tor 185.220.101.22 (sin MFA / sin IP allowlist)
    │
    ▼
[T+00:15] Persistencia — iam:CreateLoginProfile sobre cuenta de servicio `svc-monitoring`
    │
    ▼
[T+00:22] Escalación de Privilegios — iam:AttachUserPolicy(AdministratorAccess) sobre `svc-monitoring`
    │
    ▼
[T+00:35] Recolección Masiva — 387 × s3:GetObject en 8 min sobre `fleetpay-prod-drivers` (45.7 GB descargados)
    │
    ▼
[T+00:58] Acceso Criptográfico — 12 × kms:Decrypt sobre CMK `prod-data-key` (política KMS demasiado permisiva)
    │
    ▼
[T+01:10] Exfiltración Primaria — VPC Flow Logs: 10.0.2.45:39201 -> 185.220.101.22:443 (38 min, ~49 GB salientes)
    │
    ▼
[T+01:40] Persistencia en Cómputo — ecs:RegisterTaskDefinition con `docker.io/attacker/exfil:latest` en prod
    │
    ▼
[T+01:45] Intento Anti-Forensics — cloudtrail:DeleteTrail -> BLOQUEADO POR SCP (evidencia intacta)
    │
    ▼
[T+01:50] Exfiltración Secundaria — GuardDuty: Trojan:EC2/DNSDataExfiltration en `i-0abc1234def56789`
    │
    ▼
[T+02:00] Recepción de Alerta — Activación de contención IR (2 horas de dwell time activo)
```

---

## 3. Análisis de Fallas en los Controles Existentes

| Capa | Qué Falló | Impacto Directo | Qué SÍ Funcionó |
|---|---|---|---|
| **Gestión de Alertas TI (Proceso)** | Alerta crítica de credenciales comprometidas recibida 48 h antes no activó un playbook de rotación de emergencia. | Ventana de 48 horas con credenciales válidas expuestas. | — |
| **IAM y Autenticación** | Usuarios IAM con credenciales estáticas, sin MFA obligatorio, sin Permission Boundaries, y cuenta de servicio `svc-monitoring` modificable para obtener consola y `AdministratorAccess`. | Escalación total a administrador en 22 minutos. | — |
| **Protección de Datos (S3 + KMS)** | La política de `prod-data-key` y del bucket `fleetpay-prod-drivers` delegaba confianza total a IAM (`arn:aws:iam::ACCOUNT:root` sin restricciones `aws:PrincipalArn` / `aws:SourceVpce`). Al escalar a admin, el atacante pudo leer y descifrar `45.7 GB`. | Exposición masiva de PII de conductores (Ley 1581). | — |
| **Seguridad de Red (Egress & DNS)** | Subred de producción permitía tráfico saliente irrestricto por TCP/443 hacia nodos Tor (`185.220.101.22`) y consultas DNS sin inspección (Route 53 DNS Firewall ausente). | Extracción de `~49 GB` en 38 min + túnel DNS en EC2. | — |
| **Gobierno de Contenedores (ECS)** | No existía restricción IAM/SCP que limitara `ecs:RegisterTaskDefinition` al registro privado ECR ni bloqueo de tags `:latest`. | Registro de imagen maliciosa externa en producción. | — |
| **Detección y Respuesta (SOC)** | Tiempo de respuesta de 2 horas desde el primer hallazgo de GuardDuty (`T+00:00`) hasta la atención humana (`T+02:00`), sin automatización de respuesta (SOAR) ni alerta en tiempo real de `AttachUserPolicy`. | El atacante completó recolección y exfiltración antes de la contención. | **SCP en AWS Organizations bloqueó `cloudtrail:DeleteTrail` a `T+01:45`**, preservando trazabilidad forense íntegra; GuardDuty y VPC Flow Logs registraron la cadena completa. |
