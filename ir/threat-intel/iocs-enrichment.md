# IOCs y Enriquecimiento de Threat Intelligence — Incidente FleetSec (T+02:00)

## 1. Inventario Completo de Indicadores de Compromiso (IOCs)

### 1.1 Indicadores de Red (IPs y Flujos)

| Tipo | Indicador | Rol en el Incidente | Evidencia en Línea de Tiempo |
|---|---|---|---|
| IPv4 Externa | `185.220.101.22` | Origen de acceso no autorizado a consola AWS y destino de exfiltración TCP/443 | `T+00:00` GuardDuty `ConsoleLoginSuccess.B`; `T+01:10` VPC Flow Logs `-> 185.220.101.22:443` |
| IPv4 Interna | `10.0.2.45` (puerto efímero `39201`) | Host comprometido en subred privada AWS que realiza exfiltración saliente de ~49 GB | `T+01:10` VPC Flow Logs `10.0.2.45:39201 -> 185.220.101.22:443` |
| Instancia EC2 | `i-0abc1234def56789` | Carga de trabajo comprometida ejecutando exfiltración encubierta por DNS | `T+01:50` GuardDuty `Trojan:EC2/DNSDataExfiltration` |

### 1.2 Identidades IAM y Recursos AWS Comprometidos

| Tipo | Indicador | Actividad Observada |
|---|---|---|
| Usuario IAM | `svc-monitoring` | Cuenta de servicio sobre la cual se creó perfil de consola (`iam:CreateLoginProfile` a `T+00:15`) y se adjuntó `arn:aws:iam::aws:policy/AdministratorAccess` (`T+00:22`). |
| Política IAM | `AdministratorAccess` | Escalación de privilegios completada sobre cuenta de servicio sin MFA ni boundaries. |
| Bucket S3 | `fleetpay-prod-drivers` | Extracción masiva de datos personales de conductores (Ley 1581): `387` llamadas `s3:GetObject` (`45.7 GB`). |
| Clave KMS (CMK) | `prod-data-key` | `12` operaciones `kms:Decrypt` (`T+00:58`) usadas para descifrar objetos S3 / secretos protegidos. |
| CloudTrail | Trail de producción | Intento de `cloudtrail:DeleteTrail` a `T+01:45` (**BLOQUEADO por SCP** — único control preventivo que resistió). |

### 1.3 Artefactos de Contenedores (Docker / ECS)

| Tipo | Indicador | Riesgo |
|---|---|---|
| Imagen Docker | `docker.io/attacker/exfil:latest` | Registrada en producción mediante `ecs:RegisterTaskDefinition` (`T+01:40`). Registro público no autorizado + tag mutable `:latest` + propósito probable de persistencia y exfiltración automatizada. |

### 1.4 Patrones de Comportamiento (Volumen, Velocidad y Horario)

| Dimensión | Métrica Observada | Análisis Forense |
|---|---|---|
| **Volumen S3** | `45.7 GB` (`387` objetos `s3:GetObject`) | Promedio de `~118 MB/objeto` consistente con dumps/exportaciones particionadas (Parquet/CSV/backups) de registros de conductores y telemetría. |
| **Velocidad S3** | `387 llamadas / 8 min` (`48.4 req/min`, `~5.71 GB/min`) | Patrón inequívocamente automatizado (CLI/SDK/script multihilo), imposible de atribuir a operación manual de `svc-monitoring`. |
| **Volumen y Velocidad Egress** | `~49 GB` en `38 min` por TCP/443 (`~21.5 MB/s` sostenidos) | Exfiltración masiva encapsulada en TLS/443 hacia nodo de salida Tor (`45.7 GB` S3 + overhead de empaquetado/cifrado + artefactos adicionales). |
| **Exfiltración Secundaria** | `Trojan:EC2/DNSDataExfiltration` (`T+01:50`) | Canal secundario encubierto vía consultas DNS (probable C2/beaconing o fuga de credenciales/llaves pequeñas tras detectar bloqueo SCP). |
| **Cadencia Temporal** | Secuencia completa de acceso -> persistencia -> escalación -> exfiltración -> backdoor ECS -> anti-forensics en **110 minutos** | Ejecución estructurada típica de playbook post-explotación; correlación directa con la alerta de Threat Intelligence recibida **48 horas antes** sobre credenciales AWS expuestas. |

---

## 2. Enriquecimiento Verificado de IPs (Consultas Reales — 2026-12-02)

### 2.1 `185.220.101.22` (IP Externa)

| Fuente | Resultado Verificado | Observación Analítica |
|---|---|---|
| **Geolocalización (IPinfo / RIPE RDAP)** | **Berlín, Alemania (`DE`)** · Lat/Lon `52.5244, 13.4105` · CP `10119` · `Europe/Berlin` | Bloque RIPE `185.220.101.0/27` (`185.220.101.0 - 185.220.101.31`), netname `ARTIKEL10`, `ASSIGNED PA`, estado `active`. |
| **rDNS / Hostname** | `berlin01.tor-exit.artikel10.org` | Nombre PTR explícito de nodo de salida Tor operado por Artikel10 e.V. |
| **ASN (Verificación Cruzada BGP/RIPE)** | **`AS60729` (`Stiftung Erneuerbare Freiheit`)** | **Nota forense clave:** La alerta GuardDuty reporta `AS 213151` (RDAP: `CHRISELSEN`) y el caché histórico de OTX muestra `AS208294`. En BGP/RIPE y Tor Onionoo en vivo al `2026-12-02`, el prefijo es anunciado por **`AS60729`**. Esta discrepancia demuestra por qué en IR se valida el ASN contra RIR/BGP autoritativo y no solo contra caché de alertas. |
| **Tor Project Consensus (Onionoo + `torbulkexitlist`)** | **Confirmado Tor Exit Node ACTIVO** · Nickname: `artikel10ber88` · Fingerprint: `6D43A91AFE734C5B3DC500953BC9CD2B2FA45200` · Flags: `Exit, Fast, Running, Stable, Valid` · `first_seen: 2024-01-01`, `last_seen: 2026-12-02 17:00 UTC` | Presencia confirmada en `https://check.torproject.org/torbulkexitlist`. El atacante oculta su IP real detrás de la red Tor. |
| **Shodan InternetDB (free tier)** | Puertos abiertos: `80, 443, 9001, 9002` · CPE: `cpe:/a:f5:nginx` · Tags: `tor`, `self-signed` · CVEs: `0` | Perfil estándar de relay/exit Tor (`ORPort/DirPort` + página informativa HTTPS). |
| **AbuseIPDB** | **100% Abuse Confidence Score (Crítico)** — miles de reportes comunitarios (ataques web, fuerza bruta, escaneo de puertos) | Alta tasa de abuso asociada a tráfico anonimizado que sale por este exit node. |
| **VirusTotal** | Marcada por múltiples motores de reputación/feeds como IP maliciosa/anonimizadora (Tor Exit Node) | Útil para enriquecer severidad en SIEM/SOAR, sin atribuir autoría al operador del relay. |
| **AlienVault OTX (consulta API pública)** | **50 pulsos activos** (ej.: `Webscanners 2018-02-09 thru 2026-12-01`, `Anonymization_Network | Dec 2, 2026 | Part 1/4`, `IOC Records Provided by @NextRayAI`) | Confirma presencia sostenida en feeds de escaneo y redes de anonimización. |
| **MISP** | Listada en `misp-warninglists` (`tor-exit-nodes`) y feeds OSINT de nodos de salida Tor | En MISP la *warninglist* alerta al analista de que es infraestructura compartida de anonimización: bloquear solo esta IP es **táctico** (el atacante rotará de nodo en segundos); la contención real exige revocar credenciales y restringir acceso a consola AWS por VPN/SSO corporativo. |

### 2.2 `10.0.2.45` (IP Interna)

- **Clasificación:** RFC 1918 (`10.0.0.0/8`), espacio privado no enrutable en Internet pública.
- **Correlación:** Pertenece a la VPC productiva de FleetSec y corresponde al origen del flujo saliente de `~49 GB` hacia `185.220.101.22:443`. Debe correlacionarse de inmediato vía `aws ec2 describe-network-interfaces --filters Name=addresses.private-ip-address,Values=10.0.2.45` para confirmar asociación con `i-0abc1234def56789` (o identificar un segundo host comprometido).
