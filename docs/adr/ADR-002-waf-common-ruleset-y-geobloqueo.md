# ADR-002: AWS WAFv2 CommonRuleSet (COUNT vs BLOCK) y Estrategia de Geo-Restricción / VPN

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Autor:** Nicolas Ceron (Ingeniería de Ciberseguridad — FleetSec S.A.S.)

## Contexto

FleetSec opera telemetría en tiempo real para +60,000 vehículos en Colombia, Perú y EE. UU. El WAFv2 desplegado tanto en **CloudFront (`CLOUDFRONT`)** como en **ALB (`REGIONAL`)** debe bloquear ataques OWASP sin interrumpir lotes legítimos de telemetría GPS ni bloquear clientes corporativos que operan detrás de VPNs internacionales.

## Decisión 1 — Justificación Regla por Regla de `AWSManagedRulesCommonRuleSet`

Se configura el grupo en modo **`BLOCK` por defecto** (`override_action = none`), aplicando excepciones quirúrgicas a **`COUNT`** únicamente donde el tráfico legítimo de telemetría genera falsos positivos demostrables:

| Sub-regla `AWSManagedRulesCommonRuleSet` | Modo Elegido | Justificación Técnica y Control Compensatorio |
|---|---|---|
| `EC2MetaDataSSRF_BODY`, `EC2MetaDataSSRF_QUERYARGUMENTS`, `EC2MetaDataSSRF_URIPATH`, `EC2MetaDataSSRF_COOKIE` | **BLOCK** | Mitiga directamente V-03 (SSRF hacia `169.254.169.254`). Ningún payload legítimo de FleetSec contiene la IP de metadatos AWS. |
| `GenericLFI_QUERYARGUMENTS`, `GenericLFI_URIPATH`, `GenericLFI_BODY` | **BLOCK** | Mitiga V-06 (Path Traversal `../`). Los nombres de reportes siguen regex estricto sin separadores de ruta. |
| `CrossSiteScripting_BODY`, `CrossSiteScripting_QUERYARGUMENTS`, `CrossSiteScripting_URIPATH` | **BLOCK** | La API consume JSON/XML estructurado de telemetría y nunca HTML enriquecido; riesgo de falso positivo mínimo. |
| `RestrictedExtensions_URIPATH`, `NoUserAgent_HEADER`, `UserAgent_BadBots_HEADER` | **BLOCK** | Los dispositivos telemáticos y clientes web envían `User-Agent` explícito; bloquea escáneres oportunistas automatizados. |
| `SizeRestrictions_BODY` | **COUNT** | **Justificación:** La regla bloquea cuerpos HTTP > 8 KB. Los lotes de telemetría GPS (batch sync de flotas) y cargas XML legítimas pueden alcanzar hasta 64 KB. **Compensación:** La aplicación impone límite estricto de `64 KB` en `app/security_utils.py` (HTTP 413) y el ALB/API Gateway limita tamaño total del payload. |
| `GenericRFI_BODY` | **COUNT** | **Justificación:** El endpoint `/api/v1/integrations/webhook-preview` recibe URLs `https://` legítimas dentro del cuerpo JSON, lo cual dispara falsos positivos de RFI genérico. **Compensación:** Validación estricta en `validate_outbound_url()` (solo HTTPS + allowlist explícita de dominios + bloqueo de IPs privadas/link-local vía resolución DNS). |

> **Reglas complementarias en BLOCK total:** `AWSManagedRulesSQLiRuleSet` (BLOCK) y `AWSManagedRulesKnownBadInputsRuleSet` (BLOCK) sin overrides, más Rate Limit personalizado de `1,000 req / 5 min` por IP acotado a `/api/v1/auth/` (HTTP 429).

## Decisión 2 — Geo-Restricción (`CO`, `PE`, `US`) — Impacto en Usuarios con VPN y Estrategia de Excepciones

### Impacto Operativo Identificado
- **Ejecutivos o administradores en viaje internacional** (ej. Europa/México) o **clientes corporativos con salidas VPN centralizadas** fuera de `CO/PE/US` (ej. egress en Brasil, Alemania o Países Bajos) recibirán `HTTP 403` del WAF.
- **Beneficio inmediato:** Elimina en el borde (>99%) el ruido de escaneo automatizado y bloquea nodos de salida Tor europeos como `185.220.101.22` (Alemania) utilizados en el breach `T+00:00`.

### Estrategia Formal de Excepciones (3 Niveles)
1. **Nivel 1 — IP Set Corporativo (`aws_wafv2_ip_set.vpn_exceptions_*`):** Las empresas cliente con VPN dedicada estática solicitan alta de su CIDR `/32` o `/29` mediante ticket aprobado por Ciberseguridad. La regla WAF evalúa `NOT GeoMatch(CO,PE,US) AND NOT IPSet(vpn_exceptions)`, eximiendo exclusivamente los egresos aprobados.
2. **Nivel 2 — Autenticación Mutua / Header Firmado para Integraciones B2B:** Para clientes en roaming global sin IP fija, migración hacia subdominio dedicado con mTLS (CloudFront/ALB) o API Keys por cliente validadas en API Gateway.
3. **Nivel 3 — Monitoreo y Revisión Trimestral:** Los bloqueos `403` por geo-restricción se envían a CloudWatch Logs (`aws-waf-logs-fleetsec-*`); los CIDRs en `vpn_exceptions` tienen TTL máximo de 90 días sujetos a recertificación.
