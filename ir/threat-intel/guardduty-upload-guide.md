# Carga de Threat Intel Set en Amazon GuardDuty (AWS CLI y Terraform)

El archivo [`guardduty-threat-intel-set.txt`](./guardduty-threat-intel-set.txt) sigue el formato oficial `TXT` requerido por Amazon GuardDuty (una dirección IPv4/CIDR por línea, sin encabezados ni comentarios).

## Opción 1 — Carga inmediata vía AWS CLI (Respuesta a Incidentes)

```bash
export AWS_REGION="us-east-1"
export SEC_LOGS_BUCKET="fleetsec-prod-security-logs-111122223333"
export DETECTOR_ID="$(aws guardduty list-detectors --region "$AWS_REGION" --query 'DetectorIds[0]' --output text)"

# 1. Subir la lista al bucket S3 seguro (cifrado SSE-KMS)
aws s3 cp ir/threat-intel/guardduty-threat-intel-set.txt \
  "s3://${SEC_LOGS_BUCKET}/threat-intel/guardduty-threat-intel-set.txt" \
  --sse aws:kms \
  --region "$AWS_REGION"

# 2. Registrar y activar el ThreatIntelSet en GuardDuty
aws guardduty create-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --name "fleetsec-prod-threat-intel-set" \
  --format TXT \
  --location "https://s3.amazonaws.com/${SEC_LOGS_BUCKET}/threat-intel/guardduty-threat-intel-set.txt" \
  --activate \
  --region "$AWS_REGION"

# 3. Verificar estado ACTIVE
aws guardduty list-threat-intel-sets \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION"
```

> **Operación continua (actualizaciones):** Cuando el equipo SOC incorpore nuevos IOCs, subir la nueva versión al mismo objeto S3 y ejecutar `aws guardduty update-threat-intel-set --detector-id "$DETECTOR_ID" --threat-intel-set-id <SET_ID> --location ... --activate`.

## Opción 2 — Gestión declarativa vía Terraform (IaC)

El módulo [`modules/security-baseline/monitoring.tf`](../../modules/security-baseline/monitoring.tf) ya declara el recurso `aws_guardduty_threatintelset.fleetsec_ioc_blocklist`:

```hcl
resource "aws_guardduty_threatintelset" "fleetsec_ioc_blocklist" {
  activate    = true
  detector_id = aws_guardduty_detector.main.id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_bucket.security_logs.bucket}/${var.threat_intel_set_s3_key}"
  name        = "${local.name_prefix}-threat-intel-set"
  tags        = local.common_tags
}
```

> **Recomendación arquitectónica:** Para bloquear tráfico Tor de forma sostenida y no depender de una sola IP efímera, complementar este Threat Intel Set con un feed automatizado diario (Lambda programada -> lista oficial `torbulkexitlist` -> actualización S3 + GuardDuty + WAF Managed Rule `AWSManagedRulesAnonymousIpList`).
