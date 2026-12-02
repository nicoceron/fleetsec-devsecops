# ADR-004: Estrategia KMS Multi-CMK y Preservación Forense WORM (Object Lock)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Autor:** Nicolas Ceron (Ingeniería de Ciberseguridad — FleetSec S.A.S.)

## Contexto

En el incidente de FleetSec (`T+00:58`), el compromiso de una sola cuenta con privilegios amplios permitió ejecutar `12 × kms:Decrypt` sobre una clave única (`prod-data-key`), exponiendo datos personales protegidos bajo **Ley 1581 de 2012**. Asimismo, a `T+01:45` el atacante intentó ejecutar `cloudtrail:DeleteTrail` para destruir evidencia forense.

## Decisión

1. **Aislamiento Criptográfico (CMK dedicada por dominio):** En `modules/security-baseline/kms.tf` se aprovisionan **4 Customer Managed Keys independientes** (`rds`, `s3`, `ecs`, `monitoring`), todas con:
   - Rotación anual automática (`enable_key_rotation = true`, `rotation_period_in_days = 365`).
   - Ventana máxima de eliminación de 30 días (`deletion_window_in_days = 30`).
   - Políticas estrictas **sin `Principal: { AWS: "*" }`**: solo la raíz de la cuenta y el servicio AWS específico acotado mediante condición `aws:SourceAccount`.
2. **Almacenamiento Forense Inmutable (WORM):** El bucket `fleetsec-prod-security-logs-<account>` utiliza **S3 Object Lock en modo `COMPLIANCE`** con retención por defecto de 365 días, versionado obligatorio, SSE-KMS con la CMK `monitoring` y transición a Glacier a los 180 días.
   - Incluso si un atacante comprometiera privilegios de administrador o root de la cuenta, AWS impide borrar o sobrescribir objetos en modo `COMPLIANCE` antes de su fecha de expiración.
3. **Detección Temprana de Sabotaje Criptográfico:** CloudWatch Metric Filter + Alarm dedicado sobre `DisableKeyRotation`, `DisableKey` y `ScheduleKeyDeletion`.

## Consecuencias

- **Positivas:** Limita el radio de explosión ante compromiso de un servicio (una tarea ECS sin permiso sobre la CMK de monitoreo no puede descifrar logs forenses); asegura integridad probatoria ante la **SIC (Ley 1581)** y controles **ISO 27001:2022 A.8.24 / A.8.15**.
- **Compromisos:** Incremento marginal de costo (~USD $1/mes por CMK adicional = USD $4/mes en total), insignificante frente al riesgo regulatorio de hasta 2,000 SMMLV.
