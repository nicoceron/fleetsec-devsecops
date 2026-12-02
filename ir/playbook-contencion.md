# Playbook de Contención e Investigación Forense — Incidente FleetSec (`T+02:00`)

**Alcance del incidente:** Compromiso de identidad IAM (`svc-monitoring`), escalación a `AdministratorAccess`, exfiltración de `45.7 GB` desde `s3://fleetpay-prod-drivers`, descifrado KMS (`prod-data-key`), egresos de `~49 GB` hacia `185.220.101.22:443`, registro de imagen maliciosa en ECS (`docker.io/attacker/exfil:latest`), intento bloqueado de `cloudtrail:DeleteTrail` y exfiltración DNS en instancia EC2 `i-0abc1234def56789`.

> **Principio forense:** Nunca terminar (`terminate-instances`) ni eliminar el usuario comprometido antes de preservar volúmenes EBS, memoria volátil, metadatos IAM y logs inmutables. Primero contener acceso y red, luego capturar evidencia con cadena de custodia.

---

## Prerrequisitos y Variables de Operación

```bash
export AWS_REGION="us-east-1"
export INCIDENT_ID="INC-2026-1202-001"
export TARGET_USER="svc-monitoring"
export TARGET_INSTANCE="i-0abc1234def56789"
export MALICIOUS_IP="185.220.101.22"
export FORENSIC_BUCKET="fleetsec-prod-security-logs-111122223333"
export REVOCATION_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export VPC_ID="$(aws ec2 describe-instances --instance-ids "$TARGET_INSTANCE" --query 'Reservations[0].Instances[0].VpcId' --output text --region "$AWS_REGION")"
```

---

## Paso 1 — Revocar Credenciales Activas (Access Keys + Consola)

### Ejecución (Contención Inmediata)
```bash
# 1.1 Capturar inventario actual de Access Keys antes de modificarlas (evidencia + rollback)
aws iam list-access-keys --user-name "$TARGET_USER" --output json \
  > "evidence_${INCIDENT_ID}_access_keys.json"

# 1.2 Desactivar TODAS las Access Keys activas del usuario comprometido
for KEY_ID in $(aws iam list-access-keys --user-name "$TARGET_USER" \
  --query 'AccessKeyMetadata[?Status==`Active`].AccessKeyId' --output text); do
  echo "Deactivating Access Key: $KEY_ID"
  aws iam update-access-key \
    --user-name "$TARGET_USER" \
    --access-key-id "$KEY_ID" \
    --status Inactive
done

# 1.3 Eliminar perfil de consola creado por el atacante a T+00:15 (iam:CreateLoginProfile)
aws iam get-login-profile --user-name "$TARGET_USER" --output json \
  > "evidence_${INCIDENT_ID}_login_profile.json" 2>/dev/null || true

aws iam delete-login-profile --user-name "$TARGET_USER"

# 1.4 Eliminar dispositivos MFA no autorizados o llaves SSH/signing certificates si el atacante agregó persistencia
aws iam list-mfa-devices --user-name "$TARGET_USER" --output json \
  > "evidence_${INCIDENT_ID}_mfa_devices.json"
aws iam list-service-specific-credentials --user-name "$TARGET_USER" --output json \
  > "evidence_${INCIDENT_ID}_svc_creds.json"
```

### Rollback del Paso 1 (solo si se confirma falso positivo tras validación CISO)
```bash
# Reactivar Access Key específica (NO recomendado si hubo exposición confirmada; en breach real se crean llaves nuevas o se migra a IAM Role)
export KEY_ID="<ACCESS_KEY_ID_DEL_JSON>"
aws iam update-access-key \
  --user-name "$TARGET_USER" \
  --access-key-id "$KEY_ID" \
  --status Active

# Nota: No recrear LoginProfile en una cuenta de servicio (svc-monitoring nunca requiere acceso por consola).
```

---

## Paso 2 — Desactivar Usuario IAM y Remover Privilegios Escalados

### Ejecución
```bash
# 2.1 Snapshot de políticas adjuntas, inline y grupos actuales (para auditoría y rollback)
aws iam list-attached-user-policies --user-name "$TARGET_USER" --output json \
  > "evidence_${INCIDENT_ID}_attached_policies.json"
aws iam list-user-policies --user-name "$TARGET_USER" --output json \
  > "evidence_${INCIDENT_ID}_inline_policies.json"
aws iam list-groups-for-user --user-name "$TARGET_USER" --output json \
  > "evidence_${INCIDENT_ID}_groups.json"

# 2.2 Desadjuntar AdministratorAccess (escalada a T+00:22)
aws iam detach-user-policy \
  --user-name "$TARGET_USER" \
  --policy-arn "arn:aws:iam::aws:policy/AdministratorAccess"

# 2.3 Adjuntar política explícita DenyAll para bloquear cualquier acción residual del usuario
cat <<'EOF' > /tmp/ir-deny-all.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IncidentResponseExplicitDenyAll",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOF

aws iam put-user-policy \
  --user-name "$TARGET_USER" \
  --policy-name "IR-Quarantine-DenyAll-${INCIDENT_ID}" \
  --policy-document file:///tmp/ir-deny-all.json
```

### Rollback del Paso 2
```bash
# Eliminar únicamente la política de cuarentena tras validar permisos mínimos legítimos (NUNCA re-adjuntar AdministratorAccess)
aws iam delete-user-policy \
  --user-name "$TARGET_USER" \
  --policy-name "IR-Quarantine-DenyAll-${INCIDENT_ID}"
```

---

## Paso 3 — Revocar Sesiones Activas (STS / Consola) y Contener Backdoor ECS

### Ejecución
```bash
# 3.1 Invalidar TODOS los tokens temporales emitidos antes de $REVOCATION_TS (patrón AWSRevokeOlderSessions)
cat <<EOF > /tmp/ir-revoke-sessions.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "RevokeOlderSessions",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "DateLessThan": {
          "aws:TokenIssueTime": "${REVOCATION_TS}"
        }
      }
    }
  ]
}
EOF

aws iam put-user-policy \
  --user-name "$TARGET_USER" \
  --policy-name "IR-RevokeOlderSessions-${INCIDENT_ID}" \
  --policy-document file:///tmp/ir-revoke-sessions.json

# 3.2 Identificar y desregistrar la Task Definition maliciosa con docker.io/attacker/exfil:latest (T+01:40)
for TD_ARN in $(aws ecs list-task-definitions --status ACTIVE --region "$AWS_REGION" --query 'taskDefinitionArns[]' --output text); do
  if aws ecs describe-task-definition --task-definition "$TD_ARN" --region "$AWS_REGION" \
     --query 'taskDefinition.containerDefinitions[].image' --output text | grep -q "attacker/exfil"; then
    echo "Malicious Task Definition detected: $TD_ARN"
    aws ecs describe-task-definition --task-definition "$TD_ARN" --region "$AWS_REGION" \
      > "evidence_${INCIDENT_ID}_malicious_ecs_td.json"
    aws ecs deregister-task-definition --task-definition "$TD_ARN" --region "$AWS_REGION"
  fi
done

# 3.3 Detener cualquier tarea ECS en ejecución basada en esa imagen
for CLUSTER in $(aws ecs list-clusters --region "$AWS_REGION" --query 'clusterArns[]' --output text); do
  for TASK in $(aws ecs list-tasks --cluster "$CLUSTER" --region "$AWS_REGION" --query 'taskArns[]' --output text); do
    if aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$TASK" --region "$AWS_REGION" \
       --query 'tasks[].containers[].image' --output text | grep -q "attacker/exfil"; then
      aws ecs stop-task --cluster "$CLUSTER" --task "$TASK" \
        --reason "IR containment ${INCIDENT_ID}: unauthorized exfil container" \
        --region "$AWS_REGION"
    fi
  done
done
```

### Rollback del Paso 3
```bash
# Remover la restricción de TokenIssueTime (solo tras emitir credenciales/roles limpios y cerrar investigación)
aws iam delete-user-policy \
  --user-name "$TARGET_USER" \
  --policy-name "IR-RevokeOlderSessions-${INCIDENT_ID}"
# Nota: Nunca restaurar la Task Definition maliciosa; desplegar una revisión limpia firmada desde ECR vía pipeline CI/CD.
```

---

## Paso 4 — Aislar Instancia EC2 (`i-0abc1234def56789`) a Security Group de Cuarentena

> **Verificación previa de correlación IP interna (`10.0.2.45`):**
> `aws ec2 describe-network-interfaces --filters Name=addresses.private-ip-address,Values=10.0.2.45 --region "$AWS_REGION"`
> Si `10.0.2.45` corresponde a una instancia adicional distinta a `i-0abc1234def56789`, aplicar este mismo procedimiento a ambas instancias.

### Ejecución
```bash
# 4.1 Guardar Security Groups originales e info de red de la instancia (indispensable para evidencia y rollback)
aws ec2 describe-instances --instance-ids "$TARGET_INSTANCE" --region "$AWS_REGION" --output json \
  > "evidence_${INCIDENT_ID}_ec2_metadata.json"

ORIG_SGS="$(aws ec2 describe-instances --instance-ids "$TARGET_INSTANCE" --region "$AWS_REGION" \
  --query 'Reservations[0].Instances[0].SecurityGroups[].GroupId' --output text)"
echo "Original Security Groups: $ORIG_SGS"

# 4.2 Crear Security Group de cuarentena (o usar output `quarantine_security_group_id` de Terraform)
QUARANTINE_SG="$(aws ec2 create-security-group \
  --group-name "ir-quarantine-${INCIDENT_ID}" \
  --description "Forensic quarantine SG - zero ingress/egress (${INCIDENT_ID})" \
  --vpc-id "$VPC_ID" \
  --region "$AWS_REGION" \
  --query 'GroupId' --output text)"

# 4.3 Remover la regla egress 0.0.0.0/0 por defecto para garantizar CERO tráfico saliente (corta TCP/443 y DNS exfil)
aws ec2 revoke-security-group-egress \
  --group-id "$QUARANTINE_SG" \
  --ip-permissions '[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]' \
  --region "$AWS_REGION"

# 4.4 Reemplazar los Security Groups de la instancia por el SG de cuarentena (sin reiniciar ni perder RAM)
aws ec2 modify-instance-attribute \
  --instance-id "$TARGET_INSTANCE" \
  --groups "$QUARANTINE_SG" \
  --region "$AWS_REGION"

# 4.5 Desasociar cualquier Instance Profile IAM adjunto para impedir más llamadas a APIs AWS desde la instancia
ASSOC_ID="$(aws ec2 describe-iam-instance-profile-associations \
  --filters "Name=instance-id,Values=${TARGET_INSTANCE}" \
  --region "$AWS_REGION" \
  --query 'IamInstanceProfileAssociations[0].AssociationId' --output text)"

if [ "$ASSOC_ID" != "None" ] && [ -n "$ASSOC_ID" ]; then
  aws ec2 disassociate-iam-instance-profile --association-id "$ASSOC_ID" --region "$AWS_REGION"
fi

# 4.6 Habilitar protección contra terminación accidental mientras dura el análisis forense
aws ec2 modify-instance-attribute \
  --instance-id "$TARGET_INSTANCE" \
  --disable-api-termination \
  --region "$AWS_REGION"
```

### Rollback del Paso 4 (solo si se descarta compromiso; en compromiso real reconstruir desde AMI dorada)
```bash
# Restaurar los Security Groups originales registrados en evidence_${INCIDENT_ID}_ec2_metadata.json
aws ec2 modify-instance-attribute \
  --instance-id "$TARGET_INSTANCE" \
  --groups $ORIG_SGS \
  --region "$AWS_REGION"

# Eliminar SG temporal de cuarentena si no pertenece al baseline permanente de Terraform
aws ec2 delete-security-group --group-id "$QUARANTINE_SG" --region "$AWS_REGION"
```

---

## Paso 5 — Preservar Evidencia Forense (Snapshots EBS + Logs a Bucket Write-Once Object Lock)

### Ejecución
```bash
# 5.1 Crear snapshots forenses de TODOS los volúmenes EBS adjuntos a i-0abc1234def56789
for VOL_ID in $(aws ec2 describe-instances --instance-ids "$TARGET_INSTANCE" --region "$AWS_REGION" \
  --query 'Reservations[0].Instances[0].BlockDeviceMappings[].Ebs.VolumeId' --output text); do
  SNAP_ID="$(aws ec2 create-snapshot \
    --volume-id "$VOL_ID" \
    --description "Forensic snapshot ${INCIDENT_ID} instance ${TARGET_INSTANCE} volume ${VOL_ID}" \
    --tag-specifications "ResourceType=snapshot,Tags=[{Key=IncidentId,Value=${INCIDENT_ID}},{Key=Evidence,Value=ChainOfCustody},{Key=SourceInstance,Value=${TARGET_INSTANCE}}]" \
    --region "$AWS_REGION" \
    --query 'SnapshotId' --output text)"
  echo "Created forensic EBS snapshot: $SNAP_ID (from $VOL_ID)"
done

# 5.2 Exportar eventos CloudTrail de las últimas 48 horas (correlación con alerta TI previa)
START_TIME="$(date -u -v-48H +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '48 hours ago' +%Y-%m-%dT%H:%M:%SZ)"
aws cloudtrail lookup-events \
  --start-time "$START_TIME" \
  --region "$AWS_REGION" \
  --output json > "evidence_${INCIDENT_ID}_cloudtrail_48h.json"

# 5.3 Exportar hallazgos activos de GuardDuty relacionados con el incidente
DETECTOR_ID="$(aws guardduty list-detectors --region "$AWS_REGION" --query 'DetectorIds[0]' --output text)"
FINDING_IDS="$(aws guardduty list-findings --detector-id "$DETECTOR_ID" --region "$AWS_REGION" --query 'FindingIds[]' --output text)"
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids $FINDING_IDS \
  --region "$AWS_REGION" \
  --output json > "evidence_${INCIDENT_ID}_guardduty_findings.json"

# 5.4 Generar manifiesto criptográfico SHA-256 para cadena de custodia
shasum -a 256 evidence_${INCIDENT_ID}_*.json > "evidence_${INCIDENT_ID}_sha256_manifest.txt"

# 5.5 Subir toda la evidencia al bucket inmutable WORM (Object Lock COMPLIANCE, retención 365 días)
RETENTION_UNTIL="$(date -u -v+365d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+365 days' +%Y-%m-%dT%H:%M:%SZ)"

for FILE in evidence_${INCIDENT_ID}_*; do
  aws s3api put-object \
    --bucket "$FORENSIC_BUCKET" \
    --key "forensics/${INCIDENT_ID}/${FILE}" \
    --body "$FILE" \
    --server-side-encryption aws:kms \
    --object-lock-mode COMPLIANCE \
    --object-lock-retain-until-date "$RETENTION_UNTIL" \
    --region "$AWS_REGION"
done

# 5.6 Verificar validación de integridad de archivos CloudTrail en el período afectado
aws cloudtrail validate-logs \
  --trail-arn "arn:aws:cloudtrail:${AWS_REGION}:111122223333:trail/fleetsec-prod-audit-trail" \
  --start-time "$START_TIME" \
  --region "$AWS_REGION"
```

### Rollback del Paso 5
```bash
# Snapshots EBS: solo pueden eliminarse con aprobación escrita del CISO y Legal una vez cerrado el proceso SIC/Ley 1581
aws ec2 delete-snapshot --snapshot-id "<SNAP_ID>" --region "$AWS_REGION"

# Evidencia en S3 Object Lock COMPLIANCE:
# POR DISEÑO DE SEGURIDAD (WORM), los objetos en modo COMPLIANCE NO pueden borrarse ni modificarse
# antes de $RETENTION_UNTIL — ni siquiera por el usuario Root de AWS.
# Si se creó un objeto por error en el prefijo forensics/, se documenta un archivo addendum
# `forensics/${INCIDENT_ID}/RETRACTION_NOTE.txt` indicando el cierre/falso positivo sin alterar el registro original.
```
