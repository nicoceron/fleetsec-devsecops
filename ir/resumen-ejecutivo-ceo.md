# Resumen Ejecutivo para Dirección General (CEO) — Incidente de Seguridad FleetSec

**Fecha:** 2 de diciembre de 2026 · **Clasificación:** Confidencial — Comité Directivo y Legal  
**Estado actual:** Incidente contenido · Investigación forense y evaluación regulatoria en curso

---

## 1. ¿Qué ocurrió?

A las `T+00:00` UTC detectamos un acceso no autorizado a nuestra cuenta productiva en la nube (AWS) utilizando credenciales administrativas previamente comprometidas (vinculadas a la alerta de inteligencia de amenazas recibida hace 48 horas). El actor externo utilizó una red de anonimización ubicada en Europa para escalar permisos sobre una cuenta técnica interna (`svc-monitoring`), extraer archivos del repositorio de conductores y transferir información hacia el exterior durante un periodo total de dos horas antes de la intervención.

Un control preventivo corporativo impidió que el atacante borrara nuestros registros de auditoría, lo que nos permitió reconstruir con exactitud todo lo sucedido, aislar el servidor afectado y preservar evidencia íntegra. **La operación de telemetría de los más de 60,000 vehículos no sufrió interrupción ni destrucción de datos.**

## 2. ¿Qué datos estuvieron expuestos?

Se confirmó la descarga de **45.7 GB** (387 archivos) pertenecientes al repositorio `fleetpay-prod-drivers`, además de un flujo saliente total cercano a **49 GB**. De forma preliminar, la información potencialmente comprometida incluye **datos personales de conductores** (identificación, contacto, información operativa y/o registros asociados a pagos de flota). El equipo de Ciberseguridad e Ingeniería de Datos está inventariando archivo por archivo para determinar el número exacto de titulares afectados en las próximas 24 horas.

## 3. Impacto Legal y Regulatorio — Ley 1581 de 2012 (Colombia)

Bajo la **Ley 1581 de 2012** y la **Circular Externa 002 de 2015 de la Superintendencia de Industria y Comercio (SIC)** (Registro Nacional de Bases de Datos — RNBD):

- **Obligación y plazo legal perentorio:** FleetSec S.A.S. debe reportar este incidente de seguridad ante la **SIC a más tardar dentro de los quince (15) días hábiles siguientes** a su detección (fecha límite estimada: **23 de diciembre de 2026**).
- **Riesgo sancionatorio:** El incumplimiento del reporte oportuno o la ausencia de medidas técnicas verificables expone a la compañía a multas de hasta **2,000 SMMLV**, suspensión temporal de actividades de tratamiento de datos y afectación directa al proceso de certificación **ISO 27001** y a la confianza comercial con clientes de flotas.
- **Notificación a titulares y clientes corporativos:** Jurídica y el Oficial de Protección de Datos deben preparar la comunicación transparente a los conductores y empresas cliente afectados una vez cuantificado el universo exacto de registros.

## 4. Tres Acciones Inmediatas Recomendadas (Próximas 24–72 Horas)

1. **Activar el Comité de Crisis (Legal, DPO, Tecnología y Comunicaciones) hoy mismo:** Iniciar formalmente el expediente regulatorio para radicar el reporte ante la SIC dentro del plazo de 15 días hábiles y asegurar que no se emitan comunicaciones externas no validadas.
2. **Aprobar el congelamiento temporal de despliegues no críticos y rotación total de credenciales (48 horas):** Reemplazar el 100% de las llaves de acceso en la nube, eliminar cuentas técnicas con acceso interactivo y exigir doble factor de autenticación (MFA) obligatorio para todo el personal técnico.
3. **Aprobar presupuesto expedito de blindaje base (30 días):** Ejecutar la arquitectura segura ya diseñada (separación estricta de redes, bloqueo de tráfico saliente no autorizado, alertas automáticas 24/7 con contención en minutos y auditoría de seguridad continua antes de cada despliegue) para cerrar la brecha y respaldar nuestra postura ante la SIC y la auditoría ISO 27001.
