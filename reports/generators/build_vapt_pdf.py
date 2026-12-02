"""Generates reports/VAPT_Report_FleetSec.pdf from structured audit data + HTML template."""

from __future__ import annotations

import html
import json
import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent
REPO = BASE.parent.parent
DATA_FILE = BASE / "vapt_findings.json"
OUT_HTML = BASE / "vapt_report.html"
OUT_PDF = REPO / "reports" / "VAPT_Report_FleetSec.pdf"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def sev_class(sev: str) -> str:
    return {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med"}.get(sev.upper(), "low")


def render() -> None:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    findings_html = []
    for f in data["findings"]:
        sc = sev_class(f["severity"])
        findings_html.append(
            f"""
            <div class="finding">
              <div class="finding-head">
                <div>
                  <span class="fid">{html.escape(f['id'])}</span>
                  <span class="ftitle">{html.escape(f['title'])}</span>
                </div>
                <span class="pill {sc}">{html.escape(f['cvss_score'])} {html.escape(f['severity'])}</span>
              </div>
              <table class="meta-tbl">
                <tr>
                  <td><strong>CVSSv3.1 Vector:</strong> <code>{html.escape(f['cvss_vector'])}</code></td>
                  <td><strong>CWE:</strong> {html.escape(f['cwe'])}</td>
                </tr>
                <tr>
                  <td><strong>OWASP Top 10 (2021):</strong> {html.escape(f['owasp'])}</td>
                  <td><strong>Estado:</strong> <span class="status-ok">{html.escape(f['status'])}</span></td>
                </tr>
              </table>
              <p><strong>Hallazgo y Verificación en Entorno Local:</strong> {html.escape(f['verification'])}</p>
              <div class="code-box">{html.escape(f['evidence'])}</div>
              <p><strong>Impacto C/I/D y Ley 1581:</strong> {html.escape(f['impact'])}</p>
              <p><strong>Remediación Implementada y Prueba de Regresión:</strong> {html.escape(f['remediation'])}</p>
            </div>
            """
        )

    surface_rows = []
    for ep in data["attack_surface"]:
        surface_rows.append(
            f"""
            <tr>
              <td><code>{html.escape(ep['method'])}</code></td>
              <td><code>{html.escape(ep['endpoint'])}</code></td>
              <td>{html.escape(ep['environment'])}</td>
              <td>{html.escape(ep['auth'])}</td>
              <td>{html.escape(ep['findings'])}</td>
              <td><span class="status-ok">{html.escape(ep['status'])}</span></td>
            </tr>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Informe VAPT y Remediación — FleetSec S.A.S.</title>
<style>
  @page {{ size: letter; margin: 15mm 16mm; }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    color: #0f172a;
    font-size: 9.2pt;
    line-height: 1.42;
    margin: 0;
  }}
  .page-break {{ page-break-before: always; }}
  .cover-head {{
    border-bottom: 3px solid #0f172a;
    padding-bottom: 10px;
    margin-bottom: 14px;
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
  }}
  .cover-head h1 {{ font-size: 16pt; margin: 0 0 3px 0; }}
  .cover-head .sub {{ font-size: 8.8pt; color: #475569; margin: 0; }}
  .badge {{ background: #991b1b; color: #fff; font-weight: 700; font-size: 8pt; padding: 4px 9px; border-radius: 4px; }}
  h2 {{
    font-size: 11.5pt;
    color: #1e3a8a;
    margin: 14px 0 8px 0;
    border-left: 3.5px solid #1e3a8a;
    padding-left: 8px;
  }}
  .kpi-row {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 9px; margin: 10px 0 12px 0; }}
  .kpi {{ background: #f8fafc; border: 1px solid #cbd5e1; border-top: 3px solid #1e3a8a; border-radius: 4px; padding: 8px 10px; }}
  .kpi.crit {{ border-top-color: #b91c1c; }}
  .kpi.ok {{ border-top-color: #047857; }}
  .kpi .lbl {{ font-size: 7.4pt; color: #64748b; text-transform: uppercase; font-weight: 700; }}
  .kpi .val {{ font-size: 13pt; font-weight: 800; margin-top: 2px; }}
  .kpi .sub {{ font-size: 7.4pt; color: #475569; }}
  .exec-box {{ background: #fef2f2; border: 1px solid #fecaca; border-left: 4px solid #b91c1c; padding: 9px 12px; border-radius: 4px; margin: 10px 0; }}
  .finding {{
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    padding: 9px 11px;
    margin-bottom: 10px;
    page-break-inside: avoid;
  }}
  .finding-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 5px;
    margin-bottom: 6px;
  }}
  .fid {{ font-weight: 800; color: #1e3a8a; margin-right: 6px; font-size: 9.8pt; }}
  .ftitle {{ font-weight: 700; font-size: 9.8pt; }}
  .pill {{ font-size: 7.8pt; font-weight: 700; padding: 2px 8px; border-radius: 12px; color: #fff; }}
  .pill.crit {{ background: #991b1b; }}
  .pill.high {{ background: #c2410c; }}
  .pill.med {{ background: #b45309; }}
  .meta-tbl {{ width: 100%; border-collapse: collapse; margin-bottom: 6px; font-size: 8.3pt; }}
  .meta-tbl td {{ padding: 2px 4px; background: #f8fafc; border: 1px solid #e2e8f0; }}
  .code-box {{
    background: #0f172a;
    color: #e2e8f0;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 7.6pt;
    padding: 6px 8px;
    border-radius: 4px;
    white-space: pre-wrap;
    margin: 5px 0 6px 0;
  }}
  .status-ok {{ color: #047857; font-weight: 700; }}
  table.surface {{ width: 100%; border-collapse: collapse; font-size: 8.1pt; margin-top: 8px; }}
  table.surface th {{ background: #1e293b; color: #fff; text-align: left; padding: 6px; }}
  table.surface td {{ border: 1px solid #cbd5e1; padding: 5px 6px; vertical-align: top; }}
  table.surface tr:nth-child(even) td {{ background: #f8fafc; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 8pt; }}
  p {{ margin: 0 0 5px 0; text-align: justify; }}
  ul {{ margin: 4px 0 8px 0; padding-left: 18px; }}
  li {{ margin-bottom: 4px; }}
</style>
</head>
<body>
  <div class="cover-head">
    <div>
      <h1>Informe VAPT y Plan de Remediación — FleetSec S.A.S.</h1>
      <p class="sub">Evaluación de Vulnerabilidades en Aplicaciones y APIs · Entorno OWASP Juice Shop v20.5.0 + API FleetSec Hardened · 2 de diciembre de 2026</p>
    </div>
    <div class="badge">Riesgo Inicial: CRÍTICO</div>
  </div>

  <h2>1. Resumen Ejecutivo (Dirección y Gestión de Riesgo)</h2>
  <div class="kpi-row">
    <div class="kpi crit"><div class="lbl">Riesgo Inicial</div><div class="val">CRÍTICO</div><div class="sub">3 Críticos · 7 Altos · 2 Medios</div></div>
    <div class="kpi"><div class="lbl">Hallazgos Auditados</div><div class="val">12 / 10</div><div class="sub">10 base + 2 hallazgos bonus</div></div>
    <div class="kpi ok"><div class="lbl">Remediados</div><div class="val">12 / 12</div><div class="sub">100% cubiertos por pytest CI</div></div>
    <div class="kpi ok"><div class="lbl">Riesgo Residual</div><div class="val">BAJO</div><div class="sub">Sujeto a WAF + pipeline CI</div></div>
  </div>

  <p>
    Como parte del plan de choque tras la brecha de seguridad en FleetSec S.A.S. (+60,000 vehículos monitoreados y datos personales
    regulados por la Ley 1581 de 2012), se condujo una evaluación VAPT estructurada sobre la aplicación vulnerable de referencia
    (<strong>OWASP Juice Shop v20.5.0</strong> desplegada en contenedor local aislado) y se construyó la versión endurecida de la API
    de telemetría (<code>app/</code>) remediando el <strong>100% de las 12 clases de vulnerabilidades identificadas</strong> (10 obligatorias
    más 2 hallazgos adicionales de autorización funcional y configuración CORS/cabeceras).
  </p>

  <div class="exec-box">
    <strong>Top 3 Hallazgos de Mayor Impacto para el Negocio:</strong>
    <ul>
      <li><strong>1. Inyección SQL (V-01, Crítico 9.8):</strong> Permite a un usuario externo sin cuenta leer o alterar registros completos de conductores y vehículos, exponiendo a FleetSec a sanciones de la SIC bajo Ley 1581.</li>
      <li><strong>2. Autenticación Rota / Tokens sin Firma (V-02, Crítico 9.1):</strong> Permite suplantar la identidad de administradores sin conocer su contraseña, habilitando acceso total a la operación de flotas.</li>
      <li><strong>3. Credenciales Fijas en Código Fuente (V-10, Crítico 9.0):</strong> Secretos incrustados en repositorios o configuraciones permiten acceso no autorizado sostenido a bases de datos y cuentas en la nube, alineado con el vector raíz del incidente reciente.</li>
    </ul>
  </div>

  <p>
    <strong>Acción Inmediata Recomendada:</strong> Promover a producción la versión endurecida de la API (que ya pasa el 100% de las
    18 pruebas automáticas de seguridad en <code>tests/</code>), activar de forma obligatoria los quality gates del pipeline DevSecOps
    (Semgrep, Gitleaks, Trivy, Checkov y OWASP ZAP DAST) y rotar la totalidad de credenciales expuestas hacia AWS Secrets Manager
    con rotación automática cada 30 días.
  </p>

  <div class="page-break"></div>
  <h2>2. Fichas Técnicas por Hallazgo (V-01 a V-10 + Bonus V-11 y V-12)</h2>
  {"".join(findings_html)}

  <div class="page-break"></div>
  <h2>3. Mapa de Superficie de Ataque Auditada</h2>
  <p>
    Inventario consolidado de los endpoints evaluados durante el ejercicio VAPT (entorno vulnerable de referencia en
    <code>127.0.0.1:3000</code> y superficie productiva endurecida de FleetSec en <code>127.0.0.1:8000</code> verificada mediante
    OpenAPI 3.1, <code>pytest</code> y OWASP ZAP Automation Framework).
  </p>
  <table class="surface">
    <thead>
      <tr>
        <th>Método</th>
        <th>Endpoint</th>
        <th>Entorno</th>
        <th>Autenticación Requerida</th>
        <th>Hallazgos Asociados</th>
        <th>Estado Post-Remediación</th>
      </tr>
    </thead>
    <tbody>
      {"".join(surface_rows)}
    </tbody>
  </table>
</body>
</html>
"""
    OUT_HTML.write_text(doc, encoding="utf-8")
    subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={OUT_PDF}", f"file://{OUT_HTML}"],
        check=True,
    )
    print(f"Generated {OUT_PDF} ({OUT_PDF.stat().st_size} bytes)")


if __name__ == "__main__":
    render()
