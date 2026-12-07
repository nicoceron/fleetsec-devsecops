"""Generate the FleetSec VAPT PDF from structured audit data."""

from __future__ import annotations

import html
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

BASE = Path(__file__).resolve().parent
REPO = BASE.parent.parent
DATA_FILE = BASE / "vapt_findings.json"
OUT_PDF = REPO / "reports" / "VAPT_Report_FleetSec.pdf"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def sev_class(sev: str) -> str:
    return {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med"}.get(sev.upper(), "low")


def render() -> None:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    verification = data["verification"]
    local_commit = html.escape(verification["local_commit"])
    dast = verification["dast"]
    verified = sum(finding["status"].startswith("Control verificado") for finding in data["findings"])
    total = len(data["findings"])
    pending = total - verified
    pending_class = "crit" if pending else "ok"
    findings_html = []
    for f in data["findings"]:
        sc = sev_class(f["severity"])
        evidence_class = {
            "Abierto": "status-open",
            "Control parcial": "status-partial",
        }.get(f["status"], "status-ok")
        severity = {"CRITICAL": "CRÍTICA", "HIGH": "ALTA", "MEDIUM": "MEDIA"}[f["severity"]]
        baseline = ""
        if "baseline" in f:
            baseline = (
                f'<p class="finding-detail baseline"><strong>Referencia HTTP</strong> '
                f'{html.escape(f["baseline"])}</p>'
            )
        findings_html.append(
            f"""
            <div class="finding">
              <div class="finding-head">
                <div>
                  <span class="fid">{html.escape(f['id'])}</span>
                  <span class="ftitle">{html.escape(f['title'])}</span>
                </div>
                <span class="pill {sc}">{html.escape(f['cvss_score'])} {severity}</span>
              </div>
              <table class="meta-tbl">
                <tr>
                  <td><strong>CVSSv3.1 Vector:</strong> <code>{html.escape(f['cvss_vector'])}</code></td>
                  <td><strong>CWE:</strong> {html.escape(f['cwe'])}</td>
                </tr>
                <tr>
                  <td><strong>OWASP Top 10 (2021):</strong> {html.escape(f['owasp'])}</td>
                  <td><strong>Estado</strong> <span class="{evidence_class}">{html.escape(f['status'])}</span></td>
                </tr>
              </table>
              {baseline}
              <p class="finding-detail"><strong>Verificación</strong> {html.escape(f['verification'])}</p>
              <div class="code-box">{html.escape(f['evidence'])}</div>
              <p class="finding-detail"><strong>Impacto</strong> {html.escape(f['impact'])}</p>
              <p class="finding-detail"><strong>Remediación</strong> {html.escape(f['remediation'])}</p>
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
              <td>{html.escape(ep['status'])}</td>
            </tr>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Informe VAPT y Remediación — FleetSec S.A.S.</title>
<style>
  @page {{
    size: letter;
    margin: 15mm 16mm;
    @bottom-left {{ content: "FleetSec S.A.S. · Evaluación local"; color: #475569; font-size: 8pt; }}
    @bottom-right {{ content: counter(page) " / " counter(pages); color: #475569; font-size: 8pt; }}
  }}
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
    break-after: avoid;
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
    padding: 7px 10px;
    margin-bottom: 8px;
    line-height: 1.34;
    page-break-inside: avoid;
  }}
  .finding-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 4px;
    margin-bottom: 4px;
  }}
  .fid {{ font-weight: 800; color: #1e3a8a; margin-right: 6px; font-size: 9.8pt; }}
  .ftitle {{ font-weight: 700; font-size: 9.8pt; }}
  .pill {{ font-size: 7.8pt; font-weight: 700; padding: 2px 8px; border-radius: 12px; color: #fff; white-space: nowrap; }}
  .pill.crit {{ background: #991b1b; }}
  .pill.high {{ background: #c2410c; }}
  .pill.med {{ background: #b45309; }}
  .meta-tbl {{ width: 100%; border-collapse: collapse; margin-bottom: 4px; font-size: 8.3pt; }}
  .meta-tbl td {{ padding: 2px 4px; background: #f8fafc; border: 1px solid #e2e8f0; }}
  .finding-detail {{ margin-bottom: 4px; }}
  .finding-detail strong, .meta-tbl strong {{ margin-right: 0.35em; }}
  .baseline {{ color: #334155; }}
  .code-box {{
    background: #0f172a;
    color: #e2e8f0;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 7.6pt;
    padding: 5px 8px;
    border-radius: 4px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    margin: 4px 0 5px 0;
  }}
  .status-ok {{ color: #047857; font-weight: 700; }}
  .status-partial {{ color: #92400e; font-weight: 700; }}
  .status-open {{ color: #991b1b; font-weight: 700; }}
  table.surface {{ width: 100%; border-collapse: collapse; font-size: 8.1pt; line-height: 1.34; margin-top: 8px; table-layout: fixed; }}
  table.surface tr {{ break-inside: avoid; }}
  table.surface th {{ background: #1e293b; color: #fff; text-align: left; padding: 6px; }}
  table.surface td {{ border: 1px solid #cbd5e1; padding: 3px 5px; vertical-align: top; overflow-wrap: anywhere; }}
  table.surface td:first-child, table.surface td:nth-child(3) {{ white-space: nowrap; }}
  table.surface tr:nth-child(even) td {{ background: #f8fafc; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 8pt; }}
  p {{ margin: 0 0 5px 0; }}
  ul {{ margin: 4px 0 8px 0; padding-left: 18px; }}
  li {{ margin-bottom: 4px; }}
</style>
</head>
<body>
  <div class="cover-head">
    <div>
      <h1>Informe VAPT y Plan de Remediación — FleetSec S.A.S.</h1>
      <p class="sub">Prueba técnica de ciberseguridad · Santiago Nicolás Cerón Dimaté · 6 de diciembre de 2026</p>
    </div>
    <div class="badge">ENTREGABLE 02</div>
  </div>

  <h2>1. Resumen ejecutivo</h2>
  <div class="kpi-row">
    <div class="kpi"><div class="lbl">Clases evaluadas</div><div class="val">{total}</div><div class="sub">3 críticas · 7 altas · 2 medias</div></div>
    <div class="kpi ok"><div class="lbl">Pruebas aprobadas</div><div class="val">{verification["tests_passed"]} / {verification["tests_total"]}</div><div class="sub">Regresión local</div></div>
    <div class="kpi ok"><div class="lbl">Controles verificados</div><div class="val">{verified} / {total}</div><div class="sub">En el alcance probado</div></div>
    <div class="kpi {pending_class}"><div class="lbl">Pendientes</div><div class="val">{pending}</div><div class="sub">Controles del ejercicio</div></div>
  </div>

  <p>
    El ejercicio cubre diez clases obligatorias y dos adicionales para el escenario de telemetría de FleetSec S.A.S.
    Las puntuaciones CVSS v3.1 expresan la severidad base de los escenarios de referencia. Los estados de las fichas
    reflejan la evidencia observada en la versión local de FleetSec.
  </p>

  <div class="exec-box">
    <strong>Escenarios críticos del ejercicio</strong>
    <ul>
      <li>La inyección SQL (V-01, 9.8) podría comprometer registros de vehículos y conductores. La búsqueda local usa parámetros SQL y superó la prueba de rechazo.</li>
      <li>La aceptación de JWT sin firma (V-02, 9.1) permitiría suplantar cuentas. La suite verificó que FleetSec rechaza esa clase de token.</li>
      <li>Las credenciales fijas (V-10, 9.0) se retiraron. Compose exige una clave JWT inyectada y la siembra de cuentas de demostración requiere activación explícita y contraseñas por entorno.</li>
    </ul>
  </div>

  <h2>Alcance y método</h2>
  <ul>
    <li><strong>OWASP Juice Shop v20.5.0</strong> en <code>127.0.0.1:3000</code>. Referencia HTTP de un laboratorio independiente. Las observaciones cubren acceso público, respuestas ordinarias, CORS y cabeceras.</li>
    <li><strong>FleetSec API 1.0.0</strong> en <code>127.0.0.1:8000</code>. Inventario OpenAPI 3.1.0, solicitudes autenticadas y anónimas, y redacción en los logs del contenedor.</li>
    <li><strong>Regresión local en <code>{local_commit}</code>.</strong> <code>PYTHONPATH=. .venv/bin/pytest -v</code> obtuvo {verification["tests_passed"]} aprobadas y una advertencia de deprecación de TestClient. Las pruebas de rutas usan datos de prueba y TestClient en proceso.</li>
    <li><strong>OWASP ZAP autenticado en GitHub Actions.</strong> El registro del <a href="{html.escape(dast["run_url"])}">run 46960990774</a> en <code>{html.escape(dast["commit"])}</code> ({html.escape(dast["date"])}) confirma {dast["coverage_pct"]:.1f}% de cobertura OpenAPI ({dast["covered_endpoints"]}/{dast["total_endpoints"]} rutas), {dast["high_or_critical_alerts"]} alertas HIGH/CRITICAL y {dast["medium_alerts"]} MEDIUM.</li>
  </ul>

  <h2>Cierre en el entorno de prueba</h2>
  <p>V-03 devuelve 403 ante errores DNS en la vista previa. V-10 exige secretos de arranque suministrados por entorno. Los {verified} controles quedan verificados para la versión local <code>{local_commit}</code>, con alcance limitado a Docker, la revisión de código y la suite de regresión.</p>

  <h2>Referencias</h2>
  <ul>
    <li><a href="https://www.first.org/cvss/v3.1/specification-document">FIRST · Especificación CVSS v3.1</a></li>
    <li><a href="https://top10.owasp.org/2021/">OWASP · Top 10:2021</a> y <a href="https://github.com/juice-shop/juice-shop/releases/tag/v20.5.0">Juice Shop v20.5.0</a></li>
    <li><a href="https://sedeelectronica.sic.gov.co/sites/default/files/normatividad/Ley_1581_2012.pdf">SIC · Ley Estatutaria 1581 de 2012</a></li>
  </ul>

  <div class="page-break"></div>
  <h2>2. Fichas técnicas por hallazgo</h2>
  {"".join(findings_html)}

  <div class="page-break"></div>
  <h2>3. Superficie HTTP comprobada</h2>
  <p>
    Respuestas de ambos contenedores, incluidas las nueve rutas de OpenAPI de FleetSec.
    Las filas de Juice Shop marcadas como contexto describen el comportamiento HTTP ordinario.
    V-12 contrasta <code>Access-Control-Allow-Origin</code> (ACAO) y las cabeceras de seguridad.
  </p>
  <table class="surface">
    <colgroup>
      <col style="width: 9%"><col style="width: 28%"><col style="width: 14%">
      <col style="width: 12%"><col style="width: 11%"><col style="width: 26%">
    </colgroup>
    <thead>
      <tr>
        <th>Método</th>
        <th>Endpoint</th>
        <th>Entorno</th>
        <th>Acceso</th>
        <th>Hallazgos</th>
        <th>Respuesta observada</th>
      </tr>
    </thead>
    <tbody>
      {"".join(surface_rows)}
    </tbody>
  </table>
</body>
</html>
"""
    with TemporaryDirectory(prefix="fleetsec-vapt-") as directory:
        html_path = Path(directory) / "vapt_report.html"
        html_path.write_text(doc, encoding="utf-8")
        subprocess.run(
            [
                CHROME,
                "--headless=new",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--user-data-dir={Path(directory) / 'chrome'}",
                f"--print-to-pdf={OUT_PDF}",
                html_path.as_uri(),
            ],
            check=True,
        )
    print(f"Generated {OUT_PDF} ({OUT_PDF.stat().st_size} bytes)")


if __name__ == "__main__":
    render()
