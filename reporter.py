"""
Risk Scoring Reporter
Generates a prioritised HTML + Excel report from deduplicated vulnerability data.
Supports CVSSv3.1 scoring, CVE cross-referencing, and executive summary.
"""

import json
import argparse
from dataclasses import asdict
from pathlib import Path
from datetime import datetime
from typing import List

import pandas as pd

from aggregator import Vulnerability, load_vulns_from_config, deduplicate


# ---------------------------------------------------------------------------
# CVE cross-reference (NVD API)
# ---------------------------------------------------------------------------

def enrich_cve(cve_id: str) -> dict:
    """Fetch CVE details from NVD API."""
    import urllib.request, urllib.error
    if not cve_id or not cve_id.startswith("CVE-"):
        return {}
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        req = urllib.request.Request(url, headers={"User-Agent": "risk-scoring-framework/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())
        vulns = data.get("vulnerabilities", [])
        if vulns:
            cve_data = vulns[0].get("cve", {})
            descriptions = cve_data.get("descriptions", [])
            desc = next((d["value"] for d in descriptions if d["language"] == "en"), "")
            return {"nvd_description": desc[:300]}
    except Exception:
        pass
    return {}


# ---------------------------------------------------------------------------
# HTML Report
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#f1c40f",
    "LOW":      "#2ecc71",
    "INFO":     "#95a5a6",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def build_html(vulns: List[Vulnerability], scan_target: str = "") -> str:
    counts = {s: sum(1 for v in vulns if v.risk_label == s)
              for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")

    rows = ""
    for v in sorted(vulns, key=lambda x: SEVERITY_ORDER.get(x.risk_label, 9)):
        color = SEVERITY_COLOR.get(v.risk_label, "#aaa")
        cve_link = (f'<a href="https://nvd.nist.gov/vuln/detail/{v.cve}" target="_blank">{v.cve}</a>'
                    if v.cve else "—")
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{color}">{v.risk_label}</span></td>
          <td><strong>{v.title}</strong></td>
          <td>{v.host}</td>
          <td>{v.port}/{v.protocol}</td>
          <td><strong>{v.cvss_score:.1f}</strong></td>
          <td>{cve_link}</td>
          <td class="small">{v.solution[:120] + '...' if len(v.solution) > 120 else v.solution}</td>
          <td class="small">{v.source}</td>
        </tr>"""

    summary_cards = ""
    for sev, color in SEVERITY_COLOR.items():
        count = counts.get(sev, 0)
        summary_cards += f"""
        <div class="card" style="border-top:4px solid {color}">
          <div class="card-count" style="color:{color}">{count}</div>
          <div class="card-label">{sev}</div>
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Vulnerability Risk Report</title>
  <style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: #f4f6f9; color: #333; }}
    .header {{ background: #1a237e; color: white; padding: 24px 32px; }}
    .header h1 {{ margin: 0; font-size: 22px; }}
    .header p {{ margin: 4px 0 0; opacity: .8; font-size: 13px; }}
    .content {{ padding: 24px 32px; }}
    .summary {{ display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }}
    .card {{ background: white; border-radius: 8px; padding: 16px 24px; min-width: 110px;
             box-shadow: 0 1px 4px rgba(0,0,0,.1); text-align: center; }}
    .card-count {{ font-size: 36px; font-weight: 700; }}
    .card-label {{ font-size: 12px; font-weight: 600; color: #666; text-transform: uppercase; }}
    table {{ width: 100%; border-collapse: collapse; background: white;
             border-radius: 8px; overflow: hidden;
             box-shadow: 0 1px 4px rgba(0,0,0,.1); font-size: 13px; }}
    th {{ background: #1a237e; color: white; text-align: left; padding: 10px 12px; font-weight: 600; }}
    td {{ padding: 9px 12px; border-bottom: 1px solid #f0f0f0; vertical-align: top; }}
    tr:last-child td {{ border-bottom: none; }}
    tr:hover td {{ background: #f8f9ff; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
              color: white; font-size: 11px; font-weight: 700; }}
    .small {{ font-size: 12px; color: #555; }}
    a {{ color: #1a237e; }}
    .footer {{ text-align: center; padding: 16px; font-size: 12px; color: #aaa; }}
  </style>
</head>
<body>
  <div class="header">
    <h1>Vulnerability Risk Report</h1>
    <p>Generated: {ts} &nbsp;|&nbsp; Target: {scan_target or 'Multiple sources'} &nbsp;|&nbsp; Total findings: {len(vulns)}</p>
  </div>
  <div class="content">
    <div class="summary">{summary_cards}</div>
    <table>
      <thead>
        <tr>
          <th>Severity</th><th>Vulnerability</th><th>Host</th>
          <th>Port/Proto</th><th>CVSS</th><th>CVE</th>
          <th>Remediation</th><th>Source</th>
        </tr>
      </thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="footer">Risk Scoring Framework — CVSSv3.1 | Auto-generated</div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Excel Report
# ---------------------------------------------------------------------------

def build_excel(vulns: List[Vulnerability], output_path: str):
    df = pd.DataFrame([asdict(v) for v in vulns])
    df["risk_label"] = [v.risk_label for v in vulns]
    df = df.sort_values("cvss_score", ascending=False)

    cols = ["risk_label", "title", "host", "port", "protocol",
            "cvss_score", "cve", "description", "solution", "source"]
    df = df[[c for c in cols if c in df.columns]]

    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        # Full findings sheet
        df.to_excel(writer, sheet_name="All Findings", index=False)

        # Pivot: count by severity and host
        if not df.empty:
            pivot = df.groupby(["host", "risk_label"]).size().unstack(fill_value=0)
            pivot.to_excel(writer, sheet_name="By Host")

            sev_summary = df.groupby("risk_label")["cvss_score"].agg(["count", "mean", "max"])
            sev_summary.columns = ["Count", "Avg CVSS", "Max CVSS"]
            sev_summary.to_excel(writer, sheet_name="Severity Summary")

        # Format
        wb = writer.book
        from openpyxl.styles import PatternFill, Font, Alignment
        COLORS = {
            "CRITICAL": "C0392B", "HIGH": "E67E22",
            "MEDIUM": "F1C40F",   "LOW":  "2ECC71", "INFO": "95A5A6"
        }
        ws = writer.sheets["All Findings"]
        for row in ws.iter_rows(min_row=2, max_row=ws.max_row):
            sev = row[0].value
            if sev in COLORS:
                fill = PatternFill("solid", fgColor=COLORS[sev])
                row[0].fill = fill
                row[0].font = Font(color="FFFFFF", bold=True)

    print(f"  Excel report: {output_path}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def generate_report(vulns: List[Vulnerability], output_dir: str, scan_target: str = ""):
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    html_path = f"{output_dir}/report_{ts}.html"
    excel_path = f"{output_dir}/report_{ts}.xlsx"
    json_path = f"{output_dir}/findings_{ts}.json"

    Path(html_path).write_text(build_html(vulns, scan_target), encoding="utf-8")
    print(f"  HTML report: {html_path}")

    build_excel(vulns, excel_path)

    Path(json_path).write_text(json.dumps([asdict(v) for v in vulns], indent=2))
    print(f"  JSON dump:   {json_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Risk Scoring & Reporting Framework")
    parser.add_argument("--config",  required=True, help="Source config JSON (Nessus + CSV)")
    parser.add_argument("--output",  default="reports", help="Output directory")
    parser.add_argument("--target",  default="", help="Scan target label for report header")
    args = parser.parse_args()

    print("\n[*] Aggregating vulnerability data...")
    cfg = json.loads(Path(args.config).read_text())
    raw = load_vulns_from_config(cfg)
    vulns = deduplicate(raw)

    print(f"\n[*] Generating reports for {len(vulns)} unique findings...")
    generate_report(vulns, args.output, args.target)

    counts = {s: sum(1 for v in vulns if v.risk_label == s) for s in ["CRITICAL","HIGH","MEDIUM","LOW"]}
    print(f"\n{'='*60}")
    print(f"  {len(vulns)} unique findings | CRITICAL:{counts['CRITICAL']} HIGH:{counts['HIGH']} MEDIUM:{counts['MEDIUM']} LOW:{counts['LOW']}")
    print(f"  Reports saved to ./{args.output}/")
    print(f"{'='*60}")
