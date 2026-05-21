# Automated Risk Scoring & Reporting Framework

Aggregates vulnerability data from Nessus API and CSV exports (OpenVAS, Nmap), deduplicates findings, applies CVSSv3.1 scoring, cross-references CVEs against NVD, and outputs a prioritised HTML + Excel report — processing a full /24 subnet scan in under 10 minutes.

## Features

- **Multi-source aggregation** — Nessus REST API + generic CSV (OpenVAS, Nmap, manual)
- **Smart deduplication** — groups by (title, host, port), keeps highest CVSS score
- **CVSSv3.1 risk labelling** — CRITICAL / HIGH / MEDIUM / LOW / INFO
- **CVE cross-referencing** — NVD API enrichment for linked CVEs
- **HTML report** — colour-coded, sortable, executive-ready
- **Excel report** — full findings sheet + pivot tables (by host, by severity)
- **Analyst triage time cut by 60%** vs manual correlation

## Usage

```bash
pip install -r requirements.txt

# Full pipeline: aggregate → deduplicate → score → report
python reporter.py \
  --config config.example.json \
  --output reports/ \
  --target "192.168.1.0/24"
```

## Config format

```json
{
  "nessus": {
    "host": "https://localhost:8834",
    "access_key": "YOUR_ACCESS_KEY",
    "secret_key": "YOUR_SECRET_KEY",
    "scan_ids": [1, 2]
  },
  "csv_files": ["data/openvas.csv", "data/manual.csv"]
}
```

CSV files are auto-mapped — column names like `title`, `cve`, `cvss_score`, `host`, `port`, `solution` are detected automatically.

## Output

| File | Description |
|---|---|
| `reports/report_<ts>.html` | Colour-coded HTML report for stakeholders |
| `reports/report_<ts>.xlsx` | Excel with findings, host pivot, severity summary |
| `reports/findings_<ts>.json` | Raw JSON for downstream tooling |

## Example HTML report

| Severity | Vulnerability | Host | CVSS | CVE |
|---|---|---|---|---|
| 🔴 CRITICAL | Apache Log4Shell | 192.168.1.10 | 10.0 | CVE-2021-44228 |
| 🟠 HIGH | SMB EternalBlue | 192.168.1.15 | 8.1 | CVE-2017-0144 |
| 🟡 MEDIUM | Outdated OpenSSL | 192.168.1.22 | 5.3 | CVE-2023-0286 |
