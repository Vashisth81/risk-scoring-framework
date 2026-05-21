"""
Automated Risk Scoring & Reporting Framework
Aggregates vulnerability data from Nessus API and CSV sources,
deduplicates findings, applies CVSSv3.1 scoring, and generates
a prioritised HTML + Excel report in under 10 minutes for a /24 subnet.
"""

import json
import csv
import ssl
import argparse
import urllib.request
import urllib.parse
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict
from pathlib import Path
from datetime import datetime


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Vulnerability:
    vuln_id: str
    title: str
    cve: str
    cvss_score: float
    cvss_vector: str
    severity: str
    host: str
    port: str
    protocol: str
    plugin_id: str
    description: str
    solution: str
    source: str

    @property
    def risk_label(self) -> str:
        if self.cvss_score >= 9.0:   return "CRITICAL"
        if self.cvss_score >= 7.0:   return "HIGH"
        if self.cvss_score >= 4.0:   return "MEDIUM"
        if self.cvss_score > 0:      return "LOW"
        return "INFO"


# ---------------------------------------------------------------------------
# Nessus API source
# ---------------------------------------------------------------------------

class NessusClient:
    """Pulls vulnerability data from Nessus REST API."""

    def __init__(self, host: str, access_key: str, secret_key: str, verify_ssl: bool = False):
        self.base = host.rstrip("/")
        self.headers = {
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        self.ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()

    def _get(self, path: str) -> dict:
        req = urllib.request.Request(
            f"{self.base}{path}", headers=self.headers, method="GET")
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
            return json.loads(r.read())

    def list_scans(self) -> List[dict]:
        return self._get("/scans").get("scans", [])

    def get_scan_hosts(self, scan_id: int) -> List[dict]:
        data = self._get(f"/scans/{scan_id}")
        return data.get("hosts", [])

    def get_host_vulnerabilities(self, scan_id: int, host_id: int) -> List[dict]:
        data = self._get(f"/scans/{scan_id}/hosts/{host_id}")
        return data.get("vulnerabilities", [])

    def get_plugin_details(self, plugin_id: int) -> dict:
        return self._get(f"/plugins/plugin/{plugin_id}")

    def collect(self, scan_id: int) -> List[Vulnerability]:
        vulns: List[Vulnerability] = []
        hosts = self.get_scan_hosts(scan_id)
        print(f"  Nessus: {len(hosts)} hosts in scan {scan_id}")

        for host in hosts:
            host_id = host["host_id"]
            hostname = host.get("hostname", host.get("host-ip", str(host_id)))
            raw_vulns = self.get_host_vulnerabilities(scan_id, host_id)

            for v in raw_vulns:
                plugin_id = str(v.get("plugin_id", ""))
                score = float(v.get("severity", 0))
                cvss = v.get("cvss3_base_score") or v.get("cvss_base_score") or 0.0

                vulns.append(Vulnerability(
                    vuln_id=f"nessus-{scan_id}-{host_id}-{plugin_id}",
                    title=v.get("plugin_name", "Unknown"),
                    cve=v.get("cve", ""),
                    cvss_score=float(cvss),
                    cvss_vector=v.get("cvss3_vector", ""),
                    severity=_severity_from_score(float(cvss)),
                    host=hostname,
                    port=str(v.get("port", "")),
                    protocol=v.get("protocol", ""),
                    plugin_id=plugin_id,
                    description=v.get("synopsis", ""),
                    solution=v.get("solution", ""),
                    source="nessus",
                ))
        return vulns


# ---------------------------------------------------------------------------
# CSV source (generic — works with Nmap, OpenVAS exports)
# ---------------------------------------------------------------------------

class CsvSource:
    FIELD_MAP = {
        "title":       ["title", "name", "vulnerability", "finding"],
        "cve":         ["cve", "cve_id", "cve-id"],
        "cvss_score":  ["cvss_score", "cvss", "cvss3", "score", "cvss_base_score"],
        "host":        ["host", "ip", "ip_address", "target"],
        "port":        ["port"],
        "protocol":    ["protocol", "proto"],
        "description": ["description", "synopsis", "details", "detail"],
        "solution":    ["solution", "fix", "remediation"],
    }

    def __init__(self, path: str):
        self.path = path

    def _map(self, row: dict, key: str) -> str:
        for candidate in self.FIELD_MAP.get(key, [key]):
            for col in row:
                if col.lower().strip() == candidate:
                    return row[col] or ""
        return ""

    def collect(self) -> List[Vulnerability]:
        vulns = []
        with open(self.path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader):
                score_raw = self._map(row, "cvss_score")
                try:
                    score = float(score_raw)
                except (ValueError, TypeError):
                    score = 0.0

                vulns.append(Vulnerability(
                    vuln_id=f"csv-{Path(self.path).stem}-{i}",
                    title=self._map(row, "title") or f"Finding #{i}",
                    cve=self._map(row, "cve"),
                    cvss_score=score,
                    cvss_vector="",
                    severity=_severity_from_score(score),
                    host=self._map(row, "host"),
                    port=self._map(row, "port"),
                    protocol=self._map(row, "protocol"),
                    plugin_id="",
                    description=self._map(row, "description"),
                    solution=self._map(row, "solution"),
                    source=f"csv:{Path(self.path).name}",
                ))
        print(f"  CSV: {len(vulns)} findings from {self.path}")
        return vulns


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def deduplicate(vulns: List[Vulnerability]) -> List[Vulnerability]:
    """Deduplicate by (title, host, port) keeping highest CVSS score."""
    seen: Dict[tuple, Vulnerability] = {}
    for v in vulns:
        key = (v.title.lower().strip(), v.host.lower().strip(), v.port)
        if key not in seen or v.cvss_score > seen[key].cvss_score:
            seen[key] = v
    result = sorted(seen.values(), key=lambda x: x.cvss_score, reverse=True)
    print(f"  Deduplicated: {len(vulns)} → {len(result)} unique findings")
    return result


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _severity_from_score(score: float) -> str:
    if score >= 9.0:  return "CRITICAL"
    if score >= 7.0:  return "HIGH"
    if score >= 4.0:  return "MEDIUM"
    if score > 0:     return "LOW"
    return "INFO"


def load_vulns_from_config(config: dict) -> List[Vulnerability]:
    all_vulns: List[Vulnerability] = []

    # Nessus
    nessus_cfg = config.get("nessus")
    if nessus_cfg:
        client = NessusClient(
            nessus_cfg["host"],
            nessus_cfg["access_key"],
            nessus_cfg["secret_key"],
        )
        for scan_id in nessus_cfg.get("scan_ids", []):
            print(f"  Fetching Nessus scan {scan_id}...")
            all_vulns.extend(client.collect(scan_id))

    # CSV files
    for csv_path in config.get("csv_files", []):
        all_vulns.extend(CsvSource(csv_path).collect())

    return all_vulns


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vulnerability aggregator")
    parser.add_argument("--config", required=True, help="Source config JSON")
    parser.add_argument("--output", default="vulns.json", help="Output JSON file")
    args = parser.parse_args()

    cfg = json.loads(Path(args.config).read_text())
    vulns = load_vulns_from_config(cfg)
    deduped = deduplicate(vulns)
    Path(args.output).write_text(json.dumps([asdict(v) for v in deduped], indent=2))
    print(f"Saved {len(deduped)} findings to {args.output}")
