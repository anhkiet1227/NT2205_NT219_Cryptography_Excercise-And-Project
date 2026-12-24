"""
Build the CVE dataset for OWASP A04:2025 Cryptographic Failures from the NVD API 2.0.

1. For every CWE mapped to A04:2025 (owasp_a04_2025_cwes.json), download all NVD CVEs
   with that CWE (paged, 2000 per request).
2. Run a few keyword searches for AES implementation bugs whose CWE sits outside the
   A04 list (padding oracle, timing, missing integrity, ECB, nonce reuse...).
3. Look up individual CVE IDs used in the vulnerability catalog.

Raw API responses are cached gzip-compressed in data/cve/raw/ so the build re-runs offline;
manifest.json records the fetch date, query and SHA-256 of every raw file.
Outputs: nvd_a04_cves.csv (all records), nvd_a04_aes_cves.csv (AES-related subset),
cve_stats.json (counts by CWE, year, CVSS severity, product).

Usage:
  python project_code/data/cve/fetch_nvd_cves.py            # fetch missing pages, then build
  python project_code/data/cve/fetch_nvd_cves.py --offline  # build from cache only
Set NVD_API_KEY in the environment for a higher rate limit (the key is never printed).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import requests

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000

# Searches for AES implementation weaknesses that NVD often files under CWEs outside A04:2025.
KEYWORD_QUERIES = [
    "padding oracle", "AES ECB", "ECB mode", "static IV", "hardcoded IV", "predictable IV",
    "nonce reuse", "GCM nonce", "AES-GCM tag", "authentication tag", "truncated tag",
    "CBC bit flipping", "AES-CBC without", "unauthenticated encryption", "Lucky Thirteen",
    "timing side channel AES", "AES-CTR", "keystream reuse", "hardcoded AES key", "AES key derivation",
]

AES_PATTERN = re.compile(
    r"\bAES\b|\bAES-?(?:128|192|256)\b|\bRijndael\b|\bGCM\b|\bCBC\b|\bECB\b|\bCTR mode\b|"
    r"\bcounter mode\b|initiali[sz]ation vector|\bIVs?\b|\bnonces?\b|padding oracle|"
    r"authentication tag|\bPBKDF2?\b|key derivation|\bKDF\b|keystream|block cipher",
    re.IGNORECASE,
)


def _get(params: Dict[str, Any], session: requests.Session, api_key: Optional[str]) -> Dict[str, Any]:
    headers = {"User-Agent": "nt2205-course-cve-dataset"}
    if api_key:
        headers["apiKey"] = api_key
    for attempt in range(6):
        r = session.get(API, params=params, headers=headers, timeout=60)
        if r.status_code == 200:
            return r.json()
        if r.status_code in (403, 429, 503):
            time.sleep(10 * (attempt + 1))
            continue
        r.raise_for_status()
    raise RuntimeError(f"NVD request failed after retries: {params}")


def _cache_name(kind: str, value: str, start: int) -> Path:
    safe = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_")
    return RAW / f"nvd_{kind}_{safe}_{start}.json.gz"


def fetch(queries: List[Dict[str, str]], offline: bool, log=print) -> List[Path]:
    RAW.mkdir(parents=True, exist_ok=True)
    api_key = os.environ.get("NVD_API_KEY") or None
    delay = 0.8 if api_key else 6.5
    session = requests.Session()
    manifest_path = HERE / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {"files": {}}
    files: List[Path] = []
    for q in queries:
        kind, value = q["kind"], q["value"]
        start = 0
        while True:
            path = _cache_name(kind, value, start)
            if path.exists():
                data = json.loads(gzip.decompress(path.read_bytes()))
            elif offline:
                log(f"  [offline] missing cache {path.name}, skipped")
                break
            else:
                params = {"resultsPerPage": PAGE, "startIndex": start}
                params.update({"cweId": value} if kind == "cwe" else {"keywordSearch": value} if kind == "keyword" else {"cveId": value})
                data = _get(params, session, api_key)
                blob = gzip.compress(json.dumps(data).encode(), mtime=0)
                path.write_bytes(blob)
                manifest["files"][path.name] = {
                    "query": {kind: value, "startIndex": start},
                    "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "sha256": hashlib.sha256(blob).hexdigest(),
                    "totalResults": data.get("totalResults"),
                }
                manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
                log(f"  fetched {kind}={value} start={start}: {len(data.get('vulnerabilities', []))} / {data.get('totalResults')}")
                time.sleep(delay)
            files.append(path)
            start += PAGE
            if start >= int(data.get("totalResults", 0)):
                break
    return files


def _cvss(metrics: Dict[str, Any]) -> tuple:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        for m in metrics.get(key, []) or []:
            d = m.get("cvssData", {})
            sev = d.get("baseSeverity") or m.get("baseSeverity") or ""
            return d.get("baseScore"), sev, key.replace("cvssMetric", "")
    return None, "", ""


def _products(cve: Dict[str, Any]) -> List[str]:
    out = []
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if len(parts) > 5 and m.get("vulnerable"):
                    out.append(f"{parts[3]}:{parts[4]}")
    return sorted(set(out))


def parse_records(files: Iterable[Path], a04_cwes: set) -> Dict[str, Dict[str, Any]]:
    records: Dict[str, Dict[str, Any]] = {}
    for path in files:
        data = json.loads(gzip.decompress(path.read_bytes()))
        source = path.name.split("_")[1]
        for v in data.get("vulnerabilities", []):
            cve = v["cve"]
            cid = cve["id"]
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE-")})
            score, sev, ver = _cvss(cve.get("metrics", {}))
            rec = records.setdefault(cid, {
                "cve_id": cid,
                "published": cve.get("published", "")[:10],
                "description": " ".join(desc.split()),
                "cwes": cwes,
                "a04_cwes": sorted(set(cwes) & a04_cwes),
                "cvss_score": score, "cvss_severity": sev, "cvss_version": ver,
                "products": _products(cve),
                "vuln_status": cve.get("vulnStatus", ""),
                "link": f"https://nvd.nist.gov/vuln/detail/{cid}",
                "sources": [],
            })
            if source not in rec["sources"]:
                rec["sources"].append(source)
    for rec in records.values():
        kw = sorted({m.group(0).lower() for m in AES_PATTERN.finditer(rec["description"])})
        rec["aes_keywords"] = kw
        rec["aes_related"] = bool(kw)
        rec["in_owasp_a04"] = bool(rec["a04_cwes"])
    return records


def write_outputs(records: Dict[str, Dict[str, Any]], owasp: Dict[str, Any]) -> Dict[str, Any]:
    cols = ["cve_id", "published", "cvss_score", "cvss_severity", "cvss_version", "cwes", "a04_cwes",
            "in_owasp_a04", "aes_related", "aes_keywords", "products", "vuln_status", "link", "sources", "description"]

    def dump(path: Path, rows: List[Dict[str, Any]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({c: ";".join(r[c]) if isinstance(r[c], list) else r[c] for c in cols})

    rows = sorted(records.values(), key=lambda r: r["cve_id"])
    a04 = [r for r in rows if r["in_owasp_a04"]]
    aes = [r for r in rows if r["aes_related"]]
    dump(HERE / "nvd_a04_cves.csv", a04)
    dump(HERE / "nvd_a04_aes_cves.csv", aes)
    dump(HERE / "nvd_keyword_and_catalog_cves.csv", [r for r in rows if not r["in_owasp_a04"]])

    def stats(rs: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "total": len(rs),
            "by_a04_cwe": dict(Counter(c for r in rs for c in r["a04_cwes"]).most_common()),
            "by_year": dict(sorted(Counter(r["published"][:4] for r in rs).items())),
            "by_severity": dict(Counter(r["cvss_severity"] or "NONE" for r in rs).most_common()),
            "top_products": dict(Counter(p for r in rs for p in r["products"]).most_common(15)),
        }

    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "owasp_category": owasp["category"],
        "owasp_source_commit": owasp["source_commit"],
        "a04_all": stats(a04),
        "a04_aes_related": stats([r for r in a04 if r["aes_related"]]),
        "aes_related_any_cwe": stats(aes),
        "a04_cwes_with_zero_nvd_records": [c["id"] for c in owasp["cwes"] if not any(c["id"] in r["a04_cwes"] for r in a04)],
    }
    (HERE / "cve_stats.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--extra-cve", nargs="*", default=[], help="additional CVE IDs to look up")
    args = ap.parse_args()
    owasp = json.loads((HERE / "owasp_a04_2025_cwes.json").read_text())
    a04 = {c["id"] for c in owasp["cwes"]}
    catalog_ids = json.loads((HERE / "aes_class_cve_mapping.json").read_text()) if (HERE / "aes_class_cve_mapping.json").exists() else {}
    extra = sorted({e["cve_id"] for c in catalog_ids.get("classes", []) for e in c.get("cves", [])} | set(args.extra_cve))
    queries = [{"kind": "cwe", "value": c} for c in sorted(a04, key=lambda s: int(s.split("-")[1]))]
    queries += [{"kind": "keyword", "value": k} for k in KEYWORD_QUERIES]
    queries += [{"kind": "cveid", "value": c} for c in extra]
    files = fetch(queries, offline=args.offline)
    records = parse_records(files, a04)
    s = write_outputs(records, owasp)
    print(json.dumps({k: (v["total"] if isinstance(v, dict) and "total" in v else v) for k, v in s.items()}, indent=1))


if __name__ == "__main__":
    sys.exit(main())
