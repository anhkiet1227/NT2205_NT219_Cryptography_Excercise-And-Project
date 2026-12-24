"""Prompt 2 checks: CVE dataset parses from cache; every catalog CVE is verified and linked."""

import csv
import gzip
import json
import re
from pathlib import Path

import pytest

from track_a_ml_dl.dataset_builder import AES_10_VULNERABILITIES_CATALOG

CVE_DIR = Path(__file__).resolve().parents[1] / "data" / "cve"


A04 = {c["id"] for c in json.loads((CVE_DIR / "owasp_a04_2025_cwes.json").read_text())["cwes"]}


def load_mapping():
    return json.loads((CVE_DIR / "aes_class_cve_mapping.json").read_text(encoding="utf-8"))


def test_owasp_cwe_list_is_pinned():
    o = json.loads((CVE_DIR / "owasp_a04_2025_cwes.json").read_text())
    assert o["category"].startswith("A04:2025") and len(o["cwes"]) == 32
    assert re.fullmatch(r"[0-9a-f]{40}", o["source_commit"]) and len(o["source_markdown_sha256"]) == 64


def test_parser_runs_on_cached_sample():
    import importlib.util

    spec = importlib.util.spec_from_file_location("fetch_nvd_cves", CVE_DIR / "fetch_nvd_cves.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parse_records = mod.parse_records

    sample = sorted((CVE_DIR / "raw").glob("nvd_cwe_CWE_327_0.json.gz"))
    assert sample, "cache for CWE-327 missing"
    recs = parse_records(sample, {"CWE-327"})
    assert len(recs) > 50
    r = next(iter(recs.values()))
    assert r["link"].startswith("https://nvd.nist.gov/vuln/detail/CVE-") and "CWE-327" in r["a04_cwes"]


def test_manifest_hashes_match_cache():
    import hashlib

    man = json.loads((CVE_DIR / "manifest.json").read_text())["files"]
    for name, meta in list(man.items())[:10]:
        assert hashlib.sha256((CVE_DIR / "raw" / name).read_bytes()).hexdigest() == meta["sha256"]


def test_csv_outputs_have_expected_columns():
    with (CVE_DIR / "nvd_a04_aes_cves.csv").open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows and {"cve_id", "cwes", "cvss_score", "link", "description"} <= set(rows[0])


def _verified_records():
    recs = {}
    for p in (CVE_DIR / "raw").glob("nvd_*.json.gz"):
        for v in json.loads(gzip.decompress(p.read_bytes())).get("vulnerabilities", []):
            c = v["cve"]
            recs[c["id"]] = {d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])}
    return recs


def test_every_catalog_cve_is_verified_linked_and_cwe_consistent():
    mapping = load_mapping()
    recs = _verified_records()
    for cls in mapping["classes"]:
        class_cwes = set(cls["cwe_primary"]) | set(cls["owasp_a04_related_cwes"])
        for e in cls["cves"]:
            assert e["cve_id"] in recs, f"{e['cve_id']} not in the NVD cache"
            assert e["link"] == f"https://nvd.nist.gov/vuln/detail/{e['cve_id']}"
            assert set(cls["owasp_a04_related_cwes"]) <= A04, cls["class_id"]
            nvd = recs[e["cve_id"]]
            assert set(e["nvd_cwes"]) == {c for c in nvd if c.startswith(("CWE-", "NVD-"))}, e["cve_id"]
            assert (set(e["nvd_cwes"]) & class_cwes) or e.get("cwe_note"), \
                f"{e['cve_id']}: NVD CWE {e['nvd_cwes']} differs from class CWEs without a note"


@pytest.mark.parametrize("entry", AES_10_VULNERABILITIES_CATALOG, ids=lambda e: e["vuln_id"])
def test_catalog_cites_only_mapped_cves(entry):
    mapping = {c["class_id"]: c for c in load_mapping()["classes"]}
    allowed = {e["cve_id"] for e in mapping[entry["class_id"]]["cves"]}
    cited = set(re.findall(r"CVE-\d{4}-\d+", entry["cve_examples"]))
    assert cited <= allowed, f"{entry['vuln_id']} cites unverified CVEs: {cited - allowed}"
    assert "A04:2025" in entry["owasp"]
