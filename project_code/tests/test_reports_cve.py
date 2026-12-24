"""Prompt 7 checks: reports and Track C carry verified CVE links and follow the rule verdict."""

import json
import re
from pathlib import Path

from track_b_pentest.cve_refs import cve_refs_for_class, enrich_findings, findings_markdown
from track_c_llm_advisor.llm_security_advisor import _synthesize_expert_advisory, build_llm_advisor_prompt

ROOT = Path(__file__).resolve().parents[1]
MAPPING = json.loads((ROOT / "data" / "cve" / "aes_class_cve_mapping.json").read_text(encoding="utf-8"))
VERIFIED = {e["cve_id"] for c in MAPPING["classes"] for e in c["cves"]}


def _report(name):
    return json.loads((ROOT / "outputs" / "reports" / name).read_text(encoding="utf-8"))


def test_every_vuln_class_has_linked_cves():
    for cid in range(1, 11):
        refs = cve_refs_for_class(cid)
        assert refs and all(r["link"].startswith("https://nvd.nist.gov/vuln/detail/CVE-") for r in refs)
    assert cve_refs_for_class(0) == []


def test_enrich_keeps_finding_and_adds_owasp():
    f = {"finding_id": "F-ECB", "class_id": 1, "cwe": "CWE-327", "severity": "HIGH", "title": "x", "evidence": {"a": 1}}
    g = enrich_findings([f])[0]
    assert g["evidence"] == {"a": 1} and "A04:2025" in g["owasp"] and g["cve_refs"]
    assert "nvd.nist.gov" in findings_markdown([g])


def test_saved_fail_reports_cite_only_verified_cves():
    for p in (ROOT / "outputs" / "reports").glob("audit_target_*_FAIL_*.json"):
        r = json.loads(p.read_text(encoding="utf-8"))
        assert r["findings"], p.name
        for f in r["findings"]:
            assert {c["cve_id"] for c in f["cve_refs"]} <= VERIFIED
        assert r["evidence_log_path"] and (ROOT / r["evidence_log_path"]).exists()


def test_track_c_uses_rule_class_and_verified_cves_only():
    r = _report("audit_target_07_FAIL_04_SSO_PADDING_ORACLE.json")
    r = dict(r, track_a_detection=dict(r["track_a_detection"], consensus_class_id=0,
                                       consensus_class_name="SECURE_AES_GCM_BASELINE"))
    md = _synthesize_expert_advisory(r)
    assert "Lỗ Hổng #4" in md  # follows the rule finding, not the (forced wrong) model
    cited = set(re.findall(r"CVE-\d{4}-\d+", md))
    assert cited and cited <= VERIFIED | {"CVE-2014-3566"}
    prompt = build_llm_advisor_prompt(r)
    assert "chỉ trích dẫn CVE có trong danh sách" in prompt and "cwe_id" not in prompt
