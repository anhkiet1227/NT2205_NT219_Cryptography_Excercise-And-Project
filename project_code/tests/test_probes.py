"""Prompt 4 checks: probes use only the public API, log input/output, and find real weaknesses."""

import numpy as np
import pytest

from track_a_ml_dl.dataset_builder import FEATURE_NAMES
from track_b_pentest.blackbox_service import BlackBoxAESService, sample_service_config
from track_b_pentest.probes import (
    AUDITOR_PASSWORD_DICTIONARY,
    ProbeBudget,
    ProbeSession,
    evidence_verdict,
    run_blackbox_audit,
)


def audit(label, seed):
    cfg = sample_service_config(label, np.random.default_rng(seed), seed=seed)
    with BlackBoxAESService(cfg) as svc:
        return cfg, run_blackbox_audit("127.0.0.1", svc.port, seed=seed)


@pytest.mark.parametrize("label", range(1, 11))
def test_each_weakness_is_found(label):
    for seed in (11, 12):
        cfg, a = audit(label, seed)
        if label == 9 and cfg.password not in AUDITOR_PASSWORD_DICTIONARY:
            continue  # dictionary coverage is partial on purpose
        assert evidence_verdict(a) == "FAIL", (cfg.variant, a["findings"])
        assert label in [f["class_id"] for f in a["findings"]], (cfg.variant, a["findings"])


def test_secure_services_pass():
    for seed in (21, 22, 23):
        cfg, a = audit(0, seed)
        assert evidence_verdict(a) == "PASS", (cfg.variant, a["findings"])


def test_features_are_measured_and_logged():
    cfg, a = audit(4, 31)
    assert a["complete"] and len(a["features_22"]) == len(FEATURE_NAMES) and a["trace_64"].shape == (64,)
    probes = {e.probe for e in a["log"]}
    assert {"P0_structure", "P1_ecb_pattern", "P2_iv_nonce", "P4_tamper", "P6_padding_oracle", "P9_negative_tests"} <= probes
    for e in a["log"]:
        assert e.request["op"] in ("hello", "encrypt", "decrypt")
        assert set(e.response) <= {"ok", "service", "api", "token", "pt", "error"}
    po = a["evidence"]["padding_oracle"]
    assert po["byte_recovered"] and po["expected_last_byte"] in po["recovered_candidates"]


def test_findings_cite_evidence():
    for label in (1, 5, 6, 8, 10):
        _, a = audit(label, 41)
        for f in a["findings"]:
            assert f["evidence"]["probe"].startswith("P") and f["cwe"].startswith("CWE-")


def test_budget_stops_audit_as_incomplete():
    cfg = sample_service_config(0, np.random.default_rng(1), seed=1)
    with BlackBoxAESService(cfg) as svc:
        a = run_blackbox_audit("127.0.0.1", svc.port, budget=ProbeBudget(max_requests=50))
    assert not a["complete"] and evidence_verdict(a) == "CONDITIONAL"


def test_probes_refuse_non_local_targets():
    with pytest.raises(ValueError):
        ProbeSession("10.0.0.1", 80, ProbeBudget())
