"""Tests for generalized multi-design black-box interrogation engine and API."""

import pytest
from fastapi.testclient import TestClient

from hardware_ip_protection.verification.design_profiles import (
    DESIGN_PROFILES,
    get_design_profile,
)
from hardware_ip_protection.verification.interrogation_engine import (
    EXPECTED_251_SECURED_BITSTREAM,
)
from hardware_ip_protection.verification.multi_design_interrogation import (
    MultiDesignInterrogationEngine,
)
from hardware_ip_protection.web.app import app


EXPECTED_DESIGN_IDS = [
    "iir_butterworth",
    "4dct",
    "8dct",
    "dwt",
    "fir16",
    "cnn3x3",
    "cnn5x5",
]


def test_all_seven_profiles_present_and_jpeg_excluded():
    assert list(DESIGN_PROFILES.keys()) == EXPECTED_DESIGN_IDS
    assert "jpeg" not in DESIGN_PROFILES
    assert DESIGN_PROFILES["iir_butterworth"].expected_secured_bitstream == EXPECTED_251_SECURED_BITSTREAM


@pytest.mark.parametrize("design_id", EXPECTED_DESIGN_IDS)
def test_honest_claimant_reconstructs_valid_encoding(design_id: str):
    res = MultiDesignInterrogationEngine.run_honest_simulation(design_id)
    assert res["validation_status"] == "VALID"
    assert res["outcome"] == "COMPLETE_VALID"
    assert res["mismatch_bits"] == 0
    assert res["contradictions"] == []
    assert res["total_questions"] == res["e4_questions"] + res["r5_questions"]
    assert res["elapsed_time_ms"] >= 0.0
    assert set(res["checkpoints"].keys()) == {"CP0", "CP1", "CP2", "CP3", "CP4", "CP5", "CP6"}
    assert res["checkpoints"]["CP6"]["joint_entropy"] == 0.0


@pytest.mark.parametrize("design_id", EXPECTED_DESIGN_IDS)
def test_single_lie_caught_as_contradiction_or_invalid(design_id: str):
    p = get_design_profile(design_id)
    r1_num = int("".join(c for c in p.post_embedding_registers["V1"] if c.isdigit()))
    cases = [
        ("Q0.2", p.total_zeros + 1),
        ("Q2.4", "no" if p.total_ones % 2 == 0 else "yes"),
        ("Q6.1", sum(u.b_val for u in p.units) + 1),
        ("Q8.1", p.r5_len + 4),
        ("Q9.3", p.r5_ones + 1),
        ("Q11.1", "no" if r1_num % 2 != 0 else "yes"),
    ]
    for qid, wrong in cases:
        res = MultiDesignInterrogationEngine.run_single_lie_test(design_id, qid, wrong)
        assert res["caught"] is True, f"Single lie missed for {design_id} on {qid}={wrong}"
        assert res["validation_status"] == "INVALID"


def test_multi_design_api_endpoints():
    client = TestClient(app)

    resp_designs = client.get("/api/judge/designs")
    assert resp_designs.status_code == 200
    designs = resp_designs.json()["designs"]
    assert len(designs) == 7

    resp_sim_one = client.post("/api/judge/multi/simulate", json={"design_id": "4dct"})
    assert resp_sim_one.status_code == 200
    data = resp_sim_one.json()
    assert data["design_id"] == "4dct"
    assert data["validation_status"] == "VALID"
    assert data["total_bits"] == 130

    resp_lie = client.post(
        "/api/judge/multi/single_lie",
        json={"design_id": "cnn3x3", "question_id": "Q0.2", "wrong_answer": 999},
    )
    assert resp_lie.status_code == 200
    assert resp_lie.json()["caught"] is True
