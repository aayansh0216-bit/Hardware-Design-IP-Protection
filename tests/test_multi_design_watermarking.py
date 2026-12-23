"""Tests for multi-design watermarking with v1..vN variables, R1..Rk registers, and 32/64/128/256 lengths."""

import pytest
from fastapi.testclient import TestClient

from hardware_ip_protection.hls.benchmark_designs import DESIGN_FACTORIES, build_design
from hardware_ip_protection.hls.cig import CIG, WatermarkCIGMapper, WatermarkCapacityAnalyzer
from hardware_ip_protection.hls.dfg import get_variable_index
from hardware_ip_protection.hls.register_allocator import RegisterAllocator
from hardware_ip_protection.hls.rtl_generator import RTLGenerator
from hardware_ip_protection.web.app import app

ALL_DESIGNS = list(DESIGN_FACTORIES.keys())
WM_LENGTHS = [32, 64, 128, 256]


@pytest.mark.parametrize("design_id", ALL_DESIGNS)
def test_clean_v_naming_and_1_indexed_registers(design_id: str):
    dfg, sched = build_design(design_id)
    svars = dfg.storage_variables
    assert all(v.startswith("v") and v[1:].isdigit() for v in svars), f"{design_id}: non-v naming {svars[:5]}"
    assert [get_variable_index(v) for v in svars] == list(range(1, len(svars) + 1))

    base_cig = CIG(sched)
    alloc = RegisterAllocator.allocate(base_cig)
    assert "R0" not in alloc.registers
    assert alloc.registers[0] == "R1"
    assert alloc.registers[-1] == f"R{alloc.register_count}"

    rtl = RTLGenerator.generate_verilog(alloc, is_protected=False)
    assert f"module {dfg.name}_original" in rtl


@pytest.mark.parametrize("design_id", ALL_DESIGNS)
@pytest.mark.parametrize("wm_len", WM_LENGTHS)
def test_variable_length_watermarking_api(design_id: str, wm_len: int):
    client = TestClient(app)
    resp = client.post(
        "/api/watermark/run_design",
        json={"design_id": design_id, "watermark_length": wm_len},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["design_id"] == design_id
    assert data["watermark_length"] == wm_len
    assert data["embedding_verified"] is True
    assert "R0" not in data["pre_registers"]
    assert "R0" not in data["post_registers"]
    assert data["post_registers"][0] == "R1"
    assert data["secured_length"] == data["e4_length"] + data["r5_length"]
    assert len(data["secured_encoding_ES"]) == data["secured_length"]


def test_even_even_odd_odd_rule_and_4dct_256_reuse():
    dfg, sched = build_design("4dct")
    base_cig = CIG(sched)
    cap = WatermarkCapacityAnalyzer.analyze(base_cig)
    assert cap["max_capacity"] == 256
    assert cap["requires_pair_reuse_for_256"] is True

    wm_bits = ("01" * 128)
    constrained = WatermarkCIGMapper.embed_watermark(base_cig, wm_bits)
    assert len(constrained.embedding_log) == 256
    for entry in constrained.embedding_log:
        u, v = entry["pair"]
        ui, vi = get_variable_index(u), get_variable_index(v)
        if entry["bit"] == 0:
            assert ui % 2 == 0 and vi % 2 == 0
            assert entry["rule"] == "EVEN_EVEN"
        else:
            assert ui % 2 == 1 and vi % 2 == 1
            assert entry["rule"] == "ODD_ODD"

    alloc = RegisterAllocator.allocate(constrained)
    assert alloc.embedding_verified is True
    assert "R0" not in alloc.registers
