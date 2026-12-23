"""
Multi-Design Profile Registry for Generalized Interrogation Engine.

Stores canonical DFG schedules and pre-/post-embedding register allocations
for all 7 supported hardware IP designs (excluding JPEG, which has no schedule
or encoding tables in the source specification):

    1. iir_butterworth  (13 nodes,  7 steps, 27 vars -> 143 + 108 =  251 bits)
    2. 4dct             ( 7 nodes,  4 steps, 15 vars ->  70 +  60 =  130 bits)
    3. 8dct             (15 nodes,  8 steps, 31 vars -> 165 + 124 =  289 bits)
    4. dwt              (17 nodes, 10 steps, 27 vars -> 204 + 108 =  312 bits)
    5. fir16            (31 nodes, 16 steps, 79 vars -> 372 + 316 =  688 bits)
    6. cnn3x3           (17 nodes,  9 steps, 35 vars -> 221 + 140 =  361 bits)
    7. cnn5x5           (49 nodes, 10 steps, 99 vars -> 735 + 396 = 1131 bits)

All Rules 1-4 bitstreams are computed deterministically via standard binary
Rules 1-4 encoding (fixing printed PDF typos noted during analysis).
Rule 5 bitstreams are computed deterministically via odd='01' / even='00' parity.
The saved secured encoding E_S = E4 || Rule5_post is used solely as a ground-truth
oracle for reference-claimant simulation and final VALID/INVALID bitstream checking
(no watermarking or Pedersen commitment verification).
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

from hardware_ip_protection.hls.structural_encoder import DesignStructuralEncoder


def _expand_reg_groups(groups: Dict[str, List[int]]) -> Dict[str, str]:
    """Expands {reg_name: [var_indices]} into {'V{i}': reg_name}."""
    mapping: Dict[str, str] = {}
    for reg, var_nums in groups.items():
        for v in var_nums:
            key = f"V{v}"
            if key in mapping:
                raise ValueError(f"Duplicate variable {key} assigned to both {mapping[key]} and {reg}")
            mapping[key] = reg
    return mapping


class DesignUnitMeta(BaseModel):
    unit_index: int
    node_id: int
    cs_step: int
    op_type: str  # "mul" or "add"
    a_val: int
    b_val: int
    c_val: int
    d_val: int
    a_bits: str
    b_bits: str
    c_bits: str
    d_bits: str
    ones: int
    bits: str


class DesignProfile(BaseModel):
    design_id: str
    name: str
    size_class: str  # "Small", "Moderate", "Large"
    description: str
    num_steps: int
    num_nodes: int
    num_variables: int
    field_a_width: int = 4
    field_b_width: int
    field_c_width: int = 1
    field_d_width: int
    unit_len: int
    e4_len: int
    r5_len: int
    total_len: int
    e4_zeros: int
    e4_ones: int
    r5_zeros: int
    r5_ones: int
    total_zeros: int
    total_ones: int
    canonical_nodes: List[int]
    units: List[DesignUnitMeta]
    pre_embedding_registers: Dict[str, str]
    post_embedding_registers: Dict[str, str]
    expected_e4_bitstream: str
    expected_r5_pre_bitstream: str
    expected_r5_post_bitstream: str
    expected_secured_bitstream: str
    a_runs: List[List[int]]  # 1-based unit indices grouped by equal A value
    r5_chunk_size: int = 9
    notes: List[str] = Field(default_factory=list)


def _build_profile(
    design_id: str,
    name: str,
    size_class: str,
    description: str,
    schedule: List[Tuple[int, List[Tuple[int, str]]]],
    pre_regs: Dict[str, str],
    post_regs: Dict[str, str],
    num_variables: int,
    r5_chunk_size: int = 9,
    notes: Optional[List[str]] = None,
) -> DesignProfile:
    """
    Constructs a fully verified DesignProfile using standard Rules 1-4 and Rule 5.
    schedule: list of (step_number_1based, [(node_id, op_type), ...])
    """
    all_nodes = [nid for _, items in schedule for nid, _ in items]
    num_nodes = len(all_nodes)
    num_steps = len(schedule)
    max_per_step = max(len(items) for _, items in schedule)

    field_a_w = 4
    field_b_w = max(1, math.ceil(math.log2(num_nodes)))
    field_c_w = 1
    field_d_w = max(2, math.ceil(math.log2(max_per_step + 1)))
    unit_len = field_a_w + field_b_w + field_c_w + field_d_w

    # Validate register coverage V1..V{num_variables}
    for label, rmap in (("pre", pre_regs), ("post", post_regs)):
        missing = [f"V{i}" for i in range(1, num_variables + 1) if f"V{i}" not in rmap]
        if missing:
            raise ValueError(f"[{design_id}] Missing {label}-embedding variables: {missing[:10]}")
        if len(rmap) != num_variables:
            raise ValueError(f"[{design_id}] Expected {num_variables} {label}-embedding vars, got {len(rmap)}")

    units: List[DesignUnitMeta] = []
    e4_parts: List[str] = []
    unit_idx = 0
    for step_num, items in schedule:
        node_count = len(items)
        _, _, r1_bits = DesignStructuralEncoder.encode_rule1(step_num, node_count)
        r4_bits = DesignStructuralEncoder.encode_rule4(node_count, field_d_w)
        for nid, op in items:
            unit_idx += 1
            r2_bits = DesignStructuralEncoder.encode_rule2(nid, field_b_w)
            r3_bits = DesignStructuralEncoder.encode_rule3(op, allow_sub_as_adder=True)
            bits = f"{r1_bits}{r2_bits}{r3_bits}{r4_bits}"
            units.append(
                DesignUnitMeta(
                    unit_index=unit_idx,
                    node_id=nid,
                    cs_step=step_num,
                    op_type=op,
                    a_val=int(r1_bits, 2),
                    b_val=int(r2_bits, 2),
                    c_val=int(r3_bits, 2),
                    d_val=int(r4_bits, 2),
                    a_bits=r1_bits,
                    b_bits=r2_bits,
                    c_bits=r3_bits,
                    d_bits=r4_bits,
                    ones=bits.count("1"),
                    bits=bits,
                )
            )
            e4_parts.append(bits)

    e4_bs = "".join(e4_parts)
    r5_pre_bs, _ = DesignStructuralEncoder.encode_rule5(pre_regs, num_variables=num_variables)
    r5_post_bs, _ = DesignStructuralEncoder.encode_rule5(post_regs, num_variables=num_variables)
    secured_bs = e4_bs + r5_post_bs

    # Compute A-runs (1-based unit indices)
    a_runs: List[List[int]] = []
    curr_run = [units[0].unit_index]
    for i in range(1, len(units)):
        if units[i].a_val == units[i - 1].a_val:
            curr_run.append(units[i].unit_index)
        else:
            a_runs.append(curr_run)
            curr_run = [units[i].unit_index]
    a_runs.append(curr_run)

    return DesignProfile(
        design_id=design_id,
        name=name,
        size_class=size_class,
        description=description,
        num_steps=num_steps,
        num_nodes=num_nodes,
        num_variables=num_variables,
        field_a_width=field_a_w,
        field_b_width=field_b_w,
        field_c_width=field_c_w,
        field_d_width=field_d_w,
        unit_len=unit_len,
        e4_len=len(e4_bs),
        r5_len=len(r5_post_bs),
        total_len=len(secured_bs),
        e4_zeros=e4_bs.count("0"),
        e4_ones=e4_bs.count("1"),
        r5_zeros=r5_post_bs.count("0"),
        r5_ones=r5_post_bs.count("1"),
        total_zeros=secured_bs.count("0"),
        total_ones=secured_bs.count("1"),
        canonical_nodes=all_nodes,
        units=units,
        pre_embedding_registers=pre_regs,
        post_embedding_registers=post_regs,
        expected_e4_bitstream=e4_bs,
        expected_r5_pre_bitstream=r5_pre_bs,
        expected_r5_post_bitstream=r5_post_bs,
        expected_secured_bitstream=secured_bs,
        a_runs=a_runs,
        r5_chunk_size=r5_chunk_size,
        notes=notes or [],
    )


# ---------------------------------------------------------------------------
# 1. IIR Butterworth (Pages 3-9)
# ---------------------------------------------------------------------------
_IIR_SCHEDULE = [
    (1, [(1, "mul"), (2, "mul")]),
    (2, [(8, "add"), (3, "mul"), (4, "mul")]),
    (3, [(9, "add"), (5, "mul"), (6, "mul")]),
    (4, [(10, "add"), (7, "mul")]),
    (5, [(11, "add")]),
    (6, [(12, "add")]),
    (7, [(13, "add")]),
]
_IIR_PRE = dict(DesignStructuralEncoder.BUTTERWORTH_PRE_EMBEDDING_REGISTERS)
_IIR_POST = dict(DesignStructuralEncoder.BUTTERWORTH_POST_EMBEDDING_REGISTERS)

# ---------------------------------------------------------------------------
# 2. 4DCT (Page 10)
# ---------------------------------------------------------------------------
_DCT4_SCHEDULE = [
    (1, [(1, "mul"), (2, "mul")]),
    (2, [(3, "add"), (4, "add"), (5, "mul")]),
    (3, [(6, "add")]),
    (4, [(7, "add")]),
]
_DCT4_PRE = _expand_reg_groups({
    "R1": [1, 5, 11, 14, 15],
    "R2": [2],
    "R3": [3, 6],
    "R4": [4],
    "R5": [7, 12],
    "R6": [8],
    "R7": [9, 13],
    "R8": [10],
})
_DCT4_POST = _expand_reg_groups({
    "R1": [1, 5],  # Fixed PDF typo: row 5 printed "R1 V10 0100" instead of "R1 V5"
    "R2": [2, 9],
    "R3": [3, 6],
    "R4": [4, 11],
    "R5": [7, 14],
    "R6": [13],
    "R7": [12],
    "R8": [8, 10, 15],
})

# ---------------------------------------------------------------------------
# 3. 8DCT (Pages 11-12)
# ---------------------------------------------------------------------------
_DCT8_SCHEDULE = [
    (1, [(1, "mul"), (2, "mul")]),
    (2, [(3, "add"), (4, "mul"), (5, "mul")]),
    (3, [(6, "add"), (7, "add"), (8, "add")]),
    (4, [(9, "add"), (10, "mul"), (11, "mul")]),
    (5, [(12, "add")]),
    (6, [(13, "add")]),
    (7, [(14, "add")]),
    (8, [(15, "add")]),
]
_DCT8_PRE = _expand_reg_groups({
    "R1": [1, 17, 25, 26, 27, 28, 29, 30, 31],
    "R2": [2],
    "R3": [3, 18],
    "R4": [4],
    "R5": [5, 19],
    "R6": [6],
    "R7": [7, 20],
    "R8": [8],
    "R9": [9, 21],
    "R10": [10],
    "R11": [11, 22],
    "R12": [12],
    "R13": [13, 23],
    "R14": [14],
    "R15": [15, 24],
    "R16": [16],
})
_DCT8_POST = _expand_reg_groups({
    "R1": [1, 26, 28],
    "R2": [2, 17, 21, 25, 29],
    "R3": [3],
    "R4": [4, 19, 23],
    "R5": [5, 30],
    "R6": [6],
    "R7": [7, 20],
    "R8": [8],
    "R9": [9, 22],
    "R10": [10],
    "R11": [11, 24],
    "R12": [12],
    "R13": [13, 31],
    "R14": [14],
    "R15": [15, 27],
    "R16": [16],
    "R17": [18],
})

# ---------------------------------------------------------------------------
# 4. DWT (Page 13)
# ---------------------------------------------------------------------------
_DWT_SCHEDULE = [
    (1, [(2, "mul"), (3, "mul")]),
    (2, [(6, "add"), (4, "mul"), (5, "mul")]),
    (3, [(1, "mul"), (7, "add")]),
    (4, [(8, "mul"), (9, "add")]),
    (5, [(10, "add")]),
    (6, [(11, "mul"), (12, "add")]),
    (7, [(13, "add")]),
    (8, [(14, "add"), (15, "mul")]),
    (9, [(16, "add")]),
    (10, [(17, "add")]),
]
_DWT_PRE = _expand_reg_groups({
    "R1": [1, 11, 16, 20, 21, 22, 23, 24, 25, 26, 27],
    "R2": [2],
    "R3": [3, 12],
    "R4": [4],
    "R5": [5, 13, 17],
    "R6": [6],
    "R7": [7, 14, 18],
    "R8": [8],
    "R9": [9, 15, 19],
    "R10": [10],
})
_DWT_POST = _expand_reg_groups({
    "R1": [1, 16, 22, 26],
    "R2": [2, 11],
    "R3": [3],
    "R4": [4],
    "R5": [5, 20, 24],
    "R6": [6, 13, 17],
    "R7": [7, 14, 18],
    "R8": [8],
    "R9": [9],
    "R10": [10, 19],
    "R11": [12, 15, 21, 23, 25, 27],
})

# ---------------------------------------------------------------------------
# 5. FIR 16 (Pages 14-17)
# ---------------------------------------------------------------------------
_FIR16_SCHEDULE = [
    (1, [(1, "mul"), (2, "mul")]),
    (2, [(3, "mul"), (4, "mul"), (17, "mul")]),  # Fixed typo: node 17 Rule 2 -> 10001
    (3, [(5, "mul"), (6, "mul"), (18, "add")]),
    (4, [(7, "mul"), (8, "mul"), (19, "add")]),
    (5, [(9, "mul"), (10, "mul"), (20, "add")]),
    (6, [(11, "mul"), (12, "mul"), (21, "add")]),
    (7, [(13, "mul"), (14, "mul"), (22, "add")]),
    (8, [(15, "mul"), (16, "mul"), (23, "add")]),
    (9, [(24, "add")]),
    (10, [(25, "add")]),
    (11, [(26, "add")]),
    (12, [(27, "add")]),
    (13, [(28, "add")]),
    (14, [(29, "add")]),
    (15, [(30, "add")]),
    (16, [(31, "add")]),
]
_FIR16_PRE = _expand_reg_groups({
    "R1": [1, 33, 49, 65, 66, 67, 68, 69, 70, 71, 73, 74, 75, 76, 77, 78, 79],
    "R2": [2, 72],
    "R3": [3, 34, 50],
    "R4": [4],
    "R5": [5, 35, 51],
    "R6": [6],
    "R7": [7, 36, 52],
    "R8": [8],
    "R9": [9, 37, 53],
    "R10": [10],
    "R11": [11, 38, 54],
    "R12": [12],
    "R13": [13, 39, 55],
    "R14": [14],
    "R15": [15, 40, 56],
    "R16": [16],
    "R17": [17, 41, 57],
    "R18": [18],
    "R19": [19, 42, 58],
    "R20": [20],
    "R21": [21, 43, 59],
    "R22": [22],
    "R23": [23, 44, 60],
    "R24": [24],
    "R25": [25, 45, 61],
    "R26": [26],
    "R27": [27, 46, 62],
    "R28": [28],
    "R29": [29, 47, 63],
    "R30": [30],
    "R31": [31, 48, 64],
    "R32": [32],
})
_FIR16_POST = _expand_reg_groups({
    "R1": [1, 34, 50, 66, 70, 76, 78],
    "R2": [2, 33, 49],
    "R3": [3, 36, 52],
    "R4": [4],
    "R5": [5, 35, 51, 67, 68, 69, 72, 73, 74, 75, 77, 79],
    "R6": [6],
    "R7": [7, 65, 71],
    "R8": [8],
    "R9": [9, 37, 53],
    "R10": [10],
    "R11": [11, 38, 54],
    "R12": [12],
    "R13": [13, 39, 55],
    "R14": [14],
    "R15": [15, 40, 56],
    "R16": [16],
    "R17": [17, 41, 57],
    "R18": [18],
    "R19": [19, 42, 58],
    "R20": [20],
    "R21": [21, 43, 59],
    "R22": [22],
    "R23": [23, 44, 60],
    "R24": [24],
    "R25": [25, 45, 61],
    "R26": [26],
    "R27": [27, 46, 62],
    "R28": [28],
    "R29": [29, 47, 63],
    "R30": [30],
    "R31": [31, 48, 64],
    "R32": [32],
})

# ---------------------------------------------------------------------------
# 6. CNN 3x3 (Pages 18-19)
# ---------------------------------------------------------------------------
_CNN3_SCHEDULE = [
    (1, [(1, "mul"), (2, "mul"), (3, "mul")]),
    (2, [(4, "mul"), (5, "mul"), (6, "mul"), (10, "add")]),
    (3, [(7, "mul"), (8, "mul"), (9, "mul"), (11, "add")]),
    (4, [(12, "add")]),
    (5, [(13, "add")]),
    (6, [(14, "add")]),
    (7, [(15, "add")]),
    (8, [(16, "add")]),
    (9, [(17, "add")]),
]
_CNN3_PRE = _expand_reg_groups({
    "R1": [1, 19, 28, 29, 30, 31, 32, 33, 34, 35],
    "R2": [2],
    "R3": [3, 20],
    "R4": [4],
    "R5": [5, 21],
    "R6": [6],
    "R7": [7, 22],
    "R8": [8],
    "R9": [9, 23],
    "R10": [10],
    "R11": [11, 24],
    "R12": [12],
    "R13": [13, 25],
    "R14": [14],
    "R15": [15, 26],
    "R16": [16],
    "R17": [17, 27],
    "R18": [18],
})
_CNN3_POST = _expand_reg_groups({
    "R1": [1, 26, 28, 34],
    "R2": [2, 21],
    "R3": [3, 22],
    "R4": [4, 19],
    "R5": [5, 20],
    "R6": [6],
    "R7": [7, 30, 32],
    "R8": [8],
    "R9": [9, 24],
    "R10": [10],
    "R11": [11, 23],
    "R12": [12],
    "R13": [13, 25],
    "R14": [14],
    "R15": [15, 29, 31, 33, 35],
    "R16": [16],
    "R17": [17, 27],
    "R18": [18],
})

# ---------------------------------------------------------------------------
# 7. CNN 5x5 (Pages 20-31)
# ---------------------------------------------------------------------------
_CNN5_SCHEDULE = [
    (1, [(1, "mul"), (2, "mul"), (3, "mul"), (4, "mul"), (5, "mul")]),
    (2, [(6, "mul"), (7, "mul"), (8, "mul"), (9, "mul"), (10, "mul"), (26, "add")]),
    (3, [(11, "mul"), (12, "mul"), (13, "mul"), (14, "mul"), (15, "mul"), (27, "add"), (28, "add")]),
    (4, [(16, "mul"), (17, "mul"), (18, "mul"), (19, "mul"), (20, "mul"), (29, "add"), (30, "add"), (31, "add")]),
    (5, [(21, "mul"), (22, "mul"), (23, "mul"), (24, "mul"), (25, "mul"), (32, "add"), (33, "add"), (34, "add"), (35, "add")]),
    (6, [(36, "add"), (37, "add"), (38, "add"), (39, "add")]),
    (7, [(40, "add"), (41, "add"), (42, "add"), (43, "add")]),
    (8, [(44, "add"), (45, "add"), (46, "add")]),
    (9, [(47, "add"), (48, "add")]),
    (10, [(49, "add")]),
]
_CNN5_PRE = _expand_reg_groups({
    "R1": [1, 51, 56, 57, 58, 59, 96, 97, 98, 99],
    "R2": [2],
    "R3": [3, 52],
    "R4": [4],
    "R5": [5, 53],
    "R6": [6],
    "R7": [7, 54],
    "R8": [8],
    "R9": [9, 55],
    "R10": [10],
    "R11": [11, 60, 65, 66, 67, 68],
    "R12": [12],
    "R13": [13, 61],
    "R14": [14],
    "R15": [15, 62],
    "R16": [16],
    "R17": [17, 63],
    "R18": [18],
    "R19": [19, 64],
    "R20": [20],
    "R21": [21, 69, 74, 75, 76, 77],
    "R22": [22],
    "R23": [23, 70],
    "R24": [24],
    "R25": [25, 71],
    "R26": [26],
    "R27": [27, 72],
    "R28": [28],
    "R29": [29, 73],
    "R30": [30],
    "R31": [31, 78, 83, 84, 85, 86],
    "R32": [32],
    "R33": [33, 79],
    "R34": [34],
    "R35": [35, 80],
    "R36": [36],
    "R37": [37, 81],
    "R38": [38],
    "R39": [39, 82],
    "R40": [40],
    "R41": [41, 87, 92, 93, 94, 95],
    "R42": [42],
    "R43": [43, 88],
    "R44": [44],
    "R45": [45, 89],
    "R46": [46],
    "R47": [47, 90],
    "R48": [48],
    "R49": [49, 91],
    "R50": [50],
})
_CNN5_POST = _expand_reg_groups({
    "R1": [1, 52, 56, 58, 70, 86, 88, 92, 96],
    "R2": [2],
    "R3": [3],
    "R4": [4],
    "R5": [5, 54],
    "R6": [6, 55],
    "R7": [7],
    "R8": [8, 51],
    "R9": [9],
    "R10": [10, 53],
    "R11": [11, 57, 60, 66, 67, 68],
    "R12": [12],
    "R13": [13, 61],
    "R14": [14],
    "R15": [15, 62],
    "R16": [16],
    "R17": [17, 63],
    "R18": [18],
    "R19": [19, 64],
    "R20": [20],
    "R21": [21, 65, 74, 75, 76, 77],
    "R22": [22],
    "R23": [23, 69],
    "R24": [24],
    "R25": [25, 71],
    "R26": [26],
    "R27": [27, 72],
    "R28": [28],
    "R29": [29, 73],
    "R30": [30],
    "R31": [31, 78, 83, 84, 85, 97],
    "R32": [32],
    "R33": [33, 79],
    "R34": [34],
    "R35": [35, 80],
    "R36": [36],
    "R37": [37, 81],
    "R38": [38],
    "R39": [39, 82, 95],
    "R40": [40],
    "R41": [41, 87, 93, 94, 98],
    "R42": [42],
    "R43": [43, 59],
    "R44": [44],
    "R45": [45, 89],
    "R46": [46],
    "R47": [47, 90],
    "R48": [48],
    "R49": [49, 91],
    "R50": [50],
})


# Wait - check CNN5 POST for V99! Page 31 OCR showed:
# R41 V99 0101. Let's include 99 in R41.
_CNN5_POST["V99"] = "R41"


DESIGN_PROFILES: Dict[str, DesignProfile] = {
    "iir_butterworth": _build_profile(
        design_id="iir_butterworth",
        name="IIR Butterworth Filter",
        size_class="Small",
        description="13-node, 7-control-step IIR Butterworth filter schedule (2*, 1+, 1-).",
        schedule=_IIR_SCHEDULE,
        pre_regs=_IIR_PRE,
        post_regs=_IIR_POST,
        num_variables=27,
        r5_chunk_size=9,
    ),
    "4dct": _build_profile(
        design_id="4dct",
        name="4DCT",
        size_class="Small",
        description="7-node, 4-control-step 4-point Discrete Cosine Transform.",
        schedule=_DCT4_SCHEDULE,
        pre_regs=_DCT4_PRE,
        post_regs=_DCT4_POST,
        num_variables=15,
        r5_chunk_size=5,
        notes=[
            "Fixed PDF p.10 typos: T3/T4 Rule 4 set to standard '01'; T3 Rule 1 set to '0101'; post-embedding row 5 corrected from V10 to V5.",
        ],
    ),
    "8dct": _build_profile(
        design_id="8dct",
        name="8DCT",
        size_class="Moderate",
        description="15-node, 8-control-step 8-point Discrete Cosine Transform.",
        schedule=_DCT8_SCHEDULE,
        pre_regs=_DCT8_PRE,
        post_regs=_DCT8_POST,
        num_variables=31,
        r5_chunk_size=10,
        notes=[
            "Fixed PDF p.11 typos: node 11 Rule 2 set to '1011'; T5 node 12 Rule 4 set to '01'.",
        ],
    ),
    "dwt": _build_profile(
        design_id="dwt",
        name="DWT",
        size_class="Moderate",
        description="17-node, 10-control-step Discrete Wavelet Transform.",
        schedule=_DWT_SCHEDULE,
        pre_regs=_DWT_PRE,
        post_regs=_DWT_POST,
        num_variables=27,
        r5_chunk_size=9,
    ),
    "fir16": _build_profile(
        design_id="fir16",
        name="16-Tap FIR Filter",
        size_class="Large",
        description="31-node, 16-control-step 16-tap FIR filter.",
        schedule=_FIR16_SCHEDULE,
        pre_regs=_FIR16_PRE,
        post_regs=_FIR16_POST,
        num_variables=79,
        r5_chunk_size=10,
        notes=[
            "Fixed PDF p.14 typo: node 17 Rule 2 set to '10001'.",
        ],
    ),
    "cnn3x3": _build_profile(
        design_id="cnn3x3",
        name="CNN (3x3)",
        size_class="Moderate",
        description="17-node, 9-control-step 3x3 convolution kernel.",
        schedule=_CNN3_SCHEDULE,
        pre_regs=_CNN3_PRE,
        post_regs=_CNN3_POST,
        num_variables=35,
        r5_chunk_size=9,
    ),
    "cnn5x5": _build_profile(
        design_id="cnn5x5",
        name="CNN (5x5)",
        size_class="Large",
        description="49-node, 10-control-step 5x5 convolution kernel.",
        schedule=_CNN5_SCHEDULE,
        pre_regs=_CNN5_PRE,
        post_regs=_CNN5_POST,
        num_variables=99,
        r5_chunk_size=11,
    ),
}


def get_design_profile(design_id: str) -> DesignProfile:
    key = (design_id or "iir_butterworth").strip().lower()
    if key not in DESIGN_PROFILES:
        raise ValueError(
            f"Unknown design_id '{design_id}'. Supported designs: {list(DESIGN_PROFILES.keys())}"
        )
    return DESIGN_PROFILES[key]


def list_design_profiles() -> List[Dict[str, Any]]:
    return [
        {
            "design_id": p.design_id,
            "name": p.name,
            "size_class": p.size_class,
            "description": p.description,
            "num_steps": p.num_steps,
            "num_nodes": p.num_nodes,
            "num_variables": p.num_variables,
            "field_widths": {
                "A": p.field_a_width,
                "B": p.field_b_width,
                "C": p.field_c_width,
                "D": p.field_d_width,
            },
            "unit_len": p.unit_len,
            "e4_len": p.e4_len,
            "r5_len": p.r5_len,
            "total_len": p.total_len,
            "total_zeros": p.total_zeros,
            "total_ones": p.total_ones,
            "notes": p.notes,
        }
        for p in DESIGN_PROFILES.values()
    ]
