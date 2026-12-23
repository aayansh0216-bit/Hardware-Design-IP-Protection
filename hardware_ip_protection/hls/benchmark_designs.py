"""
Clean v1..vN DFG and Explicit ScheduledDFG Factories for All 7 Designs.

Every design uses uniform storage-variable naming: v1, v2, v3, ...
This eliminates index/parity collisions (e.g., in1/c1/t1 all mapping to 1)
and makes CIG even-even (bit '0') and odd-odd (bit '1') pairing completely
transparent and unambiguous.

Schedules match the uploaded DFG diagrams (with canonical unique node IDs
for DWT). Watermarking is performed dynamically via CIG + RegisterAllocator
(1-indexed R1..Rk) — never by copying static post-embedding tables.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .dfg import DFG, DFGNode
from .scheduler import ScheduledDFG


def _build_chain_dfg(
    design_name: str,
    mul_steps: List[Tuple[int, List[int]]],
    add_steps: List[Tuple[int, List[int]]],
) -> Tuple[DFG, ScheduledDFG]:
    """
    Helper for MAC-tree / filter / DCT / CNN DFGs consisting of:
      - M multiplier nodes (each takes 2 fresh primary inputs v_i, v_j)
      - M-1 adder nodes chained in order accumulating all multiplier outputs
    Variable numbering:
      - Primary inputs: v1 .. v_{2M}
      - Multiplier outputs: v_{2M+1} .. v_{3M}
      - Adder outputs: v_{3M+1} .. v_{4M-1}
    Total storage variables: 4M - 1 (all strictly v1..vN).
    """
    mul_nodes: List[Tuple[int, int]] = []  # (node_id, step_idx_0based)
    for step_num, nids in mul_steps:
        for nid in nids:
            mul_nodes.append((nid, step_num - 1))
    add_nodes: List[Tuple[int, int]] = []  # (node_id, step_idx_0based)
    for step_num, nids in add_steps:
        for nid in nids:
            add_nodes.append((nid, step_num - 1))

    m = len(mul_nodes)
    assert len(add_nodes) == m - 1, f"{design_name}: expected {m - 1} adders for {m} multipliers, got {len(add_nodes)}"

    inputs: List[str] = [f"v{i}" for i in range(1, 2 * m + 1)]
    nodes: List[DFGNode] = []
    node_step: Dict[int, int] = {}
    step_nodes: Dict[int, List[int]] = {}
    mul_outputs: List[str] = []

    var_cursor = 2 * m
    in_cursor = 0
    for nid, s_idx in mul_nodes:
        in_a = inputs[in_cursor]
        in_b = inputs[in_cursor + 1]
        in_cursor += 2
        var_cursor += 1
        out_v = f"v{var_cursor}"
        mul_outputs.append(out_v)
        nodes.append(DFGNode(nid, "mul", [in_a, in_b], out_v))
        node_step[nid] = s_idx
        step_nodes.setdefault(s_idx, []).append(nid)

    # Accumulate multiplier outputs in adder order
    prev_out = mul_outputs[0]
    for idx, (nid, s_idx) in enumerate(add_nodes, start=1):
        var_cursor += 1
        out_v = f"v{var_cursor}"
        nodes.append(DFGNode(nid, "add", [prev_out, mul_outputs[idx]], out_v))
        prev_out = out_v
        node_step[nid] = s_idx
        step_nodes.setdefault(s_idx, []).append(nid)

    total_steps = max(step_nodes.keys()) + 1
    # Ensure step_nodes has keys 0..total_steps-1 and canonical ordering
    ordered_step_nodes: Dict[int, List[int]] = {s: step_nodes.get(s, []) for s in range(total_steps)}

    max_mul = max((sum(1 for nid in nl if any(n.node_id == nid and n.op_type == "mul" for n in nodes)) for nl in ordered_step_nodes.values()), default=1)
    max_add = max((sum(1 for nid in nl if any(n.node_id == nid and n.op_type == "add" for n in nodes)) for nl in ordered_step_nodes.values()), default=1)

    dfg = DFG(name=design_name, inputs=inputs, outputs=[prev_out], nodes=nodes)
    sched = ScheduledDFG(
        dfg=dfg,
        node_step=node_step,
        total_steps=total_steps,
        resource_config={"mul": max(1, max_mul), "add": max(1, max_add)},
    )
    sched.step_nodes = ordered_step_nodes
    return dfg, sched


def create_iir_butterworth_v() -> Tuple[DFG, ScheduledDFG]:
    """IIR Butterworth Filter: 13 nodes (7 mul, 6 add), 7 steps, v1..v27."""
    dfg, sched = _build_chain_dfg(
        "iir_butterworth_filter",
        mul_steps=[(1, [1, 2]), (2, [3, 4]), (3, [5, 6]), (4, [7])],
        add_steps=[(2, [8]), (3, [9]), (4, [10]), (5, [11]), (6, [12]), (7, [13])],
    )
    # Match canonical step node ordering: adders listed first in T2..T4
    sched.step_nodes = {0: [1, 2], 1: [8, 3, 4], 2: [9, 5, 6], 3: [10, 7], 4: [11], 5: [12], 6: [13]}
    return dfg, sched


def create_4dct_v() -> Tuple[DFG, ScheduledDFG]:
    """4DCT: 7 nodes (4 mul, 3 add), 4 steps, v1..v15."""
    return _build_chain_dfg(
        "4dct",
        mul_steps=[(1, [1, 2]), (2, [3, 4])],
        add_steps=[(2, [5]), (3, [6]), (4, [7])],
    )


def create_8dct_v() -> Tuple[DFG, ScheduledDFG]:
    """8DCT: 15 nodes (8 mul, 7 add), 8 steps, v1..v31."""
    return _build_chain_dfg(
        "8dct",
        mul_steps=[(1, [1, 2]), (2, [3, 4]), (3, [5, 6]), (4, [7, 8])],
        add_steps=[(2, [9]), (3, [10]), (4, [11]), (5, [12]), (6, [13]), (7, [14]), (8, [15])],
    )


def create_dwt_v() -> Tuple[DFG, ScheduledDFG]:
    """
    DWT: 17 nodes, 10 steps (T1..T10), v1..v27.
    Uses canonical unique node IDs matching the DWT encoding table (fixing
    the duplicate '(14)' label in the uploaded sketch).
    """
    # 7 primary inputs (v1..v7) + 3 coeff inputs (v8..v10) + 17 op outputs (v11..v27) = 27 vars
    inputs = [f"v{i}" for i in range(1, 11)]
    # Schedule (1-based step): T1:[2,3], T2:[6,4,5], T3:[1,7], T4:[8,9], T5:[10],
    #                          T6:[11,12], T7:[13], T8:[14,15], T9:[16], T10:[17]
    specs = [
        (2,  "mul", ["v1", "v2"],   "v11", 0),
        (3,  "mul", ["v3", "v4"],   "v12", 0),
        (6,  "add", ["v11", "v12"], "v13", 1),
        (4,  "mul", ["v5", "v6"],   "v14", 1),
        (5,  "mul", ["v7", "v8"],   "v15", 1),
        (1,  "mul", ["v9", "v10"],  "v16", 2),
        (7,  "add", ["v13", "v16"], "v17", 2),
        (8,  "mul", ["v17", "v14"], "v18", 3),
        (9,  "add", ["v18", "v15"], "v19", 3),
        (10, "add", ["v19", "v1"],  "v20", 4),
        (11, "mul", ["v20", "v2"],  "v21", 5),
        (12, "add", ["v21", "v3"],  "v22", 5),
        (13, "add", ["v22", "v4"],  "v23", 6),
        (14, "add", ["v23", "v5"],  "v24", 7),
        (15, "mul", ["v24", "v6"],  "v25", 7),
        (16, "add", ["v25", "v7"],  "v26", 8),
        (17, "add", ["v26", "v8"],  "v27", 9),
    ]
    nodes: List[DFGNode] = []
    node_step: Dict[int, int] = {}
    step_nodes: Dict[int, List[int]] = {s: [] for s in range(10)}
    for nid, op, inps, out_v, s_idx in specs:
        nodes.append(DFGNode(nid, op, inps, out_v))
        node_step[nid] = s_idx
        step_nodes[s_idx].append(nid)

    dfg = DFG(name="dwt", inputs=inputs, outputs=["v27"], nodes=nodes)
    sched = ScheduledDFG(dfg=dfg, node_step=node_step, total_steps=10, resource_config={"mul": 2, "add": 1})
    sched.step_nodes = step_nodes
    return dfg, sched


def create_fir16_v() -> Tuple[DFG, ScheduledDFG]:
    """16-tap FIR Filter: 31 nodes (16 mul, 15 add), 16 steps, v1..v63."""
    return _build_chain_dfg(
        "fir16",
        mul_steps=[
            (1, [1, 2]), (2, [3, 4]), (3, [5, 6]), (4, [7, 8]),
            (5, [9, 10]), (6, [11, 12]), (7, [13, 14]), (8, [15, 16]),
        ],
        add_steps=[
            (2, [17]), (3, [18]), (4, [19]), (5, [20]), (6, [21]),
            (7, [22]), (8, [23]), (9, [24]), (10, [25]), (11, [26]),
            (12, [27]), (13, [28]), (14, [29]), (15, [30]), (16, [31]),
        ],
    )


def create_cnn3x3_v() -> Tuple[DFG, ScheduledDFG]:
    """CNN 3x3: 17 nodes (9 mul, 8 add), 9 steps, v1..v35."""
    return _build_chain_dfg(
        "cnn3x3",
        mul_steps=[(1, [1, 2, 3]), (2, [4, 5, 6]), (3, [7, 8, 9])],
        add_steps=[
            (2, [10]), (3, [11]), (4, [12]), (5, [13]),
            (6, [14]), (7, [15]), (8, [16]), (9, [17]),
        ],
    )


def create_cnn5x5_v() -> Tuple[DFG, ScheduledDFG]:
    """CNN 5x5: 49 nodes (25 mul, 24 add), 10 steps, v1..v99."""
    return _build_chain_dfg(
        "cnn5x5",
        mul_steps=[
            (1, [1, 2, 3, 4, 5]),
            (2, [6, 7, 8, 9, 10]),
            (3, [11, 12, 13, 14, 15]),
            (4, [16, 17, 18, 19, 20]),
            (5, [21, 22, 23, 24, 25]),
        ],
        add_steps=[
            (2, [26]),
            (3, [27, 28]),
            (4, [29, 30, 31]),
            (5, [32, 33, 34, 35]),
            (6, [36, 37, 38, 39]),
            (7, [40, 41, 42, 43]),
            (8, [44, 45, 46]),
            (9, [47, 48]),
            (10, [49]),
        ],
    )


DESIGN_FACTORIES = {
    "iir_butterworth": create_iir_butterworth_v,
    "4dct": create_4dct_v,
    "8dct": create_8dct_v,
    "dwt": create_dwt_v,
    "fir16": create_fir16_v,
    "cnn3x3": create_cnn3x3_v,
    "cnn5x5": create_cnn5x5_v,
}

DESIGN_METADATA: Dict[str, Dict[str, Any]] = {
    "iir_butterworth": {
        "id": "iir_butterworth",
        "name": "IIR Butterworth Filter",
        "description": "13-node, 7-step IIR Butterworth filter (v1..v27)",
        "size_class": "Small",
    },
    "4dct": {
        "id": "4dct",
        "name": "4DCT",
        "description": "7-node, 4-step 4-point DCT (v1..v15)",
        "size_class": "Small",
    },
    "8dct": {
        "id": "8dct",
        "name": "8DCT",
        "description": "15-node, 8-step 8-point DCT (v1..v31)",
        "size_class": "Moderate",
    },
    "dwt": {
        "id": "dwt",
        "name": "DWT",
        "description": "17-node, 10-step Discrete Wavelet Transform (v1..v27)",
        "size_class": "Moderate",
    },
    "cnn3x3": {
        "id": "cnn3x3",
        "name": "CNN (3x3)",
        "description": "17-node, 9-step 3x3 convolution kernel (v1..v35)",
        "size_class": "Moderate",
    },
    "fir16": {
        "id": "fir16",
        "name": "16-Tap FIR Filter",
        "description": "31-node, 16-step 16-tap FIR filter (v1..v63)",
        "size_class": "Large",
    },
    "cnn5x5": {
        "id": "cnn5x5",
        "name": "CNN (5x5)",
        "description": "49-node, 10-step 5x5 convolution kernel (v1..v99)",
        "size_class": "Large",
    },
}


def build_design(design_id: str) -> Tuple[DFG, ScheduledDFG]:
    key = (design_id or "iir_butterworth").strip().lower()
    if key not in DESIGN_FACTORIES:
        raise ValueError(
            f"Unknown design_id '{design_id}'. Supported: {list(DESIGN_FACTORIES.keys())}"
        )
    return DESIGN_FACTORIES[key]()
