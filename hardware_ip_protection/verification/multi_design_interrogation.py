"""
Generalized Black-Box Structural Interrogation Engine (Multi-Design).

Questions a claimant WITHOUT assuming design-specific encoding rules (Rule 1-5
semantics are NOT given to the interrogator). Instead, it discovers the bitstream
indirectly via structural patterns:
  - Block 0: Global length, popcount, segmentation, unit count/width, field layout
  - Block 1: Per-unit one-bit counts (last unit derived from segment popcount)
  - Block 2: Aggregate one-bit counts per field (last field derived) + parity probe
  - Block 3: Adjacent equality chain on Field A (partitions units into runs)
  - Block 4: Representative Field A values (one per run)
  - Block 5: Representative Field D values + P1 constancy hypothesis + spot checks
             (with automatic retraction + fallback questions if P1 fails)
  - Block 6: Sum of Field B + individual Field B values (last unit derived)
  - Block 7: Field C derived via unit additivity H7 + verification spot checks
  - Block 8: Rule 5 segment length, pair count, pair/sub-code widths, ordering, zeros
  - Block 9: Parity symbol codes ('01'/'00'), total Rule 5 ones, layout format
  - Block 10: Aggregate odd/even variable & register counts + chunk popcounts
  - Block 11: Direct parity & relational sharing queries across V1..V{M}
              (last variable in each chunk derived from its chunk popcount)

Any single contradictory answer from a claimant triggers an immediate
CONTRADICTION verdict (rejecting the false claim).

No watermarking or Pedersen commitment verification is performed in this engine;
the saved secured encoding E_S = E4 || Rule5_post is used solely to supply
honest-claimant answers during simulation and to check final VALID / INVALID.
"""

from __future__ import annotations

import math
import time
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from hardware_ip_protection.verification.design_profiles import (
    DesignProfile,
    get_design_profile,
)


def _popcount(val: int) -> int:
    return bin(val).count("1")


class MDQuestionType(str, Enum):
    INTEGER = "INTEGER"
    BOOLEAN = "BOOLEAN"
    CHOICE = "CHOICE"


class MDQuestion(BaseModel):
    id: str
    block_id: str
    block_title: str
    prompt: str
    question_type: MDQuestionType
    min_val: Optional[int] = None
    max_val: Optional[int] = None
    choices: Optional[List[str]] = None
    reference_answer: Any
    facts_established: List[str] = Field(default_factory=list)
    is_probe: bool = False
    is_fallback: bool = False


class MultiDesignInterrogationEngine:
    """
    Fully parameterized black-box interrogation engine supporting any DesignProfile.
    """

    @staticmethod
    def _compute_chunks(num_vars: int, chunk_size: int) -> List[List[int]]:
        """Partitions 1..num_vars into contiguous chunks (last chunk >= 2 when possible)."""
        chunks: List[List[int]] = []
        i = 1
        while i <= num_vars:
            end = min(num_vars, i + chunk_size - 1)
            chunks.append(list(range(i, end + 1)))
            i = end + 1
        # Avoid a lone-element trailing chunk so chunk balance always derives something useful
        if len(chunks) >= 2 and len(chunks[-1]) == 1:
            chunks[-2].extend(chunks[-1])
            chunks.pop()
        return chunks

    @staticmethod
    def _spot_check_units(a_runs: List[List[int]]) -> Tuple[List[int], List[int]]:
        """
        Chooses up to 2 spot-check units for P1 (Field D constancy) and the
        remaining non-representative units to infer under P1.
        """
        spot_checks: List[int] = []
        inferred: List[int] = []
        for run in a_runs:
            if len(run) <= 1:
                continue
            non_reps = run[1:]
            if len(run) >= 3 and len(spot_checks) < 2:
                # Pick first non-rep as spot check, rest inferred
                spot_checks.append(non_reps[0])
                inferred.extend(non_reps[1:])
            else:
                inferred.extend(non_reps)
        # If no run had length >= 3, still pick up to 1 spot check from length-2 runs
        if not spot_checks and inferred:
            spot_checks.append(inferred.pop(0))
        return spot_checks, inferred

    @classmethod
    def _r5_parity_map(cls, profile: DesignProfile) -> Dict[int, str]:
        """Returns {var_idx_1based: 'Odd'|'Even'} for post-embedding register allocations."""
        result: Dict[int, str] = {}
        for i in range(1, profile.num_variables + 1):
            reg = profile.post_embedding_registers[f"V{i}"]
            reg_num = int("".join(c for c in reg if c.isdigit()))
            result[i] = "Odd" if (reg_num % 2 != 0) else "Even"
        return result

    @classmethod
    def _r5_relation_plan(
        cls, profile: DesignProfile
    ) -> Tuple[List[List[int]], Dict[int, Optional[int]], Dict[int, int]]:
        """
        Builds chunk layout and question plan for Rule 5 Block 11:
          - chunks: list of variable index lists covering 1..M
          - derived_vars: maps chunk's last var -> chunk index (derived from chunk popcount)
          - share_ref: maps var_idx -> earlier var_idx sharing the exact same register
                       (None if var_idx is asked directly by parity)
        """
        chunks = cls._compute_chunks(profile.num_variables, profile.r5_chunk_size)
        derived_vars: Dict[int, int] = {}
        for c_idx, ch in enumerate(chunks):
            if len(ch) >= 2:
                derived_vars[ch[-1]] = c_idx

        reg_first_seen: Dict[str, int] = {}
        share_ref: Dict[int, Optional[int]] = {}
        for i in range(1, profile.num_variables + 1):
            reg = profile.post_embedding_registers[f"V{i}"]
            if i in derived_vars:
                # Still register as seen only if no earlier var has this reg
                if reg not in reg_first_seen:
                    reg_first_seen[reg] = i
                continue
            if reg in reg_first_seen and reg_first_seen[reg] not in derived_vars:
                share_ref[i] = reg_first_seen[reg]
            else:
                share_ref[i] = None
                if reg not in reg_first_seen:
                    reg_first_seen[reg] = i
        return chunks, derived_vars, share_ref

    @classmethod
    def build_question_bank(cls, profile: DesignProfile) -> List[MDQuestion]:
        questions: List[MDQuestion] = []
        n = profile.num_nodes
        u_len = profile.unit_len
        m = profile.num_variables
        units = profile.units
        a_runs = profile.a_runs
        spot_units, inferred_units = cls._spot_check_units(a_runs)

        # ---- Block 0: Structure (generic, no rule semantics revealed) ----
        b0 = "Block 0: Structure"
        questions.extend([
            MDQuestion(id="Q0.1", block_id="b0", block_title=b0,
                       prompt="How many total bits comprise the complete hardware structural encoding?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=100000,
                       reference_answer=profile.total_len, facts_established=["total_bits"]),
            MDQuestion(id="Q0.2", block_id="b0", block_title=b0,
                       prompt="How many zero bits are present across the entire encoding stream?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=100000,
                       reference_answer=profile.total_zeros, facts_established=["total_zeros", "total_ones"]),
            MDQuestion(id="Q0.3", block_id="b0", block_title=b0,
                       prompt="Is the complete encoding divided into independent structural parts?",
                       question_type=MDQuestionType.CHOICE, choices=["yes", "no", "unknown"],
                       reference_answer="yes", facts_established=["parts_divided"]),
            MDQuestion(id="Q0.3_count", block_id="b0", block_title=b0,
                       prompt="Into how many independent structural parts is the complete encoding divided?",
                       question_type=MDQuestionType.INTEGER, min_val=2, max_val=10,
                       reference_answer=2, facts_established=["parts_count"]),
            MDQuestion(id="Q0.3_equal", block_id="b0", block_title=b0,
                       prompt="Do all independent structural parts have equal bit lengths?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="yes" if profile.e4_len == profile.r5_len else "no",
                       facts_established=["parts_equal_length"]),
            MDQuestion(id="Q0.4", block_id="b0", block_title=b0,
                       prompt="What is the bit length of the first structural segment?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=100000,
                       reference_answer=profile.e4_len, facts_established=["part1_len", "part2_len"]),
            MDQuestion(id="Q0.5", block_id="b0", block_title=b0,
                       prompt="How many zero bits are contained in this first segment?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=100000,
                       reference_answer=profile.e4_zeros, facts_established=["part1_zeros", "part1_ones"]),
            MDQuestion(id="Q0.6_has_units", block_id="b0", block_title=b0,
                       prompt="Is this structural segment divided into discrete repeated units?",
                       question_type=MDQuestionType.CHOICE, choices=["yes", "no", "unknown"],
                       reference_answer="yes", facts_established=["has_units"]),
            MDQuestion(id="Q0.6", block_id="b0", block_title=b0,
                       prompt="How many discrete repeated units comprise this segment?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=1000,
                       reference_answer=n, facts_established=["num_units"]),
            MDQuestion(id="Q0.7", block_id="b0", block_title=b0,
                       prompt="Are all units in this segment uniform in bit length?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="yes", facts_established=["units_uniform"]),
            MDQuestion(id="Q0.8", block_id="b0", block_title=b0,
                       prompt="What is the bit length of each individual unit?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=256,
                       reference_answer=u_len, facts_established=["unit_len"], is_probe=True),
            MDQuestion(id="Q0.9_has_fields", block_id="b0", block_title=b0,
                       prompt="Does each unit comprise distinct informational fields?",
                       question_type=MDQuestionType.CHOICE, choices=["yes", "no", "unknown"],
                       reference_answer="yes", facts_established=["has_fields"]),
            MDQuestion(id="Q0.9", block_id="b0", block_title=b0,
                       prompt="How many distinct informational fields comprise each unit?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=16,
                       reference_answer=4, facts_established=["fields_per_unit"]),
            MDQuestion(id="Q0.10", block_id="b0", block_title=b0,
                       prompt="Is the internal field layout identical across all units?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="yes", facts_established=["layout_uniform"]),
            MDQuestion(id="Q0.10b", block_id="b0", block_title=b0,
                       prompt="Do all informational fields within a unit have identical bit widths?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="no", facts_established=["fields_equal_width"]),
            MDQuestion(id="Q0.11", block_id="b0", block_title=b0,
                       prompt="What is the bit width of the first field (Field A) in each unit?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=64,
                       reference_answer=profile.field_a_width, facts_established=["f_a_len"]),
            MDQuestion(id="Q0.12", block_id="b0", block_title=b0,
                       prompt="What is the bit width of the second field (Field B) in each unit?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=64,
                       reference_answer=profile.field_b_width, facts_established=["f_b_len"]),
            MDQuestion(id="Q0.13", block_id="b0", block_title=b0,
                       prompt="What is the bit width of the third field (Field C) in each unit?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=64,
                       reference_answer=profile.field_c_width, facts_established=["f_c_len"]),
            MDQuestion(id="Q0.14", block_id="b0", block_title=b0,
                       prompt="What is the bit width of the final field (Field D) in each unit?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=64,
                       reference_answer=profile.field_d_width, facts_established=["f_d_len"], is_probe=True),
        ])

        # ---- Block 1: Ones per unit (Q1.1 .. Q1.{n-1}; unit n derived) ----
        b1 = "Block 1: Ones per Unit"
        for i in range(1, n):
            questions.append(MDQuestion(
                id=f"Q1.{i}", block_id="b1", block_title=b1,
                prompt=f"What is the total count of one bits in unit {i}?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=u_len,
                reference_answer=units[i - 1].ones,
            ))

        # ---- Block 2: Field totals + parity probe ----
        b2 = "Block 2: Field Totals"
        tot_a = sum(u.a_bits.count("1") for u in units)
        tot_b = sum(u.b_bits.count("1") for u in units)
        tot_c = sum(u.c_bits.count("1") for u in units)
        questions.extend([
            MDQuestion(id="Q2.1", block_id="b2", block_title=b2,
                       prompt="What is the total number of one bits in field A across all units?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=profile.e4_len,
                       reference_answer=tot_a),
            MDQuestion(id="Q2.2", block_id="b2", block_title=b2,
                       prompt="What is the total number of one bits in field B across all units?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=profile.e4_len,
                       reference_answer=tot_b),
            MDQuestion(id="Q2.3", block_id="b2", block_title=b2,
                       prompt="What is the total number of one bits in field C across all units?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=profile.e4_len,
                       reference_answer=tot_c),
            MDQuestion(id="Q2.4", block_id="b2", block_title=b2,
                       prompt="Is the total number of one bits in the complete stream an even integer?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="yes" if profile.total_ones % 2 == 0 else "no",
                       is_probe=True),
        ])

        # ---- Block 3: Adjacent equality chain on Field A ----
        b3 = "Block 3: Field A Equalities"
        for i in range(1, n):
            same = (units[i].a_val == units[i - 1].a_val)
            questions.append(MDQuestion(
                id=f"Q3.{i}", block_id="b3", block_title=b3,
                prompt=f"Is the value of field A in unit {i + 1} equal to the value in unit {i}?",
                question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                reference_answer="yes" if same else "no",
            ))

        # ---- Block 4: Field A value per run representative ----
        b4 = "Block 4: Field A Representative Values"
        max_a = (1 << profile.field_a_width) - 1
        for r_idx, run in enumerate(a_runs, start=1):
            rep_u = run[0]
            questions.append(MDQuestion(
                id=f"Q4.{r_idx}", block_id="b4", block_title=b4,
                prompt=f"What is the integer value represented by field A in unit {rep_u}?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=max_a,
                reference_answer=units[rep_u - 1].a_val,
            ))

        # ---- Block 5: Field D values, P1 constancy spot checks & fallbacks ----
        b5 = "Block 5: Field D Values & Constancy Hypothesis"
        max_d = (1 << profile.field_d_width) - 1
        for r_idx, run in enumerate(a_runs, start=1):
            rep_u = run[0]
            questions.append(MDQuestion(
                id=f"Q5.{r_idx}", block_id="b5", block_title=b5,
                prompt=f"What is the integer value represented by field D in unit {rep_u}?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=max_d,
                reference_answer=units[rep_u - 1].d_val,
            ))
        q5_cursor = len(a_runs)
        for su in spot_units:
            q5_cursor += 1
            questions.append(MDQuestion(
                id=f"Q5.{q5_cursor}", block_id="b5", block_title=b5,
                prompt=f"What is the integer value represented by field D in unit {su}?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=max_d,
                reference_answer=units[su - 1].d_val, is_probe=True,
            ))
        for iu in inferred_units:
            q5_cursor += 1
            questions.append(MDQuestion(
                id=f"Q5.{q5_cursor}", block_id="b5", block_title=b5,
                prompt=f"What is the integer value represented by field D in unit {iu}?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=max_d,
                reference_answer=units[iu - 1].d_val, is_fallback=True,
            ))

        # ---- Block 6: Field B sum + values (unit n derived) ----
        b6 = "Block 6: Field B Values"
        max_b = (1 << profile.field_b_width) - 1
        sum_b = sum(u.b_val for u in units)
        questions.append(MDQuestion(
            id="Q6.1", block_id="b6", block_title=b6,
            prompt=f"What is the numerical sum of field B values across all {n} units?",
            question_type=MDQuestionType.INTEGER, min_val=0, max_val=n * max_b,
            reference_answer=sum_b,
        ))
        for i in range(1, n):
            questions.append(MDQuestion(
                id=f"Q6.{i + 1}", block_id="b6", block_title=b6,
                prompt=f"What is the integer value represented by field B in unit {i}?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=max_b,
                reference_answer=units[i - 1].b_val,
            ))

        # ---- Block 7: Field C spot-check verification ----
        b7 = "Block 7: Field C Verification"
        c_spots = [u for u in (n // 2 + 1, min(n, n // 2 + 2)) if 1 <= u <= n]
        c_spots = list(dict.fromkeys(c_spots))
        for s_idx, su in enumerate(c_spots, start=1):
            questions.append(MDQuestion(
                id=f"Q7.{s_idx}", block_id="b7", block_title=b7,
                prompt=f"What is the binary bit value of field C in unit {su}?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=1,
                reference_answer=units[su - 1].c_val, is_probe=True,
            ))

        # ---- Block 8: Rule 5 structure ----
        b8 = "Block 8: Rule 5 Structure & Partition"
        questions.extend([
            MDQuestion(id="Q8.0", block_id="b8", block_title=b8,
                       prompt="Does the second structural segment encode Rule 5 allocation pairs?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="yes", facts_established=["has_rule5"]),
            MDQuestion(id="Q8.1", block_id="b8", block_title=b8,
                       prompt="What is the total bit length of the second structural segment?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=100000,
                       reference_answer=profile.r5_len, facts_established=["r5_len"]),
            MDQuestion(id="Q8.2", block_id="b8", block_title=b8,
                       prompt="How many discrete pairs comprise this second segment?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=10000,
                       reference_answer=m, facts_established=["r5_pair_count"]),
            MDQuestion(id="Q8.3", block_id="b8", block_title=b8,
                       prompt="What is the bit length of each encoded pair?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=32,
                       reference_answer=4, facts_established=["r5_pair_width"]),
            MDQuestion(id="Q8.4", block_id="b8", block_title=b8,
                       prompt="What is the bit width of the first sub-code within each pair?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=16,
                       reference_answer=2),
            MDQuestion(id="Q8.5", block_id="b8", block_title=b8,
                       prompt="What is the bit width of the second sub-code within each pair?",
                       question_type=MDQuestionType.INTEGER, min_val=1, max_val=16,
                       reference_answer=2),
            MDQuestion(id="Q8.6", block_id="b8", block_title=b8,
                       prompt=f"Are pairs arranged in deterministic sequential order of indices (1 through {m})?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="yes"),
            MDQuestion(id="Q8.7", block_id="b8", block_title=b8,
                       prompt=f"How many zero bits are present across the {profile.r5_len} bits of this second segment?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=profile.r5_len,
                       reference_answer=profile.r5_zeros, facts_established=["r5_zeros"]),
        ])

        # ---- Block 9: Rule 5 parity codes & totals ----
        b9 = "Block 9: Rule 5 Parity Rules & Allowed Encodings"
        questions.extend([
            MDQuestion(id="Q9.1", block_id="b9", block_title=b9,
                       prompt="What 2-bit binary code represents an odd parity assignment?",
                       question_type=MDQuestionType.CHOICE, choices=["01", "00"],
                       reference_answer="01"),
            MDQuestion(id="Q9.2", block_id="b9", block_title=b9,
                       prompt="What 2-bit binary code represents an even parity assignment?",
                       question_type=MDQuestionType.CHOICE, choices=["00", "01"],
                       reference_answer="00"),
            MDQuestion(id="Q9.3", block_id="b9", block_title=b9,
                       prompt="What is the total count of one bits in the second segment?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=profile.r5_len,
                       reference_answer=profile.r5_ones),
            MDQuestion(id="Q9.4", block_id="b9", block_title=b9,
                       prompt="Does every pair follow the concatenation format [First Code (2b)] || [Second Code (2b)]?",
                       question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                       reference_answer="yes"),
        ])

        # ---- Block 10: Aggregate & chunk parity checks ----
        b10 = "Block 10: Aggregate & Chunk Parity Checks"
        parities = cls._r5_parity_map(profile)
        odd_vars = sum(1 for i in range(1, m + 1) if i % 2 != 0)
        even_vars = m - odd_vars
        odd_regs = sum(1 for i in range(1, m + 1) if parities[i] == "Odd")
        even_regs = m - odd_regs
        chunks, derived_vars, share_ref = cls._r5_relation_plan(profile)

        questions.extend([
            MDQuestion(id="Q10.1", block_id="b10", block_title=b10,
                       prompt=f"How many of the {m} pairs have odd second-subcode (variable) parity?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=m,
                       reference_answer=odd_vars),
            MDQuestion(id="Q10.2", block_id="b10", block_title=b10,
                       prompt=f"How many of the {m} pairs have even second-subcode (variable) parity?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=m,
                       reference_answer=even_vars),
            MDQuestion(id="Q10.3", block_id="b10", block_title=b10,
                       prompt=f"How many total odd first-subcode (register) assignments occur across the {m} pairs?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=m,
                       reference_answer=odd_regs),
            MDQuestion(id="Q10.4", block_id="b10", block_title=b10,
                       prompt=f"How many total even first-subcode (register) assignments occur across the {m} pairs?",
                       question_type=MDQuestionType.INTEGER, min_val=0, max_val=m,
                       reference_answer=even_regs),
        ])
        for c_idx, ch in enumerate(chunks, start=1):
            c_ones = sum(
                (1 if parities[v] == "Odd" else 0) + (1 if v % 2 != 0 else 0)
                for v in ch
            )
            questions.append(MDQuestion(
                id=f"Q10.{4 + c_idx}", block_id="b10", block_title=b10,
                prompt=f"In Chunk {c_idx} (pairs V{ch[0]} to V{ch[-1]}), how many one bits are present in total?",
                question_type=MDQuestionType.INTEGER, min_val=0, max_val=len(ch) * 4,
                reference_answer=c_ones, is_probe=True,
            ))

        # ---- Block 11: Dynamic parity & relational sharing queries ----
        b11 = "Block 11: Register Parity Relationships & Structural Deductions"
        q11_idx = 0
        for i in range(1, m + 1):
            if i in derived_vars:
                continue
            q11_idx += 1
            ref_v = share_ref.get(i)
            if ref_v is not None:
                questions.append(MDQuestion(
                    id=f"Q11.{q11_idx}", block_id="b11", block_title=b11,
                    prompt=f"Does pair V{i} share first-subcode (register) parity with pair V{ref_v}?",
                    question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                    reference_answer="yes" if parities[i] == parities[ref_v] else "no",
                ))
            else:
                questions.append(MDQuestion(
                    id=f"Q11.{q11_idx}", block_id="b11", block_title=b11,
                    prompt=f"Does pair V{i} have an odd first-subcode (register) parity assignment?",
                    question_type=MDQuestionType.BOOLEAN, choices=["yes", "no"],
                    reference_answer="yes" if parities[i] == "Odd" else "no",
                ))

        return questions

    @classmethod
    def evaluate_state(
        cls,
        profile: DesignProfile,
        effective_answers: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Deterministically propagates all hard constraints (H1-H11) and soft
        hypotheses (P1, P3), catches ANY single contradiction, reconstructs the
        candidate bitstream, and compares against the saved secured encoding E_S.
        """
        n = profile.num_nodes
        m = profile.num_variables
        a_runs = profile.a_runs
        spot_units, inferred_units = cls._spot_check_units(a_runs)
        chunks, derived_vars, share_ref = cls._r5_relation_plan(profile)

        # Build mapping from Q11.{idx} -> variable index i
        q11_to_var: Dict[str, int] = {}
        q11_idx = 0
        for i in range(1, m + 1):
            if i in derived_vars:
                continue
            q11_idx += 1
            q11_to_var[f"Q11.{q11_idx}"] = i

        facts: Dict[str, Any] = {}
        contradictions: List[str] = []
        retracted_facts: List[str] = []
        soft_hypotheses: Dict[str, str] = {"P1": "PENDING", "P3": "PENDING"}

        # ---- Block 0 ----
        tot_bits = effective_answers.get("Q0.1")
        tot_zeros = effective_answers.get("Q0.2")
        if tot_bits is not None:
            if tot_bits <= 0:
                contradictions.append(f"H0.1: Total bits ({tot_bits}) must be positive.")
            else:
                facts["total_bits"] = tot_bits
        if tot_zeros is not None:
            if tot_zeros < 0:
                contradictions.append(f"H0.2: Total zeros ({tot_zeros}) cannot be negative.")
            elif tot_bits is not None and tot_zeros > tot_bits:
                contradictions.append(f"H1: Total zeros ({tot_zeros}) exceed total bits ({tot_bits}).")
            else:
                facts["total_zeros"] = tot_zeros
                if tot_bits is not None:
                    facts["total_ones"] = tot_bits - tot_zeros

        p1_len = effective_answers.get("Q0.4")
        p1_zeros = effective_answers.get("Q0.5")
        if effective_answers.get("Q0.3") == "yes":
            facts["parts_divided"] = "yes"
        if effective_answers.get("Q0.3_count") is not None:
            facts["parts_count"] = effective_answers["Q0.3_count"]
            if effective_answers["Q0.3_count"] < 2:
                contradictions.append("H0.3: Independent part count must be >= 2.")
        if effective_answers.get("Q0.3_equal") is not None and tot_bits is not None and facts.get("parts_count"):
            if effective_answers["Q0.3_equal"] == "yes":
                if tot_bits % facts["parts_count"] != 0:
                    contradictions.append("H0.3: Total bits not evenly divisible by part count.")
                else:
                    p1_len = tot_bits // facts["parts_count"]

        if p1_len is not None:
            if tot_bits is not None and p1_len > tot_bits:
                contradictions.append(f"H2: Part 1 length ({p1_len}) exceeds total bits ({tot_bits}).")
            elif p1_len <= 0:
                contradictions.append(f"H2: Part 1 length ({p1_len}) must be positive.")
            else:
                facts["part1_len"] = p1_len
                if tot_bits is not None:
                    facts["part2_len"] = tot_bits - p1_len

        if p1_zeros is not None:
            if tot_zeros is not None and p1_zeros > tot_zeros:
                contradictions.append(f"H2: Part 1 zeros ({p1_zeros}) exceed total zeros ({tot_zeros}).")
            elif p1_len is not None and p1_zeros > p1_len:
                contradictions.append(f"H1: Part 1 zeros ({p1_zeros}) exceed Part 1 length ({p1_len}).")
            else:
                facts["part1_zeros"] = p1_zeros
                if p1_len is not None:
                    facts["part1_ones"] = p1_len - p1_zeros
                if tot_zeros is not None and facts.get("part2_len") is not None:
                    facts["part2_zeros"] = tot_zeros - p1_zeros
                    facts["part2_ones"] = facts["part2_len"] - facts["part2_zeros"]
                    if facts["part2_ones"] < 0:
                        contradictions.append(f"H2: Derived Part 2 ones ({facts['part2_ones']}) is negative.")

        num_units = effective_answers.get("Q0.6")
        unit_len = effective_answers.get("Q0.8")
        if num_units is not None:
            facts["num_units"] = num_units
            if p1_len is not None and p1_len % num_units != 0:
                contradictions.append(f"H3: Part 1 length ({p1_len}) not divisible by unit count ({num_units}).")
        if unit_len is not None:
            facts["unit_len"] = unit_len
            if num_units is not None and p1_len is not None and num_units * unit_len != p1_len:
                contradictions.append(f"H3: {num_units} * {unit_len} != {p1_len}.")

        fa_w = effective_answers.get("Q0.11")
        fb_w = effective_answers.get("Q0.12")
        fc_w = effective_answers.get("Q0.13")
        fd_w = effective_answers.get("Q0.14")
        if all(x is not None for x in (fa_w, fb_w, fc_w, fd_w)):
            facts["field_widths"] = (fa_w, fb_w, fc_w, fd_w)
            if unit_len is not None and (fa_w + fb_w + fc_w + fd_w) != unit_len:
                contradictions.append(f"H4: Field widths sum ({fa_w + fb_w + fc_w + fd_w}) != unit length ({unit_len}).")

        # ---- Block 1: Ones per unit ----
        unit_ones: Dict[int, int] = {}
        for i in range(1, n):
            qk = f"Q1.{i}"
            if qk in effective_answers:
                unit_ones[i] = effective_answers[qk]
        if len(unit_ones) == n - 1 and "part1_ones" in facts:
            rem = facts["part1_ones"] - sum(unit_ones.values())
            if rem < 0 or (unit_len is not None and rem > unit_len):
                contradictions.append(f"H2: Derived unit {n} ones ({rem}) out of bounds [0, {unit_len}].")
            else:
                unit_ones[n] = rem
                facts[f"unit_{n}_ones"] = rem

        # ---- Block 2: Field totals + parity ----
        tot_a = effective_answers.get("Q2.1")
        tot_b = effective_answers.get("Q2.2")
        tot_c = effective_answers.get("Q2.3")
        tot_d: Optional[int] = None
        if tot_a is not None and tot_b is not None and tot_c is not None and "part1_ones" in facts:
            tot_d = facts["part1_ones"] - (tot_a + tot_b + tot_c)
            if tot_d < 0:
                contradictions.append(f"H4: Sum of fields A+B+C ones ({tot_a + tot_b + tot_c}) exceeds Part 1 ones ({facts['part1_ones']}).")
            else:
                facts["field_d_total_ones"] = tot_d
        if "Q2.4" in effective_answers and "total_ones" in facts:
            expected_even = "yes" if facts["total_ones"] % 2 == 0 else "no"
            if effective_answers["Q2.4"] != expected_even:
                contradictions.append(
                    f"H2.4: Stream ones parity ('{effective_answers['Q2.4']}') contradicts total ones ({facts['total_ones']})."
                )

        # ---- Block 3: Field A equality chain -> runs ----
        runs: List[List[int]] = []
        if all(f"Q3.{i}" in effective_answers for i in range(1, n)):
            cur = [1]
            for i in range(1, n):
                if effective_answers[f"Q3.{i}"] == "yes":
                    cur.append(i + 1)
                else:
                    runs.append(cur)
                    cur = [i + 1]
            runs.append(cur)
            facts["a_runs"] = runs

        # ---- Block 4: Field A values ----
        a_vals: Dict[int, int] = {}
        if runs:
            rep_a_done = all(f"Q4.{r_idx}" in effective_answers for r_idx in range(1, len(runs) + 1))
            for r_idx, run in enumerate(runs, start=1):
                qk = f"Q4.{r_idx}"
                if qk in effective_answers:
                    val = effective_answers[qk]
                    a_vals[run[0]] = val
                    if rep_a_done:
                        for u in run:
                            a_vals[u] = val
            if rep_a_done and tot_a is not None:
                weighted_a = sum(len(run) * _popcount(effective_answers[f"Q4.{r_idx}"]) for r_idx, run in enumerate(runs, start=1))
                if weighted_a != tot_a:
                    contradictions.append(f"H5: Weighted Field A popcount ({weighted_a}) != Q2.1 ({tot_a}).")

        # ---- Block 5: Field D values & P1 hypothesis ----
        d_vals: Dict[int, int] = {}
        p1_failed = False
        if runs:
            rep_d_done = all(f"Q5.{r_idx}" in effective_answers for r_idx in range(1, len(runs) + 1))
            if rep_d_done:
                unit_to_rep_d: Dict[int, int] = {}
                for r_idx, run in enumerate(runs, start=1):
                    val = effective_answers[f"Q5.{r_idx}"]
                    d_vals[run[0]] = val
                    for u in run:
                        unit_to_rep_d[u] = val

                # Spot checks
                cursor = len(runs)
                spot_answered: Dict[int, int] = {}
                for su in spot_units:
                    cursor += 1
                    qk = f"Q5.{cursor}"
                    if qk in effective_answers:
                        sv = effective_answers[qk]
                        spot_answered[su] = sv
                        if su in unit_to_rep_d and sv != unit_to_rep_d[su]:
                            p1_failed = True

                if not p1_failed:
                    soft_hypotheses["P1"] = "ACTIVE"
                    for su, sv in spot_answered.items():
                        d_vals[su] = sv
                    for iu in inferred_units:
                        if iu in unit_to_rep_d:
                            d_vals[iu] = unit_to_rep_d[iu]
                    if len(d_vals) == n and tot_d is not None:
                        d_pop = sum(_popcount(d_vals[u]) for u in range(1, n + 1))
                        if d_pop != tot_d:
                            p1_failed = True
                        elif len(spot_answered) == len(spot_units):
                            soft_hypotheses["P1"] = "VALIDATED"

                if p1_failed:
                    soft_hypotheses["P1"] = "FAILED"
                    for iu in inferred_units:
                        d_vals.pop(iu, None)
                        retracted_facts.append(f"unit_{iu}_D")
                    # Apply fallback answers if provided
                    fb_cursor = len(runs) + len(spot_units)
                    for iu in inferred_units:
                        fb_cursor += 1
                        qk = f"Q5.{fb_cursor}"
                        if qk in effective_answers:
                            d_vals[iu] = effective_answers[qk]
                    if len(d_vals) == n and tot_d is not None:
                        d_pop = sum(_popcount(d_vals[u]) for u in range(1, n + 1))
                        if d_pop != tot_d:
                            contradictions.append(f"H5: Fallback Field D popcount ({d_pop}) != derived Field D total ones ({tot_d}).")

        # ---- Block 6: Field B sum & values ----
        b_vals: Dict[int, int] = {}
        b_sum = effective_answers.get("Q6.1")
        max_b = (1 << profile.field_b_width) - 1
        for i in range(1, n):
            qk = f"Q6.{i + 1}"
            if qk in effective_answers:
                b_vals[i] = effective_answers[qk]
        if len(b_vals) == n - 1 and b_sum is not None:
            bn = b_sum - sum(b_vals.values())
            if bn < 0 or bn > max_b:
                contradictions.append(f"H5: Derived Field B[{n}] ({bn}) out of range [0, {max_b}].")
            else:
                b_vals[n] = bn
        if len(b_vals) == n:
            if tot_b is not None:
                b_pop = sum(_popcount(b_vals[u]) for u in range(1, n + 1))
                if b_pop != tot_b:
                    contradictions.append(f"H5: Field B popcount ({b_pop}) != Q2.2 ({tot_b}).")
            is_perm = (set(b_vals.values()) == set(range(1, n + 1)))
            soft_hypotheses["P3"] = "VALIDATED" if is_perm else "FAILED"

        # ---- Block 7: Field C derivation (H7) + spot checks ----
        c_vals: Dict[int, int] = {}
        for u in range(1, n + 1):
            if u in unit_ones and u in a_vals and u in b_vals and u in d_vals:
                c_calc = unit_ones[u] - _popcount(a_vals[u]) - _popcount(b_vals[u]) - _popcount(d_vals[u])
                if c_calc not in (0, 1):
                    contradictions.append(f"H7: Derived 1-bit Field C in unit {u} is {c_calc} (must be 0 or 1).")
                else:
                    c_vals[u] = c_calc

        c_spots = list(dict.fromkeys([u for u in (n // 2 + 1, min(n, n // 2 + 2)) if 1 <= u <= n]))
        for s_idx, su in enumerate(c_spots, start=1):
            qk = f"Q7.{s_idx}"
            if qk in effective_answers:
                sv = effective_answers[qk]
                if su in c_vals and sv != c_vals[su]:
                    contradictions.append(f"H7: Spot check C[{su}] ({sv}) contradicts derived C[{su}] ({c_vals[su]}).")
        if len(c_vals) == n and tot_c is not None and sum(c_vals.values()) != tot_c:
            contradictions.append(f"H4: Sum of derived Field C bits ({sum(c_vals.values())}) != Q2.3 ({tot_c}).")

        # Assemble E4
        e4_parts: List[str] = []
        for u in range(1, n + 1):
            ab = format(a_vals[u], f"0{profile.field_a_width}b") if u in a_vals else "?" * profile.field_a_width
            bb = format(b_vals[u], f"0{profile.field_b_width}b") if u in b_vals else "?" * profile.field_b_width
            cb = str(c_vals[u]) if u in c_vals else "?"
            db = format(d_vals[u], f"0{profile.field_d_width}b") if u in d_vals else "?" * profile.field_d_width
            e4_parts.append(ab + bb + cb + db)
        e4_reconstructed = "".join(e4_parts)
        e4_complete = (len(e4_reconstructed) == profile.e4_len and "?" not in e4_reconstructed and not contradictions and not p1_failed)

        # ---- Block 8-11: Rule 5 ----
        r5_len = effective_answers.get("Q8.1")
        r5_pairs = effective_answers.get("Q8.2")
        r5_pair_w = effective_answers.get("Q8.3")
        r5_reg_w = effective_answers.get("Q8.4")
        r5_var_w = effective_answers.get("Q8.5")
        r5_zeros = effective_answers.get("Q8.7")
        r5_ones = effective_answers.get("Q9.3")

        if r5_len is not None:
            facts["r5_len"] = r5_len
            if "part2_len" in facts and r5_len != facts["part2_len"]:
                contradictions.append(f"H8.1: Rule 5 length ({r5_len}) != Part 2 length ({facts['part2_len']}).")
        if r5_pairs is not None:
            facts["r5_pair_count"] = r5_pairs
        if r5_pair_w is not None:
            facts["r5_pair_width"] = r5_pair_w
            if r5_pairs is not None and r5_len is not None and r5_pairs * r5_pair_w != r5_len:
                contradictions.append(f"H8: {r5_pairs} * {r5_pair_w} != {r5_len}.")
        if r5_reg_w is not None and r5_var_w is not None and r5_pair_w is not None:
            if r5_reg_w + r5_var_w != r5_pair_w:
                contradictions.append(f"H8.4: {r5_reg_w} + {r5_var_w} != {r5_pair_w}.")
        if "Q9.1" in effective_answers and effective_answers["Q9.1"] != "01":
            contradictions.append(f"H9.1: Odd parity code must be '01', got '{effective_answers['Q9.1']}'.")
        if "Q9.2" in effective_answers and effective_answers["Q9.2"] != "00":
            contradictions.append(f"H9.2: Even parity code must be '00', got '{effective_answers['Q9.2']}'.")
        if r5_zeros is not None and r5_ones is not None and r5_len is not None:
            if r5_zeros + r5_ones != r5_len:
                contradictions.append(f"H9.3: R5 zeros ({r5_zeros}) + ones ({r5_ones}) != R5 length ({r5_len}).")
        if "part2_zeros" in facts and r5_zeros is not None and r5_zeros != facts["part2_zeros"]:
            contradictions.append(f"H9.3: R5 zeros ({r5_zeros}) != derived Part 2 zeros ({facts['part2_zeros']}).")

        odd_vars = effective_answers.get("Q10.1")
        even_vars = effective_answers.get("Q10.2")
        odd_regs = effective_answers.get("Q10.3")
        even_regs = effective_answers.get("Q10.4")
        if odd_vars is not None and even_vars is not None and odd_vars + even_vars != m:
            contradictions.append(f"H10.1: odd_vars ({odd_vars}) + even_vars ({even_vars}) != {m}.")
        if odd_regs is not None and even_regs is not None and odd_regs + even_regs != m:
            contradictions.append(f"H10.2: odd_regs ({odd_regs}) + even_regs ({even_regs}) != {m}.")

        chunk_ones_ans: Dict[int, int] = {}
        for c_idx in range(len(chunks)):
            qk = f"Q10.{5 + c_idx}"
            if qk in effective_answers:
                chunk_ones_ans[c_idx] = effective_answers[qk]
        if len(chunk_ones_ans) == len(chunks) and r5_ones is not None:
            if sum(chunk_ones_ans.values()) != r5_ones:
                contradictions.append(
                    f"H10.5: Sum of chunk ones ({sum(chunk_ones_ans.values())}) != R5 total ones ({r5_ones})."
                )

        # Resolve Block 11 parities (respecting dependency order)
        reg_parities: Dict[int, str] = {}
        for qk, v_idx in q11_to_var.items():
            if qk not in effective_answers:
                continue
            ans = effective_answers[qk]
            ref_v = share_ref.get(v_idx)
            if ref_v is not None:
                if ref_v in reg_parities:
                    if ans == "yes":
                        reg_parities[v_idx] = reg_parities[ref_v]
                    else:
                        reg_parities[v_idx] = "Even" if reg_parities[ref_v] == "Odd" else "Odd"
            else:
                reg_parities[v_idx] = "Odd" if ans == "yes" else "Even"

        # Derive last variable in each chunk from chunk popcount sum
        for c_idx, ch in enumerate(chunks):
            if len(ch) < 2 or c_idx not in chunk_ones_ans:
                continue
            last_v = ch[-1]
            others = ch[:-1]
            if all(v in reg_parities for v in others):
                others_ones = sum((1 if reg_parities[v] == "Odd" else 0) + (1 if v % 2 != 0 else 0) for v in others)
                last_v_bit = 1 if last_v % 2 != 0 else 0
                rem_reg_bit = chunk_ones_ans[c_idx] - others_ones - last_v_bit
                if rem_reg_bit == 1:
                    reg_parities[last_v] = "Odd"
                elif rem_reg_bit == 0:
                    reg_parities[last_v] = "Even"
                else:
                    contradictions.append(
                        f"H10.{5 + c_idx}: Inconsistent Chunk {c_idx + 1} ones balance (derived reg bit={rem_reg_bit} for V{last_v})."
                    )

        # Assemble Rule 5 bitstream
        r5_parts: List[str] = []
        for i in range(1, m + 1):
            v_code = "01" if i % 2 != 0 else "00"
            if i in reg_parities:
                r_code = "01" if reg_parities[i] == "Odd" else "00"
                r5_parts.append(r_code + v_code)
            else:
                r5_parts.append("????")
        r5_reconstructed = "".join(r5_parts)
        r5_complete = (len(r5_reconstructed) == profile.r5_len and "?" not in r5_reconstructed and not contradictions)

        if r5_complete:
            obs_odd_regs = sum(1 for i in range(1, m + 1) if reg_parities[i] == "Odd")
            obs_even_regs = m - obs_odd_regs
            if odd_regs is not None and obs_odd_regs != odd_regs:
                contradictions.append(f"H10.3: Observed odd regs ({obs_odd_regs}) != Q10.3 ({odd_regs}).")
            if even_regs is not None and obs_even_regs != even_regs:
                contradictions.append(f"H10.4: Observed even regs ({obs_even_regs}) != Q10.4 ({even_regs}).")
            if r5_ones is not None and r5_reconstructed.count("1") != r5_ones:
                contradictions.append(f"H9.3: Reconstructed R5 ones ({r5_reconstructed.count('1')}) != Q9.3 ({r5_ones}).")
            r5_complete = not contradictions

        assembled_es = (e4_reconstructed + r5_reconstructed) if (e4_complete and r5_complete) else ""
        validation_status = "PENDING"
        mismatch_bits = None
        if contradictions:
            outcome = "CONTRADICTION"
            validation_status = "INVALID"
        elif e4_complete and r5_complete:
            if assembled_es == profile.expected_secured_bitstream:
                outcome = "COMPLETE_VALID"
                validation_status = "VALID"
                mismatch_bits = 0
            else:
                outcome = "COMPLETE_INVALID"
                validation_status = "INVALID"
                mismatch_bits = sum(
                    1 for a, b in zip(assembled_es, profile.expected_secured_bitstream) if a != b
                )
        elif e4_complete:
            outcome = "IN_PROGRESS_R5"
        else:
            outcome = "IN_PROGRESS_E4"

        return {
            "design_id": profile.design_id,
            "outcome": outcome,
            "validation_status": validation_status,
            "mismatch_bits": mismatch_bits,
            "contradictions": contradictions,
            "retracted_facts": retracted_facts,
            "soft_hypotheses": soft_hypotheses,
            "p1_failed": p1_failed,
            "facts": facts,
            "e4_complete": e4_complete,
            "r5_complete": r5_complete,
            "e4_reconstructed": e4_reconstructed,
            "r5_reconstructed": r5_reconstructed,
            "assembled_secured_bitstream": assembled_es,
            "expected_len": profile.total_len,
        }

    @classmethod
    def run_honest_simulation(cls, design_id: str) -> Dict[str, Any]:
        """
        Runs a full forward-order black-box interrogation against an honest claimant
        (answering from the saved design profile), recording exact question counts,
        elapsed wall time, checkpoints (CP0-CP6), entropies, and VALID/INVALID check.
        """
        profile = get_design_profile(design_id)
        q_bank = cls.build_question_bank(profile)
        active_questions = [q for q in q_bank if not q.is_fallback]

        e4_blocks = {"b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7"}
        r5_blocks = {"b8", "b9", "b10", "b11"}

        answers: Dict[str, Any] = {}
        eval_calls = 0
        q_counts = {
            "block0_structure": 0,
            "e4_reconstruction": 0,
            "r5_structure": 0,
            "r5_reconstruction": 0,
        }

        comb_e4 = math.comb(profile.e4_len, profile.e4_ones)
        comb_r5 = math.comb(profile.r5_len, profile.r5_ones)
        comb_tot = math.comb(profile.total_len, profile.total_ones)
        h_e4 = round(math.log2(comb_e4), 2)
        h_r5 = round(math.log2(comb_r5), 2)
        h_joint = round(math.log2(comb_tot), 2)
        h_part = round(h_e4 + h_r5, 2)

        checkpoints: Dict[str, Dict[str, Any]] = {
            "CP0": {"name": "Initial State", "questions": 0, "e4_entropy": h_e4, "r5_entropy": h_r5, "joint_entropy": h_joint},
        }

        t0 = time.perf_counter()
        last_eval: Dict[str, Any] = {}
        step = 0
        for q in active_questions:
            answers[q.id] = q.reference_answer
            step += 1
            if q.block_id == "b0":
                q_counts["block0_structure"] += 1
            elif q.block_id in e4_blocks:
                q_counts["e4_reconstruction"] += 1
            elif q.block_id == "b8":
                q_counts["r5_structure"] += 1
            elif q.block_id in r5_blocks:
                q_counts["r5_reconstruction"] += 1

            last_eval = cls.evaluate_state(profile, answers)
            eval_calls += 1
            facts = last_eval["facts"]

            if "CP1" not in checkpoints and "part1_len" in facts and "part2_len" in facts:
                checkpoints["CP1"] = {"name": "E4 & R5 Partitioned", "questions": step, "e4_entropy": h_e4, "r5_entropy": h_r5, "joint_entropy": h_part}
            if "CP2" not in checkpoints and "num_units" in facts and "unit_len" in facts:
                checkpoints["CP2"] = {"name": "Unit Structure Established", "questions": step, "e4_entropy": h_e4, "r5_entropy": h_r5, "joint_entropy": h_part}
            if "CP3" not in checkpoints and "field_widths" in facts:
                checkpoints["CP3"] = {"name": "Field Layout Established", "questions": step, "e4_entropy": h_e4, "r5_entropy": h_r5, "joint_entropy": h_part}
            if "CP4" not in checkpoints and last_eval["e4_complete"]:
                checkpoints["CP4"] = {"name": "E4 Fully Reconstructed", "questions": step, "e4_entropy": 0.0, "r5_entropy": h_r5, "joint_entropy": h_r5}
            if "CP5" not in checkpoints and "r5_pair_count" in facts and "r5_pair_width" in facts:
                checkpoints["CP5"] = {"name": "Rule 5 Structure Established", "questions": step, "e4_entropy": 0.0, "r5_entropy": h_r5, "joint_entropy": h_r5}
            if "CP6" not in checkpoints and last_eval["e4_complete"] and last_eval["r5_complete"]:
                checkpoints["CP6"] = {"name": "Secured E_S Reconstructed", "questions": step, "e4_entropy": 0.0, "r5_entropy": 0.0, "joint_entropy": 0.0}

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)

        return {
            "design_id": profile.design_id,
            "name": profile.name,
            "size_class": profile.size_class,
            "num_steps": profile.num_steps,
            "num_nodes": profile.num_nodes,
            "num_variables": profile.num_variables,
            "field_widths": f"{profile.field_a_width}/{profile.field_b_width}/{profile.field_c_width}/{profile.field_d_width}",
            "unit_len": profile.unit_len,
            "e4_bits": profile.e4_len,
            "r5_bits": profile.r5_len,
            "total_bits": profile.total_len,
            "total_zeros": profile.total_zeros,
            "total_ones": profile.total_ones,
            "total_questions": step,
            "e4_questions": q_counts["block0_structure"] + q_counts["e4_reconstruction"],
            "r5_questions": q_counts["r5_structure"] + q_counts["r5_reconstruction"],
            "question_breakdown": q_counts,
            "fallback_questions_available": sum(1 for q in q_bank if q.is_fallback),
            "elapsed_time_ms": elapsed_ms,
            "evaluation_calls": eval_calls,
            "validation_status": last_eval.get("validation_status", "INVALID"),
            "outcome": last_eval.get("outcome", "UNKNOWN"),
            "mismatch_bits": last_eval.get("mismatch_bits"),
            "contradictions": last_eval.get("contradictions", []),
            "checkpoints": checkpoints,
            "notes": profile.notes,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @classmethod
    def run_single_lie_test(
        cls,
        design_id: str,
        question_id: str,
        wrong_answer: Any,
    ) -> Dict[str, Any]:
        """
        Simulates a dishonest claimant who gives the true answer to every question
        EXCEPT `question_id`, verifying that the interrogation catches the lie
        via CONTRADICTION or INVALID final bitstream check.
        """
        profile = get_design_profile(design_id)
        q_bank = cls.build_question_bank(profile)
        active_questions = [q for q in q_bank if not q.is_fallback]
        answers: Dict[str, Any] = {}
        caught_at_q: Optional[str] = None
        last_eval: Dict[str, Any] = {}
        for q in active_questions:
            answers[q.id] = wrong_answer if q.id == question_id else q.reference_answer
            last_eval = cls.evaluate_state(profile, answers)
            if last_eval["contradictions"] and caught_at_q is None:
                caught_at_q = q.id
                break
        return {
            "design_id": design_id,
            "lied_on": question_id,
            "wrong_answer": wrong_answer,
            "caught": bool(last_eval.get("contradictions") or last_eval.get("validation_status") == "INVALID"),
            "caught_at_question": caught_at_q,
            "outcome": last_eval.get("outcome"),
            "validation_status": last_eval.get("validation_status"),
            "contradictions": last_eval.get("contradictions", []),
        }

    # ------------------------------------------------------------------
    # Dynamic Block-0 Auto-Detection & Live Pedersen Commitment Support
    # ------------------------------------------------------------------

    @classmethod
    def verify_commitment_if_present(
        cls,
        assembled_es: str,
        stored_c_es: Optional[str] = None,
        blinding_factor_es: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Verifies Pedersen commitment C_ES when watermarking has been completed.
        If C_ES or r_ES is missing (e.g. watermarking not yet run), returns NOT_AVAILABLE
        instead of failing.
        """
        if not stored_c_es or stored_c_es == "NOT_REQUIRED" or not blinding_factor_es:
            return {
                "status": "NOT_AVAILABLE",
                "detail": "Watermark/commitment not yet generated (run Seller watermarking first to verify C_ES).",
                "target_commitment": None,
                "time_ms": 0.0,
            }
        if not assembled_es:
            return {
                "status": "PENDING",
                "detail": "Reconstructed secured encoding E_S is incomplete.",
                "target_commitment": stored_c_es,
                "time_ms": 0.0,
            }
        try:
            from hardware_ip_protection.crypto.pedersen import (
                PedersenEngine,
                CommitmentVerificationStatus,
            )
            t0 = time.perf_counter()
            pe = PedersenEngine()
            bl_int = int(blinding_factor_es, 16) if isinstance(blinding_factor_es, str) else int(blinding_factor_es)
            res = pe.verify(assembled_es, stored_c_es, bl_int)
            elapsed = round((time.perf_counter() - t0) * 1000, 3)
            if res == CommitmentVerificationStatus.VALID:
                return {
                    "status": "VERIFIED",
                    "detail": f"Pedersen commitment C_ES verified (MATCH) over NIST P-256 in {elapsed} ms.",
                    "target_commitment": stored_c_es,
                    "time_ms": elapsed,
                }
            return {
                "status": "COMMITMENT_MISMATCH",
                "detail": "Assembled E_S does NOT open stored Pedersen commitment C_ES (MISMATCH).",
                "target_commitment": stored_c_es,
                "time_ms": elapsed,
            }
        except Exception as ex:
            return {
                "status": "ERROR",
                "detail": f"Commitment verification error: {ex}",
                "target_commitment": stored_c_es,
                "time_ms": 0.0,
            }

    @classmethod
    def detect_design_from_block0(cls, answers: Dict[str, Any]) -> Optional[DesignProfile]:
        """
        Identifies the matching DesignProfile strictly from Block 0 structural answers
        (no manual design selection needed!). Returns None if Block 0 is incomplete
        or doesn't match any registered profile.
        """
        from hardware_ip_protection.verification.design_profiles import DESIGN_PROFILES

        tot_bits = answers.get("Q0.1")
        p1_len = answers.get("Q0.4")
        num_units = answers.get("Q0.6")
        unit_len = answers.get("Q0.8")
        fa_w = answers.get("Q0.11")
        fb_w = answers.get("Q0.12")
        fc_w = answers.get("Q0.13")
        fd_w = answers.get("Q0.14")

        if any(v is None for v in (tot_bits, p1_len, num_units, unit_len, fa_w, fb_w, fc_w, fd_w)):
            return None

        for p in DESIGN_PROFILES.values():
            if (
                p.total_len == tot_bits
                and p.e4_len == p1_len
                and p.num_nodes == num_units
                and p.unit_len == unit_len
                and p.field_a_width == fa_w
                and p.field_b_width == fb_w
                and p.field_c_width == fc_w
                and p.field_d_width == fd_w
            ):
                return p
        return None

    @classmethod
    def build_profile_from_live_transaction(cls, tm_state: Any) -> Optional[DesignProfile]:
        """
        Builds a live DesignProfile directly from TransactionManager's post-watermark
        secured encoding E_S (so interrogation checks the real watermarked output rather
        than the static PDF table).
        """
        es_dict = getattr(tm_state, "secured_encoding_E_S", None)
        if not es_dict or not isinstance(es_dict, dict):
            return None
        r5_records = es_dict.get("rule5_records") or []
        if not r5_records:
            return None

        from hardware_ip_protection.hls.benchmark_designs import build_design
        from hardware_ip_protection.verification.design_profiles import _build_profile

        design_id = getattr(tm_state, "design_id", "iir_butterworth")
        dfg, sched = build_design(design_id)
        schedule = []
        for s_idx in range(sched.total_steps):
            nids = sched.step_nodes.get(s_idx, [])
            items = [(nid, dfg._node_map[nid].op_type) for nid in nids]
            schedule.append((s_idx + 1, items))

        post_regs = {}
        pre_regs = {}
        for rec in r5_records:
            vname = str(rec.get("variable_name") or rec.get("variable") or "").upper()
            rpost = str(rec.get("register_name") or rec.get("register") or "").upper()
            rpre = str(rec.get("original_register") or rpost).upper()
            if vname and rpost:
                post_regs[vname] = rpost
                pre_regs[vname] = rpre

        num_vars = len(post_regs)
        chunk_size = max(5, min(11, num_vars // max(1, num_vars // 9)))
        return _build_profile(
            design_id=design_id,
            name=getattr(tm_state, "selected_design", design_id),
            size_class="Live",
            description="Live post-watermark profile from active transaction.",
            schedule=schedule,
            pre_regs=pre_regs,
            post_regs=post_regs,
            num_variables=num_vars,
            r5_chunk_size=chunk_size,
        )

    @classmethod
    def run_live_simulation(
        cls,
        design_id: Optional[str] = None,
        use_live_transaction: bool = True,
    ) -> Dict[str, Any]:
        """
        Runs full black-box interrogation with Block-0 auto-detection and optional
        Pedersen commitment verification if the Seller has already run watermarking
        for the selected design.
        """
        stored_c_es = None
        bl_factor_es = None
        profile: Optional[DesignProfile] = None
        source = "saved_profile"

        if use_live_transaction:
            try:
                from hardware_ip_protection.pipeline.transaction_manager import TransactionManager
                st = TransactionManager.get_instance().get_state()
                if (
                    st.secured_encoding_E_S
                    and (design_id is None or st.design_id == design_id)
                ):
                    live_prof = cls.build_profile_from_live_transaction(st)
                    if live_prof is not None:
                        profile = live_prof
                        stored_c_es = st.C_ES
                        bl_factor_es = st.blinding_factor_ES
                        source = "live_watermarked_transaction"
            except Exception:
                pass

        if profile is None:
            profile = get_design_profile(design_id or "iir_butterworth")

        q_bank = cls.build_question_bank(profile)
        active_questions = [q for q in q_bank if not q.is_fallback]
        answers: Dict[str, Any] = {}
        t0 = time.perf_counter()
        last_eval: Dict[str, Any] = {}
        detected_id: Optional[str] = None

        for q in active_questions:
            answers[q.id] = q.reference_answer
            if detected_id is None and q.id == "Q0.14":
                det = cls.detect_design_from_block0(answers)
                detected_id = det.design_id if det else profile.design_id
            last_eval = cls.evaluate_state(profile, answers)

        interrogation_ms = round((time.perf_counter() - t0) * 1000, 3)
        assembled_es = last_eval.get("assembled_secured_bitstream", "")
        comm_res = cls.verify_commitment_if_present(assembled_es, stored_c_es, bl_factor_es)

        return {
            "design_id": profile.design_id,
            "detected_from_block0": detected_id,
            "source": source,
            "total_bits": profile.total_len,
            "e4_bits": profile.e4_len,
            "r5_bits": profile.r5_len,
            "total_questions": len(active_questions),
            "fallback_questions_available": sum(1 for q in q_bank if q.is_fallback),
            "interrogation_time_ms": interrogation_ms,
            "commitment_verification": comm_res,
            "total_time_ms": round(interrogation_ms + comm_res["time_ms"], 3),
            "validation_status": last_eval.get("validation_status"),
            "outcome": last_eval.get("outcome"),
            "mismatch_bits": last_eval.get("mismatch_bits"),
            "contradictions": last_eval.get("contradictions", []),
            "assembled_secured_bitstream_preview": assembled_es[:64] + ("..." if len(assembled_es) > 64 else ""),
        }
