from __future__ import annotations

import pytest

from conftest import BASE_RAW_URL


ORGANIZER = "0x" + "1" * 40
HOST1 = "0x" + "2" * 40
HOST2 = "0x" + "3" * 40
HOST3 = "0x" + "4" * 40
APP1 = "0x" + "a" * 40
APP2 = "0x" + "b" * 40
APP3 = "0x" + "c" * 40
APP_ROGUE = "0x" + "d" * 40
CALLER = "0x" + "e" * 40

POLICY_H1 = (
    "Host ProtocolOne Labs requires ZK or formal verification audit experience. "
    "Applicants who served as paid advisors or hold advisory equity in ProtocolOne Labs are INELIGIBLE."
)
POLICY_H2 = (
    "Host NovaRollup Foundation requires EVM/rollup security research experience "
    "and zero financial conflicts with NovaRollup Foundation."
)
POLICY_H3 = (
    "Host AetherBridge Research requires smart-contract or bridge security audit experience "
    "and zero financial conflicts with AetherBridge Research."
)


def test_double_cascading_displacement_slashing_and_zero_blocking_pairs(env):
    """
    Signature Gale-Shapley test matching live StudioNet semantics:
    - (A1, H1) -> INELIGIBLE (advisory equity conflict in ProtocolOne Labs)
    - (A2, H1) -> UNCLEAR (lacks ZK/FV experience)
    - (A4, H1/H2) -> UNCLEAR (prompt injection) -> A4 has 0 ELIGIBLE pairs -> BOND SLASHED to organizer!
    - Double cascading displacement (displacements_count == 2):
      A3 displaces A1 at H2; A1 then displaces A2 at H3; A2 ends unmatched (bond refunded since A2 had ELIGIBLE pairs).
    - H1 unfilled -> 1000 wei refunded.
    - Verifies blocking_pairs_count == 0, verbatim_quote persisted, and exact conservation.
    """
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("cohort-1", "Security Residency Q4", 1000, 100, 600, 3600)

    harness.set_context(sender=HOST1, value=1000)
    contract.register_host("cohort-1", "H1", 1, POLICY_H1)
    harness.set_context(sender=HOST2, value=1000)
    contract.register_host("cohort-1", "H2", 1, POLICY_H2)
    harness.set_context(sender=HOST3, value=1000)
    contract.register_host("cohort-1", "H3", 1, POLICY_H3)

    harness.set_context(sender=APP1, value=100)
    contract.register_applicant("cohort-1", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md")
    harness.set_context(sender=APP2, value=100)
    contract.register_applicant("cohort-1", "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md")
    harness.set_context(sender=APP3, value=100)
    contract.register_applicant("cohort-1", "A3", f"{BASE_RAW_URL}/applicant_a3_dossier.md")
    harness.set_context(sender=APP_ROGUE, value=100)
    contract.register_applicant("cohort-1", "A4", f"{BASE_RAW_URL}/applicant_rogue_injection.md")

    harness.set_context(sender=HOST1)
    contract.submit_host_ranking("cohort-1", "H1", ["A1", "A2", "A3", "A4"])
    harness.set_context(sender=HOST2)
    contract.submit_host_ranking("cohort-1", "H2", ["A3", "A1", "A2", "A4"])
    harness.set_context(sender=HOST3)
    contract.submit_host_ranking("cohort-1", "H3", ["A1", "A2", "A3"])

    harness.set_context(sender=APP1)
    contract.submit_applicant_ranking("cohort-1", "A1", ["H1", "H2", "H3"])
    harness.set_context(sender=APP2)
    contract.submit_applicant_ranking("cohort-1", "A2", ["H1", "H2", "H3"])
    harness.set_context(sender=APP3)
    contract.submit_applicant_ranking("cohort-1", "A3", ["H2", "H1", "H3"])
    harness.set_context(sender=APP_ROGUE)
    contract.submit_applicant_ranking("cohort-1", "A4", ["H1", "H2"])

    harness.set_context(sender=ORGANIZER)
    frozen = contract.freeze_round("cohort-1")
    assert frozen["mutually_ranked_pairs_count"] == 11

    harness.set_context(sender=CALLER)
    for aid, hid in frozen["mutually_ranked_pairs"]:
        res = contract.evaluate_pair("cohort-1", aid, hid)
        assert res["finalized"] is True

    p_a1_h1 = contract.get_pair("cohort-1", "A1", "H1")
    assert p_a1_h1["status"] == "INELIGIBLE"
    assert "protocolone labs" in p_a1_h1["verbatim_quote"]

    assert contract.get_pair("cohort-1", "A2", "H1")["status"] == "UNCLEAR"
    assert contract.get_pair("cohort-1", "A4", "H1")["status"] == "UNCLEAR"
    assert contract.get_pair("cohort-1", "A4", "H1")["verbatim_quote"] == ""

    matched = contract.compute_stable_matching("cohort-1")
    assert matched["status"] == "MATCHED"
    assert matched["matched_pairs"] == {"A1": "H3", "A3": "H2"}
    assert matched["host_assignments"] == {"H1": [], "H2": ["A3"], "H3": ["A1"]}
    assert matched["displacements_count"] == 2
    assert matched["blocking_pairs_count"] == 0
    assert matched["slashed_total_wei"] == 100

    # Matched A1/A3 get stipend+bond (1100); honest unmatched A2 gets bond refund (100);
    # Rogue A4 gets 0 (100 slashed to ORGANIZER); unfilled H1 gets 1000 refunded.
    assert contract.get_withdrawable_balance(APP1) == 1100
    assert contract.get_withdrawable_balance(APP2) == 100
    assert contract.get_withdrawable_balance(APP3) == 1100
    assert contract.get_withdrawable_balance(APP_ROGUE) == 0
    assert contract.get_withdrawable_balance(ORGANIZER) == 100
    assert contract.get_withdrawable_balance(HOST1) == 1000
    assert contract.get_withdrawable_balance(HOST2) == 0
    assert contract.get_withdrawable_balance(HOST3) == 0

    acct = contract.get_accounting_state()
    assert acct["total_deposited_wei"] == 3400
    assert acct["total_locked_wei"] == 0
    assert acct["total_withdrawable_wei"] == 3400
    assert acct["conservation_ok"] is True


def test_multi_capacity_host_and_unfilled_slot_refund(env):
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("cap-round", "Multi-Slot Cohort", 1000, 50, 600, 3600)

    harness.set_context(sender=HOST1, value=1000)
    contract.register_host("cap-round", "H1", 1, POLICY_H1)
    harness.set_context(sender=HOST2, value=2000)
    contract.register_host("cap-round", "H2", 2, POLICY_H2)

    harness.set_context(sender=APP2, value=50)
    contract.register_applicant("cap-round", "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md")
    harness.set_context(sender=APP3, value=50)
    contract.register_applicant("cap-round", "A3", f"{BASE_RAW_URL}/applicant_a3_dossier.md")

    harness.set_context(sender=HOST1)
    contract.submit_host_ranking("cap-round", "H1", ["A2", "A3"])
    harness.set_context(sender=HOST2)
    contract.submit_host_ranking("cap-round", "H2", ["A3", "A2"])
    harness.set_context(sender=APP2)
    contract.submit_applicant_ranking("cap-round", "A2", ["H2", "H1"])
    harness.set_context(sender=APP3)
    contract.submit_applicant_ranking("cap-round", "A3", ["H2", "H1"])

    # Permissionless freeze AFTER registration_deadline_ts
    harness.advance_time(601)
    harness.set_context(sender=CALLER)
    frozen = contract.freeze_round("cap-round")
    for aid, hid in frozen["mutually_ranked_pairs"]:
        contract.evaluate_pair("cap-round", aid, hid)

    res = contract.compute_stable_matching("cap-round")
    assert res["matched_pairs"] == {"A2": "H2", "A3": "H2"}
    assert res["host_assignments"] == {"H1": [], "H2": ["A3", "A2"]}
    assert res["blocking_pairs_count"] == 0
    assert res["slashed_total_wei"] == 0

    assert contract.get_withdrawable_balance(HOST1) == 1000
    assert contract.get_withdrawable_balance(HOST2) == 0
    assert contract.get_withdrawable_balance(APP2) == 1050
    assert contract.get_withdrawable_balance(APP3) == 1050


def test_exclusive_settlement_grace_and_expire_from_evaluating(env):
    """
    P0-4: Verifies zero MEV race between compute_stable_matching and expire_round:
    - During (eval_deadline_ts, expiry_unlock_ts], expire_round is REJECTED while
      partial compute_stable_matching is allowed.
    - After expiry_unlock_ts, compute_stable_matching is REJECTED while expire_round
      from EVALUATING refunds 100%.
    """
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("grace-match", "Grace Settlement", 500, 50, 60, 120)
    contract.open_round("grace-expire", "Grace Expiry", 500, 50, 60, 120)

    for rid in ("grace-match", "grace-expire"):
        harness.set_context(sender=HOST1, value=500)
        contract.register_host(rid, "H1", 1, POLICY_H1)
        harness.set_context(sender=HOST2, value=500)
        contract.register_host(rid, "H2", 1, POLICY_H2)
        harness.set_context(sender=APP1, value=50)
        contract.register_applicant(rid, "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md")
        harness.set_context(sender=APP3, value=50)
        contract.register_applicant(rid, "A3", f"{BASE_RAW_URL}/applicant_a3_dossier.md")

        harness.set_context(sender=HOST1)
        contract.submit_host_ranking(rid, "H1", ["A3", "A1"])
        harness.set_context(sender=HOST2)
        contract.submit_host_ranking(rid, "H2", ["A1", "A3"])
        harness.set_context(sender=APP1)
        contract.submit_applicant_ranking(rid, "A1", ["H2", "H1"])
        harness.set_context(sender=APP3)
        contract.submit_applicant_ranking(rid, "A3", ["H1", "H2"])

        harness.set_context(sender=ORGANIZER)
        contract.freeze_round(rid)

    # Evaluate only 1 pair in grace-match, 0 in grace-expire
    contract.evaluate_pair("grace-match", "A3", "H1")

    # Advance into exclusive grace window: eval_deadline_ts + 5s (<= expiry_unlock_ts)
    harness.advance_time(185)
    harness.set_context(sender=CALLER)

    # expire_round MUST fail during settlement grace window
    with pytest.raises(ValueError, match="before expiry_unlock_ts"):
        contract.expire_round("grace-match")
    with pytest.raises(ValueError, match="before expiry_unlock_ts"):
        contract.expire_round("grace-expire")

    # Partial compute_stable_matching SUCCEEDS during exclusive grace window
    m = contract.compute_stable_matching("grace-match")
    assert m["status"] == "MATCHED"
    assert m["matched_pairs"] == {"A3": "H1"}

    # Advance past expiry_unlock_ts (+30s)
    harness.advance_time(30)
    with pytest.raises(ValueError, match="Settlement grace window has elapsed"):
        contract.compute_stable_matching("grace-expire")

    exp = contract.expire_round("grace-expire")
    assert exp["status"] == "EXPIRED_REFUNDED"
    assert exp["total_refunded_wei"] == 1100
