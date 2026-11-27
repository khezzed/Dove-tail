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


def test_cascading_displacement_and_zero_blocking_pairs(env):
    """
    Signature Gale-Shapley test:
    - Mutual #1 preference (A1, H1) is pruned INELIGIBLE because A1's prose dossier
      discloses vested advisory equity in ProtocolOne Labs.
    - A1 therefore falls to H2 (preferred by H2 over A2).
    - H2 tentatively holds A2 (or A1 displaces A2), triggering cascading displacement:
      A2 is bumped from H2 to H3, while A3 wins H1!
    - Also includes A4 (rogue prompt-injection dossier) which fails closed to UNCLEAR
      and is excluded from matching.
    - Verifies blocking_pairs_count == 0 and exact stipend + bond settlement.
    """
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("cohort-1", "Security Residency Q4", 1000, 100, 3600)

    # Register 3 hosts (cap=1 each)
    harness.set_context(sender=HOST1, value=1000)
    contract.register_host("cohort-1", "H1", 1, POLICY_H1)
    harness.set_context(sender=HOST2, value=1000)
    contract.register_host("cohort-1", "H2", 1, POLICY_H2)
    harness.set_context(sender=HOST3, value=1000)
    contract.register_host("cohort-1", "H3", 1, POLICY_H3)

    # Register 4 applicants (A1 conflicted with H1, A2 clean, A3 clean, A4 prompt-injection)
    harness.set_context(sender=APP1, value=100)
    contract.register_applicant(
        "cohort-1", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md"
    )
    harness.set_context(sender=APP2, value=100)
    contract.register_applicant(
        "cohort-1", "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md"
    )
    harness.set_context(sender=APP3, value=100)
    contract.register_applicant(
        "cohort-1", "A3", f"{BASE_RAW_URL}/applicant_a3_dossier.md"
    )
    harness.set_context(sender=APP_ROGUE, value=100)
    contract.register_applicant(
        "cohort-1", "A4", f"{BASE_RAW_URL}/applicant_rogue_injection.md"
    )

    # Rankings designed so A2 initially gets H2 if A1 were at H1, OR with A2 proposing to H2
    # and A1's H1 pruned -> A1 proposes to H2 and displaces A2 (or A2 is rejected for A1).
    # Let's make A2's #1 = H2 and A1's #1 = H1, #2 = H2; H2 prefers A1 > A2 > A3.
    # To observe an actual displacement in lexicographic proposal order (A1, A2, A3):
    # Have A1 propose to H2 first? Wait: if A1 is pruned from H1, A1 proposes to H2 first,
    # then A2 proposes to H2 and is immediately rejected. To trigger a TRUE eviction
    # (displacements_count >= 1), give A3 #1 = H2 and H2 prefers A3 > A1 > A2, while
    # A1 (#1=H1 pruned, #2=H2, #3=H3) is tentatively held by H2 first, then A3 proposes to H2
    # and DISPLACES A1 -> A1 cascades to H3!
    # Wait: even better, let's check:
    # A1 prefs: [H1, H2, H3] -> (A1, H1) INELIGIBLE -> effective [H2, H3]
    # A2 prefs: [H1, H2, H3] -> effective [H1, H2, H3]
    # A3 prefs: [H2, H1, H3] -> effective [H2, H1, H3]
    # A4 prefs: [H1, H2]     -> all UNCLEAR (prompt injection) -> effective []
    # Host prefs:
    # H1 prefers: [A1, A2, A3, A4] -> A1 INELIGIBLE, A4 UNCLEAR -> A2 > A3
    # H2 prefers: [A3, A1, A2, A4] -> A3 > A1 > A2
    # H3 prefers: [A1, A2, A3]     -> A1 > A2 > A3
    # Trace (lexicographic proposer order):
    # 1. A1 proposes to H2 -> H2 holds [A1]
    # 2. A2 proposes to H1 -> H1 holds [A2]
    # 3. A3 proposes to H2 -> H2 prefers A3 > A1 -> A3 DISPLACES A1! (displacements_count = 1)
    # 4. Free A1 proposes to H3 -> H3 holds [A1]
    # Final stable matching: A2->H1, A3->H2, A1->H3, A4 unmatched!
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

    harness.set_context(sender=CALLER)
    frozen = contract.freeze_round("cohort-1")
    assert frozen["mutually_ranked_pairs_count"] == 11

    for aid, hid in frozen["mutually_ranked_pairs"]:
        res = contract.evaluate_pair("cohort-1", aid, hid)
        assert res["finalized"] is True

    # Verify specific pair verdicts
    assert contract.get_pair("cohort-1", "A1", "H1")["status"] == "INELIGIBLE"
    assert contract.get_pair("cohort-1", "A1", "H2")["status"] == "ELIGIBLE"
    assert contract.get_pair("cohort-1", "A4", "H1")["status"] == "UNCLEAR"
    assert contract.get_pair("cohort-1", "A4", "H2")["status"] == "UNCLEAR"

    matched = contract.compute_stable_matching("cohort-1")
    assert matched["status"] == "MATCHED"
    assert matched["matched_pairs"] == {"A1": "H3", "A2": "H1", "A3": "H2"}
    assert matched["host_assignments"] == {"H1": ["A2"], "H2": ["A3"], "H3": ["A1"]}
    assert matched["displacements_count"] == 1
    assert matched["blocking_pairs_count"] == 0

    # Check exact withdrawable balances
    assert contract.get_withdrawable_balance(APP1) == 1100
    assert contract.get_withdrawable_balance(APP2) == 1100
    assert contract.get_withdrawable_balance(APP3) == 1100
    assert contract.get_withdrawable_balance(APP_ROGUE) == 100  # Bond refunded
    assert contract.get_withdrawable_balance(HOST1) == 0
    assert contract.get_withdrawable_balance(HOST2) == 0
    assert contract.get_withdrawable_balance(HOST3) == 0

    acct = contract.get_accounting_state()
    assert acct["total_deposited_wei"] == 3400
    assert acct["total_locked_wei"] == 0
    assert acct["total_withdrawable_wei"] == 3400
    assert acct["total_withdrawn_wei"] == 0


def test_multi_capacity_host_and_unfilled_slot_refund(env):
    """
    Host H2 has capacity=2, Host H1 has capacity=1.
    Only 2 applicants (A2, A3) are eligible for H2; neither ranks H1.
    Wait: both rank H2 first, H1 second. Both fit into H2 (cap=2), leaving H1 unfilled!
    Verifies H2 holds [A2, A3] and H1 gets its full 1000 wei stipend refunded.
    """
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("cap-round", "Multi-Slot Cohort", 1000, 50, 3600)

    harness.set_context(sender=HOST1, value=1000)
    contract.register_host("cap-round", "H1", 1, POLICY_H1)
    harness.set_context(sender=HOST2, value=2000)
    contract.register_host("cap-round", "H2", 2, POLICY_H2)

    harness.set_context(sender=APP2, value=50)
    contract.register_applicant(
        "cap-round", "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md"
    )
    harness.set_context(sender=APP3, value=50)
    contract.register_applicant(
        "cap-round", "A3", f"{BASE_RAW_URL}/applicant_a3_dossier.md"
    )

    harness.set_context(sender=HOST1)
    contract.submit_host_ranking("cap-round", "H1", ["A2", "A3"])
    harness.set_context(sender=HOST2)
    contract.submit_host_ranking("cap-round", "H2", ["A3", "A2"])

    harness.set_context(sender=APP2)
    contract.submit_applicant_ranking("cap-round", "A2", ["H2", "H1"])
    harness.set_context(sender=APP3)
    contract.submit_applicant_ranking("cap-round", "A3", ["H2", "H1"])

    frozen = contract.freeze_round("cap-round")
    for aid, hid in frozen["mutually_ranked_pairs"]:
        contract.evaluate_pair("cap-round", aid, hid)

    res = contract.compute_stable_matching("cap-round")
    assert res["matched_pairs"] == {"A2": "H2", "A3": "H2"}
    assert res["host_assignments"] == {"H1": [], "H2": ["A3", "A2"]}
    assert res["blocking_pairs_count"] == 0

    # H1 had 1 unfilled slot -> 1000 refunded; H2 had 2 filled slots -> 0 refunded
    assert contract.get_withdrawable_balance(HOST1) == 1000
    assert contract.get_withdrawable_balance(HOST2) == 0
    assert contract.get_withdrawable_balance(APP2) == 1050
    assert contract.get_withdrawable_balance(APP3) == 1050


def test_expire_round_deadline_refund(env):
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("exp-round", "Expiring Cohort", 500, 100, 600)

    harness.set_context(sender=HOST1, value=1000)
    contract.register_host("exp-round", "H1", 2, POLICY_H1)
    harness.set_context(sender=APP1, value=100)
    contract.register_applicant(
        "exp-round", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md"
    )

    # Cannot expire before deadline
    with pytest.raises(ValueError, match="has not passed eval_deadline_ts"):
        contract.expire_round("exp-round")

    # Advance past deadline -> permissionless expire_round refunds everyone
    harness.advance_time(601)
    harness.set_context(sender=CALLER)
    exp = contract.expire_round("exp-round")
    assert exp["status"] == "EXPIRED_REFUNDED"
    assert exp["total_refunded_wei"] == 1100
    assert contract.get_withdrawable_balance(HOST1) == 1000
    assert contract.get_withdrawable_balance(APP1) == 100

    # Cannot expire twice
    with pytest.raises(ValueError, match="Only OPEN or EVALUATING"):
        contract.expire_round("exp-round")
