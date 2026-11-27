from __future__ import annotations

import pytest

from conftest import BASE_RAW_URL


ORGANIZER = "0x" + "1" * 40
HOST1 = "0x" + "2" * 40
HOST2 = "0x" + "3" * 40
APP1 = "0x" + "a" * 40
APP2 = "0x" + "b" * 40
OUTSIDER = "0x" + "f" * 40

POLICY_H1 = (
    "Host ProtocolOne Labs requires ZK or formal verification audit experience. "
    "Applicants with prior paid advisory roles or equity in ProtocolOne Labs are INELIGIBLE."
)
POLICY_H2 = (
    "Host NovaRollup Foundation requires EVM/rollup security research experience "
    "and zero financial conflicts with NovaRollup Foundation."
)


def test_open_round_validation_bounds(env):
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)

    with pytest.raises(ValueError, match="round_id"):
        contract.open_round("bad id!", "Title", 100, 10, 3600)

    with pytest.raises(ValueError, match="title"):
        contract.open_round("r1", "   ", 100, 10, 3600)

    with pytest.raises(ValueError, match="stipend_per_slot_wei"):
        contract.open_round("r1", "Title", 0, 10, 3600)

    with pytest.raises(ValueError, match="applicant_bond_wei"):
        contract.open_round("r1", "Title", 100, 0, 3600)

    with pytest.raises(ValueError, match="eval_window_sec"):
        contract.open_round("r1", "Title", 100, 10, 30)

    res = contract.open_round("r1", "Audit Cohort 1", 1000, 100, 3600)
    assert res["status"] == "OPEN"

    with pytest.raises(ValueError, match="already exists"):
        contract.open_round("r1", "Dup", 1000, 100, 3600)


def test_url_pinning_and_payable_escrow_guards(env):
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("r1", "Audit Cohort 1", 1000, 100, 3600)

    # Host wrong escrow value
    harness.set_context(sender=HOST1, value=1999)
    with pytest.raises(ValueError, match="Exact stipend escrow required"):
        contract.register_host("r1", "H1", 2, POLICY_H1)

    # Host invalid capacity
    harness.set_context(sender=HOST1, value=5000)
    with pytest.raises(ValueError, match="capacity"):
        contract.register_host("r1", "H1", 5, POLICY_H1)

    # Valid host
    harness.set_context(sender=HOST1, value=2000)
    h1 = contract.register_host("r1", "H1", 2, POLICY_H1)
    assert h1["deposit_wei"] == 2000

    # Branch ref (/main/) rejected
    harness.set_context(sender=APP1, value=100)
    with pytest.raises(ValueError, match="40-hex commit SHA"):
        contract.register_applicant(
            "r1",
            "A1",
            "https://raw.githubusercontent.com/khezzed/Dovetail/main/fixtures/dossiers/applicant_a1_dossier.md",
        )

    # Non-GitHub host rejected
    with pytest.raises(ValueError, match="raw.githubusercontent.com"):
        contract.register_applicant(
            "r1", "A1", "https://example.com/a1.md"
        )

    # Query string rejected
    with pytest.raises(ValueError, match="query or fragment"):
        contract.register_applicant(
            "r1", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md?raw=1"
        )

    # Wrong bond rejected
    harness.set_context(sender=APP1, value=50)
    with pytest.raises(ValueError, match="Exact applicant bond required"):
        contract.register_applicant(
            "r1", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md"
        )

    # Valid applicant
    harness.set_context(sender=APP1, value=100)
    a1 = contract.register_applicant(
        "r1", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md"
    )
    assert a1["bond_wei"] == 100


def test_ranking_authorization_duplicates_and_freeze_guards(env):
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("r1", "Audit Cohort 1", 1000, 100, 3600)

    harness.set_context(sender=HOST1, value=1000)
    contract.register_host("r1", "H1", 1, POLICY_H1)
    harness.set_context(sender=HOST2, value=1000)
    contract.register_host("r1", "H2", 1, POLICY_H2)

    harness.set_context(sender=APP1, value=100)
    contract.register_applicant(
        "r1", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md"
    )
    harness.set_context(sender=APP2, value=100)
    contract.register_applicant(
        "r1", "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md"
    )

    # Outsider cannot submit host or applicant ranking
    harness.set_context(sender=OUTSIDER)
    with pytest.raises(ValueError, match="Only the host owner"):
        contract.submit_host_ranking("r1", "H1", ["A1", "A2"])
    with pytest.raises(ValueError, match="Only the applicant owner"):
        contract.submit_applicant_ranking("r1", "A1", ["H1", "H2"])

    # Duplicate ranking rejected
    harness.set_context(sender=HOST1)
    with pytest.raises(ValueError, match="Duplicate applicant"):
        contract.submit_host_ranking("r1", "H1", ["A1", "A1"])

    # Unknown entity rejected
    with pytest.raises(ValueError, match="Unknown applicant"):
        contract.submit_host_ranking("r1", "H1", ["A99"])

    # Cannot freeze before >=2 hosts and >=2 applicants ranked
    contract.submit_host_ranking("r1", "H1", ["A1", "A2"])
    with pytest.raises(ValueError, match="At least 2 hosts"):
        contract.freeze_round("r1")

    harness.set_context(sender=HOST2)
    contract.submit_host_ranking("r1", "H2", ["A1", "A2"])
    with pytest.raises(ValueError, match="At least 2 applicants"):
        contract.freeze_round("r1")

    harness.set_context(sender=APP1)
    contract.submit_applicant_ranking("r1", "A1", ["H1", "H2"])
    harness.set_context(sender=APP2)
    contract.submit_applicant_ranking("r1", "A2", ["H1", "H2"])

    # Permissionless freeze succeeds
    harness.set_context(sender=OUTSIDER)
    frozen = contract.freeze_round("r1")
    assert frozen["status"] == "EVALUATING"
    assert frozen["mutually_ranked_pairs_count"] == 4

    # Rankings locked after freeze
    harness.set_context(sender=HOST1)
    with pytest.raises(ValueError, match="while round is OPEN"):
        contract.submit_host_ranking("r1", "H1", ["A2", "A1"])

    # Premature compute_stable_matching rejected before all pairs evaluated
    with pytest.raises(ValueError, match="All mutually ranked pairs must be finalized"):
        contract.compute_stable_matching("r1")
