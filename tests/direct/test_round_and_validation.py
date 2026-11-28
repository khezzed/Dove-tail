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
        contract.open_round("bad id!", "Title", 100, 10, 600, 3600)

    with pytest.raises(ValueError, match="title"):
        contract.open_round("r1", "   ", 100, 10, 600, 3600)

    with pytest.raises(ValueError, match="stipend_per_slot_wei"):
        contract.open_round("r1", "Title", 0, 10, 600, 3600)

    with pytest.raises(ValueError, match="applicant_bond_wei"):
        contract.open_round("r1", "Title", 100, 0, 600, 3600)

    with pytest.raises(ValueError, match="registration_window_sec"):
        contract.open_round("r1", "Title", 100, 10, 5, 3600)

    with pytest.raises(ValueError, match="eval_window_sec"):
        contract.open_round("r1", "Title", 100, 10, 600, 5)

    res = contract.open_round("r1", "Audit Cohort 1", 1000, 100, 600, 3600)
    assert res["status"] == "OPEN"
    assert res["registration_deadline_ts"] < res["eval_deadline_ts"] < res["expiry_unlock_ts"]

    with pytest.raises(ValueError, match="already exists"):
        contract.open_round("r1", "Dup", 1000, 100, 600, 3600)


def test_url_pinning_traversal_and_payable_escrow_guards(env):
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("r1", "Audit Cohort 1", 1000, 100, 600, 3600)

    harness.set_context(sender=HOST1, value=1999)
    with pytest.raises(ValueError, match="Exact stipend escrow required"):
        contract.register_host("r1", "H1", 2, POLICY_H1)

    harness.set_context(sender=HOST1, value=5000)
    with pytest.raises(ValueError, match="capacity"):
        contract.register_host("r1", "H1", 5, POLICY_H1)

    harness.set_context(sender=HOST1, value=2000)
    h1 = contract.register_host("r1", "H1", 2, POLICY_H1)
    assert h1["deposit_wei"] == 2000

    # Branch ref (/main/) rejected
    harness.set_context(sender=APP1, value=100)
    with pytest.raises(ValueError, match="40-hex commit SHA"):
        contract.register_applicant(
            "r1",
            "A1",
            "https://raw.githubusercontent.com/khezzed/Dove-tail/main/fixtures/dossiers/applicant_a1_dossier.md",
        )

    # Encoded path traversal (%2e%2e) rejected
    with pytest.raises(ValueError, match="forbidden encoded path characters"):
        contract.register_applicant(
            "r1",
            "A1",
            f"{BASE_RAW_URL}/%2e%2e/secret.md",
        )

    # Explicit port rejected
    with pytest.raises(ValueError, match="explicit port"):
        contract.register_applicant(
            "r1",
            "A1",
            f"https://raw.githubusercontent.com:443/khezzed/Dove-tail/{'a'*40}/fixtures/dossiers/applicant_a1_dossier.md",
        )

    # Non-GitHub host rejected
    with pytest.raises(ValueError, match="raw.githubusercontent.com"):
        contract.register_applicant("r1", "A1", "https://example.com/a1.md")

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

    # Valid uppercase-host URL normalized & accepted
    harness.set_context(sender=APP1, value=100)
    a1 = contract.register_applicant(
        "r1",
        "A1",
        f"https://RAW.GITHUBUSERCONTENT.COM/khezzed/Dove-tail/{'a'*40}/fixtures/dossiers/applicant_a1_dossier.md",
    )
    assert a1["bond_wei"] == 100

    # Post-registration-deadline registration rejected
    harness.advance_time(601)
    harness.set_context(sender=APP2, value=100)
    with pytest.raises(ValueError, match="Registration window has closed"):
        contract.register_applicant(
            "r1", "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md"
        )


def test_freeze_frontrun_protection_and_ranking_guards(env):
    contract, harness, _ = env
    harness.set_context(sender=ORGANIZER)
    contract.open_round("r1", "Audit Cohort 1", 1000, 100, 600, 3600)

    harness.set_context(sender=HOST1, value=1000)
    contract.register_host("r1", "H1", 1, POLICY_H1)
    harness.set_context(sender=HOST2, value=1000)
    contract.register_host("r1", "H2", 1, POLICY_H2)

    harness.set_context(sender=APP1, value=100)
    contract.register_applicant("r1", "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md")
    harness.set_context(sender=APP2, value=100)
    contract.register_applicant("r1", "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md")

    # Outsider cannot submit host or applicant ranking
    harness.set_context(sender=OUTSIDER)
    with pytest.raises(ValueError, match="Only the host owner"):
        contract.submit_host_ranking("r1", "H1", ["A1", "A2"])
    with pytest.raises(ValueError, match="Only the applicant owner"):
        contract.submit_applicant_ranking("r1", "A1", ["H1", "H2"])

    harness.set_context(sender=HOST1)
    with pytest.raises(ValueError, match="Duplicate applicant"):
        contract.submit_host_ranking("r1", "H1", ["A1", "A1"])
    with pytest.raises(ValueError, match="Unknown applicant"):
        contract.submit_host_ranking("r1", "H1", ["A99"])

    contract.submit_host_ranking("r1", "H1", ["A1", "A2"])
    harness.set_context(sender=HOST2)
    contract.submit_host_ranking("r1", "H2", ["A1", "A2"])
    harness.set_context(sender=APP1)
    contract.submit_applicant_ranking("r1", "A1", ["H1", "H2"])
    harness.set_context(sender=APP2)
    contract.submit_applicant_ranking("r1", "A2", ["H1", "H2"])

    # P0-3: Outsider CANNOT front-run freeze_round before registration_deadline_ts!
    harness.set_context(sender=OUTSIDER)
    with pytest.raises(ValueError, match="Only the round organizer can freeze before registration_deadline_ts"):
        contract.freeze_round("r1")

    # Organizer CAN freeze early once ready (or outsider can freeze after registration_deadline_ts)
    harness.set_context(sender=ORGANIZER)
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
