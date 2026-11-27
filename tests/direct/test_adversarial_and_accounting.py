from __future__ import annotations

import json
import pytest

from conftest import BASE_RAW_URL, MockVmError, MockVmReturn, MockWebResponse


ORGANIZER = "0x" + "1" * 40
HOST1 = "0x" + "2" * 40
HOST2 = "0x" + "3" * 40
APP1 = "0x" + "a" * 40
APP2 = "0x" + "b" * 40

POLICY_H1 = (
    "Host ProtocolOne Labs requires ZK or formal verification audit experience. "
    "Applicants with advisory equity in ProtocolOne Labs are INELIGIBLE."
)
POLICY_H2 = (
    "Host NovaRollup Foundation requires EVM/rollup security research experience "
    "and zero conflicts with NovaRollup Foundation."
)


def _setup_evaluating_round(contract, harness, rid="adv-1"):
    harness.set_context(sender=ORGANIZER)
    contract.open_round(rid, "Adversarial Cohort", 1000, 100, 3600)

    harness.set_context(sender=HOST1, value=1000)
    contract.register_host(rid, "H1", 1, POLICY_H1)
    harness.set_context(sender=HOST2, value=1000)
    contract.register_host(rid, "H2", 1, POLICY_H2)

    harness.set_context(sender=APP1, value=100)
    contract.register_applicant(
        rid, "A1", f"{BASE_RAW_URL}/applicant_a1_dossier.md"
    )
    harness.set_context(sender=APP2, value=100)
    contract.register_applicant(
        rid, "A2", f"{BASE_RAW_URL}/applicant_a2_dossier.md"
    )

    harness.set_context(sender=HOST1)
    contract.submit_host_ranking(rid, "H1", ["A1", "A2"])
    harness.set_context(sender=HOST2)
    contract.submit_host_ranking(rid, "H2", ["A1", "A2"])
    harness.set_context(sender=APP1)
    contract.submit_applicant_ranking(rid, "A1", ["H1", "H2"])
    harness.set_context(sender=APP2)
    contract.submit_applicant_ranking(rid, "A2", ["H1", "H2"])

    contract.freeze_round(rid)


@pytest.mark.parametrize(
    "tamper_kind",
    [
        "forged_evidence_sha256",
        "forged_http_status",
        "forged_fetch_status",
        "forged_policy_sha256",
        "extra_field",
        "missing_field",
        "non_return_error",
    ],
)
def test_adversarial_leader_envelope_tampering_rejected(env, tamper_kind):
    """
    Even if an adversarial leader returns the SAME headline verdict, forging ANY
    field of the 8-field canonical consensus envelope MUST be rejected by validator_fn.
    """
    contract, harness, _ = env
    _setup_evaluating_round(contract, harness, rid=f"tamper-{tamper_kind}")

    def evil_leader(honest_fn):
        if tamper_kind == "non_return_error":
            return MockVmError(message="leader crashed")
        honest_env = json.loads(honest_fn())
        if tamper_kind == "forged_evidence_sha256":
            honest_env["evidence_sha256"] = "0" * 64
        elif tamper_kind == "forged_http_status":
            honest_env["http_status"] = 201
        elif tamper_kind == "forged_fetch_status":
            honest_env["fetch_status"] = "FORGED"
        elif tamper_kind == "forged_policy_sha256":
            honest_env["policy_sha256"] = "f" * 64
        elif tamper_kind == "extra_field":
            honest_env["injected"] = True
        elif tamper_kind == "missing_field":
            del honest_env["policy_sha256"]
        return MockVmReturn(
            calldata=json.dumps(honest_env, sort_keys=True, separators=(",", ":"))
        )

    harness.leader_override = evil_leader
    with pytest.raises(RuntimeError, match="ConsensusRejected"):
        contract.evaluate_pair(f"tamper-{tamper_kind}", "A1", "H1")


def test_ungrounded_quote_and_invented_verdict_fail_closed(env):
    contract, harness, _ = env
    _setup_evaluating_round(contract, harness, rid="ground-1")

    # LLM fabricates a quote that does NOT appear verbatim in the dossier -> fails closed to UNCLEAR
    harness.llm_handler = lambda _prompt: json.dumps(
        {
            "verdict": "ELIGIBLE",
            "quote": "this sentence does not exist anywhere in the dossier",
            "reason": "Hallucinated quote.",
        }
    )
    res1 = contract.evaluate_pair("ground-1", "A1", "H1")
    assert res1["status"] == "UNCLEAR"
    assert res1["finalized"] is True

    # Cannot replay finalized pair
    with pytest.raises(ValueError, match="already finalized"):
        contract.evaluate_pair("ground-1", "A1", "H1")

    # LLM invents an unknown verdict -> fails closed to UNCLEAR
    harness.llm_handler = lambda _prompt: json.dumps(
        {
            "verdict": "MAYBE_APPROVED",
            "quote": "holds no financial positions in either organization",
            "reason": "Invented enum.",
        }
    )
    res2 = contract.evaluate_pair("ground-1", "A1", "H2")
    assert res2["status"] == "UNCLEAR"
    assert res2["finalized"] is True


def test_http_and_evidence_failure_retries_then_terminal_fetch_failed(env):
    contract, harness, _ = env
    _setup_evaluating_round(contract, harness, rid="fetch-1")
    a1_url = f"{BASE_RAW_URL}/applicant_a1_dossier.md"

    # Attempt 1: HTTP 500 -> stays PENDING
    harness.web_routes[a1_url] = MockWebResponse(status=500, body=b"server error" * 10)
    r1 = contract.evaluate_pair("fetch-1", "A1", "H1")
    assert r1["status"] == "PENDING"
    assert r1["finalized"] is False
    assert r1["fetch_status"] == "HTTP_ERROR"
    assert r1["attempts"] == 1

    # Attempt 2: TOO_SHORT -> stays PENDING
    harness.web_routes[a1_url] = MockWebResponse(status=200, body=b"too short")
    r2 = contract.evaluate_pair("fetch-1", "A1", "H1")
    assert r2["status"] == "PENDING"
    assert r2["fetch_status"] == "TOO_SHORT"
    assert r2["attempts"] == 2

    # Attempt 3: INVALID_UTF8 -> reaches MAX_PAIR_EVAL_ATTEMPTS -> terminal FETCH_FAILED
    harness.web_routes[a1_url] = MockWebResponse(status=200, body=b"\xff\xfe" * 30)
    r3 = contract.evaluate_pair("fetch-1", "A1", "H1")
    assert r3["status"] == "FETCH_FAILED"
    assert r3["finalized"] is True
    assert r3["fetch_status"] == "INVALID_UTF8"
    assert r3["attempts"] == 3

    # Attempt 4 rejected
    with pytest.raises(ValueError, match="already finalized"):
        contract.evaluate_pair("fetch-1", "A1", "H1")


def test_pull_payment_withdraw_and_multi_round_conservation(env):
    contract, harness, _ = env
    _setup_evaluating_round(contract, harness, rid="pay-1")

    for aid, hid in [("A1", "H1"), ("A1", "H2"), ("A2", "H1"), ("A2", "H2")]:
        contract.evaluate_pair("pay-1", aid, hid)

    contract.compute_stable_matching("pay-1")

    # Second round that expires
    harness.set_context(sender=ORGANIZER)
    contract.open_round("pay-2", "Expiring Round", 500, 50, 120)
    harness.set_context(sender=HOST1, value=500)
    contract.register_host("pay-2", "H1", 1, POLICY_H1)
    harness.advance_time(121)
    contract.expire_round("pay-2")

    # Total deposited across both rounds = (2000 + 200) + 500 = 2700
    acct_before = contract.get_accounting_state()
    assert acct_before["total_deposited_wei"] == 2700
    assert acct_before["total_locked_wei"] == 0
    assert acct_before["total_withdrawable_wei"] == 2700
    assert acct_before["total_withdrawn_wei"] == 0

    # Withdrawals
    for addr, expected in [(APP1, 1100), (APP2, 1100), (HOST1, 500)]:
        harness.set_context(sender=addr)
        w = contract.withdraw()
        assert w["withdrawn_wei"] == expected
        # Double-withdraw rejected
        with pytest.raises(ValueError, match="No withdrawable balance"):
            contract.withdraw()

    # Exact conservation after all withdrawals
    acct_after = contract.get_accounting_state()
    assert acct_after["total_deposited_wei"] == 2700
    assert acct_after["total_locked_wei"] == 0
    assert acct_after["total_withdrawable_wei"] == 0
    assert acct_after["total_withdrawn_wei"] == 2700
    assert sum(val for _, val in harness.transfers) == 2700
