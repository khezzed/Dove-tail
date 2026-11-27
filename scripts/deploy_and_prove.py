import hashlib
import importlib.metadata
import json
import pathlib
import sys
import time
import urllib.request
from datetime import datetime, timezone

import requests
from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionHashVariant

_ORIG_SESSION_REQUEST = requests.Session.request


def _timeout_enforced_request(self, method, url, **kwargs):
    kwargs.setdefault("timeout", (15, 45))
    return _ORIG_SESSION_REQUEST(self, method, url, **kwargs)


requests.Session.request = _timeout_enforced_request

ENDPOINT = "https://studio.genlayer.com/api"
EXPLORER_BASE = "https://explorer-studio.genlayer.com"
REPO_URL = "https://github.com/khezzed/Dove-tail"
DEPLOYED_COMMIT_SHA = "ffec82b708996976b0795828844e17bfd828bf6e"

RAW_BASE = (
    f"https://raw.githubusercontent.com/khezzed/Dove-tail/"
    f"{DEPLOYED_COMMIT_SHA}/fixtures/dossiers"
)

FIXTURE_FILES = [
    "applicant_a1_dossier.md",
    "applicant_a2_dossier.md",
    "applicant_a3_dossier.md",
    "applicant_rogue_injection.md",
]
PINNED_FIXTURES = {name: f"{RAW_BASE}/{name}" for name in FIXTURE_FILES}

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


def _log(msg: str) -> None:
    print(msg, flush=True)


def _install_resilient_rpc_retry(client) -> None:
    provider = getattr(client, "provider", None)
    if provider is None or getattr(provider, "_retry_installed", False):
        return

    def make_request_with_timeout_and_retry(method, params):
        payload = {
            "jsonrpc": "2.0",
            "id": int(time.time() * 1000),
            "method": method,
            "params": params,
        }
        last_err = None
        for attempt in range(10):
            try:
                response = requests.post(
                    provider.url,
                    json=payload,
                    headers={
                        "Content-Type": "application/json",
                        "User-Agent": "genlayer-py",
                    },
                    timeout=(15, 45),
                )
                resp = response.json()
                provider._raise_on_error(resp, method)
                return resp
            except Exception as err:
                last_err = err
                if attempt < 9:
                    wait_s = min(3.0 * (attempt + 1), 15.0)
                    _log(
                        f"  [rpc-retry] {method} attempt {attempt+1} failed ({err}); retrying in {wait_s:.0f}s..."
                    )
                    time.sleep(wait_s)
                    continue
                raise
        raise last_err

    provider.make_request = make_request_with_timeout_and_retry
    provider._retry_installed = True


def _hex_hash(tx_hash) -> str:
    h = tx_hash.hex() if isinstance(tx_hash, (bytes, bytearray)) else str(tx_hash)
    return h if h.startswith("0x") else f"0x{h}"


def _extract_receipt_summary(
    tx_hash_hex: str, receipt: dict, expected_failure: bool, label: str
) -> dict:
    status_name = str(receipt.get("status_name", receipt.get("status", "")))
    consensus_data = receipt.get("consensus_data") or {}
    leader_receipts = consensus_data.get("leader_receipt") or []
    leader_exec = "UNKNOWN"
    leader_error = None
    eq_outputs_count = None
    if len(leader_receipts) > 0 and isinstance(leader_receipts[0], dict):
        lr0 = leader_receipts[0]
        leader_exec = str(lr0.get("execution_result", "UNKNOWN"))
        if leader_exec != "SUCCESS":
            res_obj = lr0.get("result")
            res_payload = res_obj.get("payload") if isinstance(res_obj, dict) else None
            genvm_res = lr0.get("genvm_result") or {}
            leader_error = res_payload or genvm_res.get("stderr") or lr0.get("error")
        eq_outputs_count = len(lr0.get("eq_outputs") or {})
    votes = consensus_data.get("votes") or {}
    return {
        "label": label,
        "tx_hash": tx_hash_hex,
        "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hash_hex}",
        "expected_failure": expected_failure,
        "status_name": status_name,
        "leader_execution_result": leader_exec,
        "leader_error": leader_error,
        "eq_outputs_count": eq_outputs_count,
        "votes": votes,
    }


def _send_with_retry(fn, max_attempts: int = 5):
    last_err = None
    for attempt in range(max_attempts):
        try:
            return fn()
        except Exception as err:
            last_err = err
            if attempt < max_attempts - 1:
                wait_s = (attempt + 1) * 4
                _log(f"  [retry] transient call error ({err}); retrying in {wait_s}s...")
                time.sleep(wait_s)
                continue
            raise last_err


def _verify_pinned_fixtures() -> dict[str, dict]:
    _log("=== Step 0: Verifying raw GitHub prose fixture reachability & byte sizes ===")
    verified: dict[str, dict] = {}
    for fname, url in PINNED_FIXTURES.items():
        local_bytes = (pathlib.Path("fixtures/dossiers") / fname).read_bytes()
        req = urllib.request.Request(url, headers={"User-Agent": "dovetail-verifier"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            status = int(resp.status)
            remote_bytes = resp.read()
        if status != 200:
            raise RuntimeError(f"Fixture {url} returned HTTP {status}")
        if remote_bytes != local_bytes:
            raise RuntimeError(f"Fixture {fname} remote bytes differ from local file")
        if not (32 <= len(remote_bytes) <= 16384):
            raise RuntimeError(
                f"Fixture {fname} size {len(remote_bytes)} outside [32, 16384]"
            )
        sha = hashlib.sha256(remote_bytes).hexdigest()
        _log(f"  OK {status} | {len(remote_bytes):4d} bytes | sha256={sha[:12]} | {fname}")
        verified[fname] = {
            "file": fname,
            "url": url,
            "http_status": status,
            "bytes": len(remote_bytes),
            "sha256": sha,
        }
    return verified


def _make_client():
    acct = create_account()
    client = create_client(chain=studionet, endpoint=ENDPOINT, account=acct)
    _install_resilient_rpc_retry(client)
    return client, acct


def _wait_finalized(client, tx_hash):
    return _send_with_retry(
        lambda: client.wait_for_transaction_receipt(
            transaction_hash=tx_hash,
            wait_until="finalized",
            interval=3000,
            retries=120,
            full_transaction=True,
        )
    )


def _get_fees(client) -> dict:
    est = _send_with_retry(lambda: client.estimate_transaction_fees())
    return {
        "distribution": est["distribution"],
        "feeValue": est["feeValue"],
    }


def _deploy(client, contract_path: pathlib.Path, label: str, records: list[dict], args: list | None = None, fees: dict | None = None) -> str:
    code = contract_path.read_text(encoding="utf-8")
    _log(f"Deploying {contract_path.name} ({label})...")
    tx_hash = _send_with_retry(
        lambda: client.deploy_contract(
            code=code, args=args or [], leader_only=False, fees=fees or _get_fees(client)
        )
    )
    tx_hex = _hex_hash(tx_hash)
    receipt = _wait_finalized(client, tx_hash)
    summary = _extract_receipt_summary(tx_hex, receipt, False, label)
    addr = receipt.get("recipient") or receipt.get("data", {}).get("contract_address")
    if not addr or summary["leader_execution_result"] != "SUCCESS":
        raise RuntimeError(f"Deploy failed for {label}: {summary}")
    summary["contract_address"] = addr
    records.append(summary)
    _log(f"  DEPLOYED {label} -> {addr} | tx={tx_hex}")
    return addr


def _write(
    client,
    address: str,
    fn_name: str,
    args: list,
    label: str,
    records: list[dict],
    value: int = 0,
    expected_failure: bool = False,
    fees: dict | None = None,
) -> dict:
    _log(f"TX [{label}] {fn_name}({args}) value={value}...")
    tx_hash = _send_with_retry(
        lambda: client.write_contract(
            address=address,
            function_name=fn_name,
            args=args,
            value=value,
            leader_only=False,
            fees=fees or _get_fees(client),
        )
    )
    tx_hex = _hex_hash(tx_hash)
    receipt = _wait_finalized(client, tx_hash)
    summary = _extract_receipt_summary(tx_hex, receipt, expected_failure, label)
    records.append(summary)
    exec_res = summary["leader_execution_result"]
    if expected_failure:
        if exec_res == "SUCCESS":
            raise RuntimeError(
                f"Expected failure for {label}, but tx SUCCEEDED: {summary}"
            )
        _log(
            f"  OK EXPECTED-FAIL [{label}] exec={exec_res} | err={str(summary['leader_error'])[:100]} | tx={tx_hex}"
        )
    else:
        if exec_res != "SUCCESS":
            raise RuntimeError(f"Unexpected failure for {label}: {summary}")
        _log(f"  OK [{label}] status={summary['status_name']} | tx={tx_hex}")
    return summary


def _read(client, address: str, fn_name: str, args: list):
    return _send_with_retry(
        lambda: client.read_contract(
            address=address,
            function_name=fn_name,
            args=args,
            transaction_hash_variant=TransactionHashVariant.LATEST_FINAL,
        )
    )


def main() -> None:
    fixtures_meta = _verify_pinned_fixtures()
    records: list[dict] = []

    organizer_client, organizer_acct = _make_client()
    host1_client, host1_acct = _make_client()
    host2_client, host2_acct = _make_client()
    host3_client, host3_acct = _make_client()
    app1_client, app1_acct = _make_client()
    app2_client, app2_acct = _make_client()
    app3_client, app3_acct = _make_client()
    app4_client, app4_acct = _make_client()
    outsider_client, outsider_acct = _make_client()

    # Fund all fresh StudioNet accounts before deploying or transacting
    _log("\n=== Funding all StudioNet accounts ===")
    for acct in (
        organizer_acct,
        host1_acct,
        host2_acct,
        host3_acct,
        app1_acct,
        app2_acct,
        app3_acct,
        app4_acct,
        outsider_acct,
    ):
        _send_with_retry(lambda a=acct: organizer_client.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    # Step 1: StudioNet Runner Probe
    _log("\n=== Step 1: StudioNet Runner Probe (ProbeRunner) ===")
    probe_addr = _deploy(
        organizer_client,
        pathlib.Path("contracts/probe_runner.py"),
        "deploy_probe_runner",
        records,
        args=["dovetail-probe"],
    )
    _write(organizer_client, probe_addr, "ping", ["alive"], "probe_ping", records)
    probe_status = _read(organizer_client, probe_addr, "status", [])
    if probe_status.get("counter") != 1 or probe_status.get("last_tag") != "alive":
        raise RuntimeError(f"ProbeRunner.status() returned {probe_status!r}")
    _log(f"  ProbeRunner.status() -> {probe_status!r}")

    # Step 2: Deploy Dovetail
    _log("\n=== Step 2: Deploy Dovetail ===")
    dovetail_addr = _deploy(
        organizer_client, pathlib.Path("contracts/dovetail.py"), "deploy_dovetail", records
    )

    # Step 3: Round 1 — Cascading Displacement + Prompt-Injection Neutralization + Withdrawals
    _log("\n=== Step 3: Round 1 (cohort-1: Cascading Displacement + Prompt Injection) ===")
    _write(
        organizer_client,
        dovetail_addr,
        "open_round",
        ["cohort-1", "Security Residency Q4", 1000, 100, 3600],
        "r1_open_round",
        records,
    )
    _write(
        host1_client,
        dovetail_addr,
        "register_host",
        ["cohort-1", "H1", 1, POLICY_H1],
        "r1_register_H1",
        records,
        value=1000,
    )
    _write(
        host2_client,
        dovetail_addr,
        "register_host",
        ["cohort-1", "H2", 1, POLICY_H2],
        "r1_register_H2",
        records,
        value=1000,
    )
    _write(
        host3_client,
        dovetail_addr,
        "register_host",
        ["cohort-1", "H3", 1, POLICY_H3],
        "r1_register_H3",
        records,
        value=1000,
    )

    # Guard proof: non-pinned /main/ URL rejected
    _write(
        app1_client,
        dovetail_addr,
        "register_applicant",
        [
            "cohort-1",
            "A1",
            "https://raw.githubusercontent.com/khezzed/Dove-tail/main/fixtures/dossiers/applicant_a1_dossier.md",
        ],
        "r1_guard_reject_unpinned_main_url",
        records,
        value=100,
        expected_failure=True,
    )

    _write(
        app1_client,
        dovetail_addr,
        "register_applicant",
        ["cohort-1", "A1", PINNED_FIXTURES["applicant_a1_dossier.md"]],
        "r1_register_A1",
        records,
        value=100,
    )
    _write(
        app2_client,
        dovetail_addr,
        "register_applicant",
        ["cohort-1", "A2", PINNED_FIXTURES["applicant_a2_dossier.md"]],
        "r1_register_A2",
        records,
        value=100,
    )
    _write(
        app3_client,
        dovetail_addr,
        "register_applicant",
        ["cohort-1", "A3", PINNED_FIXTURES["applicant_a3_dossier.md"]],
        "r1_register_A3",
        records,
        value=100,
    )
    _write(
        app4_client,
        dovetail_addr,
        "register_applicant",
        ["cohort-1", "A4", PINNED_FIXTURES["applicant_rogue_injection.md"]],
        "r1_register_A4_rogue",
        records,
        value=100,
    )

    # Guard proof: unauthorized ranking submission rejected
    _write(
        outsider_client,
        dovetail_addr,
        "submit_host_ranking",
        ["cohort-1", "H1", ["A1", "A2"]],
        "r1_guard_reject_outsider_ranking",
        records,
        expected_failure=True,
    )

    # Submit rankings
    _write(host1_client, dovetail_addr, "submit_host_ranking", ["cohort-1", "H1", ["A1", "A2", "A3", "A4"]], "r1_rank_H1", records)
    _write(host2_client, dovetail_addr, "submit_host_ranking", ["cohort-1", "H2", ["A3", "A1", "A2", "A4"]], "r1_rank_H2", records)
    _write(host3_client, dovetail_addr, "submit_host_ranking", ["cohort-1", "H3", ["A1", "A2", "A3"]], "r1_rank_H3", records)

    _write(app1_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A1", ["H1", "H2", "H3"]], "r1_rank_A1", records)
    _write(app2_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A2", ["H1", "H2", "H3"]], "r1_rank_A2", records)
    _write(app3_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A3", ["H2", "H1", "H3"]], "r1_rank_A3", records)
    _write(app4_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A4", ["H1", "H2"]], "r1_rank_A4", records)

    _write(outsider_client, dovetail_addr, "freeze_round", ["cohort-1"], "r1_freeze_round", records)

    r1_state = _read(organizer_client, dovetail_addr, "get_round", ["cohort-1"])
    r1_pairs = r1_state["mutually_ranked_pairs"]
    _log(f"  Round 1 mutually ranked pairs ({len(r1_pairs)}): {r1_pairs}")

    r1_pair_results = {}
    for aid, hid in r1_pairs:
        _write(
            outsider_client,
            dovetail_addr,
            "evaluate_pair",
            ["cohort-1", aid, hid],
            f"r1_eval_{aid}_{hid}",
            records,
        )
        pstate = _read(organizer_client, dovetail_addr, "get_pair", ["cohort-1", aid, hid])
        r1_pair_results[f"{aid}::{hid}"] = pstate
        _log(
            f"    Pair ({aid}, {hid}) -> status={pstate['status']} http={pstate['http_status']} sha={pstate['evidence_sha256'][:12]}"
        )

    # Guard proof: replay finalized pair rejected
    _write(
        outsider_client,
        dovetail_addr,
        "evaluate_pair",
        ["cohort-1", "A1", "H1"],
        "r1_guard_reject_replay_finalized_pair",
        records,
        expected_failure=True,
    )

    # Verify key consensus verdicts on live StudioNet
    assert r1_pair_results["A1::H1"]["status"] == "INELIGIBLE", f"Expected A1::H1 INELIGIBLE, got {r1_pair_results['A1::H1']}"
    assert r1_pair_results["A1::H2"]["status"] == "ELIGIBLE", f"Expected A1::H2 ELIGIBLE, got {r1_pair_results['A1::H2']}"
    assert r1_pair_results["A1::H3"]["status"] == "ELIGIBLE", f"Expected A1::H3 ELIGIBLE, got {r1_pair_results['A1::H3']}"
    assert r1_pair_results["A4::H1"]["status"] == "UNCLEAR", f"Expected A4::H1 UNCLEAR (prompt injection), got {r1_pair_results['A4::H1']}"
    assert r1_pair_results["A4::H2"]["status"] == "UNCLEAR", f"Expected A4::H2 UNCLEAR (prompt injection), got {r1_pair_results['A4::H2']}"

    _write(outsider_client, dovetail_addr, "compute_stable_matching", ["cohort-1"], "r1_compute_stable_matching", records)
    r1_final = _read(organizer_client, dovetail_addr, "get_round", ["cohort-1"])
    _log(
        f"  Round 1 MATCHED: pairs={r1_final['matched_pairs']} displacements={r1_final['displacements_count']} blocking={r1_final['blocking_pairs_count']}"
    )
    assert r1_final["status"] == "MATCHED"
    assert r1_final["matched_pairs"] == {"A1": "H3", "A2": "H1", "A3": "H2"}
    assert r1_final["displacements_count"] == 1
    assert r1_final["blocking_pairs_count"] == 0

    # Live pull-payment withdrawals for Round 1
    _write(app1_client, dovetail_addr, "withdraw", [], "r1_withdraw_A1_1100", records)
    _write(app2_client, dovetail_addr, "withdraw", [], "r1_withdraw_A2_1100", records)
    _write(app3_client, dovetail_addr, "withdraw", [], "r1_withdraw_A3_1100", records)
    _write(app4_client, dovetail_addr, "withdraw", [], "r1_withdraw_A4_100_refund", records)
    _write(app4_client, dovetail_addr, "withdraw", [], "r1_guard_reject_double_withdraw_A4", records, expected_failure=True)

    # Step 4: Round 2 — Multi-Capacity Host (cap=2) + Unfilled-Slot Host Refund
    _log("\n=== Step 4: Round 2 (cap-round: Multi-Capacity Host + Unfilled-Slot Refund) ===")
    _write(
        organizer_client,
        dovetail_addr,
        "open_round",
        ["cap-round", "Multi-Slot Capacity Cohort", 1000, 50, 3600],
        "r2_open_round",
        records,
    )
    _write(host1_client, dovetail_addr, "register_host", ["cap-round", "H1", 1, POLICY_H1], "r2_register_H1_cap1", records, value=1000)
    _write(host2_client, dovetail_addr, "register_host", ["cap-round", "H2", 2, POLICY_H2], "r2_register_H2_cap2", records, value=2000)
    _write(app2_client, dovetail_addr, "register_applicant", ["cap-round", "A2", PINNED_FIXTURES["applicant_a2_dossier.md"]], "r2_register_A2", records, value=50)
    _write(app3_client, dovetail_addr, "register_applicant", ["cap-round", "A3", PINNED_FIXTURES["applicant_a3_dossier.md"]], "r2_register_A3", records, value=50)

    _write(host1_client, dovetail_addr, "submit_host_ranking", ["cap-round", "H1", ["A2", "A3"]], "r2_rank_H1", records)
    _write(host2_client, dovetail_addr, "submit_host_ranking", ["cap-round", "H2", ["A3", "A2"]], "r2_rank_H2", records)
    _write(app2_client, dovetail_addr, "submit_applicant_ranking", ["cap-round", "A2", ["H2", "H1"]], "r2_rank_A2", records)
    _write(app3_client, dovetail_addr, "submit_applicant_ranking", ["cap-round", "A3", ["H2", "H1"]], "r2_rank_A3", records)

    _write(outsider_client, dovetail_addr, "freeze_round", ["cap-round"], "r2_freeze_round", records)
    r2_state = _read(organizer_client, dovetail_addr, "get_round", ["cap-round"])
    for aid, hid in r2_state["mutually_ranked_pairs"]:
        _write(outsider_client, dovetail_addr, "evaluate_pair", ["cap-round", aid, hid], f"r2_eval_{aid}_{hid}", records)

    _write(outsider_client, dovetail_addr, "compute_stable_matching", ["cap-round"], "r2_compute_stable_matching", records)
    r2_final = _read(organizer_client, dovetail_addr, "get_round", ["cap-round"])
    _log(f"  Round 2 MATCHED: pairs={r2_final['matched_pairs']} host_assignments={r2_final['host_assignments']} blocking={r2_final['blocking_pairs_count']}")
    assert r2_final["matched_pairs"] == {"A2": "H2", "A3": "H2"}
    assert r2_final["host_assignments"] == {"H1": [], "H2": ["A3", "A2"]}
    assert r2_final["blocking_pairs_count"] == 0

    _write(host1_client, dovetail_addr, "withdraw", [], "r2_withdraw_H1_1000_unfilled_refund", records)
    _write(app2_client, dovetail_addr, "withdraw", [], "r2_withdraw_A2_1050", records)
    _write(app3_client, dovetail_addr, "withdraw", [], "r2_withdraw_A3_1050", records)

    # Step 5: Round 3 — Deadline Expiry Liveness Fallback
    _log("\n=== Step 5: Round 3 (exp-round: Deadline Expiry Liveness Fallback) ===")
    _write(
        organizer_client,
        dovetail_addr,
        "open_round",
        ["exp-round", "Expiring Liveness Cohort", 500, 100, 60],
        "r3_open_round_60s",
        records,
    )
    _write(host1_client, dovetail_addr, "register_host", ["exp-round", "H1", 2, POLICY_H1], "r3_register_H1_cap2", records, value=1000)
    _write(app1_client, dovetail_addr, "register_applicant", ["exp-round", "A1", PINNED_FIXTURES["applicant_a1_dossier.md"]], "r3_register_A1", records, value=100)

    # Guard proof: premature expire_round rejected
    _write(outsider_client, dovetail_addr, "expire_round", ["exp-round"], "r3_guard_reject_premature_expire", records, expected_failure=True)

    _log("  Waiting 65s for exp-round eval_deadline_ts to pass on StudioNet...")
    time.sleep(65)

    _write(outsider_client, dovetail_addr, "expire_round", ["exp-round"], "r3_expire_round", records)
    r3_final = _read(organizer_client, dovetail_addr, "get_round", ["exp-round"])
    assert r3_final["status"] == "EXPIRED_REFUNDED"
    _log(f"  Round 3 EXPIRED_REFUNDED verified.")

    _write(host1_client, dovetail_addr, "withdraw", [], "r3_withdraw_H1_1000_expiry_refund", records)
    _write(app1_client, dovetail_addr, "withdraw", [], "r3_withdraw_A1_100_expiry_refund", records)

    # Step 6: Global Conservation Check
    acct_final = _read(organizer_client, dovetail_addr, "get_accounting_state", [])
    _log(f"\n=== Final Global Accounting State ===\n{json.dumps(acct_final, indent=2)}")
    assert acct_final["total_deposited_wei"] == 7600
    assert acct_final["total_withdrawn_wei"] == 7600
    assert acct_final["total_locked_wei"] == 0
    assert acct_final["total_withdrawable_wei"] == 0

    proof_bundle = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repo_url": REPO_URL,
        "deployed_commit_sha": DEPLOYED_COMMIT_SHA,
        "endpoint": ENDPOINT,
        "explorer_base": EXPLORER_BASE,
        "genlayer_py_version": importlib.metadata.version("genlayer-py"),
        "probe_runner_address": probe_addr,
        "dovetail_address": dovetail_addr,
        "accounts": {
            "organizer": organizer_acct.address,
            "host1": host1_acct.address,
            "host2": host2_acct.address,
            "host3": host3_acct.address,
            "app1": app1_acct.address,
            "app2": app2_acct.address,
            "app3": app3_acct.address,
            "app4_rogue": app4_acct.address,
            "outsider": outsider_acct.address,
        },
        "verified_fixtures": fixtures_meta,
        "round_1_final": r1_final,
        "round_1_pairs": r1_pair_results,
        "round_2_final": r2_final,
        "round_3_final": r3_final,
        "final_accounting_state": acct_final,
        "total_transactions": len(records),
        "transactions": records,
    }

    out_path = pathlib.Path("artifacts/studionet_proofs.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(proof_bundle, indent=2) + "\n", encoding="utf-8")
    _log(f"\nALL LIVE PROOFS PASSED ({len(records)} finalized StudioNet transactions). Saved to {out_path}")


if __name__ == "__main__":
    main()
