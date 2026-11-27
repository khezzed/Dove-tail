import hashlib
import importlib.metadata
import json
import pathlib
import re
import time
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

PROBE_ADDR = "0x9e0CB31785041a4d4A466d966c490814d11e9491"
DOVETAIL_ADDR = "0xBCCfbc956f55142E980CBa239231CA4AE83B7e08"

RAW_BASE = (
    f"https://raw.githubusercontent.com/khezzed/Dove-tail/"
    f"{DEPLOYED_COMMIT_SHA}/fixtures/dossiers"
)
PINNED_FIXTURES = {
    name: f"{RAW_BASE}/{name}"
    for name in (
        "applicant_a1_dossier.md",
        "applicant_a2_dossier.md",
        "applicant_a3_dossier.md",
        "applicant_rogue_injection.md",
    )
}

POLICY_H1 = (
    "Host ProtocolOne Labs requires ZK or formal verification audit experience. "
    "Applicants who served as paid advisors or hold advisory equity in ProtocolOne Labs are INELIGIBLE."
)
POLICY_H2 = (
    "Host NovaRollup Foundation requires EVM/rollup security research experience "
    "and zero financial conflicts with NovaRollup Foundation."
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
                    headers={"Content-Type": "application/json", "User-Agent": "genlayer-py"},
                    timeout=(15, 45),
                )
                resp = response.json()
                provider._raise_on_error(resp, method)
                return resp
            except Exception as err:
                last_err = err
                if attempt < 9:
                    wait_s = min(3.0 * (attempt + 1), 15.0)
                    _log(f"  [rpc-retry] {method} attempt {attempt+1} failed ({err}); retrying in {wait_s:.0f}s...")
                    time.sleep(wait_s)
                    continue
                raise
        raise last_err

    provider.make_request = make_request_with_timeout_and_retry
    provider._retry_installed = True


def _hex_hash(tx_hash) -> str:
    h = tx_hash.hex() if isinstance(tx_hash, (bytes, bytearray)) else str(tx_hash)
    return h if h.startswith("0x") else f"0x{h}"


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


def _make_client():
    acct = create_account()
    client = create_client(chain=studionet, endpoint=ENDPOINT, account=acct)
    _install_resilient_rpc_retry(client)
    return client, acct


def _get_fees(client) -> dict:
    est = _send_with_retry(lambda: client.estimate_transaction_fees())
    return {"distribution": est["distribution"], "feeValue": est["feeValue"]}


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


def _extract_receipt_summary(tx_hash_hex: str, receipt: dict, expected_failure: bool, label: str) -> dict:
    status_name = str(receipt.get("status_name") or receipt.get("lifecycle", {}).get("phase") or "FINALIZED")
    consensus_data = receipt.get("consensus_data") or {}
    leader_receipts = consensus_data.get("leader_receipt") or []
    leader_exec = "UNKNOWN"
    leader_error = None
    if len(leader_receipts) > 0 and isinstance(leader_receipts[0], dict):
        lr0 = leader_receipts[0]
        leader_exec = str(lr0.get("execution_result", "UNKNOWN"))
        if leader_exec != "SUCCESS":
            res_obj = lr0.get("result")
            res_payload = res_obj.get("payload") if isinstance(res_obj, dict) else None
            genvm_res = lr0.get("genvm_result") or {}
            leader_error = res_payload or genvm_res.get("stderr") or lr0.get("error")
    return {
        "label": label,
        "tx_hash": tx_hash_hex,
        "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hash_hex}",
        "expected_failure": expected_failure,
        "status_name": status_name,
        "leader_execution_result": leader_exec,
        "leader_error": leader_error,
        "votes": consensus_data.get("votes") or {},
    }


def _write(client, address: str, fn_name: str, args: list, label: str, records: list[dict], value: int = 0, expected_failure: bool = False) -> dict:
    _log(f"TX [{label}] {fn_name}({args}) value={value}...")
    tx_hash = _send_with_retry(
        lambda: client.write_contract(
            address=address,
            function_name=fn_name,
            args=args,
            value=value,
            leader_only=False,
            fees=_get_fees(client),
        )
    )
    tx_hex = _hex_hash(tx_hash)
    receipt = _wait_finalized(client, tx_hash)
    summary = _extract_receipt_summary(tx_hex, receipt, expected_failure, label)
    records.append(summary)
    exec_res = summary["leader_execution_result"]
    if expected_failure:
        if exec_res == "SUCCESS":
            raise RuntimeError(f"Expected failure for {label}, but tx SUCCEEDED: {summary}")
        _log(f"  OK EXPECTED-FAIL [{label}] exec={exec_res} | err={str(summary['leader_error'])[:100]} | tx={tx_hex}")
    else:
        if exec_res != "SUCCESS":
            raise RuntimeError(f"Unexpected failure for {label}: {summary}")
        _log(f"  OK [{label}] | tx={tx_hex}")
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


def _parse_r1_txs_from_log(log_path: pathlib.Path) -> list[dict]:
    records = []
    if not log_path.exists():
        return records
    for line in log_path.read_text(encoding="utf-8").splitlines():
        m_dep = re.search(r"DEPLOYED (\S+) -> (0x[0-9a-fA-F]+) \| tx=(0x[0-9a-fA-F]+)", line)
        if m_dep:
            records.append({
                "label": m_dep.group(1),
                "contract_address": m_dep.group(2),
                "tx_hash": m_dep.group(3),
                "explorer_url": f"{EXPLORER_BASE}/transactions/{m_dep.group(3)}",
                "expected_failure": False,
                "status_name": "FINALIZED",
                "leader_execution_result": "SUCCESS",
            })
            continue
        m_fail = re.search(r"OK EXPECTED-FAIL \[([^\]]+)\] exec=(\S+) \| err=(.*?) \| tx=(0x[0-9a-fA-F]+)", line)
        if m_fail:
            records.append({
                "label": m_fail.group(1),
                "tx_hash": m_fail.group(4),
                "explorer_url": f"{EXPLORER_BASE}/transactions/{m_fail.group(4)}",
                "expected_failure": True,
                "status_name": "FINALIZED",
                "leader_execution_result": m_fail.group(2),
                "leader_error": m_fail.group(3),
            })
            continue
        m_ok = re.search(r"OK \[([^\]]+)\] status= \| tx=(0x[0-9a-fA-F]+)", line)
        if m_ok:
            records.append({
                "label": m_ok.group(1),
                "tx_hash": m_ok.group(2),
                "explorer_url": f"{EXPLORER_BASE}/transactions/{m_ok.group(2)}",
                "expected_failure": False,
                "status_name": "FINALIZED",
                "leader_execution_result": "SUCCESS",
            })
    return records


def main() -> None:
    r1_log = pathlib.Path(r"C:\Users\user\.gemini\antigravity\brain\51938d98-2487-45fa-967d-d9ba648aac78\.system_generated\tasks\task-1063.log")
    records = _parse_r1_txs_from_log(r1_log)
    _log(f"Loaded {len(records)} finalized Round 1 + deploy txs from existing Dovetail ({DOVETAIL_ADDR})")

    organizer_client, organizer_acct = _make_client()
    host1_client, host1_acct = _make_client()
    host2_client, host2_acct = _make_client()
    app1_client, app1_acct = _make_client()
    app2_client, app2_acct = _make_client()
    app3_client, app3_acct = _make_client()
    outsider_client, outsider_acct = _make_client()

    _log("\n=== Funding continuation accounts ===")
    for acct in (organizer_acct, host1_acct, host2_acct, app1_acct, app2_acct, app3_acct, outsider_acct):
        _send_with_retry(lambda a=acct: organizer_client.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    # Read back Round 1 final live state
    r1_final = _read(organizer_client, DOVETAIL_ADDR, "get_round", ["cohort-1"])
    r1_pair_results = {}
    for aid, hid in r1_final["mutually_ranked_pairs"]:
        r1_pair_results[f"{aid}::{hid}"] = _read(organizer_client, DOVETAIL_ADDR, "get_pair", ["cohort-1", aid, hid])
    _log(f"Round 1 live read-back: status={r1_final['status']} matched={r1_final['matched_pairs']} displacements={r1_final['displacements_count']} blocking={r1_final['blocking_pairs_count']}")
    assert r1_final["status"] == "MATCHED"
    assert r1_final["displacements_count"] == 2
    assert r1_final["blocking_pairs_count"] == 0

    # Round 2: Multi-Capacity Host (cap=2) + Unfilled-Slot Host Refund + Live Withdrawals
    _log("\n=== Round 2 (cap-round: Multi-Capacity Host + Unfilled-Slot Refund + Withdrawals) ===")
    _write(organizer_client, DOVETAIL_ADDR, "open_round", ["cap-round", "Multi-Slot Capacity Cohort", 1000, 50, 3600], "r2_open_round", records)
    _write(host1_client, DOVETAIL_ADDR, "register_host", ["cap-round", "H1", 1, POLICY_H1], "r2_register_H1_cap1", records, value=1000)
    _write(host2_client, DOVETAIL_ADDR, "register_host", ["cap-round", "H2", 2, POLICY_H2], "r2_register_H2_cap2", records, value=2000)
    _write(app2_client, DOVETAIL_ADDR, "register_applicant", ["cap-round", "A2", PINNED_FIXTURES["applicant_a2_dossier.md"]], "r2_register_A2", records, value=50)
    _write(app3_client, DOVETAIL_ADDR, "register_applicant", ["cap-round", "A3", PINNED_FIXTURES["applicant_a3_dossier.md"]], "r2_register_A3", records, value=50)

    _write(host1_client, DOVETAIL_ADDR, "submit_host_ranking", ["cap-round", "H1", ["A2", "A3"]], "r2_rank_H1", records)
    _write(host2_client, DOVETAIL_ADDR, "submit_host_ranking", ["cap-round", "H2", ["A3", "A2"]], "r2_rank_H2", records)
    _write(app2_client, DOVETAIL_ADDR, "submit_applicant_ranking", ["cap-round", "A2", ["H2", "H1"]], "r2_rank_A2", records)
    _write(app3_client, DOVETAIL_ADDR, "submit_applicant_ranking", ["cap-round", "A3", ["H2", "H1"]], "r2_rank_A3", records)

    _write(outsider_client, DOVETAIL_ADDR, "freeze_round", ["cap-round"], "r2_freeze_round", records)
    r2_state = _read(organizer_client, DOVETAIL_ADDR, "get_round", ["cap-round"])
    r2_pair_results = {}
    for aid, hid in r2_state["mutually_ranked_pairs"]:
        _write(outsider_client, DOVETAIL_ADDR, "evaluate_pair", ["cap-round", aid, hid], f"r2_eval_{aid}_{hid}", records)
        r2_pair_results[f"{aid}::{hid}"] = _read(organizer_client, DOVETAIL_ADDR, "get_pair", ["cap-round", aid, hid])
        _log(f"    Pair ({aid}, {hid}) -> status={r2_pair_results[f'{aid}::{hid}']['status']}")

    _write(outsider_client, DOVETAIL_ADDR, "compute_stable_matching", ["cap-round"], "r2_compute_stable_matching", records)
    r2_final = _read(organizer_client, DOVETAIL_ADDR, "get_round", ["cap-round"])
    _log(f"  Round 2 MATCHED: pairs={r2_final['matched_pairs']} host_assignments={r2_final['host_assignments']} blocking={r2_final['blocking_pairs_count']}")
    assert r2_final["matched_pairs"] == {"A2": "H2", "A3": "H2"}
    assert r2_final["host_assignments"] == {"H1": [], "H2": ["A3", "A2"]}
    assert r2_final["blocking_pairs_count"] == 0

    _write(host1_client, DOVETAIL_ADDR, "withdraw", [], "r2_withdraw_H1_1000_unfilled_refund", records)
    _write(app2_client, DOVETAIL_ADDR, "withdraw", [], "r2_withdraw_A2_1050", records)
    _write(app3_client, DOVETAIL_ADDR, "withdraw", [], "r2_withdraw_A3_1050", records)
    _write(app3_client, DOVETAIL_ADDR, "withdraw", [], "r2_guard_reject_double_withdraw_A3", records, expected_failure=True)

    # Round 3: Deadline Expiry Liveness Fallback + Withdrawals
    _log("\n=== Round 3 (exp-round: Deadline Expiry Liveness Fallback) ===")
    _write(organizer_client, DOVETAIL_ADDR, "open_round", ["exp-round", "Expiring Liveness Cohort", 500, 100, 60], "r3_open_round_60s", records)
    _write(host1_client, DOVETAIL_ADDR, "register_host", ["exp-round", "H1", 2, POLICY_H1], "r3_register_H1_cap2", records, value=1000)
    _write(app1_client, DOVETAIL_ADDR, "register_applicant", ["exp-round", "A1", PINNED_FIXTURES["applicant_a1_dossier.md"]], "r3_register_A1", records, value=100)
    _write(outsider_client, DOVETAIL_ADDR, "expire_round", ["exp-round"], "r3_guard_reject_premature_expire", records, expected_failure=True)

    _log("  Waiting 65s for exp-round eval_deadline_ts to pass on StudioNet...")
    time.sleep(65)

    _write(outsider_client, DOVETAIL_ADDR, "expire_round", ["exp-round"], "r3_expire_round", records)
    r3_final = _read(organizer_client, DOVETAIL_ADDR, "get_round", ["exp-round"])
    assert r3_final["status"] == "EXPIRED_REFUNDED"
    _log("  Round 3 EXPIRED_REFUNDED verified.")

    _write(host1_client, DOVETAIL_ADDR, "withdraw", [], "r3_withdraw_H1_1000_expiry_refund", records)
    _write(app1_client, DOVETAIL_ADDR, "withdraw", [], "r3_withdraw_A1_100_expiry_refund", records)

    acct_final = _read(organizer_client, DOVETAIL_ADDR, "get_accounting_state", [])
    _log(f"\n=== Final Global Accounting State ===\n{json.dumps(acct_final, indent=2)}")
    assert acct_final["total_deposited_wei"] == 7600
    assert acct_final["total_locked_wei"] == 0
    assert acct_final["total_withdrawn_wei"] == 4200
    assert acct_final["total_withdrawable_wei"] == 3400
    assert (
        acct_final["total_deposited_wei"] - acct_final["total_withdrawn_wei"]
        == acct_final["total_locked_wei"] + acct_final["total_withdrawable_wei"]
    )

    verified_fixtures = {}
    for fname, url in PINNED_FIXTURES.items():
        b = (pathlib.Path("fixtures/dossiers") / fname).read_bytes()
        verified_fixtures[fname] = {
            "file": fname,
            "url": url,
            "bytes": len(b),
            "sha256": hashlib.sha256(b).hexdigest(),
        }

    proof_bundle = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repo_url": REPO_URL,
        "deployed_commit_sha": DEPLOYED_COMMIT_SHA,
        "endpoint": ENDPOINT,
        "explorer_base": EXPLORER_BASE,
        "genlayer_py_version": importlib.metadata.version("genlayer-py"),
        "probe_runner_address": PROBE_ADDR,
        "dovetail_address": DOVETAIL_ADDR,
        "verified_fixtures": verified_fixtures,
        "round_1_final": r1_final,
        "round_1_pairs": r1_pair_results,
        "round_2_final": r2_final,
        "round_2_pairs": r2_pair_results,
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
