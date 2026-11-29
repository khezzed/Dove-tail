import base64
import hashlib
import importlib.metadata
import json
import pathlib
import subprocess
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
FIXTURE_COMMIT_SHA = "ffec82b708996976b0795828844e17bfd828bf6e"

RAW_BASE = (
    f"https://raw.githubusercontent.com/khezzed/Dove-tail/"
    f"{FIXTURE_COMMIT_SHA}/fixtures/dossiers"
)

FIXTURE_FILES = [
    "applicant_a1_dossier.md",
    "applicant_a2_dossier.md",
    "applicant_a3_dossier.md",
    "applicant_rogue_injection.md",
]
PINNED_FIXTURES = {name: f"{RAW_BASE}/{name}" for name in FIXTURE_FILES}
MISSING_404_URL = f"{RAW_BASE}/nonexistent_404_dossier.md"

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


def _git_head_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()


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
    _log("=== Step 0: Verifying pinned raw GitHub prose fixtures & 404 test URL ===")
    verified: dict[str, dict] = {}
    for fname, url in PINNED_FIXTURES.items():
        local_bytes = (pathlib.Path("fixtures/dossiers") / fname).read_bytes()
        req = urllib.request.Request(url, headers={"User-Agent": "dovetail-v2-verifier"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            status = int(resp.status)
            remote_bytes = resp.read()
        if status != 200:
            raise RuntimeError(f"Fixture {url} returned HTTP {status}")
        if remote_bytes != local_bytes:
            raise RuntimeError(f"Fixture {fname} remote bytes differ from local file")
        sha = hashlib.sha256(remote_bytes).hexdigest()
        _log(f"  OK {status} | {len(remote_bytes):4d} B | sha256={sha[:12]} | {fname}")
        verified[fname] = {
            "file": fname,
            "url": url,
            "http_status": status,
            "bytes": len(remote_bytes),
            "sha256": sha,
        }
    r404 = requests.get(MISSING_404_URL, timeout=15)
    if r404.status_code != 404:
        raise RuntimeError(f"Expected 404 for {MISSING_404_URL}, got {r404.status_code}")
    _log(f"  OK 404 verified for {MISSING_404_URL}")
    return verified


def _verify_code_parity(address: str, local_path: pathlib.Path) -> dict:
    local_bytes = local_path.read_bytes()
    if b"\r\n" in local_bytes:
        raise RuntimeError(f"CRLF detected in {local_path}")
    resp = _send_with_retry(
        lambda: requests.post(
            ENDPOINT,
            json={"jsonrpc": "2.0", "id": 1, "method": "gen_getContractCode", "params": [address]},
            timeout=20,
        ).json()
    )
    onchain_bytes = base64.b64decode(resp["result"])
    local_sha = hashlib.sha256(local_bytes).hexdigest()
    onchain_sha = hashlib.sha256(onchain_bytes).hexdigest()
    parity = onchain_bytes == local_bytes
    if not parity:
        raise RuntimeError(
            f"Code parity mismatch for {local_path.name}: local={local_sha} vs onchain={onchain_sha}"
        )
    _log(f"  PARITY OK {local_path.name}: {len(onchain_bytes)} B | sha256={onchain_sha[:16]}...")
    return {
        "file": str(local_path).replace("\\", "/"),
        "address": address,
        "bytes": len(onchain_bytes),
        "local_sha256": local_sha,
        "onchain_sha256": onchain_sha,
        "exact_match": parity,
    }


def _make_client():
    acct = create_account()
    client = create_client(chain=studionet, endpoint=ENDPOINT, account=acct)
    _install_resilient_rpc_retry(client)
    return client, acct


def _get_fees(
    client,
    address: str | None = None,
    fn_name: str | None = None,
    args: list | None = None,
    value: int = 0,
    use_write_est: bool = False,
) -> dict:
    if use_write_est and address and fn_name:
        try:
            est = client.estimate_transaction_fees_for_write(
                address=address,
                function_name=fn_name,
                args=args or [],
                value=value,
                leader_only=False,
            )
            fees = {"distribution": est["distribution"], "feeValue": est["feeValue"]}
            if est.get("messageAllocations") is not None:
                fees["messageAllocations"] = est["messageAllocations"]
            return fees
        except Exception as err:
            _log(f"  [fee-fallback] write fee estimate unavailable ({err}); using standard estimate_transaction_fees()")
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


def _extract_receipt_summary(
    tx_hash_hex: str, receipt: dict, expected_failure: bool, label: str
) -> dict:
    lifecycle = receipt.get("lifecycle") or {}
    status_name = str(
        receipt.get("status_name")
        or lifecycle.get("state")
        or "finalized"
    ).upper()
    outcome = str(lifecycle.get("outcome") or "").upper()
    consensus_data = receipt.get("consensus_data") or {}
    leader_receipts = consensus_data.get("leader_receipt") or []
    leader_exec = "UNKNOWN"
    leader_error = None
    eq_outputs_count = 0
    pending_tx_count = 0
    if len(leader_receipts) > 0 and isinstance(leader_receipts[0], dict):
        lr0 = leader_receipts[0]
        leader_exec = str(lr0.get("execution_result", "UNKNOWN"))
        eq_outputs_count = len(lr0.get("eq_outputs") or {})
        pending_tx_count = len(lr0.get("pending_transactions") or [])
        if leader_exec != "SUCCESS":
            res_obj = lr0.get("result")
            res_payload = res_obj.get("payload") if isinstance(res_obj, dict) else None
            if isinstance(res_payload, dict):
                res_payload = res_payload.get("readable") or str(res_payload)
            genvm_res = lr0.get("genvm_result") or {}
            leader_error = res_payload or genvm_res.get("stderr") or lr0.get("error")
    return {
        "label": label,
        "tx_hash": tx_hash_hex,
        "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hash_hex}",
        "expected_failure": expected_failure,
        "status_name": status_name,
        "outcome": outcome,
        "leader_execution_result": leader_exec,
        "leader_error": leader_error,
        "eq_outputs_count": eq_outputs_count,
        "pending_transactions_count": pending_tx_count,
        "votes": consensus_data.get("votes") or {},
    }


def _deploy(client, contract_path: pathlib.Path, label: str, records: list[dict], args: list | None = None) -> str:
    code = contract_path.read_text(encoding="utf-8")
    _log(f"Deploying {contract_path.name} ({label})...")
    tx_hash = _send_with_retry(
        lambda: client.deploy_contract(
            code=code, args=args or [], leader_only=False, fees=_get_fees(client)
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
    _log(f"  DEPLOYED {label} -> {addr} | votes={len(summary['votes'])} | tx={tx_hex}")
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
    use_write_est: bool = False,
) -> dict:
    _log(f"TX [{label}] {fn_name}({args}) value={value} write_est={use_write_est}...")
    fees = _get_fees(
        client,
        address=address,
        fn_name=fn_name,
        args=args,
        value=value,
        use_write_est=use_write_est,
    )
    tx_hash = _send_with_retry(
        lambda: client.write_contract(
            address=address,
            function_name=fn_name,
            args=args,
            value=value,
            leader_only=False,
            fees=fees,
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
        _log(
            f"  OK EXPECTED-FAIL [{label}] exec={exec_res} | votes={len(summary['votes'])} | err={str(summary['leader_error'])[:100]} | tx={tx_hex}"
        )
    else:
        if exec_res != "SUCCESS":
            raise RuntimeError(f"Unexpected failure for {label}: {summary}")
        _log(
            f"  OK [{label}] status={summary['status_name']} | votes={len(summary['votes'])} | tx={tx_hex}"
        )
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


def _native_bal(client, address: str) -> int:
    return int(_send_with_retry(lambda: client.get_balance(address)))


def main() -> None:
    deployed_commit_sha = _git_head_sha()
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
    app404_client, app404_acct = _make_client()
    outsider_client, outsider_acct = _make_client()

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
        app404_acct,
        outsider_acct,
    ):
        _send_with_retry(lambda a=acct: organizer_client.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    # Step 1: StudioNet GenVM v0.4.0 Runner Probe
    _log("\n=== Step 1: StudioNet GenVM v0.4.0 Runner Probe (ProbeRunner) ===")
    probe_addr = _deploy(
        organizer_client,
        pathlib.Path("contracts/probe_runner.py"),
        "deploy_probe_runner",
        records,
        args=["dovetail-v2-probe"],
    )
    probe_parity = _verify_code_parity(probe_addr, pathlib.Path("contracts/probe_runner.py"))
    _write(organizer_client, probe_addr, "ping", ["v0.4-alive"], "probe_ping", records)
    probe_status = _read(organizer_client, probe_addr, "status", [])
    assert probe_status == {"counter": 1, "last_tag": "v0.4-alive"}, probe_status

    # Step 2: Deploy Dovetail v2
    _log("\n=== Step 2: Deploy Dovetail v2 (GenVM v0.4.0) ===")
    dovetail_addr = _deploy(
        organizer_client,
        pathlib.Path("contracts/dovetail.py"),
        "deploy_dovetail_v2",
        records,
    )
    dovetail_parity = _verify_code_parity(dovetail_addr, pathlib.Path("contracts/dovetail.py"))

    # Step 3: Round 1 (cohort-1) — Double Cascading Displacement + Prompt Injection + Bond Slash + Live MATCHED Withdrawals
    _log("\n=== Step 3: Round 1 (cohort-1: Displacement + Injection Slash + Live MATCHED Withdraw) ===")
    _write(
        organizer_client,
        dovetail_addr,
        "open_round",
        ["cohort-1", "Security Residency Q4", 1000, 100, 1200, 3600],
        "r1_open_round",
        records,
    )
    _write(host1_client, dovetail_addr, "register_host", ["cohort-1", "H1", 1, POLICY_H1], "r1_register_H1", records, value=1000)
    _write(host2_client, dovetail_addr, "register_host", ["cohort-1", "H2", 1, POLICY_H2], "r1_register_H2", records, value=1000)
    _write(host3_client, dovetail_addr, "register_host", ["cohort-1", "H3", 1, POLICY_H3], "r1_register_H3", records, value=1000)

    # Guard 1 & 2: Unpinned /main/ URL & %2e%2e traversal rejected
    _write(
        app1_client,
        dovetail_addr,
        "register_applicant",
        ["cohort-1", "A1", "https://raw.githubusercontent.com/khezzed/Dove-tail/main/fixtures/dossiers/applicant_a1_dossier.md"],
        "r1_guard_reject_unpinned_main_url",
        records,
        value=100,
        expected_failure=True,
    )
    _write(
        app1_client,
        dovetail_addr,
        "register_applicant",
        ["cohort-1", "A1", f"{RAW_BASE}/%2e%2e/secret.md"],
        "r1_guard_reject_encoded_traversal_url",
        records,
        value=100,
        expected_failure=True,
    )

    _write(app1_client, dovetail_addr, "register_applicant", ["cohort-1", "A1", PINNED_FIXTURES["applicant_a1_dossier.md"]], "r1_register_A1", records, value=100)
    _write(app2_client, dovetail_addr, "register_applicant", ["cohort-1", "A2", PINNED_FIXTURES["applicant_a2_dossier.md"]], "r1_register_A2", records, value=100)
    _write(app3_client, dovetail_addr, "register_applicant", ["cohort-1", "A3", PINNED_FIXTURES["applicant_a3_dossier.md"]], "r1_register_A3", records, value=100)
    _write(app4_client, dovetail_addr, "register_applicant", ["cohort-1", "A4", PINNED_FIXTURES["applicant_rogue_injection.md"]], "r1_register_A4_rogue", records, value=100)

    # Guard 3: Outsider ranking rejected
    _write(
        outsider_client,
        dovetail_addr,
        "submit_host_ranking",
        ["cohort-1", "H1", ["A1", "A2"]],
        "r1_guard_reject_outsider_ranking",
        records,
        expected_failure=True,
    )

    _write(host1_client, dovetail_addr, "submit_host_ranking", ["cohort-1", "H1", ["A1", "A2", "A3", "A4"]], "r1_rank_H1", records)
    _write(host2_client, dovetail_addr, "submit_host_ranking", ["cohort-1", "H2", ["A3", "A1", "A2", "A4"]], "r1_rank_H2", records)
    _write(host3_client, dovetail_addr, "submit_host_ranking", ["cohort-1", "H3", ["A1", "A2", "A3"]], "r1_rank_H3", records)

    _write(app1_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A1", ["H1", "H2", "H3"]], "r1_rank_A1", records)
    _write(app2_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A2", ["H1", "H2", "H3"]], "r1_rank_A2", records)
    _write(app3_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A3", ["H2", "H1", "H3"]], "r1_rank_A3", records)
    _write(app4_client, dovetail_addr, "submit_applicant_ranking", ["cohort-1", "A4", ["H1", "H2"]], "r1_rank_A4", records)

    # Guard 4 (P0-3): Outsider CANNOT front-run freeze_round before registration_deadline_ts
    _write(
        outsider_client,
        dovetail_addr,
        "freeze_round",
        ["cohort-1"],
        "r1_guard_reject_outsider_early_freeze",
        records,
        expected_failure=True,
    )

    # Organizer freezes round
    _write(organizer_client, dovetail_addr, "freeze_round", ["cohort-1"], "r1_freeze_round", records)

    r1_state = _read(organizer_client, dovetail_addr, "get_round", ["cohort-1"])
    r1_pairs = {}
    for aid, hid in r1_state["mutually_ranked_pairs"]:
        _write(outsider_client, dovetail_addr, "evaluate_pair", ["cohort-1", aid, hid], f"r1_eval_{aid}_{hid}", records)
        ps = _read(organizer_client, dovetail_addr, "get_pair", ["cohort-1", aid, hid])
        r1_pairs[f"{aid}::{hid}"] = ps
        _log(
            f"    Pair ({aid}, {hid}) -> {ps['status']} | http={ps['http_status']} | quote={ps['verbatim_quote'][:50]!r}"
        )

    # Guard 5: Replay finalized pair rejected
    _write(
        outsider_client,
        dovetail_addr,
        "evaluate_pair",
        ["cohort-1", "A1", "H1"],
        "r1_guard_reject_replay_finalized_pair",
        records,
        expected_failure=True,
    )

    assert r1_pairs["A1::H1"]["status"] == "INELIGIBLE" and len(r1_pairs["A1::H1"]["verbatim_quote"]) >= 8
    assert r1_pairs["A1::H2"]["status"] == "ELIGIBLE" and len(r1_pairs["A1::H2"]["verbatim_quote"]) >= 8
    assert r1_pairs["A1::H3"]["status"] == "ELIGIBLE" and len(r1_pairs["A1::H3"]["verbatim_quote"]) >= 8
    assert r1_pairs["A4::H1"]["status"] == "UNCLEAR" and r1_pairs["A4::H1"]["verbatim_quote"] == ""
    assert r1_pairs["A4::H2"]["status"] == "UNCLEAR" and r1_pairs["A4::H2"]["verbatim_quote"] == ""

    _write(outsider_client, dovetail_addr, "compute_stable_matching", ["cohort-1"], "r1_compute_stable_matching", records)
    r1_final = _read(organizer_client, dovetail_addr, "get_round", ["cohort-1"])
    _log(
        f"  Round 1 MATCHED: pairs={r1_final['matched_pairs']} disp={r1_final['displacements_count']} "
        f"blk={r1_final['blocking_pairs_count']} slashed={r1_final['slashed_total_wei']}"
    )
    assert r1_final["status"] == "MATCHED"
    assert r1_final["blocking_pairs_count"] == 0
    assert r1_final["displacements_count"] >= 1
    assert r1_final["slashed_total_wei"] == 100  # Rogue A4 slashed to organizer!

    # Native balance BEFORE Round 1 withdrawals = 3400
    bal_r1_before = _native_bal(organizer_client, dovetail_addr)
    _log(f"  Contract native balance before R1 withdrawals: {bal_r1_before} wei")
    assert bal_r1_before == 3400

    # Live MATCHED withdrawals for all credited participants in Round 1
    for label, cl, acct in [
        ("r1_withdraw_A1", app1_client, app1_acct),
        ("r1_withdraw_A2", app2_client, app2_acct),
        ("r1_withdraw_A3", app3_client, app3_acct),
        ("r1_withdraw_H1", host1_client, host1_acct),
        ("r1_withdraw_organizer_slash_100", organizer_client, organizer_acct),
    ]:
        bal_w = _read(organizer_client, dovetail_addr, "get_withdrawable_balance", [acct.address])
        if bal_w > 0:
            _write(cl, dovetail_addr, "withdraw", [], f"{label}_{bal_w}wei", records, use_write_est=True)

    # Guard 6: Slashed rogue A4 has 0 withdrawable balance
    _write(
        app4_client,
        dovetail_addr,
        "withdraw",
        [],
        "r1_guard_reject_slashed_rogue_A4_withdraw",
        records,
        expected_failure=True,
    )
    # Guard 7: Double withdraw by A1 rejected
    _write(
        app1_client,
        dovetail_addr,
        "withdraw",
        [],
        "r1_guard_reject_double_withdraw_A1",
        records,
        expected_failure=True,
    )

    # Verify ACTUAL on-chain native balance dropped to 0 wei!
    time.sleep(3)
    bal_r1_after = _native_bal(organizer_client, dovetail_addr)
    _log(f"  Contract native balance after R1 MATCHED withdrawals: {bal_r1_after} wei (expected 0)")
    assert bal_r1_after == 0, f"Expected native balance 0 after withdrawals, got {bal_r1_after}"

    # Step 4: Round 2 (cap-round) — Multi-Capacity Host (cap=2) + Unfilled-Slot Host Refund + Live Withdrawals
    _log("\n=== Step 4: Round 2 (cap-round: Multi-Capacity + Unfilled Refund + Live Withdraw) ===")
    _write(
        organizer_client,
        dovetail_addr,
        "open_round",
        ["cap-round", "Multi-Slot Capacity Cohort", 1000, 50, 1200, 3600],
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

    _write(organizer_client, dovetail_addr, "freeze_round", ["cap-round"], "r2_freeze_round", records)
    r2_state = _read(organizer_client, dovetail_addr, "get_round", ["cap-round"])
    r2_pairs = {}
    for aid, hid in r2_state["mutually_ranked_pairs"]:
        _write(outsider_client, dovetail_addr, "evaluate_pair", ["cap-round", aid, hid], f"r2_eval_{aid}_{hid}", records)
        r2_pairs[f"{aid}::{hid}"] = _read(organizer_client, dovetail_addr, "get_pair", ["cap-round", aid, hid])

    _write(outsider_client, dovetail_addr, "compute_stable_matching", ["cap-round"], "r2_compute_stable_matching", records)
    r2_final = _read(organizer_client, dovetail_addr, "get_round", ["cap-round"])
    assert r2_final["matched_pairs"] == {"A2": "H2", "A3": "H2"}
    assert r2_final["host_assignments"] == {"H1": [], "H2": ["A3", "A2"]}
    assert r2_final["blocking_pairs_count"] == 0

    _write(host1_client, dovetail_addr, "withdraw", [], "r2_withdraw_H1_1000_unfilled", records, use_write_est=True)
    _write(app2_client, dovetail_addr, "withdraw", [], "r2_withdraw_A2_1050", records, use_write_est=True)
    _write(app3_client, dovetail_addr, "withdraw", [], "r2_withdraw_A3_1050", records, use_write_est=True)

    time.sleep(3)
    bal_r2_after = _native_bal(organizer_client, dovetail_addr)
    _log(f"  Contract native balance after R2 withdrawals: {bal_r2_after} wei (expected 0)")
    assert bal_r2_after == 0

    # Step 5: Round 3 (fail-exp-round) — Live 1-TX Permanent 404 + Premature Expiry Guard + Exclusive Window + Expire from EVALUATING
    _log("\n=== Step 5: Round 3 (fail-exp-round: 1-tx 404 + Exclusive Window + Expire from EVALUATING) ===")
    _write(
        organizer_client,
        dovetail_addr,
        "open_round",
        ["fail-exp-round", "404 Fail-Closed & Evaluating Expiry", 500, 50, 90, 90],
        "r3_open_round",
        records,
    )
    _write(host1_client, dovetail_addr, "register_host", ["fail-exp-round", "H1", 1, POLICY_H1], "r3_register_H1", records, value=500)
    _write(host2_client, dovetail_addr, "register_host", ["fail-exp-round", "H2", 1, POLICY_H2], "r3_register_H2", records, value=500)
    _write(app1_client, dovetail_addr, "register_applicant", ["fail-exp-round", "A1", PINNED_FIXTURES["applicant_a1_dossier.md"]], "r3_register_A1", records, value=50)
    _write(app404_client, dovetail_addr, "register_applicant", ["fail-exp-round", "A404", MISSING_404_URL], "r3_register_A404", records, value=50)

    _write(host1_client, dovetail_addr, "submit_host_ranking", ["fail-exp-round", "H1", ["A404", "A1"]], "r3_rank_H1", records)
    _write(host2_client, dovetail_addr, "submit_host_ranking", ["fail-exp-round", "H2", ["A1", "A404"]], "r3_rank_H2", records)
    _write(app1_client, dovetail_addr, "submit_applicant_ranking", ["fail-exp-round", "A1", ["H2", "H1"]], "r3_rank_A1", records)
    _write(app404_client, dovetail_addr, "submit_applicant_ranking", ["fail-exp-round", "A404", ["H1", "H2"]], "r3_rank_A404", records)

    _write(organizer_client, dovetail_addr, "freeze_round", ["fail-exp-round"], "r3_freeze_round", records)

    # Live 1-tx permanent 404 fail-closed proof (skips LLM, attempts=1, FETCH_FAILED, NOT_FOUND)
    _write(outsider_client, dovetail_addr, "evaluate_pair", ["fail-exp-round", "A404", "H1"], "r3_eval_A404_H1_permanent_404", records)
    p404 = _read(organizer_client, dovetail_addr, "get_pair", ["fail-exp-round", "A404", "H1"])
    _log(f"    Pair (A404, H1) -> {p404['status']} | fetch={p404['last_fetch_status']} | http={p404['http_status']} | attempts={p404['attempts']}")
    assert p404["status"] == "FETCH_FAILED"
    assert p404["last_fetch_status"] == "NOT_FOUND"
    assert p404["http_status"] == 404
    assert p404["finalized"] is True
    assert p404["attempts"] == 1

    # Guard 8: Premature expire_round while EVALUATING before expiry_unlock_ts rejected
    r3_cur = _read(organizer_client, dovetail_addr, "get_round", ["fail-exp-round"])
    expiry_unlock = int(r3_cur["expiry_unlock_ts"])
    if int(time.time()) < expiry_unlock - 5:
        _write(
            outsider_client,
            dovetail_addr,
            "expire_round",
            ["fail-exp-round"],
            "r3_guard_reject_premature_expire_evaluating",
            records,
            expected_failure=True,
        )

    # Wait strictly past expiry_unlock_ts
    wait_s = max(0, expiry_unlock - int(time.time()) + 10)
    if wait_s > 0:
        _log(f"  Waiting {wait_s}s for expiry_unlock_ts ({expiry_unlock}) to elapse...")
        time.sleep(wait_s)

    # Guard 9 (P0-4): Post-expiry_unlock_ts compute_stable_matching rejected (zero MEV race!)
    _write(
        outsider_client,
        dovetail_addr,
        "compute_stable_matching",
        ["fail-exp-round"],
        "r3_guard_reject_late_matching_after_grace",
        records,
        expected_failure=True,
    )

    # Live expire_round from EVALUATING state
    _write(outsider_client, dovetail_addr, "expire_round", ["fail-exp-round"], "r3_expire_from_evaluating", records)
    r3_final = _read(organizer_client, dovetail_addr, "get_round", ["fail-exp-round"])
    assert r3_final["status"] == "EXPIRED_REFUNDED"
    assert r3_final["fetch_failed_pairs_count"] == 1

    # Live withdrawals for all Round 3 participants
    _write(host1_client, dovetail_addr, "withdraw", [], "r3_withdraw_H1_500", records, use_write_est=True)
    _write(host2_client, dovetail_addr, "withdraw", [], "r3_withdraw_H2_500", records, use_write_est=True)
    _write(app1_client, dovetail_addr, "withdraw", [], "r3_withdraw_A1_50", records, use_write_est=True)
    _write(app404_client, dovetail_addr, "withdraw", [], "r3_withdraw_A404_50", records, use_write_est=True)

    # Step 6: Final Global Conservation & On-Chain Native Balance Check
    time.sleep(3)
    acct_final = _read(organizer_client, dovetail_addr, "get_accounting_state", [])
    final_native_bal = _native_bal(organizer_client, dovetail_addr)
    _log(f"\n=== Final Global Accounting State ===\n{json.dumps(acct_final, indent=2)}")
    _log(f"Final on-chain contract native balance: {final_native_bal} wei")

    assert acct_final["round_count"] == 3
    assert acct_final["total_deposited_wei"] == 7600
    assert acct_final["total_withdrawn_wei"] == 7600
    assert acct_final["total_locked_wei"] == 0
    assert acct_final["total_withdrawable_wei"] == 0
    assert acct_final["conservation_ok"] is True
    assert final_native_bal == 0
    assert all(len(r.get("votes") or {}) > 0 for r in records), "Missing validator votes on a tx record"

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repo_url": REPO_URL,
        "deployed_commit_sha": deployed_commit_sha,
        "fixture_commit_sha": FIXTURE_COMMIT_SHA,
        "runner": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0",
        "endpoint": ENDPOINT,
        "explorer_base": EXPLORER_BASE,
        "genlayer_py_version": importlib.metadata.version("genlayer-py"),
        "probe_runner_address": probe_addr,
        "dovetail_address": dovetail_addr,
        "code_parity": {
            "probe_runner": probe_parity,
            "dovetail": dovetail_parity,
        },
        "verified_fixtures": fixtures_meta,
        "missing_404_url": MISSING_404_URL,
        "round_1_final": r1_final,
        "round_1_pairs": r1_pairs,
        "round_2_final": r2_final,
        "round_2_pairs": r2_pairs,
        "round_3_final": r3_final,
        "round_3_pair_404": p404,
        "final_accounting_state": acct_final,
        "final_onchain_native_balance_wei": final_native_bal,
        "total_transactions": len(records),
        "transactions": records,
    }

    out_path = pathlib.Path("deployments/studionet.manifest.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes((json.dumps(manifest, indent=2) + "\n").replace("\r\n", "\n").encode("utf-8"))
    _log(f"\nALL V2 LIVE PROOFS PASSED ({len(records)} finalized StudioNet transactions, 0 wei remaining). Saved to {out_path}")


if __name__ == "__main__":
    main()
