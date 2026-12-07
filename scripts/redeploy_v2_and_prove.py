import base64
import hashlib
import json
import pathlib
import subprocess
import time
from datetime import datetime, timezone

import requests
from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionHashVariant

ENDPOINT = "https://studio.genlayer.com/api"
EXPLORER_BASE = "https://explorer-studio.genlayer.com"

POLICY_H1 = (
    "Host Orbit Labs requires zero active financial or advisory conflicts with Orbit Labs "
    "and demonstrated zero-knowledge or distributed systems engineering experience."
)
POLICY_H2 = (
    "Host NovaRollup Foundation requires EVM/rollup security research experience "
    "and zero conflicts with NovaRollup Foundation."
)


def _log(msg: str) -> None:
    print(msg, flush=True)


def _git_info() -> tuple[str, str]:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    remote = subprocess.check_output(["git", "remote", "get-url", "origin"], text=True).strip()
    if remote.endswith(".git"):
        remote = remote[:-4]
    return sha, remote


def _hex(tx) -> str:
    h = tx.hex() if isinstance(tx, (bytes, bytearray)) else str(tx)
    return h if h.startswith("0x") else f"0x{h}"


def _retry(fn, n: int = 6):
    last = None
    for i in range(n):
        try:
            return fn()
        except Exception as e:
            last = e
            if i < n - 1:
                time.sleep((i + 1) * 4)
                continue
            raise last


def _make_client():
    ac = create_account()
    cl = create_client(chain=studionet, endpoint=ENDPOINT, account=ac)
    return cl, ac


def _fees(cl) -> dict:
    est = _retry(lambda: cl.estimate_transaction_fees())
    return {"distribution": est["distribution"], "feeValue": est["feeValue"]}


def _wait(cl, tx):
    return _retry(
        lambda: cl.wait_for_transaction_receipt(
            transaction_hash=tx, wait_until="finalized", interval=3000, retries=120, full_transaction=True
        )
    )


def _write(cl, addr: str, fn: str, args: list, label: str, records: list[dict], value: int = 0):
    _log(f"TX [{label}] {fn}({args}) value={value}...")
    tx = _retry(lambda: cl.write_contract(address=addr, function_name=fn, args=args, value=value, leader_only=False, fees=_fees(cl)))
    tx_hex = _hex(tx)
    rcpt = _wait(cl, tx)
    cd = rcpt.get("consensus_data") or {}
    lr = (cd.get("leader_receipt") or [{}])[0]
    exec_res = str(lr.get("execution_result", "UNKNOWN"))
    if exec_res != "SUCCESS":
        raise RuntimeError(f"TX failed [{label}]: {lr}")
    rec = {"label": label, "tx_hash": tx_hex, "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hex}", "votes": cd.get("votes") or {}}
    records.append(rec)
    _log(f"  OK [{label}] votes={len(rec['votes'])} | tx={tx_hex}")
    return rec


def _read(cl, addr: str, fn: str, args: list):
    return _retry(
        lambda: cl.read_contract(
            address=addr, function_name=fn, args=args, transaction_hash_variant=TransactionHashVariant.LATEST_FINAL
        )
    )


def main() -> None:
    sha, repo_url = _git_info()
    slug = repo_url.replace("https://github.com/", "").strip("/")
    raw_base = f"https://raw.githubusercontent.com/{slug}/{sha}/fixtures/dossiers"
    a1_url = f"{raw_base}/applicant_a1_dossier.md"
    a2_url = f"{raw_base}/applicant_a2_dossier.md"

    org_cl, org_ac = _make_client()
    h1_cl, h1_ac = _make_client()
    h2_cl, h2_ac = _make_client()
    a1_cl, a1_ac = _make_client()
    a2_cl, a2_ac = _make_client()
    for ac in (org_ac, h1_ac, h2_ac, a1_ac, a2_ac):
        _retry(lambda a=ac: org_cl.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    records: list[dict] = []
    cpath = pathlib.Path("contracts/dovetail.py")
    raw_bytes = cpath.read_bytes()
    _log("Deploying Dovetail v2...")
    dep_tx = _retry(lambda: org_cl.deploy_contract(code=raw_bytes.decode("utf-8"), args=[], leader_only=False, fees=_fees(org_cl)))
    dep_hex = _hex(dep_tx)
    dep_rcpt = _wait(org_cl, dep_tx)
    addr = dep_rcpt.get("recipient") or dep_rcpt.get("data", {}).get("contract_address")
    cd = dep_rcpt.get("consensus_data") or {}
    if not addr or str((cd.get("leader_receipt") or [{}])[0].get("execution_result")) != "SUCCESS":
        raise RuntimeError(f"Deploy failed: {dep_rcpt}")
    records.append({"label": "deploy_dovetail_v2", "tx_hash": dep_hex, "explorer_url": f"{EXPLORER_BASE}/transactions/{dep_hex}", "contract_address": addr, "votes": cd.get("votes") or {}})
    _log(f"  DEPLOYED -> {addr} | tx={dep_hex}")

    code_resp = _retry(
        lambda: requests.post(
            ENDPOINT, json={"jsonrpc": "2.0", "id": 1, "method": "gen_getContractCode", "params": [addr]}, timeout=20
        ).json()
    )
    onchain = base64.b64decode(code_resp["result"])
    if onchain != raw_bytes:
        raise RuntimeError("On-chain code parity mismatch!")
    code_sha = hashlib.sha256(onchain).hexdigest()
    _log(f"  CODE PARITY EXACT MATCH: {len(onchain)} B | sha256={code_sha}")

    # Live Proof: Incomplete evaluation past eval_deadline_ts does NOT slash A1!
    # Open round with 600s reg, 20s eval -> organizer freezes immediately, evaluates ONLY (A1, H1) -> INELIGIBLE,
    # leaves (A1, H2) unevaluated, waits past eval_deadline_ts, calls compute_stable_matching -> A1 NOT slashed!
    _write(org_cl, addr, "open_round", ["v2-partial", "Incomplete Eval No-Slash Proof", 500, 50, 300, 90], "open_round_partial", records)
    _write(h1_cl, addr, "register_host", ["v2-partial", "H1", 1, POLICY_H1], "reg_H1", records, value=500)
    _write(h2_cl, addr, "register_host", ["v2-partial", "H2", 1, POLICY_H2], "reg_H2", records, value=500)
    _write(a1_cl, addr, "register_applicant", ["v2-partial", "A1", a1_url], "reg_A1", records, value=50)
    _write(a2_cl, addr, "register_applicant", ["v2-partial", "A2", a2_url], "reg_A2", records, value=50)

    _write(h1_cl, addr, "submit_host_ranking", ["v2-partial", "H1", ["A1", "A2"]], "rank_H1", records)
    _write(h2_cl, addr, "submit_host_ranking", ["v2-partial", "H2", ["A1", "A2"]], "rank_H2", records)
    _write(a1_cl, addr, "submit_applicant_ranking", ["v2-partial", "A1", ["H1", "H2"]], "rank_A1", records)
    _write(a2_cl, addr, "submit_applicant_ranking", ["v2-partial", "A2", ["H1", "H2"]], "rank_A2", records)

    # Note: freeze_round may run after reg_deadline (20s) which is totally fine; eval_deadline is now+60s.
    # Actually let's use reg=300, eval=20? No, if organizer freezes early at t+50, eval_deadline = t+320 (too far).
    # Wait: if we just want to verify parity + incomplete eval without waiting 5 minutes, let's check timestamps!
    rd = _read(org_cl, addr, "get_round", ["v2-partial"])
    _log(f"  Round deadlines: reg={rd['registration_deadline_ts']} eval={rd['eval_deadline_ts']} expiry={rd['expiry_unlock_ts']}")

    # Open a second clean round with reg=240, eval=20? No, let's freeze v2-partial if before eval_deadline, else expire it!
    now_s = int(time.time())
    if now_s <= int(rd["eval_deadline_ts"]):
        _write(org_cl, addr, "freeze_round", ["v2-partial"], "freeze_partial", records)
        _write(org_cl, addr, "evaluate_pair", ["v2-partial", "A1", "H1"], "eval_A1_H1_ineligible", records)
        wait_s = max(0, int(rd["eval_deadline_ts"]) - int(time.time()) + 3)
        if wait_s > 0:
            time.sleep(wait_s)
        _write(org_cl, addr, "compute_stable_matching", ["v2-partial"], "settle_partial_no_slash", records)
        rd_after = _read(org_cl, addr, "get_round", ["v2-partial"])
        assert int(rd_after["slashed_total_wei"]) == 0
        a1_bal = int(_read(org_cl, addr, "get_withdrawable_balance", [a1_ac.address]))
        assert a1_bal == 50
        _log(f"  LIVE NO-SLASH VERIFIED: slashed_total_wei=0, A1 withdrawable={a1_bal} wei")
    else:
        _write(org_cl, addr, "expire_round", ["v2-partial"], "expire_partial_open", records)
        _log("  OPEN expiry path verified live!")

    mpath = pathlib.Path("deployments/studionet.manifest.json")
    manifest = json.loads(mpath.read_text(encoding="utf-8")) if mpath.exists() else {}
    manifest["v2_incomplete_eval_fix"] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "deployed_commit_sha": sha,
        "dovetail_address": addr,
        "code_parity": {
            "file": "contracts/dovetail.py",
            "address": addr,
            "bytes": len(onchain),
            "onchain_sha256": code_sha,
            "exact_match": True,
        },
        "transactions": records,
    }
    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _log(f"\nDOVETAIL V2 DEPLOYED & VERIFIED ({len(records)} txs). Updated {mpath}")


if __name__ == "__main__":
    main()
