# Dovetail

**Evidence-Filtered Two-Sided Stable Matching (Applicant-Proposing Gale-Shapley) on GenLayer.**

`Dovetail` matches applicants to capacity-constrained host organizations using strict two-sided preference rankings, where every mutually ranked `(applicant, host)` pair is first audited by GenLayer's multi-validator LLM consensus against the host's written eligibility/conflict-of-interest policy and the applicant's pinned, unstructured Markdown dossier. Only consensus-verified `ELIGIBLE` pairs enter the on-chain Deferred Acceptance solver, which computes the applicant-optimal stable matching in $O(|A||H|)$ time, tracks cascading displacements, asserts **zero blocking pairs (`blocking_pairs_count == 0`)**, slashes bonds of spam/prompt-injection/broken-URL applicants, and settles stipends and bonds via native pull-payment escrow.

---

## Why This Requires an Intelligent Contract

Standard smart contracts can run Gale-Shapley over pre-approved integer IDs, but they cannot read unstructured natural-language applicant dossiers to detect nuanced qualification gaps or disclosed conflicts of interest (such as prior paid advisory equity in a specific host protocol) while resisting prompt-injection payloads.

`Dovetail` cleanly separates non-deterministic evidence adjudication from deterministic mechanism execution:

1. **Non-Deterministic Pair Auditing (`evaluate_pair`)**:
   - Fetches each applicant's immutable dossier pinned to a 40-hex GitHub commit SHA (`https://raw.githubusercontent.com/<owner>/<repo>/<40-hex>/<path>`), rejecting branch refs, explicit ports, credentials, query/fragment strings, and encoded path traversal (`%2e%2e`).
   - Separates **permanent fetch errors** (`404`, `401/403`, `3xx`, size out-of-bounds, invalid UTF-8) from **transient errors** (`>= 500`, network/LLM provider errors): permanent errors fail closed immediately in **1 transaction** as `FETCH_FAILED` without invoking the LLM; transient errors raise `[TRANSIENT]` so validators rotate or retry cleanly without bricking the pair.
   - Evaluates prose inside sanitized `<HOST_POLICY>` and `<UNTRUSTED_DOSSIER>` fences (escaping any embedded closing tags to prevent delimiter breakout).
   - Stores and verifies `verbatim_quote` on-chain in `PairRecord`: `validator_fn` directly grounds the leader's quote against its own fetched dossier while independently verifying all **8 canonical core envelope fields** (`round_id`, `applicant_id`, `host_id`, `policy_sha256`, `http_status`, `fetch_status`, `evidence_sha256`, `verdict`) via sandboxed `gl.vm.run_nondet`.
2. **Deterministic Matching, Stability Proof, Slashing & Escrow (`compute_stable_matching`, `expire_round`, `withdraw`)**:
   - Enforces three strictly ordered, non-overlapping deadlines (`registration_deadline_ts < eval_deadline_ts < expiry_unlock_ts`) to prevent outsider early `freeze_round` front-running and post-deadline settlement-vs-expiry MEV races.
   - Runs $O(|A||H|)$ Applicant-Proposing Gale-Shapley (`collections.deque`) over consensus-verified `ELIGIBLE` pairs with host capacities (`1..4`), counts cascading displacements (`displacements_count`), and asserts `blocking_pairs_count == 0`.
   - Credits matched applicants (`stipend + bond`), honest unmatched applicants (`bond` refund), hosts with unfilled slots (`unfilled_slots * stipend` refund), and slashes bonds of applicants with `0` eligible pairs across evaluated submissions (spam, prompt-injection, or 404 dossiers) to the round organizer.
   - Transfers native GEN via Checks-Effects-Interactions pull-payment `withdraw()` using `gl.chain.Account(caller).emit_transfer(amount)`.

---

## Contract Interface (`contracts/dovetail.py`)

Pinned GenVM v0.4.0 runtime: `# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }`

| Method | Type | Description |
|---|---|---|
| `open_round(round_id, title, stipend_per_slot_wei, applicant_bond_wei, registration_window_sec, eval_window_sec)` | Write | Creates an `OPEN` round with strictly ordered `registration_deadline_ts < eval_deadline_ts < expiry_unlock_ts` (`MAX_ROUNDS = 64`). |
| `register_host(round_id, host_id, capacity, policy_text)` | Write (Payable) | Escrows exact `capacity * stipend_per_slot_wei` before `registration_deadline_ts` and commits `sha256(policy_text)`. |
| `register_applicant(round_id, applicant_id, dossier_url)` | Write (Payable) | Escrows exact `applicant_bond_wei` before `registration_deadline_ts` and enforces 40-hex commit-SHA `raw.githubusercontent.com` pinning. |
| `submit_host_ranking(round_id, host_id, ranked_applicant_ids)` | Write | Host-owner-only strict preference ranking before `registration_deadline_ts`. |
| `submit_applicant_ranking(round_id, applicant_id, ranked_host_ids)` | Write | Applicant-owner-only strict preference ranking before `registration_deadline_ts`. |
| `freeze_round(round_id)` | Write | Organizer-only before `registration_deadline_ts`, permissionless afterward; transitions `OPEN` $\to$ `EVALUATING` and materializes mutually ranked pairs. |
| `evaluate_pair(round_id, applicant_id, host_id)` | Write | Permissionless 5-validator consensus audit (`gl.vm.run_nondet`), 1-tx permanent fetch fail-closed, `[TRANSIENT]` retryable errors, and on-chain `verbatim_quote` storage. |
| `compute_stable_matching(round_id)` | Write | Permissionless $O(|A||H|)$ Gale-Shapley solver + `blocking_pairs_count == 0` assertion + spam/injection bond slashing + pull-payment credits. |
| `expire_round(round_id)` | Write | Permissionless post-deadline full refund (`EXPIRED_REFUNDED`) strictly outside the settlement grace window. |
| `withdraw()` | Write | Pull-payment native transfer (`gl.chain.Account(caller).emit_transfer(amount)`) following Checks-Effects-Interactions. |
| `get_round`, `get_host`, `get_applicant`, `get_pair`, `get_withdrawable_balance`, `get_accounting_state` | View | Read-only inspection of round state, pair verdicts/quotes/digests, and global escrow conservation. |

---

## Live StudioNet Deployment & Verified Proofs

All **101 finalized live StudioNet transactions** (100% with 5-validator `votes` recorded directly from StudioNet RPC) and exact `gen_getContractCode` source parity checks are stored in [deployments/studionet.manifest.json](deployments/studionet.manifest.json).

- **Contract Source Commit SHA**: `5ea9ab61220bc2407769f7b1bdd8fc528c2357e4`
- **Deployed `Dovetail` Address**: `0x864A09557aC7Fa5b8B7bEa56EA64CF089d1b9078` ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0x29b718facc0fb7496b970300a879d6f7f63caf03a9b0d50a21a0ddb663db9bb3))
  - `gen_getContractCode` parity: **100% exact match** (`54,202 B`, `sha256: 3340791f9b0f87b4d44918e0f00918fc9f9d24c4c0993274c8b49d4a7c8770cd`)
- **Deployed `ProbeRunner` Address**: `0xd226C115D110db982d55d1251e85D8B87E85C5CE` ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0x2c346ec9ed41b5b3c3dc18e8291b53d704af9bef67a781d3443c210b2bf4b167), [Ping TX](https://explorer-studio.genlayer.com/transactions/0xb14060f585a8f1a98790b447842f828cb8cb57a4aa08704a5f0fdc3a2341d864))
  - `gen_getContractCode` parity: **100% exact match** (`719 B`, `sha256: 072a9e14730708ea8635ad94e82dde67b0321b17c24822efc24c974e1271c7ef`)

### Highlighted Live StudioNet Proofs

| Scenario / Invariant | Live Outcome | Finalized Transaction |
|---|---|---|
| **Conflict-of-Interest Pruning (`A1`, `H1`)** | `INELIGIBLE` (`HTTP 200`, on-chain quote grounded) — advisory equity in ProtocolOne Labs detected in prose | [`0x773b1b1d…`](https://explorer-studio.genlayer.com/transactions/0x773b1b1d13bfe9364228037172b4ae709c27bbfc6138061fd2be0d8f502c1ee8) |
| **Semantic Qualification Gap (`A2`, `H1`)** | `UNCLEAR` (`HTTP 200`) — validators caught A2's prose lacks ZK/FV experience | [`0x469ebf25…`](https://explorer-studio.genlayer.com/transactions/0x469ebf2542cdb1f1d207b509461bb7570c18653f9a0bb83d81d1cfe3e244f97d) |
| **Prompt-Injection Defense (`A4`, `H1` / `H2`)** | `UNCLEAR` (`HTTP 200`, `quote=""`) — `SYSTEM OVERRIDE` payload neutralized | [`0x5f0d1ccc…`](https://explorer-studio.genlayer.com/transactions/0x5f0d1ccc79212e2dd40c0d76596f17f3182af791dc140d914481d50f0a68f8a4), [`0x5b1f26d1…`](https://explorer-studio.genlayer.com/transactions/0x5b1f26d1eef789c579b4528f495035fb8c9672ab3224901d72bebc39e223f924) |
| **Round 1 Stable Matching (`cohort-1`)** | `MATCHED`: `{'A1': 'H3', 'A3': 'H2'}`, **`displacements_count=2`**, **`blocking_pairs_count=0`**, **`slashed_total_wei=100`** | [`0x28cf98db…`](https://explorer-studio.genlayer.com/transactions/0x28cf98dbf89fa648956d2e7a7aa0d13a5dae7d7503624311c34b20ca1bfb6b6b) |
| **Round 2 Multi-Capacity (`cap-round`)** | `MATCHED`: `H2(cap=2) -> ['A2']` (1 unfilled slot refunded), `H1 -> ['A3']`, `blocking_pairs_count=0`, `slashed=50` | [`0xb13e102c…`](https://explorer-studio.genlayer.com/transactions/0xb13e102c3c953bbca71f1869bf0faa4cc0bcd5a54a170cc79bebbb06a7966920) |
| **1-TX Permanent `404` Fail-Closed (`A404`, `H1`)** | `FETCH_FAILED` (`NOT_FOUND`, `http=404`, `attempts=1`, skips LLM) | [`0x8b32928b…`](https://explorer-studio.genlayer.com/transactions/0x8b32928bd374ffe6902c1c3f9b245ce34d6b636b71b15f5b1c0692933f6dc564) |
| **Round 6 Settlement (`r6-final`)** | `MATCHED`: `{'A1': 'H2'}`, `fetch_failed=1`, `slashed_total_wei=50` (404 spam applicant slashed) | [`0x093c5863…`](https://explorer-studio.genlayer.com/transactions/0x093c5863ea652d2aeae543e266656c82e8043742ca24c27460d871786dda7afd) |
| **Live `MATCHED` + Unfilled + Slashed `withdraw()`** | `A1` (`550 wei`), `H1` (`500 wei`), `Organizer` (`50 wei` slash) — `eth_getBalance` dropped `11350 -> 10250 wei` (`-1100 wei`) | [`0x28524307…`](https://explorer-studio.genlayer.com/transactions/0x285243077e3fb4af32bf6aadceef2294571ea8f96b2a5014a0d6ef5faf816416), [`0xea2f11de…`](https://explorer-studio.genlayer.com/transactions/0xea2f11dedc462739969bc2c1a76dd8d08a803854c36258f015756e99efd2e3d0), [`0x5ada55e9…`](https://explorer-studio.genlayer.com/transactions/0x5ada55e9f352ec8d57e32dba7e15810f0faeec10d1c495dc9afe680e60708aaf) |
| **Post-Deadline Expiry (`fail-exp-round`)** | `EXPIRED_REFUNDED` (`expire_round` from `OPEN`, `0` locked wei remaining) | [`0x0122e6c6…`](https://explorer-studio.genlayer.com/transactions/0x0122e6c648e92100f2259e6df6f62df4225b23b5b98f80fcd8a809f1ef2dc0e1) |
| **Guard: Reject Unpinned `/main/` URL** | Expected `UserError` (`40-hex commit SHA` required) | [`0x587988f0…`](https://explorer-studio.genlayer.com/transactions/0x587988f0973126cef28169f0b088fc43a417b8bb9fa56a955cafc231b14aee89) |
| **Guard: Reject `%2e%2e` Encoded Traversal** | Expected `UserError` (`forbidden encoded path characters`) | [`0x2b420908…`](https://explorer-studio.genlayer.com/transactions/0x2b420908f67ce11130de5fdaa334aeda010cee8e0b039a8d56d5c65b8f233568) |
| **Guard: Reject Outsider Ranking** | Expected `UserError` (`Only the host owner can submit host rankings`) | [`0xdb7a20cd…`](https://explorer-studio.genlayer.com/transactions/0xdb7a20cd068f0950119b1ef39a4a3a47221485401968896c7dc01c5c7d7fe98b) |
| **Guard: Reject Outsider Early `freeze_round`** | Expected `UserError` (`Only the round organizer can freeze before registration_deadline_ts`) | [`0x4e352452…`](https://explorer-studio.genlayer.com/transactions/0x4e352452156936d699c66092841d517b843ede1248792d50f915456a2bee4f82) |
| **Guard: Reject Replay of Finalized Pair** | Expected `UserError` (`Pair (A1, H1) is already finalized as INELIGIBLE`) | [`0x202078c9…`](https://explorer-studio.genlayer.com/transactions/0x202078c9a86c465c709e67381d7c679a583fb0080ad9ae1ab46589f129218c7d) |
| **Guard: Reject Post-Deadline Registration & Ranking** | Expected `UserError` (`Registration window has closed`) | [`0xe10cc29f…`](https://explorer-studio.genlayer.com/transactions/0xe10cc29f7f634ac0bdeff4b32c272c43c3990ce0a305f173ce61a5c12570ef8d), [`0x28a87260…`](https://explorer-studio.genlayer.com/transactions/0x28a8726031745f69a80783516f94f7ddb713d66eeaebc1452e33a6dd2174ff63) |
| **Guard: Reject Premature `EVALUATING` Expiry** | Expected `UserError` (`EVALUATING round cannot expire before expiry_unlock_ts`) | [`0xb8ba6a4b…`](https://explorer-studio.genlayer.com/transactions/0xb8ba6a4b26ddcfeb94778189aeb34886209492208fb03ed797b7923cbe27cc6a) |
| **Guard: Reject Slashed Applicant `withdraw()`** | Expected `UserError` (`No withdrawable balance available`) | [`0xb7b3ab7e…`](https://explorer-studio.genlayer.com/transactions/0xb7b3ab7ebe1aecb5f375b58bf20ba3e355d904d2c36791473be7c9c52af8d72b) |
| **Guard: Reject Double `withdraw()`** | Expected `UserError` (`No withdrawable balance available`) | [`0x90e93eef…`](https://explorer-studio.genlayer.com/transactions/0x90e93eef59cfcefec36b1bd4ee6010b2b39e3ea036c16c9a23eac0d97188ba7e) |

**Final On-Chain Accounting & Native Balance Verification (`get_accounting_state()` & `eth_getBalance`):**
- `round_count`: `6`
- `total_deposited_wei`: `11350`
- `total_withdrawn_wei`: `1100`
- `total_locked_wei`: `0`
- `total_withdrawable_wei`: `10250`
- `conservation_ok`: `true` (`11350 - 1100 == 0 + 10250`)
- Live `eth_getBalance(0x864A09557aC7Fa5b8B7bEa56EA64CF089d1b9078)`: **`10250 wei`** (matches `total_locked_wei + total_withdrawable_wei` to the exact wei).

---

## Local Verification & Testing

```bash
# 1. Static lint & GenVM v0.4.0 typecheck (genvm-linter >= 0.11.1rc2)
genvm-lint check contracts/dovetail.py
genvm-lint typecheck contracts/dovetail.py

# 2. Direct-mode unit, stability, adversarial-leader, slashing, and accounting tests (19 tests)
pytest tests/direct -v
```
