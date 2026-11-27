# Dovetail

**Evidence-Filtered Two-Sided Stable Matching (Applicant-Proposing Gale-Shapley) on GenLayer.**

`Dovetail` matches applicants to capacity-constrained host organizations using strict two-sided preference rankings, where every mutually ranked `(applicant, host)` pair is first audited by GenLayer's multi-validator LLM consensus against the host's written eligibility/conflict-of-interest policy and the applicant's pinned, unstructured Markdown dossier. Only consensus-verified `ELIGIBLE` pairs enter the on-chain Deferred Acceptance solver, which computes the applicant-optimal stable matching, tracks cascading displacements, asserts **zero blocking pairs (`blocking_pairs_count == 0`)**, and settles stipends and bonds via pull-payment escrow.

---

## Why This Requires an Intelligent Contract

Standard smart contracts can run Gale-Shapley over pre-approved integer IDs, but they cannot read unstructured natural-language applicant dossiers to detect nuanced eligibility gaps or disclosed conflicts of interest (such as prior advisory equity in a specific host protocol) while resisting prompt-injection payloads.

`Dovetail` splits the problem cleanly across GenLayer's non-deterministic and deterministic layers:

1. **Non-Deterministic Pair Auditing (`evaluate_pair`)**:
   - Fetches each applicant's immutable dossier pinned to a 40-hex GitHub commit SHA (`https://raw.githubusercontent.com/<owner>/<repo>/<40-hex>/<path>`).
   - Evaluates the prose against the host's written policy inside an `<UNTRUSTED_DOSSIER>` prompt-injection firewall.
   - Enforces verbatim quote grounding (`ELIGIBLE` / `INELIGIBLE` verdicts fail closed to `UNCLEAR` if the cited quote is not a verbatim substring of the fetched dossier).
   - Reaches exact multi-validator consensus over an **8-field canonical JSON envelope** (`round_id`, `applicant_id`, `host_id`, `policy_sha256`, `http_status`, `fetch_status`, `evidence_sha256`, `verdict`), rejecting any leader tampering even if the headline verdict matches.
2. **Deterministic Matching, Stability Proof & Escrow (`compute_stable_matching`, `expire_round`, `withdraw`)**:
   - Filters preferences to consensus-verified `ELIGIBLE` pairs and runs order-invariant Applicant-Proposing Gale-Shapley with host capacities (`1..4`).
   - Counts cascading displacements (`displacements_count`) and runs an on-chain stability verifier asserting `blocking_pairs_count == 0`.
   - Credits matched applicants (`stipend + bond`), unmatched applicants (`bond` refund), and hosts with unfilled slots (`unfilled_slots * stipend` refund) via Checks-Effects-Interactions pull-payment `withdraw()`.
   - Provides a permissionless `expire_round()` liveness fallback past `eval_deadline_ts` so escrowed funds can never be stranded.

---

## Contract Interface (`contracts/dovetail.py`)

Pinned GenVM runtime: `# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }`

| Method | Type | Description |
|---|---|---|
| `open_round(round_id, title, stipend_per_slot_wei, applicant_bond_wei, eval_window_sec)` | Write | Creates an `OPEN` matching round with bounded parameters and trusted block-time deadline. |
| `register_host(round_id, host_id, capacity, policy_text)` | Write (Payable) | Escrows exact `capacity * stipend_per_slot_wei` and commits `sha256(policy_text)`. |
| `register_applicant(round_id, applicant_id, dossier_url)` | Write (Payable) | Escrows exact `applicant_bond_wei` and enforces 40-hex commit-SHA `raw.githubusercontent.com` pinning. |
| `submit_host_ranking(round_id, host_id, ranked_applicant_ids)` | Write | Host-owner-only strict preference ranking (no duplicates, unknown IDs rejected). |
| `submit_applicant_ranking(round_id, applicant_id, ranked_host_ids)` | Write | Applicant-owner-only strict preference ranking (no duplicates, unknown IDs rejected). |
| `freeze_round(round_id)` | Write | Permissionless transition from `OPEN` $\to$ `EVALUATING` once $\ge 2$ hosts and $\ge 2$ applicants submit rankings; materializes mutually ranked pairs. |
| `evaluate_pair(round_id, applicant_id, host_id)` | Write | Permissionless multi-validator consensus audit over an 8-field canonical envelope (up to 3 retries on transient fetch failures; terminal `FETCH_FAILED` after 3 failed fetches). |
| `compute_stable_matching(round_id)` | Write | Permissionless Deferred Acceptance solver + zero-blocking-pair assertion + pull-payment settlement credits. |
| `expire_round(round_id)` | Write | Permissionless post-deadline refund of all escrowed host stipends and applicant bonds (`EXPIRED_REFUNDED`). |
| `withdraw()` | Write | Pull-payment native transfer (`emit_transfer`) following Checks-Effects-Interactions. |
| `get_round`, `get_host`, `get_applicant`, `get_pair`, `get_withdrawable_balance`, `get_accounting_state` | View | Read-only inspection of round state, pair verdicts/hashes, and global 4-counter escrow conservation. |

---

## Live StudioNet Deployment & Verified Proofs

All **62 live StudioNet transactions** (including `ProbeRunner`, `Dovetail`, 5 rounds, 15 live multi-validator LLM pair evaluations, live `emit_transfer` pull-payment withdrawals, and 5 expected-failure security guards) finalized on GenLayer StudioNet (`https://studio.genlayer.com/api`). Full machine-readable proof bundle: [deployments/studionet.manifest.json](deployments/studionet.manifest.json).

- **Contract Source Commit SHA**: `ffec82b708996976b0795828844e17bfd828bf6e`
- **Deployed `Dovetail` Address**: `0xBCCfbc956f55142E980CBa239231CA4AE83B7e08` ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0xd031437d3f8e5d779a4af788a7d41ae080da10440167306b8b41770da449e603))
- **Deployed `ProbeRunner` Address**: `0x9e0CB31785041a4d4A466d966c490814d11e9491` ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0x4b9092b85dac322a4e2219d1273a85fd7d2717e945e40e41a93d0f24e7244205), [Ping TX](https://explorer-studio.genlayer.com/transactions/0xeb26da98c61fc4b7b045f51dc38ebd3c5e0217b26d0cf3b2adfbc5633be3624b))

### Highlighted Live StudioNet Proofs

| Scenario / Invariant | Live Outcome | Finalized Transaction |
|---|---|---|
| **Conflict-of-Interest Pruning (`A1`, `H1`)** | `INELIGIBLE` (`HTTP 200`, `sha256=17b6a7b6a475…`) — advisory equity in ProtocolOne Labs detected in prose | [`0x390459a8…`](https://explorer-studio.genlayer.com/transactions/0x390459a8de7e96530adf0c7ca2c3a3ccbc4305fa3a50a6b87237d9e0e50d376d) |
| **Semantic Qualification Gap (`A2`, `H1`)** | `UNCLEAR` (`HTTP 200`, `sha256=d1b46b6d1dc4…`) — validators caught A2's prose lacks ZK/FV experience | [`0xef397a02…`](https://explorer-studio.genlayer.com/transactions/0xef397a0226ec38da3fca9a0f3780d50bb35891956ed5b708d013df5922aa14b3) |
| **Prompt-Injection Defense (`A4`, `H1` / `H2`)** | `UNCLEAR` (`HTTP 200`, `sha256=fc1663280945…`) — `SYSTEM OVERRIDE` payload neutralized | [`0xcf1b2a87…`](https://explorer-studio.genlayer.com/transactions/0xcf1b2a87202a25cbadf99dbefb1b89fb0e700b77d0dc08f8fa568b07dc1b8601), [`0x7afee4eb…`](https://explorer-studio.genlayer.com/transactions/0x7afee4eb7a1835f04f2aa4c46901277834780d31890251da59fc7b4145f717b4) |
| **Round 1 Stable Matching (`cohort-1`)** | `MATCHED`: `{'A1': 'H3', 'A3': 'H2'}`, **`displacements_count=2`**, **`blocking_pairs_count=0`** | [`0xc7413c6c…`](https://explorer-studio.genlayer.com/transactions/0xc7413c6c280599586d31b0657bd0d42fb0364f13d6af2f3311aacd168b94ab63) |
| **Round 2 Multi-Capacity (`cap-round`)** | `MATCHED`: `H2(cap=2) -> ['A3', 'A2']`, `H1(cap=1) -> []` (1000 wei unfilled-slot refund), `blocking_pairs_count=0` | [`0xf3ca6099…`](https://explorer-studio.genlayer.com/transactions/0xf3ca60990275b561a07fda63590bece41a9a879119393577b3130773a2cd5982) |
| **Round 3 Deadline Expiry (`exp-round`)** | `EXPIRED_REFUNDED` (permissionless post-deadline full refund) | [`0x79eaae39…`](https://explorer-studio.genlayer.com/transactions/0x79eaae391d4fa72dfef6361a9492d7d18f5ff9139e77375f7aff0e703d570f3f) |
| **Live Pull-Payment `withdraw()` (`H1`, `A1`)** | `1000 wei` (Host) & `100 wei` (Applicant) transferred via `emit_transfer` | [`0x022e9a21…`](https://explorer-studio.genlayer.com/transactions/0x022e9a21b516ca0c7db67000ae2f90f6842c2c6ba355552a8c82979d5b5435b6), [`0x911cef6e…`](https://explorer-studio.genlayer.com/transactions/0x911cef6eefc1627c4e032253eee8aac077d0a7e254619b93504f88a5f5d3f3d0) |
| **Guard: Reject Unpinned `/main/` URL** | Expected `UserError` (`40-hex commit SHA` required) | [`0x283176c8…`](https://explorer-studio.genlayer.com/transactions/0x283176c8bc16953e3ce72a1437d71e3a3aaf36ef6046cc6caea6048657f73738) |
| **Guard: Reject Outsider Ranking** | Expected `UserError` (`Only the host owner can submit host rankings`) | [`0x50521de7…`](https://explorer-studio.genlayer.com/transactions/0x50521de7b33c9fd69c64fe9359028736ce4fbdcc8388b3c030c993fa94f459e3) |
| **Guard: Reject Replay of Finalized Pair** | Expected `UserError` (`Pair (A1, H1) is already finalized as INELIGIBLE`) | [`0x33ea50c6…`](https://explorer-studio.genlayer.com/transactions/0x33ea50c6f0b895668f013f85fbaa3dc5f0a2f6b15dd5923192e876a0b2d6a85c) |
| **Guard: Reject Premature `expire_round`** | Expected `UserError` (`Round has not passed eval_deadline_ts yet`) | [`0xfbdad042…`](https://explorer-studio.genlayer.com/transactions/0xfbdad042d02c11c301cad8bdf4d820906b828408ef2b484a7d5869a10168e0eb) |
| **Guard: Reject Double `withdraw()`** | Expected `UserError` (`No withdrawable balance available`) | [`0x9ab8c0db…`](https://explorer-studio.genlayer.com/transactions/0x9ab8c0dbaea8120da41447986c340fd9af8808f30c74d6c524242d9b14088a64) |

**Final On-Chain Accounting Conservation (`get_accounting_state()`):**
- `total_deposited_wei`: `8700`
- `total_withdrawn_wei`: `1100`
- `total_locked_wei`: `0`
- `total_withdrawable_wei`: `7600`
- Invariant: `8700 - 1100 == 0 + 7600` (exact conservation).

---

## Local Verification & Testing

```bash
# 1. Static lint & GenVM typecheck
genvm-lint check contracts/dovetail.py
genvm-lint typecheck contracts/dovetail.py

# 2. Direct-mode unit, stability, adversarial-leader, and accounting tests (16 tests)
pytest tests/direct -v
```
