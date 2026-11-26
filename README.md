# NightBid — Privacy-First Sealed-Bid Procurement & Treasury Auctions on Midnight

[![Compact v0.36.1](https://img.shields.io/badge/Midnight_Compact-v0.36.1_Compiled-7c5cff.svg)](./managed/nightbid)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

**NightBid** is a zero-knowledge sealed-bid reverse-auction protocol for DAOs, institutional treasuries, and enterprise RFPs built on the **Midnight Network** using **Compact**.

Vendors prove in zero knowledge that their sealed quote lies within `[minReserve, maxBudget]` and that their per-round nullifier has never been used before — **without revealing bid amounts, vendor identities, or losing quotes on-chain**. During reveal, only contending vendors open their commitments; losing bidders keep their pricing strategy confidential forever. Upon settlement, the contract issues a deterministic compliance audit receipt bound to the designated `auditorPk`.

- **Live Interactive dApp:** https://random-solver.github.io/nightbid-midnight/
- **Interactive Pitch Deck:** https://random-solver.github.io/nightbid-midnight/slides.html
- **Demo Video (1080p MP4):** https://github.com/random-solver/nightbid-midnight/releases/latest
- **Compact Contract Source:** [`contracts/nightbid.compact`](./contracts/nightbid.compact)

---

## Why Procurement Needs Midnight ZK Privacy

Public blockchains broadcast every vendor bid, treasury cap margin, and losing quote in plaintext to competitors and MEV bots. Off-chain email/SaaS bidding restores privacy at the cost of auditability and vendor trust.

NightBid resolves both simultaneously using Compact's **Witness vs. Ledger** separation:

```mermaid
flowchart LR
  subgraph Private["Vendor Device (Private Witness — Never Leaves Client)"]
    SK["localSecretKey()"]
    AMT["privateBidAmount()"]
    SLT["privateBidSalt()"]
  end

  subgraph Circuit["Compact ZK Circuit (nightbid.compact)"]
    CHK["Prove minReserve <= amount <= maxBudget"]
    NUL["Nullifier = H(contract, round, sk)"]
    COM["Commitment = persistentCommit(amount, salt)"]
  end

  subgraph Ledger["Midnight Public Ledger"]
    MAP["commitments: Map<Nullifier, Commitment>"]
    WIN["winningBid / winnerNullifier (Reveal Only)"]
    AUD["auditReceipt bound to auditorPk"]
  end

  SK & AMT & SLT --> CHK --> NUL & COM
  NUL & COM --> MAP
  AMT -.->|"Optional Selective Reveal"| WIN --> AUD
```

---

## Key Security & Privacy Guarantees

1. **Zero-Knowledge Policy Bounds (`submitSealedBid`)**
   - `assert(amount >= minReserve)` and `assert(amount <= maxBudget)` execute privately inside the ZK prover. An invalid bid aborts on the vendor's device without publishing anything on-chain.
2. **Contract-Scoped Anti-Sybil Nullifiers (`deriveBidderNullifier`)**
   - Each bidder's key maps to `H("nightbid:nullifier:v1:", kernel.self().bytes, round, sk)`. One bid per entity per round; unlinkable across different rounds or contracts.
3. **Hiding `persistentCommit<Uint<64>>` Quotes**
   - Salted with `H("nightbid:salt:v1:", kernel.self().bytes, round, sk, userSalt)` so brute-forcing candidate dollar amounts against on-chain commitments is infeasible.
4. **Selective Reveal & Losing-Bid Secrecy (`revealBid`)**
   - Only bidders attempting to win open their commitment preimage against `commitments.lookup(nullifier)`. Non-winning suppliers never disclose their margins.
5. **Selective Compliance Disclosure (`finalizeAndIssueAuditReceipt`)**
   - Issues an immutable on-chain `auditReceipt` bound to `(winningCommitment, auditorPk, round, winningBid)` for treasury auditors without exposing losing participants.

---

## Repository Structure

```text
nightbid-midnight/
├── contracts/
│   └── nightbid.compact       # Midnight Compact smart contract (pragma >= 0.20)
├── sdk/
│   └── nightbid-client.mjs    # Witness helpers, Lace DApp detector, ZK state mirror
├── tests/
│   └── nightbid.test.mjs      # Node test suite verifying bounds, anti-Sybil, & selective reveal
├── docs/
│   ├── index.html             # Live interactive ZK procurement workstation (GitHub Pages)
│   └── slides.html            # 9-slide interactive presentation deck
├── managed/nightbid/          # Verified Midnight compactc-v0.36.1 output (TypeScript API & ZKIR)
├── scripts/compile-compact.sh # Reproducible Midnight Compact compilation script
├── LICENSE                    # Apache License 2.0
└── package.json
```

---

## Verification & Local Commands

### Run Automated SDK & Invariant Tests
```bash
node --test tests/nightbid.test.mjs
```

### Compile Midnight Compact Contract (`compactc v0.36.1`)
```bash
./scripts/compile-compact.sh
# or with full prover/verifier key generation:
compact update 0.36.1 && compact compile contracts/nightbid.compact managed/nightbid
```

`contracts/nightbid.compact` is pre-compiled with official **`compactc v0.36.1`** (`midnightntwrk/compact`, Language version 0.28) and the resulting TypeScript bindings + ZKIR intermediate representations are checked into [`managed/nightbid/`](./managed/nightbid).

---

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](./LICENSE).
