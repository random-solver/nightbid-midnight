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
│   └── nightbid.compact              # Midnight Compact smart contract (pragma >= 0.20)
├── sdk/
│   └── nightbid-client.mjs           # Witness helpers, Lace DApp detector, receipt verifier & ZK ledger mirror
├── scripts/
│   ├── compile-compact.sh            # Reproducible Midnight Compact compilation script
│   └── simulate-auction.mjs          # End-to-end 2-round, 5-vendor dual-ledger procurement simulation
├── tests/
│   ├── nightbid.test.mjs             # Core lifecycle & adversarial boundary tests (3 tests)
│   └── nightbid.simulation.test.mjs  # Receipt verification, privacy invariant & Compact artifact suite (12 tests)
├── docs/
│   ├── index.html                    # Live interactive ZK procurement workstation (GitHub Pages)
│   └── slides.html                   # 9-slide interactive presentation deck
├── managed/nightbid/                 # Verified Midnight compactc-v0.36.1 output (TypeScript API & ZKIR)
├── LICENSE                           # Apache License 2.0
└── package.json
```

---

## Dual-Ledger Privacy Matrix (Witness vs. Ledger)

| Data Field | Where It Lives | Public Visibility | Privacy & Integrity Guarantee |
|---|---|---|---|
| `localSecretKey()`, `privateBidAmount()`, `privateBidSalt()` | Bidder / Admin off-chain device (Witness) | Never on-chain | Verified locally by ZK circuit constraints (`minReserve <= amount <= maxBudget`) |
| `commitments: Map<Bytes<32>, Bytes<32>>` | Midnight Public Ledger | Opaque `32`-byte `(nullifier, commitment)` | Contract- and round-scoped anti-Sybil nullifier + hiding `persistentCommit` |
| `winningBid`, `winnerNullifier`, `winningCommitment` | Midnight Public Ledger (`REVEAL`+) | Selective contender reveal only | Losing vendors keep margins & quotes permanently confidential |
| `auditReceipt` | Midnight Public Ledger (`SETTLED`) | Publicly verifiable digest | Bound to `(contract, round, winningCommitment, auditorPk, winningBid)` via `verifyAuditReceipt` |

---

## Verification, Simulation & Local Commands

### Run Full Automated Test Suite (`15` Tests)
```bash
npm test
# runs node --test tests/*.test.mjs (core lifecycle, cryptographic receipt checks, privacy invariants & ZKIR artifacts)
```

### Run Multi-Round Dual-Ledger Procurement Simulation
```bash
npm run simulate
# runs node scripts/simulate-auction.mjs (2 rounds, 5 vendors, Sybil rejection, selective reveal & zero-leak check)
```

### Compile Midnight Compact Contract (`compactc v0.36.1`)
```bash
./scripts/compile-compact.sh
# or with full prover/verifier key generation:
compact update 0.36.1 && compact compile contracts/nightbid.compact managed/nightbid
```

`contracts/nightbid.compact` is pre-compiled with official **`compactc v0.36.1`** (`midnightntwrk/compact`, Language version 0.28) and the resulting TypeScript bindings + ZKIR intermediate representations are checked into [`managed/nightbid/`](./managed/nightbid).

---

## Target Market, Business Viability & Adoption Path

- **Primary Users:** DAO treasuries running multi-vendor grants and service RFPs, DeFi protocols sourcing competitive security audits, and institutional OTC procurement desks requiring auditability without public price leakage.
- **Why Public Chains Fail Today:** Standard EVM sealed-bid schemes force eventual disclosure of *all* quotes or rely on centralized SaaS brokers; NightBid settles selectively with zero post-auction margin leakage.
- **Commercial Sustainability & Monetization:** Open-source core Compact contracts paired with enterprise compliance modules (multi-auditor selective disclosure keys, ERP/Treasury indexer connectors, and hosted proof-relay SLA for institutional RFPs).

---

## Roadmap

1. **Wave 3 (Current Release):** Compiled Compact v0.36.1 dual-ledger contract (`5` ZKIR circuits), Lace DApp detector, interactive GitHub Pages workstation + deck, CLI multi-round privacy simulator (`npm run simulate`), and `15/15` automated tests.
2. **Phase 2 (Midnight Testnet & Proof Server):** Wire live transaction submission through Midnight Proof Server + `@midnight-ntwrk/midnight-js-contracts` with deployed Testnet RFP address & indexer event stream.
3. **Phase 3 (Mainnet Pilot & Compliance SDK):** Multi-auditor threshold selective disclosure, role-based DAO multisig admin governance, and CSV/ERP procurement audit export.

---

## Midnight Ecosystem Attribution & Wave 3 Changelog

- **Built with Midnight Ecosystem Tools:** Powered by **Midnight Network** dual-ledger ZK architecture, **Compact Compiler `v0.36.1`** (`CompactStandardLibrary` `persistentCommit` & `persistentHash`), and **Midnight Lace DApp Connector (`window.midnight.mnLace`)**.
- **Wave 3 Updates:** Added `verifyAuditReceipt()`, `exportPublicLedgerSnapshot()`, and `verifyDualLedgerPrivacyInvariant()` to `sdk/nightbid-client.mjs`; shipped the `npm run simulate` 2-round procurement harness; and expanded automated test coverage from `3` to **`15` passing tests** (including Compact artifact & ZKIR verification).

---

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](./LICENSE).
