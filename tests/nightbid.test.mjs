// Copyright (C) 2026 NightBid Contributors
// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import {
  AuctionPhase,
  NightBidLedger,
  createWitnesses,
  deriveAuditReceipt,
  detectMidnightLace,
  randomBytes32Hex,
} from "../sdk/nightbid-client.mjs";

test("ZK sealed-bid procurement lifecycle enforces privacy, bounds, anti-Sybil, and selective reveal", () => {
  const contractAddr = randomBytes32Hex();
  const adminSk = randomBytes32Hex();
  const auditorPk = randomBytes32Hex();

  const ledger = new NightBidLedger({
    contractAddrHex: contractAddr,
    adminSecretKeyHex: adminSk,
    minReserve: 10_000n,
    maxBudget: 100_000n,
    auditorPkHex: auditorPk,
  });

  // 1. Out-of-bounds bids fail ZK circuit constraints on bidder's machine
  const lowBidder = createWitnesses({
    secretKeyHex: randomBytes32Hex(),
    bidAmount: 9_999n,
    bidSaltHex: randomBytes32Hex(),
  });
  assert.throws(() => ledger.submitSealedBid(lowBidder), /below minimum reserve/);

  const overBudgetBidder = createWitnesses({
    secretKeyHex: randomBytes32Hex(),
    bidAmount: 100_001n,
    bidSaltHex: randomBytes32Hex(),
  });
  assert.throws(() => ledger.submitSealedBid(overBudgetBidder), /exceeds approved treasury budget/);

  // 2. Three valid vendors submit sealed bids without revealing amounts
  const vendorA = createWitnesses({
    secretKeyHex: randomBytes32Hex(),
    bidAmount: 64_500n,
    bidSaltHex: randomBytes32Hex(),
  });
  const vendorB = createWitnesses({
    secretKeyHex: randomBytes32Hex(),
    bidAmount: 48_250n,
    bidSaltHex: randomBytes32Hex(),
  });
  const vendorC = createWitnesses({
    secretKeyHex: randomBytes32Hex(),
    bidAmount: 55_000n,
    bidSaltHex: randomBytes32Hex(),
  });

  const subA = ledger.submitSealedBid(vendorA);
  const subB = ledger.submitSealedBid(vendorB);
  const subC = ledger.submitSealedBid(vendorC);

  assert.equal(ledger.bidCount, 3n);
  assert.equal(ledger.winningBid, 0n);

  // Public ledger must never contain any cleartext bid numbers
  const serializedCommits = JSON.stringify(Array.from(ledger.commitments.entries()));
  assert.ok(!serializedCommits.includes("64500"));
  assert.ok(!serializedCommits.includes("48250"));
  assert.ok(!serializedCommits.includes("55000"));
  assert.notEqual(subA.commitment, subB.commitment);

  // 3. Anti-Sybil: same bidder cannot double-submit in the same round
  assert.throws(
    () =>
      ledger.submitSealedBid(
        createWitnesses({
          secretKeyHex: vendorB.localSecretKey(),
          bidAmount: 42_000n,
          bidSaltHex: randomBytes32Hex(),
        })
      ),
    /already submitted a sealed bid/
  );

  // 4. Non-admin cannot advance phase
  assert.throws(
    () => ledger.openRevealPhase({ localSecretKey: vendorA.localSecretKey }),
    /Only RFP admin/
  );
  ledger.openRevealPhase({ localSecretKey: () => adminSk });
  assert.equal(ledger.phase, AuctionPhase.REVEAL);

  // 5. Tampered preimage reveal fails
  assert.throws(
    () =>
      ledger.revealBid(
        createWitnesses({
          secretKeyHex: vendorB.localSecretKey(),
          bidAmount: 15_000n, // lies about committed 48,250 bid
          bidSaltHex: vendorB.privateBidSalt(),
        })
      ),
    /does not match sealed commitment/
  );

  // 6. Vendors A and B reveal; Vendor C stays permanently private (selective reveal)
  const rA = ledger.revealBid(vendorA);
  assert.equal(rA.isCurrentLeader, true);
  assert.equal(ledger.winningBid, 64_500n);

  const rB = ledger.revealBid(vendorB);
  assert.equal(rB.isCurrentLeader, true);
  assert.equal(ledger.winningBid, 48_250n);
  assert.equal(ledger.winnerNullifier, subB.nullifier);

  // 7. Settlement generates deterministic selective compliance receipt
  const receipt = ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSk });
  assert.equal(ledger.phase, AuctionPhase.SETTLED);
  assert.equal(
    receipt,
    deriveAuditReceipt(contractAddr, 1n, subB.commitment, auditorPk, 48_250n)
  );

  // 8. Round 2 resets bidCount cleanly while preserving round separation
  ledger.startNextRound(
    { localSecretKey: () => adminSk },
    { minReserve: 5_000n, maxBudget: 50_000n, auditorPkHex: auditorPk }
  );
  assert.equal(ledger.round, 2n);
  assert.equal(ledger.phase, AuctionPhase.OPEN);
  assert.equal(ledger.bidCount, 0n);

  // Same vendor secret key generates a distinct unlinkable nullifier in Round 2
  const round2SubB = ledger.submitSealedBid(
    createWitnesses({
      secretKeyHex: vendorB.localSecretKey(),
      bidAmount: 31_000n,
      bidSaltHex: randomBytes32Hex(),
    })
  );
  assert.notEqual(round2SubB.nullifier, subB.nullifier);
});

test("detectMidnightLace handles headless Node environment gracefully", async () => {
  const res = await detectMidnightLace({});
  assert.deepEqual(res, { installed: false, connected: false, providerName: null });
});

test("NightBid enforces phase guards, admin auth, Uint<64> bounds, and non-overwriting higher reveals", () => {
  const contractAddr = randomBytes32Hex();
  const adminSk = randomBytes32Hex();
  const auditorPk = randomBytes32Hex();

  assert.throws(
    () => new NightBidLedger({ contractAddrHex: contractAddr, adminSecretKeyHex: adminSk, minReserve: 0n, maxBudget: 100n, auditorPkHex: auditorPk }),
    /Minimum reserve must be positive/
  );
  assert.throws(
    () => new NightBidLedger({ contractAddrHex: contractAddr, adminSecretKeyHex: adminSk, minReserve: 500n, maxBudget: 100n, auditorPkHex: auditorPk }),
    /Max budget must be >= min reserve/
  );
  assert.throws(
    () => createWitnesses({ secretKeyHex: "0x1234", bidAmount: 100n, bidSaltHex: randomBytes32Hex() }),
    /32-byte hex/
  );

  const ledger = new NightBidLedger({
    contractAddrHex: contractAddr,
    adminSecretKeyHex: adminSk,
    minReserve: 1000n,
    maxBudget: 10000n,
    auditorPkHex: auditorPk,
  });

  // Cannot open reveal with 0 bids or start next round before settlement
  assert.throws(() => ledger.openRevealPhase({ localSecretKey: () => adminSk }), /zero bids/);
  assert.throws(
    () => ledger.startNextRound({ localSecretKey: () => adminSk }, { minReserve: 1000n, maxBudget: 10000n, auditorPkHex: auditorPk }),
    /settled first/
  );

  const low = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 2500n, bidSaltHex: randomBytes32Hex() });
  const high = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 7500n, bidSaltHex: randomBytes32Hex() });
  const outsider = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 3000n, bidSaltHex: randomBytes32Hex() });
  const overflow = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 1n << 64n, bidSaltHex: randomBytes32Hex() });

  assert.throws(() => ledger.submitSealedBid(overflow), /exceeds approved treasury budget/);
  assert.throws(() => ledger.revealBid(low), /not in REVEAL phase/);

  const subLow = ledger.submitSealedBid(low);
  ledger.submitSealedBid(high);
  ledger.openRevealPhase({ localSecretKey: () => adminSk });

  assert.throws(() => ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSk }), /No valid bid revealed/);
  assert.throws(() => ledger.revealBid(outsider), /No sealed bid commitment/);

  const resLow = ledger.revealBid(low);
  assert.equal(resLow.isCurrentLeader, true);
  const resHigh = ledger.revealBid(high);
  assert.equal(resHigh.isCurrentLeader, false);
  assert.equal(ledger.winningBid, 2500n);
  assert.equal(ledger.winnerNullifier, subLow.nullifier);

  assert.throws(() => ledger.finalizeAndIssueAuditReceipt({ localSecretKey: low.localSecretKey }), /Only RFP admin/);
  ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSk });
  assert.throws(
    () => ledger.startNextRound({ localSecretKey: low.localSecretKey }, { minReserve: 1000n, maxBudget: 5000n, auditorPkHex: auditorPk }),
    /Only RFP admin/
  );
});
