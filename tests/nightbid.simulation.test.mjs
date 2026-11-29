// NightBid Dual-Ledger Simulation, Cryptographic Audit & Artifact Verification Suite
// Copyright (C) 2026 NightBid Contributors
// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  AuctionPhase,
  NightBidLedger,
  createWitnesses,
  deriveBidCommitment,
  deriveBidderNullifier,
  detectMidnightLace,
  randomBytes32Hex,
  verifyAuditReceipt,
  verifyDualLedgerPrivacyInvariant,
} from "../sdk/nightbid-client.mjs";
import { runProcurementSimulation } from "../scripts/simulate-auction.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("verifyAuditReceipt validates genuine receipt and rejects tampered fields or malformed hex", () => {
  const contractAddr = randomBytes32Hex();
  const adminSk = randomBytes32Hex();
  const auditorPk = randomBytes32Hex();
  const ledger = new NightBidLedger({
    contractAddrHex: contractAddr,
    adminSecretKeyHex: adminSk,
    minReserve: 1000n,
    maxBudget: 5000n,
    auditorPkHex: auditorPk,
  });

  const v = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 2400n, bidSaltHex: randomBytes32Hex() });
  const sub = ledger.submitSealedBid(v);
  ledger.openRevealPhase({ localSecretKey: () => adminSk });
  ledger.revealBid(v);
  const receipt = ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSk });

  assert.equal(
    verifyAuditReceipt({
      contractAddrHex: contractAddr,
      round: 1n,
      winningCommitmentHex: sub.commitment,
      auditorPkHex: auditorPk,
      winningBid: 2400n,
      expectedReceiptHex: receipt,
    }).valid,
    true
  );

  assert.equal(
    verifyAuditReceipt({
      contractAddrHex: contractAddr,
      round: 1n,
      winningCommitmentHex: sub.commitment,
      auditorPkHex: auditorPk,
      winningBid: 2401n,
      expectedReceiptHex: receipt,
    }).valid,
    false
  );

  assert.equal(
    verifyAuditReceipt({
      contractAddrHex: contractAddr,
      round: 2n,
      winningCommitmentHex: sub.commitment,
      auditorPkHex: auditorPk,
      winningBid: 2400n,
      expectedReceiptHex: receipt,
    }).valid,
    false
  );

  assert.equal(
    verifyAuditReceipt({
      contractAddrHex: "0xbad",
      round: 1n,
      winningCommitmentHex: sub.commitment,
      auditorPkHex: auditorPk,
      winningBid: 2400n,
      expectedReceiptHex: receipt,
    }).valid,
    false
  );
});

test("exportPublicLedgerSnapshot & verifyDualLedgerPrivacyInvariant detect zero private leaks", () => {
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

  const loserSk = randomBytes32Hex();
  const loserSalt = randomBytes32Hex();
  const loser = createWitnesses({ secretKeyHex: loserSk, bidAmount: 91_777n, bidSaltHex: loserSalt });
  const winner = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 42_000n, bidSaltHex: randomBytes32Hex() });

  ledger.submitSealedBid(loser);
  ledger.submitSealedBid(winner);
  ledger.openRevealPhase({ localSecretKey: () => adminSk });
  ledger.revealBid(winner);
  ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSk });

  const snapshot = ledger.exportPublicLedgerSnapshot();
  assert.equal(verifyDualLedgerPrivacyInvariant(snapshot, [adminSk, loserSk, loserSalt, "91777"]).ok, true);
  assert.equal(verifyDualLedgerPrivacyInvariant(snapshot, ["42000"]).ok, false);
});

test("exact minReserve and maxBudget boundary bids succeed while +/-1 bounds fail", () => {
  const ledger = new NightBidLedger({
    contractAddrHex: randomBytes32Hex(),
    adminSecretKeyHex: randomBytes32Hex(),
    minReserve: 500n,
    maxBudget: 2500n,
    auditorPkHex: randomBytes32Hex(),
  });

  ledger.submitSealedBid(createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 500n, bidSaltHex: randomBytes32Hex() }));
  ledger.submitSealedBid(createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 2500n, bidSaltHex: randomBytes32Hex() }));
  assert.equal(ledger.bidCount, 2n);

  assert.throws(
    () => ledger.submitSealedBid(createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 499n, bidSaltHex: randomBytes32Hex() })),
    /below minimum reserve/
  );
  assert.throws(
    () => ledger.submitSealedBid(createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 2501n, bidSaltHex: randomBytes32Hex() })),
    /exceeds approved treasury budget/
  );
});

test("equal-price tie on reveal preserves the first valid revealer as winner", () => {
  const adminSk = randomBytes32Hex();
  const ledger = new NightBidLedger({
    contractAddrHex: randomBytes32Hex(),
    adminSecretKeyHex: adminSk,
    minReserve: 100n,
    maxBudget: 1000n,
    auditorPkHex: randomBytes32Hex(),
  });

  const first = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 450n, bidSaltHex: randomBytes32Hex() });
  const tied = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 450n, bidSaltHex: randomBytes32Hex() });
  const subFirst = ledger.submitSealedBid(first);
  ledger.submitSealedBid(tied);

  ledger.openRevealPhase({ localSecretKey: () => adminSk });
  const r1 = ledger.revealBid(first);
  const r2 = ledger.revealBid(tied);

  assert.equal(r1.isCurrentLeader, true);
  assert.equal(r2.isCurrentLeader, false);
  assert.equal(ledger.winnerNullifier, subFirst.nullifier);
});

test("nullifiers are domain-separated across distinct Midnight contract addresses", () => {
  const sk = randomBytes32Hex();
  const n1 = deriveBidderNullifier(randomBytes32Hex(), 1n, sk);
  const n2 = deriveBidderNullifier(randomBytes32Hex(), 1n, sk);
  assert.notEqual(n1, n2);
});

test("commitments remain hiding even for identical bid amount with different salts", () => {
  const c1 = deriveBidCommitment(50_000n, randomBytes32Hex());
  const c2 = deriveBidCommitment(50_000n, randomBytes32Hex());
  assert.notEqual(c1, c2);
});

test("non-admin cannot finalize settlement or start next procurement round", () => {
  const adminSk = randomBytes32Hex();
  const rogueSk = randomBytes32Hex();
  const ledger = new NightBidLedger({
    contractAddrHex: randomBytes32Hex(),
    adminSecretKeyHex: adminSk,
    minReserve: 100n,
    maxBudget: 1000n,
    auditorPkHex: randomBytes32Hex(),
  });
  const bidder = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 300n, bidSaltHex: randomBytes32Hex() });
  ledger.submitSealedBid(bidder);
  ledger.openRevealPhase({ localSecretKey: () => adminSk });
  ledger.revealBid(bidder);

  assert.throws(() => ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => rogueSk }), /Only RFP admin/);
  ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSk });
  assert.throws(
    () => ledger.startNextRound({ localSecretKey: () => rogueSk }, { minReserve: 100n, maxBudget: 1000n, auditorPkHex: randomBytes32Hex() }),
    /Only RFP admin/
  );
});

test("revealing after settlement throws phase guard error", () => {
  const adminSk = randomBytes32Hex();
  const ledger = new NightBidLedger({
    contractAddrHex: randomBytes32Hex(),
    adminSecretKeyHex: adminSk,
    minReserve: 100n,
    maxBudget: 1000n,
    auditorPkHex: randomBytes32Hex(),
  });
  const bidder = createWitnesses({ secretKeyHex: randomBytes32Hex(), bidAmount: 250n, bidSaltHex: randomBytes32Hex() });
  ledger.submitSealedBid(bidder);
  ledger.openRevealPhase({ localSecretKey: () => adminSk });
  ledger.revealBid(bidder);
  ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSk });

  assert.equal(ledger.phase, AuctionPhase.SETTLED);
  assert.throws(() => ledger.revealBid(bidder), /not in REVEAL phase/);
});

test("detectMidnightLace resolves connected state with injected Midnight Lace provider", async () => {
  const mockApi = { state: async () => ({}) };
  const res = await detectMidnightLace({
    midnight: {
      mnLace: {
        name: "Lace Midnight Preview",
        enable: async () => mockApi,
      },
    },
  });
  assert.deepEqual(res, {
    installed: true,
    connected: true,
    providerName: "Lace Midnight Preview",
    api: mockApi,
  });
});

test("multi-round dual-ledger procurement simulation passes end-to-end", () => {
  const summary = runProcurementSimulation();
  assert.equal(summary.round1.totalSealedBids, 5);
  assert.equal(summary.round1.revealedContenders, 2);
  assert.equal(summary.round1.winningBid, "61250");
  assert.equal(summary.round1.auditReceiptValid, true);
  assert.equal(summary.round1.privacyInvariantOk, true);
  assert.deepEqual(summary.round1.leakedSecrets, []);
  assert.equal(summary.round2.round, "2");
  assert.equal(summary.round2.nullifierUnlinkable, true);
});

test("compiled Compact v0.36.1 contract artifacts & 5 ZKIR circuits are intact", () => {
  const expectedFiles = [
    "managed/nightbid/compiler/contract-info.json",
    "managed/nightbid/compiler/contract-manifest.json",
    "managed/nightbid/contract/index.d.ts",
    "managed/nightbid/contract/index.js",
    "managed/nightbid/zkir/submitSealedBid.zkir",
    "managed/nightbid/zkir/openRevealPhase.zkir",
    "managed/nightbid/zkir/revealBid.zkir",
    "managed/nightbid/zkir/finalizeAndIssueAuditReceipt.zkir",
    "managed/nightbid/zkir/startNextRound.zkir",
  ];
  for (const rel of expectedFiles) {
    const abs = path.join(ROOT, rel);
    assert.equal(existsSync(abs), true, `Missing compiled Compact artifact: ${rel}`);
    assert.ok(statSync(abs).size > 0, `Empty compiled Compact artifact: ${rel}`);
  }
  const dts = readFileSync(path.join(ROOT, "managed/nightbid/contract/index.d.ts"), "utf8");
  for (const fn of ["submitSealedBid", "openRevealPhase", "revealBid", "finalizeAndIssueAuditReceipt", "startNextRound"]) {
    assert.ok(dts.includes(fn), `Expected circuit declaration ${fn} in index.d.ts`);
  }
});

test("GitHub Pages dApp and interactive pitch deck exist and reference Compact privacy flows cleanly", () => {
  const indexHtml = readFileSync(path.join(ROOT, "docs/index.html"), "utf8");
  const slidesHtml = readFileSync(path.join(ROOT, "docs/slides.html"), "utf8");
  assert.ok(indexHtml.includes("NightBid") && indexHtml.includes("submitSealedBid"));
  assert.ok(slidesHtml.includes("NightBid") && slidesHtml.includes("Midnight"));
});
