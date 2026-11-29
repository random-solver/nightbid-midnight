// NightBid Multi-Round Dual-Ledger Procurement Simulation
// Copyright (C) 2026 NightBid Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import {
  AuctionPhase,
  NightBidLedger,
  createWitnesses,
  randomBytes32Hex,
  verifyAuditReceipt,
  verifyDualLedgerPrivacyInvariant,
} from "../sdk/nightbid-client.mjs";

export function runProcurementSimulation() {
  const contractAddrHex = randomBytes32Hex();
  const adminSkHex = randomBytes32Hex();
  const auditorPkHex = randomBytes32Hex();

  const ledger = new NightBidLedger({
    contractAddrHex,
    adminSecretKeyHex: adminSkHex,
    minReserve: 20_000n,
    maxBudget: 120_000n,
    auditorPkHex,
  });

  // 1. Out-of-bounds bids fail locally inside the ZK witness prover
  const lowInvalid = createWitnesses({
    secretKeyHex: randomBytes32Hex(),
    bidAmount: 15_000n,
    bidSaltHex: randomBytes32Hex(),
  });
  const highInvalid = createWitnesses({
    secretKeyHex: randomBytes32Hex(),
    bidAmount: 135_000n,
    bidSaltHex: randomBytes32Hex(),
  });
  assert.throws(() => ledger.submitSealedBid(lowInvalid), /below minimum reserve/);
  assert.throws(() => ledger.submitSealedBid(highInvalid), /exceeds approved treasury budget/);

  // 2. Five institutional vendors submit sealed bids
  const vendors = [
    { name: "Vendor-1", sk: randomBytes32Hex(), salt: randomBytes32Hex(), bid: 92_000n },
    { name: "Vendor-2", sk: randomBytes32Hex(), salt: randomBytes32Hex(), bid: 74_500n },
    { name: "Vendor-3", sk: randomBytes32Hex(), salt: randomBytes32Hex(), bid: 61_250n },
    { name: "Vendor-4", sk: randomBytes32Hex(), salt: randomBytes32Hex(), bid: 88_000n },
    { name: "Vendor-5", sk: randomBytes32Hex(), salt: randomBytes32Hex(), bid: 68_400n },
  ];

  const submissions = vendors.map((v) => {
    const witnesses = createWitnesses({
      secretKeyHex: v.sk,
      bidAmount: v.bid,
      bidSaltHex: v.salt,
    });
    return { ...v, witnesses, ...ledger.submitSealedBid(witnesses) };
  });
  assert.equal(ledger.bidCount, 5n);

  // 3. Anti-Sybil guard blocks second bid from Vendor-3 in Round 1
  const sybilAttempt = createWitnesses({
    secretKeyHex: vendors[2].sk,
    bidAmount: 59_000n,
    bidSaltHex: randomBytes32Hex(),
  });
  assert.throws(() => ledger.submitSealedBid(sybilAttempt), /already submitted a sealed bid/);

  // 4. Non-admin cannot open reveal phase
  assert.throws(
    () => ledger.openRevealPhase({ localSecretKey: () => vendors[0].sk }),
    /Only RFP admin/
  );
  ledger.openRevealPhase({ localSecretKey: () => adminSkHex });
  assert.equal(ledger.phase, AuctionPhase.REVEAL);

  // 5. Forged preimage reveal is rejected
  const forgedReveal = createWitnesses({
    secretKeyHex: vendors[4].sk,
    bidAmount: 25_000n,
    bidSaltHex: vendors[4].salt,
  });
  assert.throws(() => ledger.revealBid(forgedReveal), /does not match sealed commitment/);

  // 6. Selective reveal: only contenders Vendor-5 (68,400) & Vendor-3 (61,250) reveal
  const rev5 = ledger.revealBid(submissions[4].witnesses);
  assert.equal(rev5.isCurrentLeader, true);
  const rev3 = ledger.revealBid(submissions[2].witnesses);
  assert.equal(rev3.isCurrentLeader, true);

  // 7. Settlement & selective compliance receipt verification
  const receiptHex = ledger.finalizeAndIssueAuditReceipt({ localSecretKey: () => adminSkHex });
  assert.equal(ledger.phase, AuctionPhase.SETTLED);

  const receiptCheck = verifyAuditReceipt({
    contractAddrHex,
    round: ledger.round,
    winningCommitmentHex: ledger.winningCommitment,
    auditorPkHex,
    winningBid: ledger.winningBid,
    expectedReceiptHex: receiptHex,
  });
  assert.equal(receiptCheck.valid, true);

  // 8. Dual-ledger privacy invariant: 0 losing bids, secret keys, or salts on public ledger
  const publicSnapshot = ledger.exportPublicLedgerSnapshot();
  const forbiddenSecrets = [
    adminSkHex,
    ...vendors.flatMap((v) => [v.sk, v.salt]),
    "92000",
    "74500",
    "88000",
  ];
  const privacyCheck = verifyDualLedgerPrivacyInvariant(publicSnapshot, forbiddenSecrets);
  assert.equal(privacyCheck.ok, true);

  // 9. Round 2 preserves cross-round nullifier unlinkability for returning Vendor-3
  ledger.startNextRound(
    { localSecretKey: () => adminSkHex },
    { minReserve: 15_000n, maxBudget: 95_000n, auditorPkHex }
  );
  const round2Sub3 = ledger.submitSealedBid(
    createWitnesses({
      secretKeyHex: vendors[2].sk,
      bidAmount: 58_000n,
      bidSaltHex: randomBytes32Hex(),
    })
  );
  const nullifierUnlinkable = round2Sub3.nullifier !== submissions[2].nullifier;
  assert.equal(nullifierUnlinkable, true);

  return {
    contractAddrHex,
    round1: {
      totalSealedBids: submissions.length,
      revealedContenders: 2,
      unrevealedConfidentialLosers: 3,
      winningBid: ledger.winningBid === 0n ? publicSnapshot.winningBid : ledger.winningBid.toString(),
      auditReceipt: receiptHex,
      auditReceiptValid: receiptCheck.valid,
      privacyInvariantOk: privacyCheck.ok,
      leakedSecrets: privacyCheck.leaked,
    },
    round2: {
      round: ledger.round.toString(),
      returningBidderNullifierR1: submissions[2].nullifier,
      returningBidderNullifierR2: round2Sub3.nullifier,
      nullifierUnlinkable,
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const report = runProcurementSimulation();
  console.log(JSON.stringify(report, null, 2));
}
