// NightBid Midnight Witness SDK & Deterministic Circuit Verifier
// Copyright (C) 2026 NightBid Contributors
// SPDX-License-Identifier: Apache-2.0

import { createHash, randomBytes } from "node:crypto";

export const AuctionPhase = Object.freeze({
  OPEN: "OPEN",
  REVEAL: "REVEAL",
  SETTLED: "SETTLED",
});

function pad32(ascii) {
  const buf = Buffer.alloc(32, 0);
  Buffer.from(ascii, "utf8").copy(buf, 0, 0, Math.min(32, ascii.length));
  return buf;
}

function u64ToBytes32(value) {
  const n = BigInt(value);
  if (n < 0n || n > 0xffffffffffffffffn) throw new RangeError("Uint<64> must be within [0, 2^64 - 1]");
  const buf = Buffer.alloc(32, 0);
  buf.writeBigUInt64BE(n, 24);
  return buf;
}

function sha256Hex(...parts) {
  const h = createHash("sha256");
  for (const p of parts) {
    h.update(typeof p === "string" ? Buffer.from(p.replace(/^0x/, ""), "hex") : p);
  }
  return "0x" + h.digest("hex");
}

export function randomBytes32Hex() {
  return "0x" + randomBytes(32).toString("hex");
}

export function deriveAdminPk(contractAddrHex, secretKeyHex) {
  return sha256Hex(pad32("nightbid:admin:v1:"), contractAddrHex, secretKeyHex);
}

export function deriveBidderNullifier(contractAddrHex, round, secretKeyHex) {
  return sha256Hex(
    pad32("nightbid:nullifier:v1:"),
    contractAddrHex,
    u64ToBytes32(round),
    secretKeyHex
  );
}

export function deriveHidingSalt(contractAddrHex, round, secretKeyHex, userSaltHex) {
  return sha256Hex(
    pad32("nightbid:salt:v1:"),
    contractAddrHex,
    u64ToBytes32(round),
    secretKeyHex,
    userSaltHex
  );
}

export function deriveBidCommitment(amount, hidingSaltHex) {
  return sha256Hex(pad32("nightbid:commit:v1:"), u64ToBytes32(amount), hidingSaltHex);
}

export function deriveAuditReceipt(contractAddrHex, round, winCommitHex, auditorPkHex, winningBid) {
  return sha256Hex(
    pad32("nightbid:audit:v1:"),
    contractAddrHex,
    u64ToBytes32(round),
    winCommitHex,
    auditorPkHex,
    u64ToBytes32(winningBid)
  );
}

/**
 * Creates Midnight-compatible private witnesses for the caller's device.
 * Mirrors the Compact witness declarations in `contracts/nightbid.compact`.
 */
export function createWitnesses({ secretKeyHex, bidAmount, bidSaltHex }) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(secretKeyHex)) {
    throw new Error("secretKeyHex must be 32-byte hex");
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(bidSaltHex)) {
    throw new Error("bidSaltHex must be 32-byte hex");
  }
  const amount = BigInt(bidAmount);
  return {
    localSecretKey: () => secretKeyHex,
    privateBidAmount: () => amount,
    privateBidSalt: () => bidSaltHex,
  };
}

/**
 * Detects an injected Midnight Lace DApp Connector if running in a browser.
 */
export async function detectMidnightLace(globalObj = globalThis) {
  const provider = globalObj?.midnight?.mnLace;
  if (!provider) {
    return { installed: false, connected: false, providerName: null };
  }
  const api = typeof provider.enable === "function" ? await provider.enable() : provider;
  return {
    installed: true,
    connected: true,
    providerName: provider.name || "Lace Midnight",
    api,
  };
}

/**
 * In-browser / Node mirror of NightBid's Compact ledger & ZK state machine.
 * Enforces the exact same assertions, domain separations, and privacy guarantees.
 */
export class NightBidLedger {
  constructor({ contractAddrHex, adminSecretKeyHex, minReserve, maxBudget, auditorPkHex }) {
    const reserve = BigInt(minReserve);
    const budget = BigInt(maxBudget);
    if (reserve <= 0n) throw new Error("Minimum reserve must be positive");
    if (budget < reserve) throw new Error("Max budget must be >= min reserve");

    this.contractAddrHex = contractAddrHex;
    this.round = 1n;
    this.phase = AuctionPhase.OPEN;
    this.bidCount = 0n;
    this.minReserve = reserve;
    this.maxBudget = budget;
    this.adminPk = deriveAdminPk(contractAddrHex, adminSecretKeyHex);
    this.auditorPk = auditorPkHex;
    this.winningBid = 0n;
    this.winningCommitment = "0x" + "00".repeat(32);
    this.winnerNullifier = "0x" + "00".repeat(32);
    this.auditReceipt = "0x" + "00".repeat(32);
    this.commitments = new Map();
    this.proofLog = [];
  }

  submitSealedBid(witnesses) {
    if (this.phase !== AuctionPhase.OPEN) {
      throw new Error("Auction round is not open for sealed bids");
    }
    const amount = witnesses.privateBidAmount();
    const sk = witnesses.localSecretKey();
    const userSalt = witnesses.privateBidSalt();

    if (amount < this.minReserve) {
      throw new Error("Bid falls below minimum reserve floor");
    }
    if (amount > this.maxBudget) {
      throw new Error("Bid exceeds approved treasury budget ceiling");
    }

    const nullifier = deriveBidderNullifier(this.contractAddrHex, this.round, sk);
    if (this.commitments.has(nullifier)) {
      throw new Error("Bidder already submitted a sealed bid this round");
    }

    const hidingSalt = deriveHidingSalt(this.contractAddrHex, this.round, sk, userSalt);
    const commitment = deriveBidCommitment(amount, hidingSalt);

    this.commitments.set(nullifier, commitment);
    this.bidCount += 1n;
    this.proofLog.push({
      circuit: "submitSealedBid",
      round: this.round.toString(),
      disclosed: { nullifier, commitment },
      keptPrivate: ["bidAmount", "bidSalt", "localSecretKey"],
    });
    return { nullifier, commitment };
  }

  openRevealPhase(adminWitnesses) {
    if (this.phase !== AuctionPhase.OPEN) {
      throw new Error("Auction is not in OPEN phase");
    }
    if (this.bidCount === 0n) {
      throw new Error("Cannot open reveal phase with zero bids");
    }
    if (deriveAdminPk(this.contractAddrHex, adminWitnesses.localSecretKey()) !== this.adminPk) {
      throw new Error("Only RFP admin may open the reveal phase");
    }
    this.phase = AuctionPhase.REVEAL;
  }

  revealBid(witnesses) {
    if (this.phase !== AuctionPhase.REVEAL) {
      throw new Error("Auction is not in REVEAL phase");
    }
    const amount = witnesses.privateBidAmount();
    const sk = witnesses.localSecretKey();
    const userSalt = witnesses.privateBidSalt();
    const nullifier = deriveBidderNullifier(this.contractAddrHex, this.round, sk);

    if (!this.commitments.has(nullifier)) {
      throw new Error("No sealed bid commitment found for bidder");
    }
    const hidingSalt = deriveHidingSalt(this.contractAddrHex, this.round, sk, userSalt);
    const recomputed = deriveBidCommitment(amount, hidingSalt);
    if (this.commitments.get(nullifier) !== recomputed) {
      throw new Error("Preimage does not match sealed commitment");
    }
    if (amount < this.minReserve) throw new Error("Revealed bid below reserve");
    if (amount > this.maxBudget) throw new Error("Revealed bid above budget");

    if (this.winningBid === 0n || amount < this.winningBid) {
      this.winningBid = amount;
      this.winningCommitment = recomputed;
      this.winnerNullifier = nullifier;
    }
    return {
      nullifier,
      revealedAmount: amount.toString(),
      isCurrentLeader: this.winnerNullifier === nullifier,
    };
  }

  finalizeAndIssueAuditReceipt(adminWitnesses) {
    if (this.phase !== AuctionPhase.REVEAL) {
      throw new Error("Auction is not in REVEAL phase");
    }
    if (this.winningBid === 0n) {
      throw new Error("No valid bid revealed yet");
    }
    if (deriveAdminPk(this.contractAddrHex, adminWitnesses.localSecretKey()) !== this.adminPk) {
      throw new Error("Only RFP admin may finalize auction settlement");
    }
    this.auditReceipt = deriveAuditReceipt(
      this.contractAddrHex,
      this.round,
      this.winningCommitment,
      this.auditorPk,
      this.winningBid
    );
    this.phase = AuctionPhase.SETTLED;
    return this.auditReceipt;
  }

  startNextRound(adminWitnesses, { minReserve, maxBudget, auditorPkHex }) {
    if (this.phase !== AuctionPhase.SETTLED) {
      throw new Error("Current round must be settled first");
    }
    if (deriveAdminPk(this.contractAddrHex, adminWitnesses.localSecretKey()) !== this.adminPk) {
      throw new Error("Only RFP admin may start a new procurement round");
    }
    const reserve = BigInt(minReserve);
    const budget = BigInt(maxBudget);
    if (reserve <= 0n || budget < reserve) {
      throw new Error("Invalid bounds for next procurement round");
    }
    this.round += 1n;
    this.phase = AuctionPhase.OPEN;
    this.bidCount = 0n;
    this.minReserve = reserve;
    this.maxBudget = budget;
    this.auditorPk = auditorPkHex;
    this.winningBid = 0n;
    this.winningCommitment = "0x" + "00".repeat(32);
    this.winnerNullifier = "0x" + "00".repeat(32);
    this.auditReceipt = "0x" + "00".repeat(32);
  }

  /**
   * Returns a JSON-serializable snapshot containing strictly the public Midnight
   * ledger fields (never off-chain witnesses, keys, salts, or unrevealed bids).
   */
  exportPublicLedgerSnapshot() {
    return {
      contractAddrHex: this.contractAddrHex,
      round: this.round.toString(),
      phase: this.phase,
      bidCount: this.bidCount.toString(),
      minReserve: this.minReserve.toString(),
      maxBudget: this.maxBudget.toString(),
      adminPk: this.adminPk,
      auditorPk: this.auditorPk,
      winningBid: this.winningBid.toString(),
      winningCommitment: this.winningCommitment,
      winnerNullifier: this.winnerNullifier,
      auditReceipt: this.auditReceipt,
      commitments: Array.from(this.commitments.entries()),
      proofLog: this.proofLog.map((entry) => ({
        ...entry,
        disclosed: { ...entry.disclosed },
        keptPrivate: [...entry.keptPrivate],
      })),
    };
  }
}

/**
 * Recomputes the selective-compliance audit receipt and compares it against the
 * expected on-chain digest. Rejects malformed inputs instead of silently passing.
 */
export function verifyAuditReceipt({
  contractAddrHex,
  round,
  winningCommitmentHex,
  auditorPkHex,
  winningBid,
  expectedReceiptHex,
}) {
  const hex32 = /^0x[0-9a-fA-F]{64}$/;
  if (
    !hex32.test(String(contractAddrHex || "")) ||
    !hex32.test(String(winningCommitmentHex || "")) ||
    !hex32.test(String(auditorPkHex || "")) ||
    !hex32.test(String(expectedReceiptHex || ""))
  ) {
    return { valid: false, computedReceipt: null };
  }
  try {
    const computedReceipt = deriveAuditReceipt(
      contractAddrHex,
      round,
      winningCommitmentHex,
      auditorPkHex,
      winningBid
    );
    return {
      valid: computedReceipt.toLowerCase() === expectedReceiptHex.toLowerCase(),
      computedReceipt,
    };
  } catch {
    return { valid: false, computedReceipt: null };
  }
}

/**
 * Asserts that none of the supplied private witness values (secret keys, salts,
 * or unrevealed losing bid amounts) appear in the serialized public ledger.
 */
export function verifyDualLedgerPrivacyInvariant(snapshot, forbiddenPrivateSecrets) {
  const serialized = JSON.stringify(snapshot).toLowerCase();
  const leaked = [];
  for (const secret of forbiddenPrivateSecrets) {
    const needle = String(secret ?? "").trim().toLowerCase();
    if (needle && serialized.includes(needle)) {
      leaked.push(String(secret));
    }
  }
  return { ok: leaked.length === 0, leaked };
}
