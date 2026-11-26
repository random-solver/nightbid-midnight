import type * as __compactRuntime from '@midnight-ntwrk/compact-runtime';

export enum AuctionPhase { OPEN = 0, REVEAL = 1, SETTLED = 2 }

export type Witnesses<PS> = {
  localSecretKey(context: __compactRuntime.WitnessContext<Ledger, PS>): [PS, Uint8Array];
  privateBidAmount(context: __compactRuntime.WitnessContext<Ledger, PS>): [PS, bigint];
  privateBidSalt(context: __compactRuntime.WitnessContext<Ledger, PS>): [PS, Uint8Array];
}

export type ImpureCircuits<PS> = {
  submitSealedBid(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  openRevealPhase(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  revealBid(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  finalizeAndIssueAuditReceipt(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  startNextRound(context: __compactRuntime.CircuitContext<PS>,
                 nextMinReserve_0: bigint,
                 nextMaxBudget_0: bigint,
                 nextAuditorPk_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
}

export type ProvableCircuits<PS> = {
  submitSealedBid(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  openRevealPhase(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  revealBid(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  finalizeAndIssueAuditReceipt(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  startNextRound(context: __compactRuntime.CircuitContext<PS>,
                 nextMinReserve_0: bigint,
                 nextMaxBudget_0: bigint,
                 nextAuditorPk_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
}

export type PureCircuits = {
}

export type Circuits<PS> = {
  submitSealedBid(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  openRevealPhase(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  revealBid(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  finalizeAndIssueAuditReceipt(context: __compactRuntime.CircuitContext<PS>): Promise<__compactRuntime.CircuitResults<PS, []>>;
  startNextRound(context: __compactRuntime.CircuitContext<PS>,
                 nextMinReserve_0: bigint,
                 nextMaxBudget_0: bigint,
                 nextAuditorPk_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
}

export type Ledger = {
  readonly phase: AuctionPhase;
  readonly round: bigint;
  readonly bidCount: bigint;
  readonly minReserve: bigint;
  readonly maxBudget: bigint;
  readonly adminPk: Uint8Array;
  readonly auditorPk: Uint8Array;
  readonly winningBid: bigint;
  readonly winningCommitment: Uint8Array;
  readonly winnerNullifier: Uint8Array;
  readonly auditReceipt: Uint8Array;
  commitments: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: Uint8Array): boolean;
    lookup(key_0: Uint8Array): Uint8Array;
    [Symbol.iterator](): Iterator<[Uint8Array, Uint8Array]>
  };
}

export declare class Contract<PS = any, W extends Witnesses<PS> = Witnesses<PS>> {
  witnesses: W;
  circuits: Circuits<PS>;
  impureCircuits: ImpureCircuits<PS>;
  provableCircuits: ProvableCircuits<PS>;
  constructor(witnesses: W);
  initialState(context: __compactRuntime.ConstructorContext<PS>,
               initialMinReserve_0: bigint,
               initialMaxBudget_0: bigint,
               initialAuditorPk_0: Uint8Array): Promise<__compactRuntime.ConstructorResult<PS>>;
}

export declare function ledger(state: __compactRuntime.StateValue | __compactRuntime.ChargedState): Ledger;
export declare const pureCircuits: PureCircuits;
export declare const expectedVk: Record<string, string>;
export declare const circuitSignatures: __compactRuntime.CircuitSignatures;
export declare const declaredInterfaces: __compactRuntime.DeclaredInterfaces;
