// tests/TransactionStorage.test.ts
import { describe, it, expect, beforeEach } from "vitest";
import { buffCV, uintCV, stringUtf8CV } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 100;
const ERR_TRANSACTION_NOT_FOUND = 101;
const ERR_INVALID_HASH = 102;
const ERR_INVALID_METADATA = 103;
const ERR_MAX_TRANSACTIONS_EXCEEDED = 106;
const ERR_INVALID_OWNER = 107;
const ERR_INVALID_BATCH_SIZE = 108;
const ERR_BATCH_NOT_FOUND = 109;
const ERR_INVALID_PROOF = 110;

interface Transaction {
  hash: Buffer;
  owner: string;
  timestamp: number;
  metadata: string;
  batchId: number;
  immutable: boolean;
}

interface Batch {
  rootHash: Buffer;
  transactionCount: number;
  createdAt: number;
  finalized: boolean;
}

interface Result<T> {
  ok: boolean;
  value: T | number;
}

class TransactionStorageMock {
  state: {
    nextTransactionId: number;
    nextBatchId: number;
    maxTransactionsPerBatch: number;
    maxTotalTransactions: number;
    contractOwner: string;
    paused: boolean;
    transactions: Map<number, Transaction>;
    transactionHashes: Map<string, number>;
    batches: Map<number, Batch>;
    batchTransactions: Map<string, number>;
  } = {
    nextTransactionId: 0,
    nextBatchId: 0,
    maxTransactionsPerBatch: 100,
    maxTotalTransactions: 1000000,
    contractOwner: "ST1OWNER",
    paused: false,
    transactions: new Map(),
    transactionHashes: new Map(),
    batches: new Map(),
    batchTransactions: new Map(),
  };

  blockHeight: number = 100;
  caller: string = "ST1USER";

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextTransactionId: 0,
      nextBatchId: 0,
      maxTransactionsPerBatch: 100,
      maxTotalTransactions: 1000000,
      contractOwner: "ST1OWNER",
      paused: false,
      transactions: new Map(),
      transactionHashes: new Map(),
      batches: new Map(),
      batchTransactions: new Map(),
    };
    this.blockHeight = 100;
    this.caller = "ST1USER";
  }

  isPaused(): Result<boolean> {
    return { ok: true, value: this.state.paused };
  }

  setPaused(newState: boolean): Result<boolean> {
    if (this.caller !== this.state.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.paused = newState;
    return { ok: true, value: true };
  }

  transferOwnership(newOwner: string): Result<boolean> {
    if (this.caller !== this.state.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.contractOwner = newOwner;
    return { ok: true, value: true };
  }

  setMaxTransactionsPerBatch(newMax: number): Result<boolean> {
    if (this.caller !== this.state.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newMax === 0 || newMax > 500) return { ok: false, value: ERR_INVALID_BATCH_SIZE };
    this.state.maxTransactionsPerBatch = newMax;
    return { ok: true, value: true };
  }

  setMaxTotalTransactions(newMax: number): Result<boolean> {
    if (this.caller !== this.state.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newMax <= this.state.nextTransactionId) return { ok: false, value: ERR_INVALID_BATCH_SIZE };
    this.state.maxTotalTransactions = newMax;
    return { ok: true, value: true };
  }

  storeTransaction(hash: Buffer, metadata: string): Result<number> {
    if (this.state.paused) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (this.state.nextTransactionId >= this.state.maxTotalTransactions)
      return { ok: false, value: ERR_MAX_TRANSACTIONS_EXCEEDED };
    if (hash.length !== 32) return { ok: false, value: ERR_INVALID_HASH };
    if (metadata.length > 256) return { ok: false, value: ERR_INVALID_METADATA };
    const hashKey = hash.toString("hex");
    if (this.state.transactionHashes.has(hashKey)) return { ok: false, value: ERR_INVALID_HASH };

    const txId = this.state.nextTransactionId;
    const tx: Transaction = {
      hash,
      owner: this.caller,
      timestamp: this.blockHeight,
      metadata,
      batchId: 0,
      immutable: false,
    };
    this.state.transactions.set(txId, tx);
    this.state.transactionHashes.set(hashKey, txId);
    this.state.nextTransactionId++;
    return { ok: true, value: txId };
  }

  storeTransactionInBatch(hash: Buffer, metadata: string, batchId: number): Result<number> {
    if (this.state.paused) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const batch = this.state.batches.get(batchId);
    if (!batch) return { ok: false, value: ERR_BATCH_NOT_FOUND };
    if (batch.finalized) return { ok: false, value: 105 };
    if (batch.transactionCount >= this.state.maxTransactionsPerBatch)
      return { ok: false, value: ERR_INVALID_BATCH_SIZE };
    if (hash.length !== 32) return { ok: false, value: ERR_INVALID_HASH };
    if (metadata.length > 256) return { ok: false, value: ERR_INVALID_METADATA };
    const hashKey = hash.toString("hex");
    if (this.state.transactionHashes.has(hashKey)) return { ok: false, value: ERR_INVALID_HASH };

    const txId = this.state.nextTransactionId;
    const tx: Transaction = {
      hash,
      owner: this.caller,
      timestamp: this.blockHeight,
      metadata,
      batchId,
      immutable: false,
    };
    this.state.transactions.set(txId, tx);
    this.state.transactionHashes.set(hashKey, txId);
    const batchKey = `${batchId}-${batch.transactionCount}`;
    this.state.batchTransactions.set(batchKey, txId);
    this.state.batches.set(batchId, { ...batch, transactionCount: batch.transactionCount + 1 });
    this.state.nextTransactionId++;
    return { ok: true, value: txId };
  }

  createBatch(): Result<number> {
    if (this.state.paused) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const batchId = this.state.nextBatchId;
    this.state.batches.set(batchId, {
      rootHash: Buffer.alloc(32),
      transactionCount: 0,
      createdAt: this.blockHeight,
      finalized: false,
    });
    this.state.nextBatchId++;
    return { ok: true, value: batchId };
  }

  finalizeBatch(batchId: number, rootHash: Buffer): Result<boolean> {
    if (this.state.paused) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const batch = this.state.batches.get(batchId);
    if (!batch) return { ok: false, value: ERR_BATCH_NOT_FOUND };
    if (batch.finalized) return { ok: false, value: 105 };
    if (rootHash.length !== 32) return { ok: false, value: ERR_INVALID_HASH };
    this.state.batches.set(batchId, { ...batch, rootHash, finalized: true });
    return { ok: true, value: true };
  }

  markTransactionImmutable(txId: number): Result<boolean> {
    const tx = this.state.transactions.get(txId);
    if (!tx) return { ok: false, value: ERR_TRANSACTION_NOT_FOUND };
    if (tx.owner !== this.caller) return { ok: false, value: ERR_INVALID_OWNER };
    if (tx.immutable) return { ok: false, value: 105 };
    this.state.transactions.set(txId, { ...tx, immutable: true });
    return { ok: true, value: true };
  }

  verifyTransactionInBatch(txId: number, batchId: number, expectedIndex: number): Result<boolean> {
    const tx = this.state.transactions.get(txId);
    if (!tx) return { ok: false, value: ERR_TRANSACTION_NOT_FOUND };
    const batch = this.state.batches.get(batchId);
    if (!batch) return { ok: false, value: ERR_BATCH_NOT_FOUND };
    if (!batch.finalized) return { ok: false, value: 105 };
    if (tx.batchId !== batchId) return { ok: false, value: ERR_INVALID_PROOF };
    const batchKey = `${batchId}-${expectedIndex}`;
    const mappedId = this.state.batchTransactions.get(batchKey);
    if (mappedId === undefined) return { ok: false, value: ERR_INVALID_PROOF };
    if (mappedId !== txId) return { ok: false, value: ERR_INVALID_PROOF };
    return { ok: true, value: true };
  }

  getTransaction(id: number): Transaction | null {
    return this.state.transactions.get(id) || null;
  }

  getNextTransactionId(): number {
    return this.state.nextTransactionId;
  }

  getNextBatchId(): number {
    return this.state.nextBatchId;
  }
}

describe("TransactionStorage", () => {
  let storage: TransactionStorageMock;

  beforeEach(() => {
    storage = new TransactionStorageMock();
    storage.reset();
    storage.caller = "ST1USER";
  });

  it("stores a standalone transaction successfully", () => {
    const hash = Buffer.from("a".repeat(64), "hex");
    const result = storage.storeTransaction(hash, "payment:100");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);

    const tx = storage.getTransaction(0);
    expect(tx?.hash.toString("hex")).toBe(hash.toString("hex"));
    expect(tx?.owner).toBe("ST1USER");
    expect(tx?.metadata).toBe("payment:100");
    expect(tx?.immutable).toBe(false);
  });

  it("prevents duplicate hash storage", () => {
    const hash = Buffer.from("b".repeat(64), "hex");
    storage.storeTransaction(hash, "first");
    const result = storage.storeTransaction(hash, "second");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH);
  });

  it("creates and finalizes a batch", () => {
    const create = storage.createBatch();
    expect(create.ok).toBe(true);
    expect(create.value).toBe(0);

    const finalize = storage.finalizeBatch(0, Buffer.from("c".repeat(64), "hex"));
    expect(finalize.ok).toBe(true);

    const batch = storage.state.batches.get(0);
    expect(batch?.finalized).toBe(true);
  });

  it("stores transactions in a batch with index mapping", () => {
    storage.createBatch();
    const hash1 = Buffer.from("d".repeat(64), "hex");
    const hash2 = Buffer.from("e".repeat(64), "hex");

    const tx1 = storage.storeTransactionInBatch(hash1, "tx1", 0);
    const tx2 = storage.storeTransactionInBatch(hash2, "tx2", 0);

    expect(tx1.ok).toBe(true);
    expect(tx2.ok).toBe(true);

    const batch = storage.state.batches.get(0);
    expect(batch?.transactionCount).toBe(2);
  });

  it("marks transaction as immutable", () => {
    const hash = Buffer.from("a".repeat(64), "hex");
    const tx = storage.storeTransaction(hash, "lock");
    const mark = storage.markTransactionImmutable(tx.value as number);
    expect(mark.ok).toBe(true);

    const updated = storage.getTransaction(tx.value as number);
    expect(updated?.immutable).toBe(true);
  });

  it("pauses and unpauses contract", () => {
    storage.caller = "ST1OWNER";
    storage.setPaused(true);
    expect(storage.state.paused).toBe(true);

    storage.caller = "ST1USER";
    const result = storage.storeTransaction(Buffer.from("a".repeat(64), "hex"), "fail");
    expect(result.ok).toBe(false);
  });

  it("enforces max transactions per batch", () => {
    storage.caller = "ST1OWNER";
    storage.setMaxTransactionsPerBatch(1);
    storage.caller = "ST1USER";

    storage.createBatch();
    storage.storeTransactionInBatch(Buffer.from("a".repeat(64), "hex"), "one", 0);
    const result = storage.storeTransactionInBatch(Buffer.from("a".repeat(64), "hex"), "two", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_BATCH_SIZE);
  });

  it("enforces total transaction limit", () => {
    storage.caller = "ST1OWNER";
    storage.setMaxTotalTransactions(1);
    storage.caller = "ST1USER";

    storage.storeTransaction(Buffer.from("a".repeat(64), "hex"), "only");
    const result = storage.storeTransaction(Buffer.from("a".repeat(64), "hex"), "overflow");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_TRANSACTIONS_EXCEEDED);
  });

  it("rejects invalid hash length", () => {
    const result = storage.storeTransaction(Buffer.from("short"), "invalid");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH);
  });

  it("rejects metadata over 256 chars", () => {
    const long = "x".repeat(257);
    const result = storage.storeTransaction(Buffer.from("a".repeat(64), "hex"), long);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_METADATA);
  });
});