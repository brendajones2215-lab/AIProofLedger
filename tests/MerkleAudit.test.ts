import { describe, it, expect, beforeEach } from "vitest";
import { Cl } from "@stacks/transactions";
import { createHash } from "crypto";

const ERR_NOT_AUTHORIZED = 100;
const ERR_INVALID_HASH = 101;
const ERR_INVALID_PROOF = 102;
const ERR_BATCH_NOT_FOUND = 103;
const ERR_INVALID_BATCH_SIZE = 104;
const ERR_INVALID_MERKLE_ROOT = 105;
const ERR_AUDIT_IN_PROGRESS = 106;
const ERR_INVALID_TIMESTAMP = 107;
const ERR_INVALID_AUDITOR = 108;
const ERR_BATCH_ALREADY_EXISTS = 109;
const ERR_INVALID_INDEX = 110;
const ERR_AUDIT_NOT_FOUND = 111;
const ERR_INVALID_STATUS = 112;

interface Batch {
  merkleRoot: Buffer;
  timestamp: number;
  size: number;
  creator: string;
  status: string;
}

interface Audit {
  batchId: number;
  auditor: string;
  timestamp: number;
  result: boolean;
  details: string;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class UserRegistryMock {
  private registeredUsers: Set<string> = new Set(["ST1TEST"]);

  isRegistered(principal: string): Result<boolean> {
    return { ok: true, value: this.registeredUsers.has(principal) };
  }

  registerUser(principal: string): void {
    this.registeredUsers.add(principal);
  }
}

class MerkleAuditMock {
  private state: {
    batchCounter: number;
    maxBatchSize: number;
    auditTimeout: number;
    batches: Map<number, Batch>;
    batchHashes: Map<string, Buffer>;
    audits: Map<number, Audit>;
  } = {
    batchCounter: 0,
    maxBatchSize: 100,
    auditTimeout: 144,
    batches: new Map(),
    batchHashes: new Map(),
    audits: new Map(),
  };
  private blockHeight: number = 0;
  private caller: string = "ST1TEST";
  private userRegistry: UserRegistryMock;

  constructor(userRegistry: UserRegistryMock) {
    this.userRegistry = userRegistry;
    this.reset();
  }

  reset(): void {
    this.state = {
      batchCounter: 0,
      maxBatchSize: 100,
      auditTimeout: 144,
      batches: new Map(),
      batchHashes: new Map(),
      audits: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
  }

  private sha256(data: Buffer): Buffer {
    return createHash("sha256").update(data).digest();
  }

  private hashPair(left: Buffer, right: Buffer): Buffer {
    return this.sha256(Buffer.concat([left, right]));
  }

  createBatch(hashes: Buffer[]): Result<number> {
    if (hashes.length === 0 || hashes.length > this.state.maxBatchSize) {
      return { ok: false, value: ERR_INVALID_BATCH_SIZE };
    }
    if (this.state.batches.has(this.state.batchCounter)) {
      return { ok: false, value: ERR_BATCH_ALREADY_EXISTS };
    }
    for (const hash of hashes) {
      if (hash.length !== 32) {
        return { ok: false, value: ERR_INVALID_HASH };
      }
    }

    const batchId = this.state.batchCounter;
    let merkleRoot: Buffer = Buffer.from(hashes[0]);
    for (let i = 1; i < hashes.length; i++) {
      merkleRoot = this.hashPair(merkleRoot, hashes[i]);
    }

    this.state.batches.set(batchId, {
      merkleRoot,
      timestamp: this.blockHeight,
      size: hashes.length,
      creator: this.caller,
      status: "active",
    });

    hashes.forEach((hash, index) => {
      this.state.batchHashes.set(`${batchId}:${index}`, hash);
    });

    this.state.batchCounter++;
    return { ok: true, value: batchId };
  }

  getBatch(batchId: number): Batch | null {
    return this.state.batches.get(batchId) || null;
  }

  getBatchHash(batchId: number, index: number): Buffer | null {
    return this.state.batchHashes.get(`${batchId}:${index}`) || null;
  }

  getAudit(auditId: number): Audit | null {
    return this.state.audits.get(auditId) || null;
  }

  verifyTransaction(batchId: number, index: number, hash: Buffer, proof: Buffer[]): Result<boolean> {
    const batch = this.state.batches.get(batchId);
    if (!batch) return { ok: false, value: false };
    if (index >= batch.size) return { ok: false, value: false };
    if (hash.length !== 32) return { ok: false, value: false };
    if (batch.status !== "active") return { ok: false, value: false };

    let computedRoot: Buffer = Buffer.from(hash);
    for (const proofHash of proof) {
      computedRoot = this.hashPair(computedRoot, proofHash);
    }

    if (!computedRoot.equals(batch.merkleRoot)) {
      return { ok: false, value: false };
    }
    return { ok: true, value: true };
  }

  startAudit(batchId: number): Result<number> {
    const batch = this.state.batches.get(batchId);
    if (!batch) return { ok: false, value: ERR_BATCH_NOT_FOUND };
    if (batch.status !== "active") return { ok: false, value: ERR_AUDIT_IN_PROGRESS };
    if (!this.userRegistry.isRegistered(this.caller).value) {
      return { ok: false, value: ERR_INVALID_AUDITOR };
    }

    const auditId = batchId + this.state.batchCounter;
    this.state.batches.set(batchId, { ...batch, status: "auditing" });
    this.state.audits.set(auditId, {
      batchId,
      auditor: this.caller,
      timestamp: this.blockHeight,
      result: false,
      details: "Audit started",
    });
    return { ok: true, value: auditId };
  }

  completeAudit(auditId: number, result: boolean, details: string): Result<boolean> {
    const audit = this.state.audits.get(auditId);
    if (!audit) return { ok: false, value: false };
    const batch = this.state.batches.get(audit.batchId);
    if (!batch) return { ok: false, value: false };
    if (audit.auditor !== this.caller) return { ok: false, value: false };
    if (batch.status !== "auditing") return { ok: false, value: false };
    if (details.length > 256) return { ok: false, value: false };

    this.state.audits.set(auditId, {
      ...audit,
      result,
      details,
      timestamp: this.blockHeight,
    });
    this.state.batches.set(audit.batchId, {
      ...batch,
      status: result ? "verified" : "failed",
    });
    return { ok: true, value: true };
  }

  setMaxBatchSize(newSize: number): Result<boolean> {
    if (this.caller !== "ST1TEST") return { ok: false, value: false };
    if (newSize === 0 || newSize > 1000) return { ok: false, value: false };
    this.state.maxBatchSize = newSize;
    return { ok: true, value: true };
  }

  setAuditTimeout(newTimeout: number): Result<boolean> {
    if (this.caller !== "ST1TEST") return { ok: false, value: false };
    if (newTimeout === 0) return { ok: false, value: false };
    this.state.auditTimeout = newTimeout;
    return { ok: true, value: true };
  }

  getBatchCounter(): Result<number> {
    return { ok: true, value: this.state.batchCounter };
  }

  setCaller(caller: string): void {
    this.caller = caller;
  }

  setBlockHeight(height: number): void {
    this.blockHeight = height;
  }
}

describe("MerkleAudit", () => {
  let userRegistry: UserRegistryMock;
  let contract: MerkleAuditMock;

  beforeEach(() => {
    userRegistry = new UserRegistryMock();
    contract = new MerkleAuditMock(userRegistry);
    contract.reset();
  });

  it("creates a batch successfully", () => {
    const hashes = [Buffer.alloc(32, 1), Buffer.alloc(32, 2)];
    const result = contract.createBatch(hashes);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);

    const batch = contract.getBatch(0);
    expect(batch).not.toBeNull();
    expect(batch?.size).toBe(2);
    expect(batch?.creator).toBe("ST1TEST");
    expect(batch?.status).toBe("active");
    expect(contract.getBatchHash(0, 0)).toEqual(hashes[0]);
    expect(contract.getBatchHash(0, 1)).toEqual(hashes[1]);
  });

  it("rejects batch with invalid hash length", () => {
    const hashes = [Buffer.alloc(31), Buffer.alloc(32)];
    const result = contract.createBatch(hashes);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH);
  });

  it("rejects batch with size exceeding max", () => {
    const hashes = Array(101).fill(Buffer.alloc(32));
    const result = contract.createBatch(hashes);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_BATCH_SIZE);
  });

  it("rejects duplicate batch creation", () => {
    const hashes = [Buffer.alloc(32, 1)];
    contract.createBatch(hashes);
    contract.state.batchCounter = 0;
    const result = contract.createBatch(hashes);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_BATCH_ALREADY_EXISTS);
  });

  it("verifies transaction successfully", () => {
    const hashes = [Buffer.alloc(32, 1), Buffer.alloc(32, 2)];
    contract.createBatch(hashes);
    const proof = [hashes[1]];
    const result = contract.verifyTransaction(0, 0, hashes[0], proof);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
  });

  it("rejects verification with invalid batch", () => {
    const result = contract.verifyTransaction(99, 0, Buffer.alloc(32), []);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects verification with invalid index", () => {
    contract.createBatch([Buffer.alloc(32)]);
    const result = contract.verifyTransaction(0, 1, Buffer.alloc(32), []);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects verification with invalid hash", () => {
    contract.createBatch([Buffer.alloc(32)]);
    const result = contract.verifyTransaction(0, 0, Buffer.alloc(31), []);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects verification with invalid status", () => {
    contract.createBatch([Buffer.alloc(32)]);
    contract.startAudit(0);
    const result = contract.verifyTransaction(0, 0, Buffer.alloc(32), []);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("starts audit successfully", () => {
    contract.createBatch([Buffer.alloc(32)]);
    const result = contract.startAudit(0);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(1);
    const audit = contract.getAudit(1);
    expect(audit).not.toBeNull();
    expect(audit?.batchId).toBe(0);
    expect(audit?.auditor).toBe("ST1TEST");
    expect(audit?.details).toBe("Audit started");
  });

  it("rejects audit for non-existent batch", () => {
    const result = contract.startAudit(99);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_BATCH_NOT_FOUND);
  });

  it("rejects audit by unregistered user", () => {
    contract.createBatch([Buffer.alloc(32)]);
    contract.setCaller("ST2FAKE");
    const result = contract.startAudit(0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_AUDITOR);
  });

  it("completes audit successfully", () => {
    contract.createBatch([Buffer.alloc(32)]);
    contract.startAudit(0);
    const result = contract.completeAudit(1, true, "Verified successfully");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const audit = contract.getAudit(1);
    expect(audit?.result).toBe(true);
    expect(audit?.details).toBe("Verified successfully");
    const batch = contract.getBatch(0);
    expect(batch?.status).toBe("verified");
  });

  it("rejects audit completion by non-auditor", () => {
    contract.createBatch([Buffer.alloc(32)]);
    contract.startAudit(0);
    contract.setCaller("ST2FAKE");
    const result = contract.completeAudit(1, true, "Invalid");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects audit completion for non-existent audit", () => {
    const result = contract.completeAudit(99, true, "Invalid");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("sets max batch size successfully", () => {
    const result = contract.setMaxBatchSize(50);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.maxBatchSize).toBe(50);
  });

  it("rejects max batch size change by unauthorized caller", () => {
    contract.setCaller("ST2FAKE");
    const result = contract.setMaxBatchSize(50);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("sets audit timeout successfully", () => {
    const result = contract.setAuditTimeout(200);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.auditTimeout).toBe(200);
  });

  it("rejects invalid audit timeout", () => {
    const result = contract.setAuditTimeout(0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("returns correct batch counter", () => {
    contract.createBatch([Buffer.alloc(32)]);
    contract.createBatch([Buffer.alloc(32)]);
    const result = contract.getBatchCounter();
    expect(result.ok).toBe(true);
    expect(result.value).toBe(2);
  });
});