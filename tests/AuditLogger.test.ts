import { describe, it, expect, beforeEach } from "vitest";
import { Cl, ClarityValue, uintCV, buffCV, boolCV, stringAsciiCV, listCV, someCV, noneCV } from "@stacks/transactions";

interface Audit {
  txId: bigint;
  batchId: bigint;
  auditor: string;
  result: boolean;
  details: string;
  timestamp: bigint;
  hashStored: Uint8Array;
  hashProvided: Uint8Array;
}

interface AuditSummary {
  totalAudits: bigint;
  lastAuditTimestamp: bigint;
  storageSet: boolean;
  merkleSet: boolean;
  registrySet: boolean;
}

class AuditLoggerMock {
  state = {
    nextAuditId: 0n,
    storageContract: null as string | null,
    merkleContract: null as string | null,
    userRegistryContract: null as string | null,
    audits: new Map<number, Audit>(),
    auditByTx: new Map<number, number>(),
    blockHeight: 100n,
    caller: "ST1TEST",
    registeredUsers: new Set<string>(["ST1TEST"]),
    storedHashes: new Map<number, Uint8Array>(),
  };

  reset() {
    this.state = {
      nextAuditId: 0n,
      storageContract: null,
      merkleContract: null,
      userRegistryContract: null,
      audits: new Map(),
      auditByTx: new Map(),
      blockHeight: 100n,
      caller: "ST1TEST",
      registeredUsers: new Set(["ST1TEST"]),
      storedHashes: new Map(),
    };
  }

  setStorageContract(contract: string): { ok: boolean; value: boolean } {
    if (this.state.caller !== "ST1TEST") return { ok: false, value: false };
    if (this.state.storageContract !== null) return { ok: false, value: false };
    this.state.storageContract = contract;
    return { ok: true, value: true };
  }

  setMerkleContract(contract: string): { ok: boolean; value: boolean } {
    if (this.state.caller !== "ST1TEST") return { ok: false, value: false };
    if (this.state.merkleContract !== null) return { ok: false, value: false };
    this.state.merkleContract = contract;
    return { ok: true, value: true };
  }

  setUserRegistryContract(contract: string): { ok: boolean; value: boolean } {
    if (this.state.caller !== "ST1TEST") return { ok: false, value: false };
    if (this.state.userRegistryContract !== null) return { ok: false, value: false };
    this.state.userRegistryContract = contract;
    return { ok: true, value: true };
  }

  logAudit(
    txId: bigint,
    batchId: bigint,
    result: boolean,
    details: string,
    hashProvided: Uint8Array,
    proof: Uint8Array[]
  ): { ok: boolean; value: number } {
    if (!this.state.storageContract || !this.state.merkleContract || !this.state.userRegistryContract)
      return { ok: false, value: 108 };
    if (!this.state.registeredUsers.has(this.state.caller)) return { ok: false, value: 110 };
    if (txId <= 0n) return { ok: false, value: 101 };
    if (this.state.auditByTx.has(Number(txId))) return { ok: false, value: 111 };
    if (details.length > 256) return { ok: false, value: 112 };

    const storedHash = this.state.storedHashes.get(Number(txId));
    if (!storedHash || !this.uint8ArrayEqual(storedHash, hashProvided)) return { ok: false, value: 102 };

    const auditId = Number(this.state.nextAuditId);
    this.state.audits.set(auditId, {
      txId,
      batchId,
      auditor: this.state.caller,
      result,
      details,
      timestamp: this.state.blockHeight,
      hashStored: storedHash,
      hashProvided,
    });
    this.state.auditByTx.set(Number(txId), auditId);
    this.state.nextAuditId++;
    return { ok: true, value: auditId };
  }

  performQuickAudit(txId: bigint, expectedHash: Uint8Array): { ok: boolean; value: boolean } {
    if (!this.state.storageContract || !this.state.userRegistryContract) return { ok: false, value: false };
    if (txId <= 0n) return { ok: false, value: false };
    if (this.state.auditByTx.has(Number(txId))) return { ok: false, value: false };

    const storedHash = this.state.storedHashes.get(Number(txId));
    if (!storedHash) return { ok: false, value: false };
    const result = this.uint8ArrayEqual(storedHash, expectedHash);
    const details = result ? "Hash match - no tampering" : "Hash mismatch - possible AI tampering";

    const auditId = Number(this.state.nextAuditId);
    this.state.audits.set(auditId, {
      txId,
      batchId: 0n,
      auditor: this.state.caller,
      result,
      details,
      timestamp: this.state.blockHeight,
      hashStored: storedHash,
      hashProvided: expectedHash,
    });
    this.state.auditByTx.set(Number(txId), auditId);
    this.state.nextAuditId++;
    return { ok: true, value: result };
  }

  getAudit(auditId: number): Audit | null {
    return this.state.audits.get(auditId) ?? null;
  }

  getAuditSummary(): AuditSummary {
    const lastAudit = this.state.audits.get(Number(this.state.nextAuditId) - 1);
    return {
      totalAudits: this.state.nextAuditId,
      lastAuditTimestamp: lastAudit?.timestamp ?? 0n,
      storageSet: this.state.storageContract !== null,
      merkleSet: this.state.merkleContract !== null,
      registrySet: this.state.userRegistryContract !== null,
    };
  }

  private uint8ArrayEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    return a.every((val, i) => val === b[i]);
  }

  // Mock external contract responses
  mockStorageGet(txId: number, hash: Uint8Array) {
    this.state.storedHashes.set(txId, hash);
  }

  mockUserRegistry(isRegistered: boolean) {
    if (!isRegistered) this.state.registeredUsers.delete(this.state.caller);
    else this.state.registeredUsers.add(this.state.caller);
  }
}

describe("AuditLogger", () => {
  let mock: AuditLoggerMock;

  beforeEach(() => {
    mock = new AuditLoggerMock();
    mock.reset();
    mock.setStorageContract("ST2STORAGE");
    mock.setMerkleContract("ST2MERKLE");
    mock.setUserRegistryContract("ST2REGISTRY");
  });

  it("successfully logs a full audit with proof", () => {
    mock.mockStorageGet(1, Buffer.from("deadbeefdeadbeefdeadbeefdeadbeef", "hex"));
    const hash = Buffer.from("deadbeefdeadbeefdeadbeefdeadbeef", "hex");
    const result = mock.logAudit(
      1n,
      5n,
      true,
      "Full audit with merkle proof",
      hash,
      []
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);

    const audit = mock.getAudit(0);
    expect(audit?.txId).toBe(1n);
    expect(audit?.result).toBe(true);
    expect(audit?.details).toBe("Full audit with merkle proof");
    expect(mock.state.auditByTx.get(1)).toBe(0);
  });

  it("performs quick audit and detects match", () => {
    mock.mockStorageGet(2, Buffer.from("cafebabe000000000000000000000000", "hex"));
    const result = mock.performQuickAudit(
      2n,
      Buffer.from("cafebabe000000000000000000000000", "hex")
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);

    const audit = mock.getAudit(0);
    expect(audit?.result).toBe(true);
    expect(audit?.details).toContain("no tampering");
  });

  it("performs quick audit and detects tampering", () => {
    mock.mockStorageGet(3, Buffer.from("11111111111111111111111111111111", "hex"));
    const result = mock.performQuickAudit(
      3n,
      Buffer.from("22222222222222222222222222222222", "hex")
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(false);

    const audit = mock.getAudit(0);
    expect(audit?.result).toBe(false);
    expect(audit?.details).toContain("AI tampering");
  });

  it("rejects audit if user not registered", () => {
    mock.mockUserRegistry(false);
    mock.mockStorageGet(4, Buffer.from("abcabcabcabcabcabcabcabcabcabcab", "hex"));
    const result = mock.logAudit(
      4n,
      1n,
      true,
      "Should fail",
      Buffer.from("abcabcabcabcabcabcabcabcabcabcab", "hex"),
      []
    );
    expect(result.ok).toBe(false);
  });

  it("rejects duplicate audit for same tx-id", () => {
    mock.mockStorageGet(5, Buffer.from("feedfeedfeedfeedfeedfeedfeedfeed", "hex"));
    mock.logAudit(
      5n,
      1n,
      true,
      "First",
      Buffer.from("feedfeedfeedfeedfeedfeedfeedfeed", "hex"),
      []
    );
    const result = mock.logAudit(
      5n,
      1n,
      false,
      "Second",
      Buffer.from("feedfeedfeedfeedfeedfeedfeedfeed", "hex"),
      []
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(111);
  });

  it("returns correct audit summary", () => {
    mock.mockStorageGet(6, Buffer.from("hashhashhashhashhashhashhashhash", "hex"));
    mock.performQuickAudit(6n, Buffer.from("hashhashhashhashhashhashhashhash", "hex"));
    const summary = mock.getAuditSummary();
    expect(summary.totalAudits).toBe(1n);
    expect(summary.storageSet).toBe(true);
    expect(summary.merkleSet).toBe(true);
    expect(summary.registrySet).toBe(true);
  });

  it("prevents setting contracts twice", () => {
    const result = mock.setStorageContract("ST3NEW");
    expect(result.ok).toBe(false);
  });

  it("validates hash and tx-id", () => {
    const result1 = mock.performQuickAudit(0n, Buffer.alloc(32));
    expect(result1.ok).toBe(false);

    const result2 = mock.performQuickAudit(1n, Buffer.alloc(31));
    expect(result2.ok).toBe(false);
  });
});