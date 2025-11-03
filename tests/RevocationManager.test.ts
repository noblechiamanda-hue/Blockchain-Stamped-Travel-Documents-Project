import { describe, it, expect, beforeEach } from "vitest";
import { stringAsciiCV, uintCV, principalCV, listCV, noneCV, someCV } from "@stacks/transactions";

const ERR_UNAUTHORIZED = 400;
const ERR_DOC_NOT_FOUND = 401;
const ERR_ALREADY_REVOKED = 402;
const ERR_INVALID_REASON = 403;
const ERR_INVALID_DOC_ID = 404;
const ERR_REVOKER_NOT_ISSUER = 405;
const ERR_BATCH_EMPTY = 406;
const ERR_BATCH_FAIL = 407;
const ERR_ROLE_NOT_SET = 408;
const ERR_MAX_REASONS = 409;

interface Revocation {
  docId: number;
  reason: string;
  revocationTime: number;
  revoker: string;
  status: boolean;
}

interface RevocationHistoryEntry {
  reason: string;
  time: number;
  revoker: string;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class RevocationManagerMock {
  state: {
    revocationFee: number;
    admin: string;
    maxRevocationReasons: number;
    revocations: Map<number, Revocation>;
    revocationHistory: Map<string, RevocationHistoryEntry>;
    docIssuers: Map<number, string>;
    revokerRoles: Map<string, string[]>;
    revokedCount: Map<string, number>;
  } = {
    revocationFee: 500,
    admin: "ST1ADMIN",
    maxRevocationReasons: 5,
    revocations: new Map(),
    revocationHistory: new Map(),
    docIssuers: new Map(),
    revokerRoles: new Map(),
    revokedCount: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1TEST";
  stxTransfers: Array<{ amount: number; from: string; to: string }> = [];

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      revocationFee: 500,
      admin: "ST1ADMIN",
      maxRevocationReasons: 5,
      revocations: new Map(),
      revocationHistory: new Map(),
      docIssuers: new Map(),
      revokerRoles: new Map(),
      revokedCount: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
    this.stxTransfers = [];
  }

  setAdmin(newAdmin: string): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    this.state.admin = newAdmin;
    return { ok: true, value: true };
  }

  setRevocationFee(fee: number): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    if (fee < 0) return { ok: false, value: false };
    this.state.revocationFee = fee;
    return { ok: true, value: true };
  }

  setMaxReasons(max: number): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    if (max > 10) return { ok: false, value: false };
    this.state.maxRevocationReasons = max;
    return { ok: true, value: true };
  }

  addRevokerRole(revoker: string, issuer: string): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    let currentRoles = this.state.revokerRoles.get(revoker) || [];
    if (currentRoles.length >= this.state.maxRevocationReasons) return { ok: false, value: false };
    if (!currentRoles.includes(issuer)) {
      currentRoles.push(issuer);
      this.state.revokerRoles.set(revoker, currentRoles);
    }
    return { ok: true, value: true };
  }

  removeRevokerRole(revoker: string, issuer: string): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    let currentRoles = this.state.revokerRoles.get(revoker) || [];
    currentRoles = currentRoles.filter(p => p !== issuer);
    this.state.revokerRoles.set(revoker, currentRoles);
    return { ok: true, value: true };
  }

  registerIssuer(docId: number, issuer: string): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    if (docId <= 0) return { ok: false, value: false };
    this.state.docIssuers.set(docId, issuer);
    return { ok: true, value: true };
  }

  revokeDocument(docId: number, reason: string): Result<boolean> {
    if (docId <= 0) return { ok: false, value: false };
    if (!reason || reason.length > 256) return { ok: false, value: false };
    if (this.state.revocations.has(docId)) return { ok: false, value: false };
    const issuer = this.state.docIssuers.get(docId);
    if (!issuer) return { ok: false, value: false };
    const roles = this.state.revokerRoles.get(this.caller) || [];
    if (this.caller !== issuer && !roles.includes(issuer)) return { ok: false, value: false };
    this.stxTransfers.push({ amount: this.state.revocationFee, from: this.caller, to: this.state.admin });
    this.state.revocations.set(docId, {
      docId,
      reason,
      revocationTime: this.blockHeight,
      revoker: this.caller,
      status: true,
    });
    const currentCount = this.state.revokedCount.get(this.caller) || 0;
    const nextSeq = currentCount + 1;
    this.state.revocationHistory.set(`${docId}-${nextSeq}`, {
      reason,
      time: this.blockHeight,
      revoker: this.caller,
    });
    this.state.revokedCount.set(this.caller, nextSeq);
    return { ok: true, value: true };
  }

  batchRevokeDocuments(docIds: number[], reasons: string[]): Result<boolean> {
    if (docIds.length === 0) return { ok: false, value: false };
    if (docIds.length !== reasons.length) return { ok: false, value: false };
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    let success = true;
    for (let i = 0; i < docIds.length; i++) {
      const result = this.revokeDocumentInternal(docIds[i], reasons[i]);
      if (!result.ok) {
        success = false;
        break;
      }
    }
    return { ok: success, value: success };
  }

  private revokeDocumentInternal(docId: number, reason: string): Result<boolean> {
    if (!reason || reason.length > 256) return { ok: false, value: false };
    if (this.state.revocations.has(docId)) return { ok: false, value: false };
    this.state.revocations.set(docId, {
      docId,
      reason,
      revocationTime: this.blockHeight,
      revoker: this.caller,
      status: true,
    });
    const currentCount = this.state.revokedCount.get(this.caller) || 0;
    const nextSeq = currentCount + 1;
    this.state.revocationHistory.set(`${docId}-${nextSeq}`, {
      reason,
      time: this.blockHeight,
      revoker: this.caller,
    });
    this.state.revokedCount.set(this.caller, nextSeq);
    return { ok: true, value: true };
  }

  undoRevocation(docId: number): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    if (docId <= 0) return { ok: false, value: false };
    const rev = this.state.revocations.get(docId);
    if (!rev || !rev.status) return { ok: false, value: false };
    rev.status = false;
    this.state.revocations.set(docId, rev);
    return { ok: true, value: true };
  }

  isRevoked(docId: number): boolean {
    const rev = this.state.revocations.get(docId);
    return rev ? rev.status : false;
  }

  getRevocationDetails(docId: number): Revocation | null {
    return this.state.revocations.get(docId) || null;
  }

  getRevocationHistory(docId: number): RevocationHistoryEntry[] {
    const history: RevocationHistoryEntry[] = [];
    const revokerCount = this.state.revokedCount.get(this.caller) || 0;
    for (let seq = 1; seq <= revokerCount; seq++) {
      const entry = this.state.revocationHistory.get(`${docId}-${seq}`);
      if (entry) history.push(entry);
    }
    return history;
  }

  getRevokerRoles(revoker: string): string[] {
    return this.state.revokerRoles.get(revoker) || [];
  }

  getRevokedCount(revoker: string): number {
    return this.state.revokedCount.get(revoker) || 0;
  }
}

describe("RevocationManager", () => {
  let contract: RevocationManagerMock;

  beforeEach(() => {
    contract = new RevocationManagerMock();
    contract.reset();
    contract.caller = "ST1TEST";
  });

  it("sets admin successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setAdmin("ST2NEW");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.admin).toBe("ST2NEW");
  });

  it("rejects set admin by non-admin", () => {
    const result = contract.setAdmin("ST2NEW");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("sets revocation fee successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setRevocationFee(1000);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.revocationFee).toBe(1000);
  });

  it("rejects set revocation fee by non-admin", () => {
    const result = contract.setRevocationFee(1000);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("sets max reasons successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setMaxReasons(3);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.maxRevocationReasons).toBe(3);
  });

  it("rejects set max reasons over limit", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setMaxReasons(11);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("adds revoker role successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.addRevokerRole("ST1REVOKER", "ST1ISSUER");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.getRevokerRoles("ST1REVOKER")).toEqual(["ST1ISSUER"]);
  });

  it("rejects add revoker role by non-admin", () => {
    const result = contract.addRevokerRole("ST1REVOKER", "ST1ISSUER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects add role when max exceeded", () => {
    contract.caller = "ST1ADMIN";
    contract.state.maxRevocationReasons = 0;
    const result = contract.addRevokerRole("ST1REVOKER", "ST1ISSUER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("removes revoker role successfully", () => {
    contract.caller = "ST1ADMIN";
    contract.addRevokerRole("ST1REVOKER", "ST1ISSUER");
    const result = contract.removeRevokerRole("ST1REVOKER", "ST1ISSUER");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.getRevokerRoles("ST1REVOKER")).toEqual([]);
  });

  it("registers issuer successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.registerIssuer(1, "ST1ISSUER");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.docIssuers.get(1)).toBe("ST1ISSUER");
  });

  it("rejects register issuer by non-admin", () => {
    const result = contract.registerIssuer(1, "ST1ISSUER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects register issuer with invalid doc id", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.registerIssuer(0, "ST1ISSUER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("revokes document successfully as issuer", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1TEST");
    contract.caller = "ST1TEST";
    const result = contract.revokeDocument(1, "Fraud detected");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.isRevoked(1)).toBe(true);
    expect(contract.stxTransfers).toEqual([{ amount: 500, from: "ST1TEST", to: "ST1ADMIN" }]);
    expect(contract.getRevokedCount("ST1TEST")).toBe(1);
  });

  it("revokes document successfully with role", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1ISSUER");
    contract.addRevokerRole("ST2REVOKER", "ST1ISSUER");
    contract.caller = "ST2REVOKER";
    const result = contract.revokeDocument(1, "Fraud detected");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.isRevoked(1)).toBe(true);
  });

  it("rejects revoke by unauthorized", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1ISSUER");
    contract.caller = "ST2FAKE";
    const result = contract.revokeDocument(1, "Fraud detected");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects revoke for non-existent doc", () => {
    contract.caller = "ST1TEST";
    const result = contract.revokeDocument(999, "Fraud detected");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects revoke already revoked doc", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1TEST");
    contract.caller = "ST1TEST";
    contract.revokeDocument(1, "Fraud detected");
    const result = contract.revokeDocument(1, "Another reason");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects revoke with invalid reason", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1TEST");
    contract.caller = "ST1TEST";
    const result = contract.revokeDocument(1, "");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects revoke with invalid doc id", () => {
    contract.caller = "ST1TEST";
    const result = contract.revokeDocument(0, "Fraud detected");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects batch revoke empty list", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.batchRevokeDocuments([], []);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects batch revoke mismatched lengths", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.batchRevokeDocuments([1], []);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects batch revoke by non-admin", () => {
    const result = contract.batchRevokeDocuments([1], ["Reason"]);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("undos revocation successfully", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1ADMIN");
    contract.revokeDocument(1, "Fraud detected");
    const result = contract.undoRevocation(1);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.isRevoked(1)).toBe(false);
  });

  it("rejects undo by non-admin", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1ADMIN");
    contract.revokeDocument(1, "Fraud detected");
    contract.caller = "ST2FAKE";
    const result = contract.undoRevocation(1);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects undo non-revoked doc", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.undoRevocation(1);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("gets revocation details correctly", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1ADMIN");
    contract.revokeDocument(1, "Fraud detected");
    const details = contract.getRevocationDetails(1);
    expect(details).toBeDefined();
    expect(details?.reason).toBe("Fraud detected");
    expect(details?.status).toBe(true);
  });

  it("gets revocation history correctly", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1ADMIN");
    contract.revokeDocument(1, "First reason");
    contract.revokeDocument(2, "Second reason"); 
    const history = contract.getRevocationHistory(1);
    expect(history.length).toBe(1);
    expect(history[0].reason).toBe("First reason");
  });

  it("gets revoker roles correctly", () => {
    contract.caller = "ST1ADMIN";
    contract.addRevokerRole("ST1REVOKER", "ST1ISSUER");
    const roles = contract.getRevokerRoles("ST1REVOKER");
    expect(roles).toEqual(["ST1ISSUER"]);
  });

  it("gets revoked count correctly", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer(1, "ST1ADMIN");
    contract.revokeDocument(1, "Reason");
    expect(contract.getRevokedCount("ST1ADMIN")).toBe(1);
  });

  it("parses string ascii with Clarity", () => {
    const cv = stringAsciiCV("Test reason");
    expect(cv.value).toBe("Test reason");
  });

  it("parses uint with Clarity", () => {
    const cv = uintCV(123);
    expect(cv.value.toString()).toBe("123");
  });
});