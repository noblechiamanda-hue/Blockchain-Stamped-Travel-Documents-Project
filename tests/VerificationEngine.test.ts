// VerificationEngine.test.ts

import { describe, it, expect, beforeEach } from "vitest";
import { stringUtf8CV, uintCV, bufferCV } from "@stacks/transactions";

const ERR_UNAUTHORIZED_VERIFIER = 200;
const ERR_DOCUMENT_NOT_FOUND = 201;
const ERR_HASH_MISMATCH = 202;
const ERR_DOCUMENT_EXPIRED = 203;
const ERR_INVALID_DEEPFAKE_SCORE = 204;
const ERR_VERIFICATION_RATE_EXCEEDED = 205;
const ERR_INVALID_BIOMETRIC_HASH = 206;
const ERR_VERIFIER_NOT_REGISTERED = 208;
const ERR_INVALID_VERIFICATION_TYPE = 209;
const ERR_MAX_VERIFIERS_EXCEEDED = 210;
const ERR_INVALID_THRESHOLD = 211;

interface Document {
  owner: string;
  hash: Buffer;
  issuanceTime: number;
  expiry: number;
  issuer: string;
  status: boolean;
  verificationCount: number;
  lastVerified: number;
}

interface Verifier {
  name: string;
  role: string;
  registrationTime: number;
  active: boolean;
  verificationLimit: number;
  verificationsPerformed: number;
}

interface Verification {
  timestamp: number;
  deepfakeScore: number;
  biometricHash: Buffer;
  result: boolean;
  verificationType: string;
}

interface VerifierLogEntry {
  docId: number;
  timestamp: number;
  result: boolean;
}

interface MultiVerification {
  verifierIds: number[];
}

interface VerificationResult {
  result: boolean;
  multi?: boolean;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class VerificationEngineMock {
  state: {
    nextVerifierId: number;
    maxVerifiers: number;
    verificationFee: number;
    authorityContract: string | null;
    deepfakeThreshold: number;
    biometricRequired: boolean;
    multiVerifierRequired: boolean;
    minMultiVerifiers: number;
    documents: Map<number, Document>;
    verifiers: Map<number, Verifier>;
    verifications: Map<string, Verification>;
    verifierLogs: Map<number, VerifierLogEntry[]>;
    multiVerifications: Map<number, MultiVerification>;
  } = {
    nextVerifierId: 0,
    maxVerifiers: 500,
    verificationFee: 50,
    authorityContract: null,
    deepfakeThreshold: 80,
    biometricRequired: true,
    multiVerifierRequired: false,
    minMultiVerifiers: 2,
    documents: new Map(),
    verifiers: new Map(),
    verifications: new Map(),
    verifierLogs: new Map(),
    multiVerifications: new Map(),
  };

  blockHeight: number = 0;
  caller: string = "ST1TEST";

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextVerifierId: 0,
      maxVerifiers: 500,
      verificationFee: 50,
      authorityContract: null,
      deepfakeThreshold: 80,
      biometricRequired: true,
      multiVerifierRequired: false,
      minMultiVerifiers: 2,
      documents: new Map(),
      verifiers: new Map(),
      verifications: new Map(),
      verifierLogs: new Map(),
      multiVerifications: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
  }

  setAuthorityContract(contractPrincipal: string): Result<boolean> {
    if (this.state.authorityContract !== null) {
      return { ok: false, value: false };
    }
    this.state.authorityContract = contractPrincipal;
    return { ok: true, value: true };
  }

  setDeepfakeThreshold(newThreshold: number): Result<boolean> {
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.deepfakeThreshold = newThreshold;
    return { ok: true, value: true };
  }

  toggleBiometricRequired(required: boolean): Result<boolean> {
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.biometricRequired = required;
    return { ok: true, value: true };
  }

  toggleMultiVerifier(required: boolean): Result<boolean> {
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.multiVerifierRequired = required;
    return { ok: true, value: true };
  }

  setMinMultiVerifiers(min: number): Result<boolean> {
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.minMultiVerifiers = min;
    return { ok: true, value: true };
  }

  registerVerifier(
    name: string,
    role: string,
    verificationLimit: number
  ): Result<number> {
    if (this.state.nextVerifierId >= this.state.maxVerifiers) {
      return { ok: false, value: ERR_MAX_VERIFIERS_EXCEEDED };
    }
    if (verificationLimit <= 0) {
      return { ok: false, value: ERR_INVALID_THRESHOLD };
    }
    if (this.state.verifiers.has(name)) {
      return { ok: false, value: ERR_UNAUTHORIZED_VERIFIER };
    }
    const id = this.state.nextVerifierId;
    const verifier: Verifier = {
      name,
      role,
      registrationTime: this.blockHeight,
      active: true,
      verificationLimit,
      verificationsPerformed: 0,
    };
    this.state.verifiers.set(id, verifier);
    this.state.nextVerifierId++;
    return { ok: true, value: id };
  }

  getDocument(id: number): Document | null {
    return this.state.documents.get(id) || null;
  }

  setupDocument(
    id: number,
    owner: string,
    hash: Buffer,
    issuanceTime: number,
    expiry: number,
    issuer: string,
    status: boolean = true
  ): void {
    const doc: Document = {
      owner,
      hash,
      issuanceTime,
      expiry,
      issuer,
      status,
      verificationCount: 0,
      lastVerified: 0,
    };
    this.state.documents.set(id, doc);
  }

  getVerifier(id: number): Verifier | null {
    return this.state.verifiers.get(id) || null;
  }

  verifyDocument(
    docId: number,
    providedHash: Buffer,
    deepfakeScore: number,
    biometricHash: Buffer | null,
    verificationType: string,
    verifierId: number
  ): Result<VerificationResult> {
    const doc = this.state.documents.get(docId);
    if (!doc) return { ok: false, value: ERR_DOCUMENT_NOT_FOUND };
    const verifier = this.state.verifiers.get(verifierId);
    if (!verifier) return { ok: false, value: ERR_VERIFIER_NOT_REGISTERED };
    if (!verifier.active) return { ok: false, value: ERR_UNAUTHORIZED_VERIFIER };
    if (deepfakeScore < 0 || deepfakeScore > 100) {
      return { ok: false, value: ERR_INVALID_DEEPFAKE_SCORE };
    }
    if (!["basic", "enhanced", "multi"].includes(verificationType)) {
      return { ok: false, value: ERR_INVALID_VERIFICATION_TYPE };
    }
    if (verifier.verificationsPerformed >= verifier.verificationLimit) {
      return { ok: false, value: ERR_VERIFICATION_RATE_EXCEEDED };
    }
    if (this.state.biometricRequired && (!biometricHash || biometricHash.length !== 32)) {
      return { ok: false, value: ERR_INVALID_BIOMETRIC_HASH };
    }
    const hashMatch = providedHash.equals(doc.hash);
    const notExpired = doc.expiry > this.blockHeight;
    const scoreValid = deepfakeScore <= this.state.deepfakeThreshold;
    const validDoc = doc.status && hashMatch && notExpired && scoreValid;
    if (validDoc) {
      verifier.verificationsPerformed++;
      this.state.verifiers.set(verifierId, verifier);
      const key = `${docId}-${verifierId}`;
      const verification: Verification = {
        timestamp: this.blockHeight,
        deepfakeScore,
        biometricHash: biometricHash || Buffer.from(""),
        result: true,
        verificationType,
      };
      this.state.verifications.set(key, verification);
      const currentLog = this.state.verifierLogs.get(verifierId) || [];
      currentLog.push({ docId, timestamp: this.blockHeight, result: true });
      if (currentLog.length > 100) currentLog.shift();
      this.state.verifierLogs.set(verifierId, currentLog);
      let multi = false;
      if (this.state.multiVerifierRequired) {
        const currentMulti = this.state.multiVerifications.get(docId) || { verifierIds: [] };
        currentMulti.verifierIds.push(verifierId);
        if (currentMulti.verifierIds.length > 10) currentMulti.verifierIds.shift();
        this.state.multiVerifications.set(docId, currentMulti);
        if (currentMulti.verifierIds.length >= this.state.minMultiVerifiers) {
          multi = true;
          doc.lastVerified = this.blockHeight;
          doc.verificationCount++;
          this.state.documents.set(docId, doc);
        }
      }
      return { ok: true, value: { result: true, multi } };
    } else {
      const currentLog = this.state.verifierLogs.get(verifierId) || [];
      currentLog.push({ docId, timestamp: this.blockHeight, result: false });
      if (currentLog.length > 100) currentLog.shift();
      this.state.verifierLogs.set(verifierId, currentLog);
      if (!hashMatch) return { ok: false, value: ERR_HASH_MISMATCH };
      if (!notExpired) return { ok: false, value: ERR_DOCUMENT_EXPIRED };
      if (!scoreValid) return { ok: false, value: ERR_INVALID_DEEPFAKE_SCORE };
      return { ok: false, value: 999 };
    }
  }

  getVerification(docId: number, verifierId: number): Verification | null {
    const key = `${docId}-${verifierId}`;
    return this.state.verifications.get(key) || null;
  }

  getVerifierLog(verifierId: number): VerifierLogEntry[] {
    return this.state.verifierLogs.get(verifierId) || [];
  }

  getMultiVerifications(docId: number): number[] {
    return this.state.multiVerifications.get(docId)?.verifierIds || [];
  }

  getVerificationCount(docId: number): Result<number> {
    const doc = this.state.documents.get(docId);
    if (!doc) return { ok: false, value: 0 };
    return { ok: true, value: doc.verificationCount };
  }

  resetVerifierCount(verifierId: number): Result<boolean> {
    const verifier = this.state.verifiers.get(verifierId);
    if (!verifier) return { ok: false, value: false };
    if (this.caller !== verifier.name) return { ok: false, value: false };
    verifier.verificationsPerformed = 0;
    this.state.verifiers.set(verifierId, verifier);
    return { ok: true, value: true };
  }
}

describe("VerificationEngine", () => {
  let contract: VerificationEngineMock;

  beforeEach(() => {
    contract = new VerificationEngineMock();
    contract.reset();
  });

  it("registers a verifier successfully", () => {
    const result = contract.registerVerifier("BorderAgent1", "agent", 10);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);
    const verifier = contract.getVerifier(0);
    expect(verifier?.name).toBe("BorderAgent1");
    expect(verifier?.role).toBe("agent");
    expect(verifier?.verificationLimit).toBe(10);
    expect(verifier?.verificationsPerformed).toBe(0);
  });

  it("rejects verifier registration when max exceeded", () => {
    contract.state.maxVerifiers = 0;
    const result = contract.registerVerifier("Test", "test", 5);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_VERIFIERS_EXCEEDED);
  });

  it("rejects invalid verification limit", () => {
    const result = contract.registerVerifier("Invalid", "test", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_THRESHOLD);
  });

  it("sets authority contract successfully", () => {
    const result = contract.setAuthorityContract("ST2AUTH");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.authorityContract).toBe("ST2AUTH");
  });

  it("sets deepfake threshold successfully", () => {
    contract.setAuthorityContract("ST2AUTH");
    const result = contract.setDeepfakeThreshold(90);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.deepfakeThreshold).toBe(90);
  });

  it("toggles biometric required successfully", () => {
    contract.setAuthorityContract("ST2AUTH");
    const result = contract.toggleBiometricRequired(false);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.biometricRequired).toBe(false);
  });

  it("verifies document successfully with basic check", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const bioHash = Buffer.alloc(32, 1);
    const result = contract.verifyDocument(1, hash, 70, bioHash, "basic", 0);
    expect(result.ok).toBe(true);
    expect(result.value.result).toBe(true);
    expect(result.value.multi).toBe(false);
    const verification = contract.getVerification(1, 0);
    expect(verification?.result).toBe(true);
    expect(verification?.deepfakeScore).toBe(70);
    expect(contract.getVerifierLog(0)?.length).toBe(1);
  });

  it("verifies with multi-verifier and completes multi", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.toggleMultiVerifier(true);
    contract.setMinMultiVerifiers(2);
    contract.registerVerifier("Agent1", "agent", 5);
    contract.registerVerifier("Agent2", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const bioHash = Buffer.alloc(32, 1);
    contract.verifyDocument(1, hash, 70, bioHash, "multi", 0);
    const result = contract.verifyDocument(1, hash, 70, bioHash, "multi", 1);
    expect(result.ok).toBe(true);
    expect(result.value.result).toBe(true);
    expect(result.value.multi).toBe(true);
    const doc = contract.getDocument(1);
    expect(doc?.verificationCount).toBe(1);
    expect(doc?.lastVerified).toBe(contract.blockHeight);
    expect(contract.getMultiVerifications(1)?.length).toBe(2);
  });

  it("rejects verification with hash mismatch", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const wrongHash = Buffer.from("wronghash", "utf8");
    const bioHash = Buffer.alloc(32, 1);
    const result = contract.verifyDocument(1, wrongHash, 70, bioHash, "basic", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_HASH_MISMATCH);
    expect(contract.getVerifierLog(0)?.length).toBe(1);
    expect(contract.getVerifierLog(0)?.[0].result).toBe(false);
  });

  it("rejects expired document", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, contract.blockHeight - 1, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const bioHash = Buffer.alloc(32, 1);
    const result = contract.verifyDocument(1, hash, 70, bioHash, "basic", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_DOCUMENT_EXPIRED);
  });

  it("rejects high deepfake score", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const bioHash = Buffer.alloc(32, 1);
    const result = contract.verifyDocument(1, hash, 90, bioHash, "basic", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_DEEPFAKE_SCORE);
  });

  it("rejects without biometric when required", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const result = contract.verifyDocument(1, hash, 70, null, "basic", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_BIOMETRIC_HASH);
  });

  it("verifies without biometric when not required", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.toggleBiometricRequired(false);
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const result = contract.verifyDocument(1, hash, 70, null, "basic", 0);
    expect(result.ok).toBe(true);
    expect(result.value.result).toBe(true);
  });

  it("rejects invalid verification type", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const bioHash = Buffer.alloc(32, 1);
    const result = contract.verifyDocument(1, hash, 70, bioHash, "invalid", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_VERIFICATION_TYPE);
  });

  it("returns verification count correctly", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("Agent1", "agent", 5);
    contract.setupDocument(1, "ST1OWNER", Buffer.from("hash123", "utf8"), 100, 1000, "ST1ISSUER");
    const hash = Buffer.from("hash123", "utf8");
    const bioHash = Buffer.alloc(32, 1);
    contract.verifyDocument(1, hash, 70, bioHash, "basic", 0);
    const countResult = contract.getVerificationCount(1);
    expect(countResult.ok).toBe(true);
    expect(countResult.value).toBe(0);
  });

  it("resets verifier count successfully", () => {
    contract.setAuthorityContract("ST2AUTH");
    const regResult = contract.registerVerifier("ResetAgent", "agent", 5);
    expect(regResult.ok).toBe(true);
    const verifier = contract.getVerifier(0);
    verifier!.verificationsPerformed = 3;
    contract.state.verifiers.set(0, verifier!);
    contract.caller = "ResetAgent";
    const result = contract.resetVerifierCount(0);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const updated = contract.getVerifier(0);
    expect(updated?.verificationsPerformed).toBe(0);
  });

  it("rejects reset by unauthorized", () => {
    contract.setAuthorityContract("ST2AUTH");
    contract.registerVerifier("OtherAgent", "agent", 5);
    contract.caller = "ST1TEST";
    const result = contract.resetVerifierCount(0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });
});