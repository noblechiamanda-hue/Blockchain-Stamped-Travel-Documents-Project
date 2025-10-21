import { describe, it, expect, beforeEach } from "vitest";
import { buffCV, stringUtf8CV, uintCV } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 100;
const ERR_INVALID_OWNER = 101;
const ERR_INVALID_HASH = 102;
const ERR_INVALID_EXPIRY = 103;
const ERR_INVALID_DOC_TYPE = 104;
const ERR_INVALID_COUNTRY = 105;
const ERR_DOC_ALREADY_EXISTS = 106;
const ERR_DOC_NOT_FOUND = 107;
const ERR_AUTHORITY_NOT_VERIFIED = 109;
const ERR_INVALID_UPDATE_PARAM = 111;
const ERR_MAX_DOCS_EXCEEDED = 112;
const ERR_INVALID_ISSUER = 113;
const ERR_INVALID_LOCATION = 114;
const ERR_INVALID_CURRENCY = 115;
const ERR_INVALID_BIOMETRIC_HASH = 116;
const ERR_INVALID_VERSION = 117;
const ERR_INVALID_GRACE_PERIOD = 119;

interface Document {
  owner: string;
  hash: Buffer;
  issuanceTime: number;
  expiry: number;
  issuer: string;
  docType: string;
  country: string;
  status: boolean;
  location: string;
  currency: string;
  biometricHash: Buffer;
  version: number;
  gracePeriod: number;
}

interface DocUpdate {
  updateExpiry: number;
  updateStatus: boolean;
  updateTimestamp: number;
  updater: string;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class DocumentIssuerMock {
  state: {
    nextDocId: number;
    maxDocs: number;
    issuanceFee: number;
    authorityContract: string | null;
    documents: Map<number, Document>;
    docUpdates: Map<number, DocUpdate>;
    docsByHash: Map<string, number>;
  } = {
    nextDocId: 0,
    maxDocs: 1000000,
    issuanceFee: 500,
    authorityContract: null,
    documents: new Map(),
    docUpdates: new Map(),
    docsByHash: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1TEST";
  issuers: Set<string> = new Set(["ST1TEST"]);
  stxTransfers: Array<{ amount: number; from: string; to: string | null }> = [];

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextDocId: 0,
      maxDocs: 1000000,
      issuanceFee: 500,
      authorityContract: null,
      documents: new Map(),
      docUpdates: new Map(),
      docsByHash: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
    this.issuers = new Set(["ST1TEST"]);
    this.stxTransfers = [];
  }

  isValidIssuer(principal: string): Result<boolean> {
    return { ok: true, value: this.issuers.has(principal) };
  }

  setAuthorityContract(contractPrincipal: string): Result<boolean> {
    if (contractPrincipal === "SP000000000000000000002Q6VF78") {
      return { ok: false, value: false };
    }
    if (this.state.authorityContract !== null) {
      return { ok: false, value: false };
    }
    this.state.authorityContract = contractPrincipal;
    return { ok: true, value: true };
  }

  setIssuanceFee(newFee: number): Result<boolean> {
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.issuanceFee = newFee;
    return { ok: true, value: true };
  }

  issueDocument(
    owner: string,
    hash: Buffer,
    expiry: number,
    docType: string,
    country: string,
    location: string,
    currency: string,
    biometricHash: Buffer,
    version: number,
    gracePeriod: number
  ): Result<number> {
    if (this.state.nextDocId >= this.state.maxDocs) return { ok: false, value: ERR_MAX_DOCS_EXCEEDED };
    if (owner === this.caller) return { ok: false, value: ERR_INVALID_OWNER };
    if (hash.length !== 32) return { ok: false, value: ERR_INVALID_HASH };
    if (expiry <= this.blockHeight) return { ok: false, value: ERR_INVALID_EXPIRY };
    if (!["passport", "visa", "boarding-pass"].includes(docType)) return { ok: false, value: ERR_INVALID_DOC_TYPE };
    if (!country || country.length > 100) return { ok: false, value: ERR_INVALID_COUNTRY };
    if (!location || location.length > 100) return { ok: false, value: ERR_INVALID_LOCATION };
    if (!["STX", "USD", "BTC"].includes(currency)) return { ok: false, value: ERR_INVALID_CURRENCY };
    if (biometricHash.length !== 32) return { ok: false, value: ERR_INVALID_BIOMETRIC_HASH };
    if (version <= 0) return { ok: false, value: ERR_INVALID_VERSION };
    if (gracePeriod > 365) return { ok: false, value: ERR_INVALID_GRACE_PERIOD };
    if (!this.isValidIssuer(this.caller).value) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const hashStr = hash.toString("hex");
    if (this.state.docsByHash.has(hashStr)) return { ok: false, value: ERR_DOC_ALREADY_EXISTS };
    if (!this.state.authorityContract) return { ok: false, value: ERR_AUTHORITY_NOT_VERIFIED };
    this.stxTransfers.push({ amount: this.state.issuanceFee, from: this.caller, to: this.state.authorityContract });
    const id = this.state.nextDocId;
    const doc: Document = {
      owner,
      hash,
      issuanceTime: this.blockHeight,
      expiry,
      issuer: this.caller,
      docType,
      country,
      status: true,
      location,
      currency,
      biometricHash,
      version,
      gracePeriod,
    };
    this.state.documents.set(id, doc);
    this.state.docsByHash.set(hashStr, id);
    this.state.nextDocId++;
    return { ok: true, value: id };
  }

  getDocument(id: number): Document | null {
    return this.state.documents.get(id) || null;
  }

  updateDocument(id: number, updateExpiry: number, updateStatus: boolean): Result<boolean> {
    const doc = this.state.documents.get(id);
    if (!doc) return { ok: false, value: false };
    if (doc.issuer !== this.caller) return { ok: false, value: false };
    if (updateExpiry <= this.blockHeight) return { ok: false, value: false };
    const updated: Document = {
      ...doc,
      expiry: updateExpiry,
      status: updateStatus,
    };
    this.state.documents.set(id, updated);
    this.state.docUpdates.set(id, {
      updateExpiry,
      updateStatus,
      updateTimestamp: this.blockHeight,
      updater: this.caller,
    });
    return { ok: true, value: true };
  }

  getDocCount(): Result<number> {
    return { ok: true, value: this.state.nextDocId };
  }

  checkDocExistence(hash: Buffer): Result<boolean> {
    const hashStr = hash.toString("hex");
    return { ok: true, value: this.state.docsByHash.has(hashStr) };
  }
}

describe("DocumentIssuer", () => {
  let contract: DocumentIssuerMock;

  beforeEach(() => {
    contract = new DocumentIssuerMock();
    contract.reset();
  });

  it("issues a document successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    const result = contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);
    const doc = contract.getDocument(0);
    expect(doc?.owner).toBe("ST3OWNER");
    expect(doc?.hash).toEqual(hash);
    expect(doc?.expiry).toBe(100);
    expect(doc?.docType).toBe("passport");
    expect(doc?.country).toBe("USA");
    expect(doc?.location).toBe("AirportX");
    expect(doc?.currency).toBe("STX");
    expect(doc?.biometricHash).toEqual(biometricHash);
    expect(doc?.version).toBe(1);
    expect(doc?.gracePeriod).toBe(30);
    expect(contract.stxTransfers).toEqual([{ amount: 500, from: "ST1TEST", to: "ST2TEST" }]);
  });

  it("rejects duplicate document hashes", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    const result = contract.issueDocument(
      "ST4OWNER",
      hash,
      200,
      "visa",
      "Canada",
      "BorderY",
      "USD",
      biometricHash,
      2,
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_DOC_ALREADY_EXISTS);
  });

  it("rejects non-authorized issuer", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.caller = "ST2FAKE";
    contract.issuers = new Set();
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    const result = contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects document issuance without authority contract", () => {
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    const result = contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_AUTHORITY_NOT_VERIFIED);
  });

  it("rejects invalid expiry", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    const result = contract.issueDocument(
      "ST3OWNER",
      hash,
      0,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_EXPIRY);
  });

  it("rejects invalid doc type", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    const result = contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "invalid",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_DOC_TYPE);
  });

  it("updates a document successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    const result = contract.updateDocument(0, 200, false);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const doc = contract.getDocument(0);
    expect(doc?.expiry).toBe(200);
    expect(doc?.status).toBe(false);
    const update = contract.state.docUpdates.get(0);
    expect(update?.updateExpiry).toBe(200);
    expect(update?.updateStatus).toBe(false);
    expect(update?.updater).toBe("ST1TEST");
  });

  it("rejects update for non-existent document", () => {
    contract.setAuthorityContract("ST2TEST");
    const result = contract.updateDocument(99, 200, false);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects update by non-issuer", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    contract.caller = "ST3FAKE";
    const result = contract.updateDocument(0, 200, false);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("sets issuance fee successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const result = contract.setIssuanceFee(1000);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.issuanceFee).toBe(1000);
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    expect(contract.stxTransfers).toEqual([{ amount: 1000, from: "ST1TEST", to: "ST2TEST" }]);
  });

  it("rejects issuance fee change without authority contract", () => {
    const result = contract.setIssuanceFee(1000);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("returns correct document count", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash1 = Buffer.alloc(32, 1);
    const biometricHash1 = Buffer.alloc(32, 2);
    contract.issueDocument(
      "ST3OWNER",
      hash1,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash1,
      1,
      30
    );
    const hash2 = Buffer.alloc(32, 3);
    const biometricHash2 = Buffer.alloc(32, 4);
    contract.issueDocument(
      "ST4OWNER",
      hash2,
      200,
      "visa",
      "Canada",
      "BorderY",
      "USD",
      biometricHash2,
      2,
      60
    );
    const result = contract.getDocCount();
    expect(result.ok).toBe(true);
    expect(result.value).toBe(2);
  });

  it("checks document existence correctly", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(32, 1);
    const biometricHash = Buffer.alloc(32, 2);
    contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    const result = contract.checkDocExistence(hash);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const fakeHash = Buffer.alloc(32, 5);
    const result2 = contract.checkDocExistence(fakeHash);
    expect(result2.ok).toBe(true);
    expect(result2.value).toBe(false);
  });

  it("parses document parameters with Clarity types", () => {
    const docType = stringUtf8CV("passport");
    const expiry = uintCV(100);
    const version = uintCV(1);
    expect(docType.value).toBe("passport");
    expect(expiry.value).toEqual(BigInt(100));
    expect(version.value).toEqual(BigInt(1));
  });

  it("rejects document issuance with invalid hash length", () => {
    contract.setAuthorityContract("ST2TEST");
    const hash = Buffer.alloc(31, 1);
    const biometricHash = Buffer.alloc(32, 2);
    const result = contract.issueDocument(
      "ST3OWNER",
      hash,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash,
      1,
      30
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH);
  });

  it("rejects document issuance with max docs exceeded", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.state.maxDocs = 1;
    const hash1 = Buffer.alloc(32, 1);
    const biometricHash1 = Buffer.alloc(32, 2);
    contract.issueDocument(
      "ST3OWNER",
      hash1,
      100,
      "passport",
      "USA",
      "AirportX",
      "STX",
      biometricHash1,
      1,
      30
    );
    const hash2 = Buffer.alloc(32, 3);
    const biometricHash2 = Buffer.alloc(32, 4);
    const result = contract.issueDocument(
      "ST4OWNER",
      hash2,
      200,
      "visa",
      "Canada",
      "BorderY",
      "USD",
      biometricHash2,
      2,
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_DOCS_EXCEEDED);
  });

  it("sets authority contract successfully", () => {
    const result = contract.setAuthorityContract("ST2TEST");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.authorityContract).toBe("ST2TEST");
  });

  it("rejects invalid authority contract", () => {
    const result = contract.setAuthorityContract("SP000000000000000000002Q6VF78");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });
});