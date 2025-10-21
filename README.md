# Blockchain-Stamped Travel Documents Project

## Overview

This Web3 project, named **SecureTravelChain**, leverages the Stacks blockchain and Clarity smart contracts to create immutable, blockchain-stamped digital travel documents (e.g., passports, visas, and boarding passes) that are resistant to deepfake alterations and forgery. By anchoring document metadata and cryptographic hashes on the blockchain, the system ensures tamper-proof verification, enabling seamless cross-border travel while addressing real-world problems like identity theft, document fraud, inefficient border checks, and the rising threat of AI-generated deepfakes.

### Real-World Problems Solved
- **Document Forgery and Deepfakes**: Traditional paper or digital docs can be altered using AI tools. This project uses blockchain timestamps and hashes to prove authenticity and detect modifications.
- **Identity Theft**: Centralized databases are vulnerable to hacks; decentralized storage on Stacks ensures no single point of failure.
- **Inefficient Verification**: Border agents or airlines can instantly verify docs via blockchain queries, reducing wait times and human error.
- **Cross-Border Trust**: Governments and organizations can issue and revoke docs transparently, fostering international trust without intermediaries.
- **Compliance and Auditing**: Immutable logs help with regulatory compliance (e.g., GDPR, immigration laws) and post-event audits.
- **Accessibility in Developing Regions**: Low-cost, mobile-verifiable docs reduce reliance on physical infrastructure.

The project runs on Stacks (layered on Bitcoin for security) using Clarity for safe, predictable smart contracts. It involves 6 core smart contracts (outlined below) that handle issuance, verification, revocation, access control, auditing, and token-based incentives.

## Architecture

SecureTravelChain uses a hybrid approach:
- **Off-Chain Components**: User apps (e.g., mobile/web) for uploading docs, generating hashes, and interacting with contracts. Deepfake detection could integrate with off-chain AI tools (e.g., via oracles) to flag suspicious uploads.
- **On-Chain Components**: Clarity contracts for core logic, ensuring immutability.
- **Integration**: Anchors to Bitcoin for finality; uses STX tokens for fees.

Data Flow:
1. User/government uploads a doc (e.g., passport scan) to IPFS or similar for storage.
2. Hash the doc + metadata (e.g., issuance date, biometrics).
3. Stamp on blockchain via contracts.
4. Verification: Query contracts with hash to confirm integrity.

## Smart Contracts

The project consists of 6 Clarity smart contracts, each with specific roles. All contracts are designed with Clarity's safety features (no reentrancy, explicit errors). Code snippets are illustrative; full implementations would include tests and optimizations.

### 1. IdentityRegistry.clar
Handles user identity registration and linking to real-world IDs (e.g., via KYC oracles).

```clarity
;; Identity Registry Contract
(define-trait oracle-trait
  ((verify-kyc (principal bool) (response bool uint))))

(define-map identities principal { verified: bool, registration-time: uint })

(define-public (register-identity (user principal) (verified bool))
  (if (map-insert identities user { verified: verified, registration-time: block-height })
    (ok true)
    (err u100)))  ;; Error: Already registered

(define-read-only (get-identity (user principal))
  (map-get? identities user))
```

### 2. DocumentIssuer.clar
Issues new travel documents by storing hashes and metadata. Only authorized issuers (e.g., governments) can call this.

```clarity
;; Document Issuer Contract
(define-map documents uint { owner: principal, hash: (buff 32), issuance-time: uint, expiry: uint, issuer: principal })

(define-data-var next-doc-id uint u0)

(define-public (issue-document (owner principal) (hash (buff 32)) (expiry uint))
  (let ((doc-id (var-get next-doc-id)))
    (if (is-eq tx-sender (contract-call? .access-control get-authorized-issuer))
      (begin
        (map-set documents doc-id { owner: owner, hash: hash, issuance-time: block-height, expiry: expiry, issuer: tx-sender })
        (var-set next-doc-id (+ doc-id u1))
        (ok doc-id))
      (err u200))))  ;; Error: Unauthorized issuer

(define-read-only (get-document (doc-id uint))
  (map-get? documents doc-id))
```

### 3. VerificationEngine.clar
Verifies document integrity by comparing provided hashes against stored ones. Includes deepfake resistance via timestamp checks.

```clarity
;; Verification Engine Contract
(use-trait document-issuer .document-issuer)

(define-public (verify-document (doc-id uint) (provided-hash (buff 32)))
  (match (contract-call? .document-issuer get-document doc-id)
    some-doc (if (and (is-eq (get hash some-doc) provided-hash)
                      (> (get expiry some-doc) block-height))
               (ok true)
               (err u300))  ;; Error: Hash mismatch or expired
    none (err u301)))  ;; Error: Document not found
```

### 4. RevocationManager.clar
Allows issuers to revoke documents (e.g., lost passports) with reasons, maintaining an audit trail.

```clarity
;; Revocation Manager Contract
(define-map revocations uint { doc-id: uint, reason: (string-ascii 256), revocation-time: uint })

(define-public (revoke-document (doc-id uint) (reason (string-ascii 256)))
  (if (is-eq tx-sender (get-issuer-from-doc doc-id))  ;; Helper function to fetch issuer
    (begin
      (map-set revocations doc-id { doc-id: doc-id, reason: reason, revocation-time: block-height })
      (ok true))
    (err u400)))  ;; Error: Unauthorized

(define-read-only (is-revoked (doc-id uint))
  (is-some (map-get? revocations doc-id)))
```

### 5. AccessControl.clar
Manages roles (e.g., issuers, verifiers) using principals for permissioned actions.

```clarity
;; Access Control Contract
(define-map roles principal (list 10 (string-ascii 32)))

(define-public (add-role (user principal) (role (string-ascii 32)))
  (if (is-eq tx-sender contract-caller)  ;; Assuming deployer is admin
    (let ((current-roles (default-to (list) (map-get? roles user))))
      (map-set roles user (unwrap-panic (as-max-len? (append current-roles role) u10)))
      (ok true))
    (err u500)))  ;; Error: Unauthorized

(define-read-only (has-role (user principal) (role (string-ascii 32)))
  (is-some (index-of? (default-to (list) (map-get? roles user)) role)))

(define-read-only (get-authorized-issuer)
  ;; Logic to return authorized issuer principal
  (ok 'SP123...))  ;; Placeholder
```

### 6. AuditLog.clar
Logs all actions (issuance, verification, revocation) for transparency and compliance.

```clarity
;; Audit Log Contract
(define-map logs uint { action: (string-ascii 32), doc-id: uint, caller: principal, timestamp: uint })

(define-data-var log-counter uint u0)

(define-public (log-action (action (string-ascii 32)) (doc-id uint))
  (let ((log-id (var-get log-counter)))
    (map-set logs log-id { action: action, doc-id: doc-id, caller: tx-sender, timestamp: block-height })
    (var-set log-counter (+ log-id u1))
    (ok log-id)))

(define-read-only (get-log (log-id uint))
  (map-get? logs log-id))
```

## Deployment and Usage

### Prerequisites
- Stacks Wallet and CLI installed.
- Clarity development environment (e.g., Clarinet for testing).

### Setup
1. Clone the repo: <this-repo>
2. Install dependencies: Use Clarinet to init and test contracts.
3. Deploy to Stacks testnet: `clarinet deploy`

### Testing
- Use Clarinet to simulate: `clarinet test`
- Example flow: Register identity → Issue doc → Verify → Revoke → Check audit log.

### Future Enhancements
- Integrate oracles for real-time deepfake detection.
- NFT-based docs for ownership transfer.
- Cross-chain compatibility (e.g., with Ethereum via bridges).

## License
MIT License. See LICENSE file for details.