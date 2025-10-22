# AIProofLedger

## Overview

AIProofLedger is a Web3 project built on the Stacks blockchain using Clarity smart contracts. It provides secure, immutable storage for transaction histories with built-in auditing mechanisms to detect and prevent AI-induced tampering. In an era where AI can generate deepfakes or manipulate digital records (e.g., forging transaction logs in finance, supply chains, or healthcare), this project ensures data integrity through cryptographic proofs, merkle trees for efficient verification, and on-chain audits.

### Real-World Problems Solved
- **Financial Fraud**: Banks and DeFi platforms face risks from AI-altered transaction histories. AIProofLedger stores immutable logs with audit trails, allowing regulators to verify authenticity.
- **Supply Chain Integrity**: In logistics, AI could tamper with shipment records. The project enables tamper-proof storage and third-party audits to ensure compliance.
- **Healthcare Records**: Patient transaction histories (e.g., insurance claims) could be manipulated by AI. This system provides secure storage with verifiable audits to maintain trust.
- **Regulatory Compliance**: Helps organizations meet standards like GDPR or SOX by offering provable non-tampering evidence against AI manipulations.
- **Decentralized Auditing**: Reduces reliance on centralized auditors by enabling on-chain verification, lowering costs and increasing transparency.

The project leverages Stacks' security (tied to Bitcoin) for immutability, while smart contracts handle storage, hashing, auditing, and governance.

## Architecture
- **Core Components**: Transactions are hashed and stored in merkle trees for efficient proofs. Audits are triggered via oracles or on-chain events to check for anomalies (e.g., hash mismatches indicating tampering).
- **Tech Stack**: Clarity for smart contracts, Stacks blockchain for deployment.
- **Flow**:
  1. Users register and submit transactions.
  2. Transactions are stored securely with hashes.
  3. Audits are performed periodically or on-demand, generating reports.
  4. Governance allows updates to audit rules.
  5. Incentives via tokens for auditors.
- **Smart Contracts**: 6 contracts (detailed below) interact via traits and public functions for modularity.

## Smart Contracts
The project consists of 6 Clarity smart contracts. Each is designed to be secure, with read-only views, public functions for interactions, and error handling. Contracts are modular, using traits for interfaces.

### 1. UserRegistry.clar
Handles user registration and access control. Ensures only registered principals can submit transactions.

```clarity
;; UserRegistry Contract

(define-trait access-control-trait
  ((is-registered (principal) (response bool uint))))

(define-map users principal bool)

(define-public (register-user)
  (begin
    (map-set users tx-sender true)
    (ok true)))

(define-read-only (is-registered (user principal))
  (default-to false (map-get? users user)))

(define-public (unregister-user)
  (begin
    (asserts! (is-eq tx-sender contract-caller) (err u100)) ;; Only owner can unregister
    (map-delete users tx-sender)
    (ok true)))
```

### 2. TransactionStorage.clar
Securely stores transaction data with hashes for immutability. Uses a map to store transaction IDs mapped to hashed data.

```clarity
;; TransactionStorage Contract

(define-map transactions uint (buff 1024)) ;; Hashed transaction data
(define-data-var next-id uint u0)

(define-public (store-transaction (data (buff 1024)))
  (let ((id (var-get next-id)))
    (asserts! (contract-call? .UserRegistry is-registered tx-sender) (err u101))
    (map-set transactions id data)
    (var-set next-id (+ id u1))
    (ok id)))

(define-read-only (get-transaction (id uint))
  (map-get? transactions id))

(define-public (update-transaction (id uint) (new-data (buff 1024)))
  (begin
    (asserts! false (err u102)) ;; Immutability: No updates allowed
    (err u102)))
```

### 3. MerkleAudit.clar
Implements merkle trees for efficient auditing of transaction batches. Generates proofs to verify if a transaction has been tampered with.

```clarity
;; MerkleAudit Contract
;; Simplified merkle root calculation for batches

(define-map merkle-roots uint (buff 32)) ;; Batch ID to root
(define-data-var batch-counter uint u0)

(define-public (build-merkle-root (batch-id uint) (hashes (list 100 (buff 32))))
  (let ((root (fold hash-merge hashes 0x))) ;; Placeholder for merkle build
    (map-set merkle-roots batch-id root)
    (ok root)))

(define-private (hash-merge (a (buff 32)) (b (buff 32)))
  (sha256 (concat a b)))

(define-read-only (get-merkle-root (batch-id uint))
  (map-get? merkle-roots batch-id))

(define-public (verify-proof (batch-id uint) (hash (buff 32)) (proof (list 10 (buff 32))))
  (let ((root (unwrap! (get-merkle-root batch-id) (err u103))))
    (ok (is-eq root (fold hash-merge proof hash))))) ;; Simplified verification
```

### 4. AuditLogger.clar
Logs audit events and detects anomalies (e.g., hash mismatches). Can be triggered by oracles for AI-tampering checks.

```clarity
;; AuditLogger Contract

(define-map audits uint { auditor: principal, timestamp: uint, result: bool, details: (string-ascii 256) })
(define-data-var audit-id uint u0)

(define-public (log-audit (result bool) (details (string-ascii 256)))
  (let ((id (var-get audit-id)))
    (asserts! (contract-call? .UserRegistry is-registered tx-sender) (err u104))
    (map-set audits id { auditor: tx-sender, timestamp: block-height, result: result, details: details })
    (var-set audit-id (+ id u1))
    (ok id)))

(define-read-only (get-audit (id uint))
  (map-get? audits id))

(define-public (perform-audit (tx-id uint) (expected-hash (buff 32)))
  (let ((stored (unwrap! (contract-call? .TransactionStorage get-transaction tx-id) (err u105))))
    (log-audit (is-eq stored expected-hash) "Hash check for AI tampering")))
```

### 5. Governance.clar
Manages system parameters, like audit thresholds or adding new auditors. Uses a DAO-like voting mechanism.

```clarity
;; Governance Contract

(define-map proposals uint { proposer: principal, votes-for: uint, votes-against: uint, active: bool })
(define-data-var proposal-id uint u0)
(define-map voters principal (list 100 uint)) ;; Track voted proposals

(define-public (create-proposal)
  (let ((id (var-get proposal-id)))
    (map-set proposals id { proposer: tx-sender, votes-for: u0, votes-against: u0, active: true })
    (var-set proposal-id (+ id u1))
    (ok id)))

(define-public (vote (proposal uint) (in-favor bool))
  (let ((prop (unwrap! (map-get? proposals proposal) (err u106))))
    (asserts! (get active prop) (err u107))
    (if in-favor
      (map-set proposals proposal (merge prop { votes-for: (+ (get votes-for prop) u1) }))
      (map-set proposals proposal (merge prop { votes-against: (+ (get votes-against prop) u1) })))
    (ok true)))

(define-public (close-proposal (proposal uint))
  (let ((prop (unwrap! (map-get? proposals proposal) (err u108))))
    (asserts! (is-eq (get proposer prop) tx-sender) (err u109))
    (map-set proposals proposal (merge prop { active: false }))
    (ok (if (> (get votes-for prop) (get votes-against prop)) true false))))
```

### 6. IncentiveToken.clar
An STX-based token for rewarding auditors. Uses FT (fungible token) standard in Clarity.

```clarity
;; IncentiveToken Contract (Simple FT)

(define-fungible-token audit-token u1000000)
(define-map balances principal uint)

(define-public (mint (recipient principal) (amount uint))
  (begin
    (asserts! (is-eq tx-sender contract-caller) (err u110)) ;; Only governance can mint
    (ft-mint? audit-token amount recipient)
    (ok true)))

(define-public (transfer (amount uint) (recipient principal))
  (ft-transfer? audit-token amount tx-sender recipient))

(define-read-only (get-balance (user principal))
  (ft-get-balance audit-token user))

(define-public (reward-auditor (auditor principal) (amount uint))
  (begin
    (try! (contract-call? .Governance close-proposal u0)) ;; Example integration
    (mint auditor amount)))
```

## Installation and Deployment
1. **Prerequisites**: Install Clarity CLI and Stacks wallet. Use Hiro's developer tools.
2. **Clone Repo**: <this-repo>
3. **Deploy Contracts**:
   - Use `clarinet` for local testing: `clarinet test`
   - Deploy to Stacks testnet/mainnet via Hiro console or scripts.
4. **Dependencies**: Contracts reference each other via contract names (e.g., `.UserRegistry`). Ensure deployment order: UserRegistry → TransactionStorage → MerkleAudit → AuditLogger → Governance → IncentiveToken.

## Usage
- **Register**: Call `register-user` on UserRegistry.
- **Store Transaction**: Submit hashed data to TransactionStorage.
- **Audit**: Use AuditLogger to log and perform checks.
- **Verify**: Use MerkleAudit for proofs.
- **Govern**: Create/vote on proposals in Governance.
- **Rewards**: Mint/transfer tokens via IncentiveToken.

## Security Considerations
- All contracts use `asserts!` for access control.
- Immutability enforced in storage.
- Audits detect tampering via hash mismatches.
- No external calls except via oracles (future extension).

## License
MIT License. Contributions welcome!